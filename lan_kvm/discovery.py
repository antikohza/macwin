"""LAN UDP broadcast discovery for finding the Client without typing an IP."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

from .protocol import DEFAULT_PORT, DISCOVERY_PORT
from .security import sign_beacon, verify_beacon

BEACON_PREFIX = "LAN_KVM_CLIENT"
DEFAULT_DISCOVER_TIMEOUT_SEC = 2.5
MAX_BEACON_FIELD_LEN = 64
LAST_PEER_PATH = Path.home() / ".mecawin" / "last_peer.json"


def get_discovery_port(tcp_port: int = DEFAULT_PORT) -> int:
    """Return the dedicated discovery UDP port (never collides with UDP move port)."""
    return tcp_port + 2 if tcp_port != DEFAULT_PORT else DISCOVERY_PORT


def _sanitize_beacon_field(value: str, max_len: int = MAX_BEACON_FIELD_LEN) -> str:
    """Strip control characters and colons and cap length to prevent log injection."""
    cleaned = "".join(ch for ch in value if 32 <= ord(ch) < 127 and ch != ":")
    return cleaned[:max_len] or "unknown"


def _is_valid_ipv4(ip: str) -> bool:
    try:
        ipaddress.IPv4Address(ip)
        return True
    except ValueError:
        return False


def load_last_peer(path: str | Path | None = None) -> dict[str, object] | None:
    """Load last known good peer metadata from ~/.mecawin/last_peer.json."""
    p = Path(path) if path is not None else LAST_PEER_PATH
    try:
        if not p.is_file():
            return None
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return None
        ip = str(data.get("ip", "")).strip()
        if not _is_valid_ipv4(ip):
            return None
        port = int(data.get("port", DEFAULT_PORT))
        if not (1 <= port <= 65535):
            return None
        return {
            "ip": ip,
            "port": port,
            "hostname": _sanitize_beacon_field(str(data.get("hostname", "peer"))),
            "os": _sanitize_beacon_field(str(data.get("os", "unknown"))),
        }
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return None


def save_last_peer(
    ip: str,
    port: int,
    hostname: str = "peer",
    os_name: str = "unknown",
    path: str | Path | None = None,
) -> None:
    """Persist last known good peer metadata atomically."""
    if not _is_valid_ipv4(ip) or not (1 <= int(port) <= 65535):
        return
    p = Path(path) if path is not None else LAST_PEER_PATH
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "ip": ip,
            "port": int(port),
            "hostname": _sanitize_beacon_field(hostname),
            "os": _sanitize_beacon_field(os_name),
        }
        tmp = p.with_name(f".{p.name}.{os.getpid()}.tmp")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(tmp), flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
        os.replace(tmp, p)
    except OSError:
        pass


def _parse_netmask_to_broadcast(ip_str: str, mask_str: str) -> str | None:
    try:
        if mask_str.startswith("0x"):
            mask_int = int(mask_str, 16)
            mask_str = str(ipaddress.IPv4Address(mask_int))
        iface = ipaddress.IPv4Interface(f"{ip_str}/{mask_str}")
        bcast = str(iface.network.broadcast_address)
        if bcast != "255.255.255.255" and iface.network.prefixlen < 31:
            return bcast
    except ValueError:
        pass
    return None


def _get_local_network_info() -> tuple[set[str], set[str], set[str]]:
    """Return (local_ipv4s, private_24_prefixes, directed_broadcast_addrs)."""
    local_ips: set[str] = set()
    prefixes: set[str] = set()
    broadcasts: set[str] = set()

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            local_ips.add(info[4][0])
    except OSError:
        pass

    if sys.platform == "win32":
        try:
            out = subprocess.check_output(
                ["ipconfig"],
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=2.0,
            )
            cur_ip: str | None = None
            for line in out.splitlines():
                m_ip = re.search(r"IPv4 Address[.\s]*:\s*(\d+\.\d+\.\d+\.\d+)", line)
                if m_ip:
                    cur_ip = m_ip.group(1)
                    local_ips.add(cur_ip)
                    continue
                m_mask = re.search(r"Subnet Mask[.\s]*:\s*(\d+\.\d+\.\d+\.\d+)", line)
                if m_mask and cur_ip:
                    bcast = _parse_netmask_to_broadcast(cur_ip, m_mask.group(1))
                    if bcast:
                        broadcasts.add(bcast)
                    cur_ip = None
        except Exception:
            pass
    else:
        try:
            out = subprocess.check_output(
                ["ifconfig"],
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=2.0,
            )
            for m in re.finditer(
                r"inet\s+(\d+\.\d+\.\d+\.\d+)(?:\s+netmask\s+(0x[0-9a-fA-F]+|\d+\.\d+\.\d+\.\d+))?(?:\s+broadcast\s+(\d+\.\d+\.\d+\.\d+))?",
                out,
            ):
                ip_val, mask_val, bcast_val = m.group(1), m.group(2), m.group(3)
                local_ips.add(ip_val)
                if bcast_val and _is_valid_ipv4(bcast_val) and not bcast_val.startswith("127."):
                    broadcasts.add(bcast_val)
                elif mask_val and not ip_val.startswith("127."):
                    bcast = _parse_netmask_to_broadcast(ip_val, mask_val)
                    if bcast:
                        broadcasts.add(bcast)
        except Exception:
            pass

    for ip in local_ips:
        if not _is_valid_ipv4(ip) or ip.startswith("127.") or ip.startswith("169.254."):
            continue
        addr = ipaddress.IPv4Address(ip)
        if addr.is_private and not ip.startswith("100."):
            prefixes.add(ip.rsplit(".", 1)[0])

    return local_ips, prefixes, broadcasts


def build_beacon_payload(tcp_port: int, psk: str | None = None) -> bytes:
    """Build a sanitized (and optionally HMAC-authenticated) beacon payload."""
    node = _sanitize_beacon_field(platform.node())
    os_name = _sanitize_beacon_field(platform.system())
    body = f"{BEACON_PREFIX}:{tcp_port}:{node}:{os_name}".encode("utf-8")
    if psk:
        tag = sign_beacon(psk, body)
        return body + b":" + tag.encode("ascii")
    return body


def start_client_beacon(
    tcp_port: int = DEFAULT_PORT,
    stop_event: threading.Event | None = None,
    psk: str | None = None,
) -> threading.Thread:
    """Broadcast client presence on the local subnet(s) every 1s using DISCOVERY_PORT."""
    stop = stop_event or threading.Event()
    discovery_port = get_discovery_port(tcp_port)

    def _run() -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        payload = build_beacon_payload(tcp_port, psk=psk)
        last_iface_refresh = 0.0
        targets: list[str] = ["255.255.255.255"]
        try:
            while not stop.is_set():
                now = time.monotonic()
                if now - last_iface_refresh > 15.0:
                    last_iface_refresh = now
                    _, _, bcasts = _get_local_network_info()
                    targets = ["255.255.255.255", *sorted(bcasts)]
                for dest in targets:
                    try:
                        sock.sendto(payload, (dest, discovery_port))
                    except OSError:
                        pass
                stop.wait(1.0)
        finally:
            sock.close()

    t = threading.Thread(target=_run, daemon=True, name="lan-kvm-beacon")
    t.start()
    return t


def parse_beacon(data: bytes, psk: str | None = None) -> tuple[int, str, str] | None:
    """Parse and sanitize a client UDP beacon payload strictly."""
    try:
        text = data.decode("utf-8", errors="ignore")
    except Exception:
        return None
    if len(text) > 512:
        return None
    parts = text.split(":")
    if len(parts) not in (4, 5) or parts[0] != BEACON_PREFIX:
        return None
    try:
        port = int(parts[1])
    except ValueError:
        return None
    if not (1 <= port <= 65535):
        return None

    body = ":".join(parts[:4]).encode("utf-8")
    if psk:
        if len(parts) != 5 or not verify_beacon(psk, body, parts[4]):
            return None

    host = _sanitize_beacon_field(parts[2])
    os_name = _sanitize_beacon_field(parts[3])
    return port, host, os_name


def discover_client(
    timeout: float = DEFAULT_DISCOVER_TIMEOUT_SEC,
    port: int = DEFAULT_PORT,
    scan_fallback: bool = True,
    psk: str | None = None,
) -> tuple[str, int, str, str] | None:
    """Listen for a Client UDP beacon, falling back to cache/Tailscale/local-subnet scan."""
    discovery_port = get_discovery_port(port)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:
            pass
    try:
        sock.bind(("", discovery_port))
        sock.settimeout(0.35)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, addr = sock.recvfrom(1024)
            except socket.timeout:
                continue
            parsed = parse_beacon(data, psk=psk)
            if parsed is None:
                continue
            b_port, host, os_name = parsed
            return addr[0], b_port, host, os_name
    except OSError:
        pass
    finally:
        sock.close()
    if scan_fallback:
        return _scan_subnet_for_client(port)
    return None


def _get_candidate_ips() -> list[str]:
    candidates: list[str] = []
    seen: set[str] = set()

    def add(ip: str) -> None:
        if (
            ip
            and _is_valid_ipv4(ip)
            and ip not in seen
            and not ip.startswith("127.")
            and not ip.startswith("169.254.")
        ):
            seen.add(ip)
            candidates.append(ip)

    # 0. Explicit env override
    env_peer = os.environ.get("MACWIN_PEER_IP", "").strip()
    if env_peer:
        add(env_peer)

    # 1. Last known good peer cache
    cached = load_last_peer()
    if cached is not None:
        add(str(cached["ip"]))

    # 2. Tailscale online peers
    try:
        out = subprocess.check_output(
            ["tailscale", "status", "--json"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2.0,
        )
        data = json.loads(out)
        for peer in (data.get("Peer") or {}).values():
            if isinstance(peer, dict) and peer.get("Online"):
                for tip in peer.get("TailscaleIPs") or []:
                    if isinstance(tip, str) and "." in tip:
                        add(tip)
    except Exception:
        pass

    # 3. Only actually attached local private IPv4 subnets (never hardcoded subnets)
    local_ips, prefixes, _ = _get_local_network_info()
    for prefix in sorted(prefixes):
        for i in range(1, 255):
            cand = f"{prefix}.{i}"
            if cand not in local_ips:
                add(cand)

    return candidates


def _probe_port(ip: str, port: int, timeout: float = 0.25) -> str | None:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if s.connect_ex((ip, port)) == 0:
            return ip
    except OSError:
        pass
    finally:
        s.close()
    return None


def _scan_subnet_for_client(
    port: int = DEFAULT_PORT,
    candidates: list[str] | None = None,
) -> tuple[str, int, str, str] | None:
    targets = candidates if candidates is not None else _get_candidate_ips()
    if not targets:
        return None
    pool = ThreadPoolExecutor(max_workers=min(64, len(targets)))
    try:
        futs = [pool.submit(_probe_port, ip, port) for ip in targets]
        for fut in as_completed(futs):
            res = fut.result()
            if res is not None:
                for pending in futs:
                    pending.cancel()
                return res, port, "peer", "unknown"
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return None
