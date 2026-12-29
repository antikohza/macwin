"""Integration helpers for pairing Mecawin (Win-Mac Link) with the antico Rust daemon."""

from __future__ import annotations

import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from . import __version__

DEFAULT_ANTICO_PORT = 8765
DEFAULT_ANTICO_BOOT_PORT = 8767
DEFAULT_ANTICO_CONFIG = Path.home() / ".antico" / "config.json"


def load_antico_config_with_status(
    config_path: str | Path | None = None,
) -> tuple[dict[str, Any] | None, str, str | None, Path]:
    """Load ~/.antico/config.json safely (BOM-safe).

    Returns ``(data, status, error, path)`` where ``status`` is
    ``"ok"``, ``"missing"``, or ``"corrupt"``.
    """
    path = Path(config_path).expanduser() if config_path else DEFAULT_ANTICO_CONFIG
    if not path.exists():
        return None, "missing", None, path
    if not path.is_file():
        return None, "corrupt", f"Config path is not a regular file: {path}", path
    try:
        raw = path.read_text(encoding="utf-8-sig")
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        return None, "corrupt", str(exc), path
    if not isinstance(data, dict):
        return None, "corrupt", "Top-level JSON value must be an object", path
    return data, "ok", None, path


def load_antico_config(config_path: str | Path | None = None) -> dict[str, Any] | None:
    """Load ~/.antico/config.json safely (strips UTF-8 BOM if written by PowerShell 5.1)."""
    data, _status, _err, _path = load_antico_config_with_status(config_path)
    return data


def _safe_port(value: Any, default: int, *, label: str) -> tuple[int, str | None]:
    if value is None:
        return default, None
    if isinstance(value, bool):
        return default, f"Invalid {label} (boolean): {value!r}"
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default, f"Invalid {label}: {value!r}"
    if not (1 <= parsed <= 65535):
        return default, f"Out-of-range {label}: {parsed} (must be 1..65535)"
    return parsed, None


def find_antico_binary() -> str | None:
    """Locate the installed antico binary across standard macOS and Windows locations."""
    env_bin = os.environ.get("ANTICO_BIN")
    if env_bin:
        p = Path(env_bin).expanduser()
        if p.is_file():
            return str(p)

    for name in ("antico.exe", "antico") if sys.platform == "win32" else ("antico",):
        hit = shutil.which(name)
        if hit:
            return hit

    home = Path.home()
    candidates = [
        home / ".local" / "bin" / ("antico.exe" if sys.platform == "win32" else "antico"),
        home / ".antico" / "bin" / ("antico.exe" if sys.platform == "win32" else "antico"),
    ]
    if sys.platform == "win32":
        candidates.extend(
            [
                Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "antico" / "antico.exe",
                Path(os.environ.get("LOCALAPPDATA", str(home / "AppData" / "Local"))) / "antico" / "antico.exe",
            ]
        )
    else:
        candidates.extend([Path("/usr/local/bin/antico"), Path("/opt/homebrew/bin/antico")])

    for c in candidates:
        if c.is_file():
            return str(c)
    return None


def _find_tailscale_binary() -> str | None:
    hit = shutil.which("tailscale")
    if hit:
        return hit
    if sys.platform == "win32":
        win_ts = Path(r"C:\Program Files\Tailscale\tailscale.exe")
        if win_ts.is_file():
            return str(win_ts)
    elif sys.platform == "darwin":
        mac_ts = Path("/Applications/Tailscale.app/Contents/MacOS/Tailscale")
        if mac_ts.is_file():
            return str(mac_ts)
    return None


def _normalize_health_url(url_or_base: str) -> str:
    base = url_or_base.strip().rstrip("/")
    if base.endswith("/mcp"):
        base = base[:-4].rstrip("/")
    if base.endswith("/healthz"):
        return base
    return f"{base}/healthz"


def probe_antico_health(url: str, timeout: float = 2.0) -> dict[str, Any]:
    """Probe an antico /healthz endpoint over loopback or Tailscale HTTPS."""
    target = _normalize_health_url(url)
    req = urllib.request.Request(
        target,
        method="GET",
        headers={"User-Agent": f"mecawin/{__version__}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body_raw = resp.read(4096).decode("utf-8", errors="replace")
            body: Any
            try:
                body = json.loads(body_raw)
            except json.JSONDecodeError:
                body = body_raw.strip()
            return {
                "ok": 200 <= resp.status < 300,
                "url": target,
                "status": resp.status,
                "body": body,
                "error": None,
            }
    except urllib.error.HTTPError as exc:
        return {
            "ok": False,
            "url": target,
            "status": exc.code,
            "body": exc.read(1024).decode("utf-8", errors="replace").strip(),
            "error": f"HTTP {exc.code}",
        }
    except Exception as exc:
        return {
            "ok": False,
            "url": target,
            "status": None,
            "body": None,
            "error": str(exc),
        }


def _check_tcp_port(host: str, port: int, timeout: float = 0.5) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex((host, port)) == 0
    except OSError:
        return False
    finally:
        s.close()


def _check_token_file(cfg: dict[str, Any] | None, cfg_path: Path) -> dict[str, Any]:
    """Inspect antico token file existence/readability/permissions (never reads contents)."""
    raw_token_path: str | None = None
    if cfg:
        if isinstance(cfg.get("token_file"), str) and cfg["token_file"].strip():
            raw_token_path = cfg["token_file"].strip()
        elif isinstance(cfg.get("auth"), dict):
            nested = cfg["auth"].get("token_file")
            if isinstance(nested, str) and nested.strip():
                raw_token_path = nested.strip()

    if not raw_token_path:
        return {
            "configured": False,
            "path": None,
            "token_file_ok": None,
            "token_file_mode": None,
            "warning": None,
        }

    p = Path(raw_token_path).expanduser()
    if not p.is_absolute():
        p = cfg_path.parent / p

    if not p.is_file():
        return {
            "configured": True,
            "path": str(p),
            "token_file_ok": False,
            "token_file_mode": None,
            "warning": f"Token file missing: {p}",
        }

    readable = os.access(p, os.R_OK)
    mode_str: str | None = None
    warning: str | None = None
    non_empty = False
    try:
        st = p.stat()
        non_empty = st.st_size > 0
        if os.name == "posix":
            perms = stat.S_IMODE(st.st_mode)
            mode_str = f"{perms:04o}"
            if perms & 0o077:
                warning = f"Token file {p} has broad permissions ({mode_str}); recommend chmod 600"
    except OSError as exc:
        return {
            "configured": True,
            "path": str(p),
            "token_file_ok": False,
            "token_file_mode": None,
            "warning": f"Cannot stat token file {p}: {exc}",
        }

    ok = bool(readable and non_empty)
    if not readable:
        warning = f"Token file is not readable: {p}"
    elif not non_empty:
        warning = f"Token file is empty: {p}"

    return {
        "configured": True,
        "path": str(p),
        "token_file_ok": ok,
        "token_file_mode": mode_str,
        "warning": warning,
    }


def _run_antico_doctor(
    antico_bin: str,
    *,
    config_path: Path | None,
    config_status: str,
    peer_url: str | None,
    token_file: str | None,
    timeout: float = 6.0,
) -> dict[str, Any] | None:
    """Delegate to `antico doctor --json` when binary and config/peer are available."""
    if config_status != "ok" and not peer_url:
        return None

    cmd = [antico_bin, "doctor", "--json", "--connect-timeout", "3"]
    if config_status == "ok" and config_path is not None:
        cmd.extend(["--config", str(config_path)])
    if peer_url:
        cmd.extend(["--peer-url", str(peer_url)])
    if token_file and Path(token_file).is_file():
        cmd.extend(["--token-file", token_file])

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except Exception as exc:
        return {"ok": False, "exit_code": None, "error": str(exc), "report": None}

    stdout = (proc.stdout or "").strip()
    stderr = (proc.stderr or "").strip()
    parsed: Any = None
    parse_err: str | None = None
    if stdout:
        try:
            parsed = json.loads(stdout)
        except json.JSONDecodeError as exc:
            parse_err = f"Non-JSON output from antico doctor: {exc}"

    return {
        "ok": proc.returncode == 0,
        "exit_code": proc.returncode,
        "report": parsed,
        "error": parse_err or (stderr[:400] if proc.returncode != 0 and stderr else None),
    }


def _tailscale_summary() -> dict[str, Any]:
    ts_bin = _find_tailscale_binary()
    if not ts_bin:
        return {
            "installed": False,
            "binary": None,
            "running": False,
            "online_peers": 0,
            "peers": [],
            "serve": None,
        }

    running = False
    online_peers = 0
    peers: list[dict[str, Any]] = []
    try:
        out = subprocess.check_output(
            [ts_bin, "status", "--json"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2.5,
        )
        data = json.loads(out)
        running = data.get("BackendState") == "Running"
        raw_peers = data.get("Peer") or {}
        if isinstance(raw_peers, dict):
            for p in raw_peers.values():
                if not isinstance(p, dict):
                    continue
                is_online = bool(p.get("Online"))
                if is_online:
                    online_peers += 1
                ips = p.get("TailscaleIPs") or []
                peers.append(
                    {
                        "host_name": p.get("HostName"),
                        "dns_name": (p.get("DNSName") or "").rstrip(".") or None,
                        "ip": ips[0] if ips else None,
                        "online": is_online,
                        "active": bool(p.get("Active")),
                        "relay": p.get("Relay") or None,
                        "cur_addr": p.get("CurAddr") or None,
                        "latency_ms": p.get("LatencyMs") if "LatencyMs" in p else None,
                    }
                )
    except Exception:
        pass

    serve_out = None
    try:
        serve_out = subprocess.check_output(
            [ts_bin, "serve", "status"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2.5,
        ).strip()
    except Exception:
        pass

    return {
        "installed": True,
        "binary": ts_bin,
        "running": running,
        "online_peers": online_peers,
        "peers": peers[:20],
        "serve": serve_out,
    }


def _check_macos_permissions() -> dict[str, bool] | None:
    if sys.platform != "darwin":
        return None
    try:
        from . import os_mac

        fn = getattr(os_mac, "check_macos_permissions", None)
        if callable(fn):
            res = fn()
            if isinstance(res, dict):
                return {
                    "accessibility": bool(res.get("accessibility", False)),
                    "input_monitoring": bool(res.get("input_monitoring", False)),
                }
    except Exception:
        return None
    return None


def antico_status_summary(
    kvm_port: int = 24800,
    peer_url: str | None = None,
    config_path: str | Path | None = None,
    local_port: int | None = None,
    boot_port: int | None = None,
    peer_ip: str | None = None,
    run_antico_cli: bool = True,
) -> dict[str, Any]:
    """Collect a combined health snapshot for Mecawin KVM, antico, and Tailscale."""
    cfg, cfg_status, cfg_error, resolved_cfg_path = load_antico_config_with_status(config_path)

    port_src = local_port if local_port is not None else (cfg or {}).get("port")
    port, port_error = _safe_port(port_src, DEFAULT_ANTICO_PORT, label="antico port")
    b_port_src = boot_port if boot_port is not None else (cfg or {}).get("boot_port")
    effective_boot_port, boot_port_error = _safe_port(
        b_port_src, DEFAULT_ANTICO_BOOT_PORT, label="antico boot port"
    )

    effective_peer_url = peer_url or (cfg or {}).get("peer_url")
    if isinstance(effective_peer_url, str):
        effective_peer_url = effective_peer_url.strip() or None
    else:
        effective_peer_url = None

    local_health = probe_antico_health(f"http://127.0.0.1:{port}/healthz", timeout=1.5)
    boot_health = probe_antico_health(f"http://127.0.0.1:{effective_boot_port}/healthz", timeout=0.6)
    remote_health = (
        probe_antico_health(effective_peer_url, timeout=3.0) if effective_peer_url else None
    )

    antico_bin = find_antico_binary()
    token_info = _check_token_file(cfg, resolved_cfg_path)
    antico_doctor = None
    if run_antico_cli and antico_bin and (cfg_status == "ok" or effective_peer_url):
        antico_doctor = _run_antico_doctor(
            antico_bin,
            config_path=resolved_cfg_path,
            config_status=cfg_status,
            peer_url=effective_peer_url,
            token_file=token_info.get("path"),
        )

    ts = _tailscale_summary()
    kvm_local_ok = _check_tcp_port("127.0.0.1", kvm_port, timeout=0.3)
    kvm_remote_ok = _check_tcp_port(peer_ip, kvm_port, timeout=1.0) if peer_ip else None
    macos_perms = _check_macos_permissions()

    remediation: list[str] = []
    if cfg_status == "corrupt":
        remediation.append(f"Repair invalid JSON in {resolved_cfg_path}: {cfg_error}")
    if port_error:
        remediation.append(f"Fix {port_error} in {resolved_cfg_path} or pass --antico-port.")
    if boot_port_error:
        remediation.append(f"Fix {boot_port_error} in {resolved_cfg_path} or pass --antico-boot-port.")

    # Health verdict evaluates effective_peer_url consistently:
    # if a peer_url is configured (CLI or config.json), a dead peer MUST report unhealthy.
    if cfg_status == "corrupt" or port_error:
        overall_ok = False
    elif effective_peer_url:
        overall_ok = bool(remote_health and remote_health["ok"])
    else:
        overall_ok = bool(local_health["ok"])

    if not local_health["ok"] and not effective_peer_url:
        if sys.platform == "win32":
            remediation.append("Run .\\Start-Win-Mac-Link.ps1 -NoKvm (or Start-ScheduledTask AnticoDaemon).")
        else:
            remediation.append("Start local antico daemon or pass --peer-url https://<node>.<tailnet>.ts.net.")
    if effective_peer_url and remote_health and not remote_health["ok"]:
        remediation.append(
            f"Verify peer antico at {remote_health['url']} is running and reachable over Tailscale."
        )
    if token_info.get("warning"):
        remediation.append(token_info["warning"])
    if not ts["installed"]:
        remediation.append("Install Tailscale if connecting outside local Wi-Fi.")
    elif not ts["running"]:
        remediation.append("Start Tailscale and sign in (tailscale up).")
    if peer_ip and kvm_remote_ok is False:
        remediation.append(
            f"Cannot reach KVM peer {peer_ip}:{kvm_port} — ensure Client is running and firewall allows TCP {kvm_port}."
        )
    if macos_perms is not None:
        if not macos_perms["accessibility"]:
            remediation.append(
                "Grant Accessibility permission to your terminal/Python in System Settings -> Privacy & Security -> Accessibility."
            )
        if not macos_perms["input_monitoring"]:
            remediation.append(
                "Grant Input Monitoring permission to your terminal/Python in System Settings -> Privacy & Security -> Input Monitoring."
            )

    return {
        "ok": overall_ok,
        "kvm_port": kvm_port,
        "kvm_listening_local": kvm_local_ok,
        "peer_ip": peer_ip,
        "kvm_reachable_remote": kvm_remote_ok,
        "antico_binary": antico_bin,
        "antico_config_path": str(resolved_cfg_path),
        "antico_config_found": cfg_status == "ok",
        "config_status": cfg_status,
        "config_error": cfg_error,
        "antico_port": port,
        "antico_port_error": port_error,
        "antico_boot_port": effective_boot_port,
        "effective_peer_url": effective_peer_url,
        "token_file_ok": token_info["token_file_ok"],
        "token_file_mode": token_info["token_file_mode"],
        "token_file_path": token_info["path"],
        "antico_local": local_health,
        "antico_boot": boot_health,
        "antico_remote": remote_health,
        "antico_doctor": antico_doctor,
        "tailscale": ts,
        "macos_permissions": macos_perms,
        "remediation": remediation,
    }


def run_doctor(
    kvm_port: int = 24800,
    peer_url: str | None = None,
    config_path: str | Path | None = None,
    local_port: int | None = None,
    boot_port: int | None = None,
    peer_ip: str | None = None,
    as_json: bool = False,
    concise: bool = False,
) -> int:
    """Print Mecawin + antico + Tailscale health report; return 0 if healthy else 1."""
    report = antico_status_summary(
        kvm_port=kvm_port,
        peer_url=peer_url,
        config_path=config_path,
        local_port=local_port,
        boot_port=boot_port,
        peer_ip=peer_ip,
    )
    if as_json:
        print(json.dumps(report, indent=2))
        return 0 if report["ok"] else 1

    if concise:
        loc_s = "OK" if report["antico_local"]["ok"] else "DOWN"
        rem = report["antico_remote"]
        rem_s = f" remote={'OK' if rem['ok'] else 'DOWN'}" if rem is not None else ""
        ts = report["tailscale"]
        kvm_s = "local-up" if report["kvm_listening_local"] else "local-down"
        if report["peer_ip"]:
            kvm_s += f" peer={'up' if report['kvm_reachable_remote'] else 'down'}"
        print(
            f"status={'HEALTHY' if report['ok'] else 'UNHEALTHY'} "
            f"cfg={report['config_status']} antico={loc_s}{rem_s} "
            f"ts={'up' if ts['running'] else 'down'}({ts['online_peers']}) kvm={kvm_s}"
        )
        return 0 if report["ok"] else 1

    print(f"antico binary:  {report['antico_binary'] or 'not found'}")
    cfg_line = report["config_status"]
    if report["config_error"]:
        cfg_line += f" ({report['config_error']})"
    print(f"antico config:  {cfg_line} [{report['antico_config_path']}]")
    if report["token_file_path"] is not None:
        tok_state = "OK" if report["token_file_ok"] else "BAD"
        mode_part = f" mode={report['token_file_mode']}" if report["token_file_mode"] else ""
        print(f"antico token:   {tok_state}{mode_part} ({report['token_file_path']})")

    loc = report["antico_local"]
    print(
        f"antico local:   {'OK' if loc['ok'] else 'DOWN'} ({loc['url']}"
        + (f" - {loc['error']}" if loc["error"] else "")
        + ")"
    )
    boot = report["antico_boot"]
    if boot["ok"]:
        print(f"antico boot:    OK ({boot['url']})")
    rem = report["antico_remote"]
    if rem is not None:
        print(
            f"antico remote:  {'OK' if rem['ok'] else 'DOWN'} ({rem['url']}"
            + (f" - {rem['error']}" if rem["error"] else "")
            + ")"
        )
    adoc = report["antico_doctor"]
    if adoc is not None:
        adoc_err = f" - {adoc['error']}" if adoc.get("error") else ""
        print(f"antico doctor:  {'OK' if adoc['ok'] else 'FAIL'} (exit={adoc['exit_code']}{adoc_err})")

    ts = report["tailscale"]
    print(
        f"tailscale:      installed={ts['installed']} running={ts['running']} "
        f"online_peers={ts['online_peers']}"
    )
    for peer in ts["peers"][:5]:
        if peer.get("online"):
            relay = f" relay={peer['relay']}" if peer.get("relay") else ""
            lat = f" latency={peer['latency_ms']}ms" if peer.get("latency_ms") is not None else ""
            print(f"  - {peer.get('host_name') or peer.get('ip')} ({peer.get('ip')}){relay}{lat}")

    print(
        f"kvm port {kvm_port}: {'listening locally' if report['kvm_listening_local'] else 'not listening locally'}"
    )
    if report["peer_ip"]:
        print(
            f"kvm peer {report['peer_ip']}:{kvm_port}: "
            f"{'reachable' if report['kvm_reachable_remote'] else 'unreachable'}"
        )
    perms = report["macos_permissions"]
    if perms is not None:
        print(
            f"macos perms:    accessibility={perms['accessibility']} "
            f"input_monitoring={perms['input_monitoring']}"
        )

    print(f"overall:        {'HEALTHY' if report['ok'] else 'UNHEALTHY'}")
    if report["remediation"]:
        print("remediation:")
        for hint in report["remediation"]:
            print(f"  - {hint}")
    return 0 if report["ok"] else 1
