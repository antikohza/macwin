"""Stdlib-only PSK authentication and HMAC-SHA256 helpers for LAN-KVM."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import struct
from pathlib import Path

AUTH_NONCE_SIZE = 32
AUTH_TAG_SIZE = 32
UDP_TAG_SIZE = 16
BEACON_TAG_HEX_LEN = 16

UDP_MOVE_LEGACY_STRUCT = struct.Struct(">hh")
UDP_MOVE_AUTH_HDR = struct.Struct(">hhQ")
UDP_MOVE_AUTH_SIZE = UDP_MOVE_AUTH_HDR.size + UDP_TAG_SIZE  # 12 + 16 = 28 bytes

DEFAULT_PSK_PATH = Path.home() / ".mecawin" / "psk"


def generate_nonce(nbytes: int = AUTH_NONCE_SIZE) -> bytes:
    """Generate a cryptographically strong random nonce."""
    return secrets.token_bytes(nbytes)


def generate_psk(nbytes: int = 32) -> str:
    """Generate a URL-safe pre-shared key."""
    return secrets.token_urlsafe(nbytes)


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand(prk: bytes, info: bytes, length: int = 32) -> bytes:
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(t)
        counter += 1
    return bytes(out[:length])


def derive_session_key(psk: str, client_nonce: bytes, host_nonce: bytes) -> bytes:
    """Derive a 32-byte session key from PSK and both nonces (HKDF-SHA256)."""
    if not psk:
        raise ValueError("PSK must be non-empty")
    ikm = psk.encode("utf-8")
    salt = hashlib.sha256(b"macwin-kvm-salt-v1" + client_nonce + host_nonce).digest()
    prk = _hkdf_extract(salt, ikm)
    return _hkdf_expand(prk, b"macwin-kvm-session-key-v1", 32)


def derive_udp_key(session_key: bytes) -> bytes:
    """Derive a dedicated 32-byte UDP move authentication key from session_key."""
    return _hkdf_expand(session_key, b"macwin-kvm-udp-move-v1", 32)


def _derive_beacon_key(psk: str) -> bytes:
    prk = _hkdf_extract(b"macwin-kvm-beacon-salt-v1", psk.encode("utf-8"))
    return _hkdf_expand(prk, b"macwin-kvm-beacon-v1", 32)


def _auth_message(role: str, nonce_a: bytes, nonce_b: bytes) -> bytes:
    role_b = role.encode("utf-8")
    return (
        b"macwin-kvm-auth-v1"
        + struct.pack(">H", len(role_b))
        + role_b
        + struct.pack(">H", len(nonce_a))
        + nonce_a
        + struct.pack(">H", len(nonce_b))
        + nonce_b
    )


def sign_auth(key: bytes, role: str, nonce_a: bytes, nonce_b: bytes) -> bytes:
    """Compute a domain-separated HMAC-SHA256 auth tag."""
    return hmac.new(key, _auth_message(role, nonce_a, nonce_b), hashlib.sha256).digest()


def verify_auth(
    key: bytes,
    role: str,
    nonce_a: bytes,
    nonce_b: bytes,
    tag: bytes,
) -> bool:
    """Constant-time verification of an auth tag."""
    if not isinstance(tag, (bytes, bytearray)) or len(tag) != AUTH_TAG_SIZE:
        return False
    expected = sign_auth(key, role, nonce_a, nonce_b)
    return hmac.compare_digest(expected, bytes(tag))


def sign_beacon(psk: str, body: bytes) -> str:
    """Return a truncated hex HMAC-SHA256 tag for a discovery beacon body."""
    key = _derive_beacon_key(psk)
    digest = hmac.new(key, body, hashlib.sha256).hexdigest()
    return digest[:BEACON_TAG_HEX_LEN]


def verify_beacon(psk: str, body: bytes, tag_hex: str) -> bool:
    """Constant-time verification of a discovery beacon HMAC tag."""
    if not psk or not isinstance(tag_hex, str) or len(tag_hex) != BEACON_TAG_HEX_LEN:
        return False
    expected = sign_beacon(psk, body)
    return hmac.compare_digest(expected, tag_hex.lower())


def pack_udp_move_auth(
    dx: int,
    dy: int,
    seq: int,
    udp_key: bytes | None,
) -> bytes:
    """Pack a UDP mouse move packet (28B authenticated or 4B legacy)."""
    dx_c = max(-32767, min(32767, int(dx)))
    dy_c = max(-32767, min(32767, int(dy)))
    if udp_key is None:
        return UDP_MOVE_LEGACY_STRUCT.pack(dx_c, dy_c)
    hdr = UDP_MOVE_AUTH_HDR.pack(dx_c, dy_c, int(seq) & 0xFFFFFFFFFFFFFFFF)
    tag = hmac.new(udp_key, hdr, hashlib.sha256).digest()[:UDP_TAG_SIZE]
    return hdr + tag


def unpack_udp_move_auth(
    data: bytes,
    udp_key: bytes | None,
    last_seq: int,
) -> tuple[int, int, int] | None:
    """Unpack and verify a UDP mouse move packet.

    Returns (dx, dy, seq) on success, or None if invalid/tampered/replayed.
    """
    if udp_key is None:
        if len(data) != UDP_MOVE_LEGACY_STRUCT.size:
            return None
        dx, dy = UDP_MOVE_LEGACY_STRUCT.unpack(data)
        return dx, dy, 0

    if len(data) != UDP_MOVE_AUTH_SIZE:
        return None
    hdr = data[: UDP_MOVE_AUTH_HDR.size]
    tag = data[UDP_MOVE_AUTH_HDR.size :]
    expected = hmac.new(udp_key, hdr, hashlib.sha256).digest()[:UDP_TAG_SIZE]
    if not hmac.compare_digest(expected, tag):
        return None
    dx, dy, seq = UDP_MOVE_AUTH_HDR.unpack(hdr)
    if seq <= last_seq:
        return None
    return dx, dy, seq


def load_psk(path: str | Path | None = None) -> str | None:
    """Load PSK from MACWIN_PSK env var or file (never logs the secret)."""
    env_psk = os.environ.get("MACWIN_PSK", "").strip()
    if env_psk:
        return env_psk
    p = Path(path) if path is not None else DEFAULT_PSK_PATH
    try:
        if p.is_file():
            val = p.read_text(encoding="utf-8").strip()
            return val or None
    except OSError:
        return None
    return None


def save_psk(psk: str, path: str | Path | None = None) -> Path:
    """Atomically save PSK with restrictive 0600 permissions (never logs secret)."""
    p = Path(path) if path is not None else DEFAULT_PSK_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(p.parent, 0o700)
    except OSError:
        pass
    tmp = p.with_name(f".{p.name}.{os.getpid()}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp), flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(psk.strip() + "\n")
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    os.replace(tmp, p)
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    return p


def load_or_create_psk(path: str | Path | None = None) -> str:
    """Load PSK from MACWIN_PSK or file, creating a 0600 key file if absent."""
    existing = load_psk(path)
    if existing:
        return existing
    new_psk = generate_psk(32)
    save_psk(new_psk, path)
    return new_psk
