"""Binary wire protocol and message framing for LAN-KVM."""

from __future__ import annotations

import itertools
import json
import socket
import struct
import sys
import threading
import time
from typing import Any, Tuple

DEFAULT_PORT = 24800
UDP_MOVE_PORT = 24801
DISCOVERY_PORT = 24802
MAX_PAYLOAD_BYTES = 65535
SOCKET_BUF_SIZE = 256 * 1024  # 256 KiB

# Header: msg_type (uint8), payload_len (uint16).
# NOTE: payload_len covers ONLY the payload bytes, NOT the 3-byte header.
HEADER_STRUCT = struct.Struct(">BH")

MSG_HELLO = 1
MSG_ENTER = 2
MSG_LEAVE = 3
MSG_MOUSE_MOVE = 4
MSG_MOUSE_BTN = 5
MSG_MOUSE_SCROLL = 6
MSG_KEY = 7
MSG_CLIPBOARD = 8
MSG_PING = 9
MSG_PONG = 10
MSG_FILE_START = 11
MSG_FILE_DATA = 12
MSG_FILE_END = 13
MSG_AUTH_CHALLENGE = 14
MSG_AUTH_RESPONSE = 15
MSG_CLIPBOARD_CHUNK = 16
MSG_CLIPBOARD_IMAGE = 17
MSG_FILE_MANIFEST_CHUNK = 18
MSG_FILE_MANIFEST_END = 19

EDGE_LEFT = 0
EDGE_RIGHT = 1
EDGE_TOP = 2
EDGE_BOTTOM = 3

EDGE_NAME_TO_ID = {
    "left": EDGE_LEFT,
    "right": EDGE_RIGHT,
    "top": EDGE_TOP,
    "bottom": EDGE_BOTTOM,
}
EDGE_ID_TO_NAME = {v: k for k, v in EDGE_NAME_TO_ID.items()}
OPPOSITE_EDGE = {
    EDGE_LEFT: EDGE_RIGHT,
    EDGE_RIGHT: EDGE_LEFT,
    EDGE_TOP: EDGE_BOTTOM,
    EDGE_BOTTOM: EDGE_TOP,
}

BTN_LEFT = 1
BTN_RIGHT = 2
BTN_MIDDLE = 3
BTN_X1 = 4
BTN_X2 = 5

ENTER_LEAVE_STRUCT = struct.Struct(">Bf")
MOVE_STRUCT = struct.Struct(">hh")
BTN_STRUCT = struct.Struct(">BB")
SCROLL_STRUCT = struct.Struct(">hh")  # Legacy 4-byte scroll (unit=0)
SCROLL_UNIT_STRUCT = struct.Struct(">hhB")  # 5-byte scroll (dx, dy, unit)
KEY_STRUCT = struct.Struct(">HB")
FILE_DATA_HDR = struct.Struct(">IH")
CHUNK_HDR = struct.Struct(">III")  # (msg_id, chunk_idx, total_chunks)

CLIPBOARD_CHUNK_SIZE = 60000
IMAGE_CHUNK_SIZE = 60000
MANIFEST_CHUNK_SIZE = 60000
MAX_CLIPBOARD_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_IMAGE_BYTES = 8 * 1024 * 1024  # 8 MiB

_MSG_SEQ = itertools.count(1)


def truncate_utf8(text: str, max_bytes: int = MAX_PAYLOAD_BYTES) -> bytes:
    """Encode text as UTF-8 and truncate strictly on a valid character boundary."""
    data = text.encode("utf-8", errors="replace")
    if len(data) <= max_bytes:
        return data
    cut = data[:max_bytes]
    while cut:
        try:
            cut.decode("utf-8")
            return cut
        except UnicodeDecodeError as exc:
            cut = cut[: exc.start]
    return b""


def pack_msg(msg_type: int, payload: bytes = b"") -> bytes:
    """Frame a message. payload length must be <= MAX_PAYLOAD_BYTES (header is separate)."""
    if len(payload) > MAX_PAYLOAD_BYTES:
        raise ValueError(
            f"payload too large: {len(payload)} bytes (max {MAX_PAYLOAD_BYTES}, excluding 3B header)"
        )
    return HEADER_STRUCT.pack(msg_type, len(payload)) + payload


def pack_hello(info: dict[str, Any]) -> bytes:
    return pack_msg(MSG_HELLO, json.dumps(info).encode("utf-8"))


def pack_auth_challenge(nonce: bytes, role: str = "client", extra: dict[str, Any] | None = None) -> bytes:
    body: dict[str, Any] = {"nonce": nonce.hex(), "role": role}
    if extra:
        body.update(extra)
    return pack_msg(MSG_AUTH_CHALLENGE, json.dumps(body).encode("utf-8"))


def pack_auth_response(nonce: bytes, tag: bytes, role: str = "host") -> bytes:
    body = {"nonce": nonce.hex(), "tag": tag.hex(), "role": role}
    return pack_msg(MSG_AUTH_RESPONSE, json.dumps(body).encode("utf-8"))


def pack_enter(from_edge: int, ratio: float) -> bytes:
    return pack_msg(MSG_ENTER, ENTER_LEAVE_STRUCT.pack(from_edge, ratio))


def pack_leave(edge: int, ratio: float) -> bytes:
    return pack_msg(MSG_LEAVE, ENTER_LEAVE_STRUCT.pack(edge, ratio))


def pack_move(dx: int, dy: int) -> bytes:
    dx = max(-32767, min(32767, int(dx)))
    dy = max(-32767, min(32767, int(dy)))
    return pack_msg(MSG_MOUSE_MOVE, MOVE_STRUCT.pack(dx, dy))


def pack_btn(button: int, down: bool) -> bytes:
    return pack_msg(MSG_MOUSE_BTN, BTN_STRUCT.pack(button, 1 if down else 0))


def pack_scroll(dx: int, dy: int, unit: int = 0) -> bytes:
    """Pack a scroll event with unit (0=line, 1=pixel) as 5 bytes."""
    dx = max(-32767, min(32767, int(dx)))
    dy = max(-32767, min(32767, int(dy)))
    unit_b = max(0, min(255, int(unit)))
    return pack_msg(MSG_MOUSE_SCROLL, SCROLL_UNIT_STRUCT.pack(dx, dy, unit_b))


def unpack_scroll(payload: bytes) -> tuple[int, int, int] | None:
    """Unpack either legacy 4-byte (>hh) or 5-byte (>hhB) scroll payloads."""
    if len(payload) == SCROLL_UNIT_STRUCT.size:
        dx, dy, unit = SCROLL_UNIT_STRUCT.unpack(payload)
        return dx, dy, unit
    if len(payload) == SCROLL_STRUCT.size:
        dx, dy = SCROLL_STRUCT.unpack(payload)
        return dx, dy, 0
    return None


def pack_key(canonical_id: int, down: bool) -> bytes:
    return pack_msg(MSG_KEY, KEY_STRUCT.pack(canonical_id, 1 if down else 0))


def pack_clipboard(text: str) -> bytes:
    return pack_msg(MSG_CLIPBOARD, truncate_utf8(text, MAX_PAYLOAD_BYTES))


def pack_clipboard_chunks(
    text: str,
    msg_id: int | None = None,
    chunk_size: int = CLIPBOARD_CHUNK_SIZE,
) -> list[bytes]:
    """Pack clipboard text; uses single MSG_CLIPBOARD if <=65KB, else chunked MSG_CLIPBOARD_CHUNK."""
    raw = text.encode("utf-8", errors="replace")
    if len(raw) <= MAX_PAYLOAD_BYTES:
        return [pack_msg(MSG_CLIPBOARD, raw)]
    if len(raw) > MAX_CLIPBOARD_BYTES:
        raw = truncate_utf8(text, MAX_CLIPBOARD_BYTES)
    eff_chunk = max(1, min(chunk_size, MAX_PAYLOAD_BYTES - CHUNK_HDR.size))
    mid = (msg_id if msg_id is not None else next(_MSG_SEQ)) & 0xFFFFFFFF
    total = (len(raw) + eff_chunk - 1) // eff_chunk
    packets: list[bytes] = []
    for idx in range(total):
        piece = raw[idx * eff_chunk : (idx + 1) * eff_chunk]
        packets.append(pack_msg(MSG_CLIPBOARD_CHUNK, CHUNK_HDR.pack(mid, idx, total) + piece))
    return packets


def pack_image_chunks(
    png_bytes: bytes,
    msg_id: int | None = None,
    chunk_size: int = IMAGE_CHUNK_SIZE,
) -> list[bytes]:
    """Pack PNG clipboard bytes into MSG_CLIPBOARD_IMAGE chunk frames."""
    if not png_bytes:
        return []
    if len(png_bytes) > MAX_IMAGE_BYTES:
        raise ValueError(f"clipboard image too large: {len(png_bytes)} bytes (max {MAX_IMAGE_BYTES})")
    eff_chunk = max(1, min(chunk_size, MAX_PAYLOAD_BYTES - CHUNK_HDR.size))
    mid = (msg_id if msg_id is not None else next(_MSG_SEQ)) & 0xFFFFFFFF
    total = (len(png_bytes) + eff_chunk - 1) // eff_chunk
    packets: list[bytes] = []
    for idx in range(total):
        piece = png_bytes[idx * eff_chunk : (idx + 1) * eff_chunk]
        packets.append(pack_msg(MSG_CLIPBOARD_IMAGE, CHUNK_HDR.pack(mid, idx, total) + piece))
    return packets


def pack_ping() -> bytes:
    return pack_msg(MSG_PING)


def pack_pong() -> bytes:
    return pack_msg(MSG_PONG)


def pack_file_start(transfer_id: int, files: list[dict[str, Any]], total_bytes: int) -> bytes:
    payload = json.dumps({"id": transfer_id, "files": files, "total": total_bytes}).encode("utf-8")
    return pack_msg(MSG_FILE_START, payload)


def pack_file_data(transfer_id: int, file_idx: int, chunk: bytes) -> bytes:
    hdr = FILE_DATA_HDR.pack(transfer_id, file_idx)
    return pack_msg(MSG_FILE_DATA, hdr + chunk)


def pack_file_end(
    transfer_id: int,
    ok: bool = True,
    hashes: dict[str, str] | None = None,
    hashes_digest: str | None = None,
) -> bytes:
    body: dict[str, Any] = {"id": transfer_id, "ok": ok}
    if hashes is not None:
        body["hashes"] = hashes
    if hashes_digest is not None:
        body["hashes_digest"] = hashes_digest
    return pack_msg(MSG_FILE_END, json.dumps(body).encode("utf-8"))


class ChunkReassembler:
    """Bounded, thread-safe reassembler for CHUNK_HDR-prefixed payloads."""

    def __init__(
        self,
        max_bytes: int = MAX_CLIPBOARD_BYTES,
        max_active: int = 8,
        ttl_sec: float = 30.0,
    ) -> None:
        self.max_bytes = max_bytes
        self.max_active = max_active
        self.ttl_sec = ttl_sec
        self._lock = threading.Lock()
        self._pending: dict[int, dict[str, Any]] = {}

    def feed(self, payload: bytes) -> bytes | None:
        """Feed one chunk payload. Returns complete assembled bytes when finished."""
        if len(payload) < CHUNK_HDR.size:
            return None
        mid, idx, total = CHUNK_HDR.unpack(payload[: CHUNK_HDR.size])
        data = payload[CHUNK_HDR.size :]
        if total == 0 or idx >= total or len(data) > self.max_bytes:
            return None
        now = time.monotonic()
        with self._lock:
            # Evict expired entries
            stale = [k for k, v in self._pending.items() if now - v["ts"] > self.ttl_sec]
            for k in stale:
                self._pending.pop(k, None)

            entry = self._pending.get(mid)
            if entry is None:
                if len(self._pending) >= self.max_active:
                    oldest_key = min(self._pending, key=lambda k: self._pending[k]["ts"])
                    self._pending.pop(oldest_key, None)
                entry = {"total": total, "parts": {}, "size": 0, "ts": now}
                self._pending[mid] = entry

            if entry["total"] != total:
                self._pending.pop(mid, None)
                return None

            parts: dict[int, bytes] = entry["parts"]
            if idx not in parts:
                new_size = entry["size"] + len(data)
                if new_size > self.max_bytes:
                    self._pending.pop(mid, None)
                    return None
                parts[idx] = data
                entry["size"] = new_size
            entry["ts"] = now

            if len(parts) == total:
                self._pending.pop(mid, None)
                return b"".join(parts[i] for i in range(total))
        return None

    def clear(self) -> None:
        with self._lock:
            self._pending.clear()


def recv_exact(sock: socket.socket, n: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def recv_msg(sock: socket.socket) -> Tuple[int, bytes] | None:
    hdr = recv_exact(sock, HEADER_STRUCT.size)
    if hdr is None:
        return None
    msg_type, length = HEADER_STRUCT.unpack(hdr)
    if length == 0:
        return msg_type, b""
    payload = recv_exact(sock, length)
    if payload is None:
        return None
    return msg_type, payload


def set_send_timeout(sock: socket.socket, timeout: float | None) -> None:
    """Apply SO_SNDTIMEO cleanly on Unix and Windows TCP sockets."""
    if timeout is None or timeout <= 0:
        return
    try:
        if sys.platform == "win32":
            ms = max(1, int(timeout * 1000))
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, struct.pack("I", ms))
        else:
            sec = int(timeout)
            usec = int((timeout - sec) * 1_000_000)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, struct.pack("ll", sec, usec))
    except OSError:
        pass


def configure_socket(sock: socket.socket, send_timeout: float | None = None) -> None:
    """Enable low-latency TCP_NODELAY, aggressive keepalive, and 256 KiB buffers."""
    if sock.family not in (socket.AF_INET, socket.AF_INET6) or sock.type != socket.SOCK_STREAM:
        return
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SOCKET_BUF_SIZE)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SOCKET_BUF_SIZE)
    except OSError:
        pass
    if send_timeout is not None:
        set_send_timeout(sock, send_timeout)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if sys.platform == "darwin":
            tcp_keepalive = getattr(socket, "TCP_KEEPALIVE", 0x10)
            sock.setsockopt(socket.IPPROTO_TCP, tcp_keepalive, 5)
            if hasattr(socket, "TCP_KEEPINTVL"):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 2)
            if hasattr(socket, "TCP_KEEPCNT"):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
        elif sys.platform.startswith("linux"):
            if hasattr(socket, "TCP_KEEPIDLE"):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 5)
            if hasattr(socket, "TCP_KEEPINTVL"):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 2)
            if hasattr(socket, "TCP_KEEPCNT"):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
        elif sys.platform == "win32" and hasattr(socket, "SIO_KEEPALIVE_VALS"):
            sock.ioctl(socket.SIO_KEEPALIVE_VALS, (1, 5000, 2000))
    except OSError:
        pass
