#!/usr/bin/env python3
"""Zero-dependency unit, integration, concurrency, and soak stress test suite for Mecawin + antico."""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from lan_kvm import (  # noqa: E402
    __version__,
    antico_link,
    clipboard,
    config,
    discovery,
    file_transfer,
    keymap,
    protocol,
    security,
)
from lan_kvm.client import KvmClient  # noqa: E402
from lan_kvm.host import KvmHost, _HostSession  # noqa: E402


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _client_psk_handshake(sock: socket.socket, psk: str) -> bytes:
    """Perform the host side of mutual PSK auth against a KvmClient; returns udp_key."""
    msg = protocol.recv_msg(sock)
    assert msg is not None and msg[0] == protocol.MSG_AUTH_CHALLENGE, f"expected challenge, got {msg}"
    data = json.loads(msg[1].decode("utf-8"))
    client_nonce = bytes.fromhex(data["nonce"])
    host_nonce = security.generate_nonce()
    session_key = security.derive_session_key(psk, client_nonce, host_nonce)
    host_tag = security.sign_auth(session_key, "host", client_nonce, host_nonce)
    sock.sendall(protocol.pack_auth_response(host_nonce, host_tag, role="host"))
    resp = protocol.recv_msg(sock)
    assert resp is not None and resp[0] == protocol.MSG_AUTH_RESPONSE, f"expected client auth response, got {resp}"
    cdata = json.loads(resp[1].decode("utf-8"))
    client_tag = bytes.fromhex(cdata["tag"])
    assert security.verify_auth(session_key, "client", client_nonce, host_nonce, client_tag)
    return security.derive_udp_key(session_key)


def _find_live_antico_binary() -> Path | None:
    found = antico_link.find_antico_binary()
    if found:
        return Path(found)
    fallback = ROOT.parent / "antico" / "target" / "release" / "antico"
    if fallback.is_file():
        return fallback
    return None


class FakeInjector:
    def __init__(self, width: int = 1920, height: int = 1080) -> None:
        self.width = width
        self.height = height
        self.min_x = 0.0
        self.min_y = 0.0
        self.x = 500.0
        self.y = 500.0
        self.moves = 0
        self.buttons: list[tuple[int, bool]] = []
        self.keys: list[tuple[int, bool]] = []
        self.scrolls: list[tuple[int, int, int]] = []
        self.lock = threading.Lock()

    def set_cursor_pos(self, x: float, y: float) -> None:
        with self.lock:
            self.x = max(0.0, min(self.width - 1.0, x))
            self.y = max(0.0, min(self.height - 1.0, y))

    def move_rel(self, dx: int, dy: int) -> tuple[float, float]:
        with self.lock:
            self.moves += 1
            self.x = max(0.0, min(self.width - 1.0, self.x + dx))
            self.y = max(0.0, min(self.height - 1.0, self.y + dy))
            return self.x, self.y

    def mouse_button(self, btn: int, down: bool) -> None:
        with self.lock:
            self.buttons.append((btn, down))

    def key(self, cid: int, down: bool) -> None:
        with self.lock:
            self.keys.append((cid, down))

    def scroll(self, dx: int, dy: int, unit: int = 0) -> None:
        with self.lock:
            self.scrolls.append((dx, dy, unit))


class SecurityTests(unittest.TestCase):
    def test_hkdf_and_mutual_auth_challenge_response(self) -> None:
        psk = security.generate_psk(32)
        wrong_psk = security.generate_psk(32)
        cn = security.generate_nonce()
        hn = security.generate_nonce()

        sk1 = security.derive_session_key(psk, cn, hn)
        sk2 = security.derive_session_key(psk, cn, hn)
        sk_wrong = security.derive_session_key(wrong_psk, cn, hn)
        sk_swapped = security.derive_session_key(psk, hn, cn)
        self.assertEqual(sk1, sk2)
        self.assertNotEqual(sk1, sk_wrong)
        self.assertNotEqual(sk1, sk_swapped)
        self.assertEqual(len(sk1), 32)

        uk = security.derive_udp_key(sk1)
        self.assertNotEqual(uk, sk1)
        self.assertEqual(len(uk), 32)

        host_tag = security.sign_auth(sk1, "host", cn, hn)
        self.assertTrue(security.verify_auth(sk1, "host", cn, hn, host_tag))
        self.assertFalse(security.verify_auth(sk1, "client", cn, hn, host_tag))
        self.assertFalse(security.verify_auth(sk_wrong, "host", cn, hn, host_tag))
        self.assertFalse(security.verify_auth(sk1, "host", hn, cn, host_tag))
        self.assertFalse(security.verify_auth(sk1, "host", cn, hn, host_tag[:-1]))

        with self.assertRaises(ValueError):
            security.derive_session_key("", cn, hn)

    def test_udp_move_auth_replay_and_wrong_key_rejection(self) -> None:
        key = security.derive_udp_key(
            security.derive_session_key("shared-secret", security.generate_nonce(), security.generate_nonce())
        )
        other_key = security.derive_udp_key(
            security.derive_session_key("other-secret", security.generate_nonce(), security.generate_nonce())
        )

        pkt1 = security.pack_udp_move_auth(12, -34, 1, key)
        pkt2 = security.pack_udp_move_auth(-5, 9, 2, key)
        self.assertEqual(len(pkt1), security.UDP_MOVE_AUTH_SIZE)
        self.assertEqual(security.unpack_udp_move_auth(pkt1, key, -1), (12, -34, 1))
        # Replay rejection (same or older seq)
        self.assertIsNone(security.unpack_udp_move_auth(pkt1, key, 1))
        self.assertIsNone(security.unpack_udp_move_auth(pkt1, key, 2))
        self.assertEqual(security.unpack_udp_move_auth(pkt2, key, 1), (-5, 9, 2))
        # Wrong key & tampered bytes rejected
        self.assertIsNone(security.unpack_udp_move_auth(pkt2, other_key, 0))
        tampered = bytearray(pkt2)
        tampered[0] ^= 0x01
        self.assertIsNone(security.unpack_udp_move_auth(bytes(tampered), key, 0))
        tampered_tag = bytearray(pkt2)
        tampered_tag[-1] ^= 0xFF
        self.assertIsNone(security.unpack_udp_move_auth(bytes(tampered_tag), key, 0))
        # Legacy 4B rejected when key is required
        legacy = security.pack_udp_move_auth(7, 8, 99, None)
        self.assertEqual(len(legacy), 4)
        self.assertIsNone(security.unpack_udp_move_auth(legacy, key, -1))
        self.assertEqual(security.unpack_udp_move_auth(legacy, None, -1), (7, 8, 0))

    def test_beacon_hmac_and_psk_file_permissions(self) -> None:
        psk = security.generate_psk(32)
        body = b"LAN_KVM_CLIENT:24800:win-box:Windows"
        tag = security.sign_beacon(psk, body)
        self.assertTrue(security.verify_beacon(psk, body, tag))
        self.assertFalse(security.verify_beacon("wrong", body, tag))
        self.assertFalse(security.verify_beacon(psk, body + b"x", tag))

        tmp = Path(tempfile.mkdtemp(prefix="mecawin_psk_"))
        try:
            p = tmp / "sub" / "psk"
            security.save_psk(psk, p)
            self.assertTrue(p.is_file())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
            with mock.patch.dict(os.environ, {"MACWIN_PSK": ""}, clear=False):
                self.assertEqual(security.load_psk(p), psk)
            with mock.patch.dict(os.environ, {"MACWIN_PSK": "env-override"}, clear=False):
                self.assertEqual(security.load_psk(p), "env-override")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class KeymapTests(unittest.TestCase):
    def test_return_vs_kp_enter_and_extended_keys(self) -> None:
        self.assertEqual(keymap.WIN_TO_CANONICAL[0x0D], 60)
        self.assertEqual(keymap.win_vk_to_canonical(0x0D, extended=False), 60)
        self.assertEqual(keymap.win_vk_to_canonical(0x0D, extended=True), 125)
        self.assertEqual(keymap.CANONICAL_NAMES[60], "RETURN")
        self.assertEqual(keymap.CANONICAL_NAMES[125], "KP_ENTER")

        # ISO / lock / pause / apps exports
        for name, expected_cid, win_vk in (
            ("ISO_SECTION", 103, 0xE2),
            ("NUMLOCK", 104, 0x90),
            ("SCROLL_LOCK", 105, 0x91),
            ("PAUSE", 106, 0x13),
            ("APPS", 107, 0x5D),
        ):
            self.assertEqual(keymap.CANONICAL_NAMES[expected_cid], name)
            self.assertEqual(keymap.win_vk_to_canonical(win_vk), expected_cid)
        self.assertEqual(keymap.CAPS_LOCK, 74)
        self.assertEqual(keymap.CAPS_LOCK_CID, 74)
        self.assertEqual(keymap.MENU_CID, 107)
        self.assertTrue(len(keymap.SNAP_HOTKEY_CIDS) >= 2)

    def test_altgr_lctrl_pair_helper(self) -> None:
        self.assertTrue(keymap.is_altgr_lctrl_pair(0x20, 0x21D))
        self.assertFalse(keymap.is_altgr_lctrl_pair(0x20, 0x1D))
        self.assertFalse(keymap.is_altgr_lctrl_pair(0x00, 0x1D))


class ProtocolTests(unittest.TestCase):
    def test_dedicated_ports(self) -> None:
        self.assertEqual(protocol.DEFAULT_PORT, 24800)
        self.assertEqual(protocol.UDP_MOVE_PORT, 24801)
        self.assertEqual(protocol.DISCOVERY_PORT, 24802)

    def test_utf8_truncation_preserves_multibyte_boundary(self) -> None:
        text = "España ñ 😀 " * 10000
        truncated = protocol.truncate_utf8(text, protocol.MAX_PAYLOAD_BYTES)
        self.assertLessEqual(len(truncated), protocol.MAX_PAYLOAD_BYTES)
        decoded = truncated.decode("utf-8")
        self.assertTrue(decoded.startswith("España ñ 😀"))

    def test_pack_msg_rejects_oversized_payload(self) -> None:
        # Exact MAX_PAYLOAD_BYTES (excluding 3B header) must succeed
        ok = protocol.pack_msg(protocol.MSG_CLIPBOARD, b"x" * protocol.MAX_PAYLOAD_BYTES)
        self.assertEqual(len(ok), 3 + protocol.MAX_PAYLOAD_BYTES)
        with self.assertRaises(ValueError):
            protocol.pack_msg(protocol.MSG_CLIPBOARD, b"x" * (protocol.MAX_PAYLOAD_BYTES + 1))

    def test_pack_clipboard_handles_huge_unicode(self) -> None:
        pkt = protocol.pack_clipboard("😀" * 30000)
        msg_type, length = protocol.HEADER_STRUCT.unpack(pkt[:3])
        self.assertEqual(msg_type, protocol.MSG_CLIPBOARD)
        self.assertLessEqual(length, protocol.MAX_PAYLOAD_BYTES)
        pkt[3:].decode("utf-8")

    def test_chunked_clipboard_and_image_roundtrip(self) -> None:
        big_text = ("España ñ 😀 line=" * 12000)
        self.assertGreater(len(big_text.encode("utf-8")), protocol.MAX_PAYLOAD_BYTES)
        pkts = protocol.pack_clipboard_chunks(big_text, msg_id=77)
        self.assertGreater(len(pkts), 3)
        rx = protocol.ChunkReassembler(max_bytes=protocol.MAX_CLIPBOARD_BYTES)
        assembled = None
        # Deliver out of order to test reassembler indexing
        for pkt in reversed(pkts):
            mtype, length = protocol.HEADER_STRUCT.unpack(pkt[:3])
            self.assertEqual(mtype, protocol.MSG_CLIPBOARD_CHUNK)
            self.assertEqual(length, len(pkt) - 3)
            out = rx.feed(pkt[3:])
            if out is not None:
                assembled = out
        self.assertIsNotNone(assembled)
        assert assembled is not None
        self.assertEqual(assembled.decode("utf-8"), big_text)

        png_data = b"\x89PNG\r\n\x1a\n" + os.urandom(150_000)
        img_pkts = protocol.pack_image_chunks(png_data, msg_id=88)
        self.assertGreater(len(img_pkts), 2)
        irx = protocol.ChunkReassembler(max_bytes=protocol.MAX_IMAGE_BYTES)
        img_out = None
        for pkt in img_pkts:
            mtype, _ = protocol.HEADER_STRUCT.unpack(pkt[:3])
            self.assertEqual(mtype, protocol.MSG_CLIPBOARD_IMAGE)
            got = irx.feed(pkt[3:])
            if got is not None:
                img_out = got
        self.assertEqual(img_out, png_data)

        with self.assertRaises(ValueError):
            protocol.pack_image_chunks(b"\x00" * (protocol.MAX_IMAGE_BYTES + 1))

    def test_scroll_4b_and_5b_compat(self) -> None:
        pkt_line = protocol.pack_scroll(-3, 7)
        self.assertEqual(pkt_line[0], protocol.MSG_MOUSE_SCROLL)
        self.assertEqual(len(pkt_line[3:]), 5)
        self.assertEqual(protocol.unpack_scroll(pkt_line[3:]), (-3, 7, 0))

        pkt_px = protocol.pack_scroll(12, -45, unit=1)
        self.assertEqual(protocol.unpack_scroll(pkt_px[3:]), (12, -45, 1))

        # Legacy 4-byte payload
        legacy = struct.pack(">hh", 5, -9)
        self.assertEqual(protocol.unpack_scroll(legacy), (5, -9, 0))
        self.assertIsNone(protocol.unpack_scroll(b"\x01\x02\x03"))

    def test_socket_roundtrip_and_partial_reads(self) -> None:
        a, b = socket.socketpair()
        try:
            protocol.configure_socket(a)
            protocol.configure_socket(b)
            messages = [
                protocol.pack_hello({"os": "darwin", "width": 1440, "height": 900}),
                protocol.pack_ping(),
                protocol.pack_pong(),
                protocol.pack_enter(protocol.EDGE_LEFT, 0.42),
                protocol.pack_leave(protocol.EDGE_RIGHT, 0.77),
                protocol.pack_key(42, True),
                protocol.pack_btn(protocol.BTN_LEFT, True),
                protocol.pack_scroll(-3, 7, unit=1),
                protocol.pack_clipboard("hola españa"),
            ]

            def sender() -> None:
                blob = b"".join(messages)
                for i in range(0, len(blob), 3):
                    a.sendall(blob[i : i + 3])

            t = threading.Thread(target=sender)
            t.start()
            got = [protocol.recv_msg(b) for _ in messages]
            t.join(timeout=5)
            self.assertEqual(len(got), len(messages))
            self.assertEqual(got[0][0], protocol.MSG_HELLO)
            self.assertEqual(got[1][0], protocol.MSG_PING)
            self.assertEqual(got[2][0], protocol.MSG_PONG)
            self.assertEqual(protocol.unpack_scroll(got[7][1]), (-3, 7, 1))
            self.assertEqual(got[-1][1].decode("utf-8"), "hola españa")
        finally:
            a.close()
            b.close()


class ClipboardTests(unittest.TestCase):
    def test_windows_open_clipboard_retry(self) -> None:
        calls = {"n": 0}

        class FakeUser32:
            def OpenClipboard(self, _hwnd) -> bool:
                calls["n"] += 1
                return calls["n"] >= 4

        with mock.patch.object(clipboard, "CLIPBOARD_RETRY_DELAY", 0.001):
            self.assertTrue(clipboard._open_clipboard_retry(FakeUser32()))
        self.assertEqual(calls["n"], 4)

    def test_windows_empty_clipboard_ordering_and_global_free(self) -> None:
        events: list[str] = []

        class FakeUser32:
            def __init__(self, open_ok=True, empty_ok=True, set_ok=True) -> None:
                self.open_ok = open_ok
                self.empty_ok = empty_ok
                self.set_ok = set_ok

            def OpenClipboard(self, _hwnd) -> bool:
                events.append("OpenClipboard")
                return self.open_ok

            def EmptyClipboard(self) -> bool:
                events.append("EmptyClipboard")
                return self.empty_ok

            def SetClipboardData(self, _fmt, _hmem):
                events.append("SetClipboardData")
                return 1 if self.set_ok else 0

            def CloseClipboard(self) -> bool:
                events.append("CloseClipboard")
                return True

        class FakeKernel32:
            def __init__(self) -> None:
                self.freed: list[int] = []

            def GlobalFree(self, h):
                events.append("GlobalFree")
                self.freed.append(h)
                return 0

        # 1. Alloc/lock failure MUST NOT open or empty clipboard
        events.clear()
        u32 = FakeUser32()
        k32 = FakeKernel32()
        with mock.patch.object(clipboard, "_get_win_api", return_value=(u32, k32, None)), mock.patch.object(
            clipboard, "_win_alloc_fill", return_value=None
        ):
            self.assertFalse(clipboard._win_set_format_bytes(13, b"abc\x00\x00"))
        self.assertNotIn("OpenClipboard", events)
        self.assertNotIn("EmptyClipboard", events)

        # 2. Success order: alloc happens before OpenClipboard/EmptyClipboard; no GlobalFree
        events.clear()
        u32 = FakeUser32()
        k32 = FakeKernel32()

        def fake_alloc(_k, _d, flags=0x0002):
            events.append("AllocFill")
            return 42

        with mock.patch.object(clipboard, "_get_win_api", return_value=(u32, k32, None)), mock.patch.object(
            clipboard, "_win_alloc_fill", side_effect=fake_alloc
        ):
            self.assertTrue(clipboard._win_set_format_bytes(13, b"abc\x00\x00"))
        self.assertEqual(
            events,
            ["AllocFill", "OpenClipboard", "EmptyClipboard", "SetClipboardData", "CloseClipboard"],
        )
        self.assertEqual(k32.freed, [])

        # 3. OpenClipboard failure frees h_mem and never calls EmptyClipboard
        events.clear()
        u32 = FakeUser32(open_ok=False)
        k32 = FakeKernel32()
        with mock.patch.object(clipboard, "_get_win_api", return_value=(u32, k32, None)), mock.patch.object(
            clipboard, "_win_alloc_fill", return_value=99
        ), mock.patch.object(clipboard, "CLIPBOARD_RETRY_DELAY", 0.0):
            self.assertFalse(clipboard._win_set_format_bytes(13, b"abc\x00\x00"))
        self.assertNotIn("EmptyClipboard", events)
        self.assertEqual(k32.freed, [99])

        # 4. SetClipboardData failure frees h_mem and closes clipboard
        events.clear()
        u32 = FakeUser32(set_ok=False)
        k32 = FakeKernel32()
        with mock.patch.object(clipboard, "_get_win_api", return_value=(u32, k32, None)), mock.patch.object(
            clipboard, "_win_alloc_fill", return_value=77
        ):
            self.assertFalse(clipboard._win_set_format_bytes(13, b"abc\x00\x00"))
        self.assertIn("CloseClipboard", events)
        self.assertEqual(k32.freed, [77])

    def test_utf16le_surrogate_and_cap(self) -> None:
        raw = clipboard._encode_utf16le_capped("ok\ud800bad😀", max_bytes=64)
        self.assertTrue(raw.endswith(b"\x00\x00"))
        decoded = raw[:-2].decode("utf-16-le")
        self.assertIn("ok", decoded)
        self.assertIn("😀", decoded)

        # Truncate right on a surrogate pair boundary (2 ASCII bytes + 4-byte emoji + NUL)
        capped = clipboard._encode_utf16le_capped("A😀B", max_bytes=6)
        self.assertEqual(capped[:-2].decode("utf-16-le"), "A")

    def test_mac_clipboard_returns_none_on_non_text(self) -> None:
        class FakePB:
            def changeCount(self) -> int:
                return 999999

            def stringForType_(self, _t):
                return None

        class FakeNSPB:
            @staticmethod
            def generalPasteboard():
                return FakePB()

        fake_ak = {"NSPasteboard": FakeNSPB, "NSPasteboardTypeString": "public.utf8-plain-text"}
        with mock.patch.object(clipboard, "_get_mac_appkit", return_value=fake_ak), mock.patch.object(
            clipboard, "_mac_text_change_count", None
        ), mock.patch.object(clipboard, "_mac_text_cache", "stale"):
            self.assertIsNone(clipboard._mac_get_clipboard_text())


class FileTransferStressTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="mecawin_ft_"))
        self.src = self.tmp / "src"
        self.dst = self.tmp / "dst"
        self.src.mkdir()
        self.dst.mkdir()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_sanitize_rel_blocks_traversal_reserved_and_trailing_dots_spaces(self) -> None:
        bad = [
            "",
            "../secret.txt",
            "a/../../etc/passwd",
            r"..\..\windows\system32\cmd.exe",
            "C:/Windows/win.ini",
            r"C:\evil.exe",
            "D:relative.txt",
            "file.txt:stream",
            "bad\x00name.txt",
            "dir/bad\nname.txt",
            # Windows reserved names
            "CON",
            "con",
            "NUL",
            "PRN.txt",
            "AUX.log",
            "COM1.txt",
            "LPT9.tar.gz",
            "folder/CON/file.txt",
            # Trailing dots / spaces
            "file.",
            "file ",
            "dir./ok.txt",
            "dir /ok.txt",
            # Illegal characters
            "bad<name>.txt",
            'bad"quote.txt',
            "bad|pipe.txt",
            "bad?wild.txt",
            "bad*star.txt",
        ]
        for path in bad:
            self.assertIsNone(file_transfer._sanitize_rel(path), f"should reject {path!r}")
        self.assertEqual(str(file_transfer._sanitize_rel("folder/sub/ok.txt")), "folder/sub/ok.txt")
        self.assertEqual(str(file_transfer._sanitize_rel(r"folder\sub\win.txt")), "folder/sub/win.txt")
        self.assertEqual(str(file_transfer._sanitize_rel("console.txt")), "console.txt")

    def test_chunked_manifest_over_1000_files_and_fd_cap(self) -> None:
        folder = self.src / "many"
        folder.mkdir()
        file_count = 1100
        for i in range(file_count):
            name = f"item_with_slightly_longer_manifest_name_{i:04d}.txt"
            (folder / name).write_text(f"v{i}", encoding="utf-8")

        completed: list[list[str]] = []
        rx = file_transfer.FileTransferReceiver(
            on_complete=lambda p: completed.append(p),
            save_dir=self.dst,
            tag="Many",
        )
        seen_manifest_chunks = 0

        def pump(pkt: bytes) -> None:
            nonlocal seen_manifest_chunks
            mtype, length = protocol.HEADER_STRUCT.unpack(pkt[:3])
            self.assertEqual(length, len(pkt) - 3)
            if mtype == protocol.MSG_FILE_MANIFEST_CHUNK:
                seen_manifest_chunks += 1
            rx.handle(mtype, pkt[3:])

        th = file_transfer.send_files_async([str(folder)], pump, tag="Many")
        assert th is not None
        th.join(timeout=60)
        self.assertFalse(th.is_alive())
        self.assertGreater(seen_manifest_chunks, 1, "expected >65KB chunked manifest for 1100 entries")
        self.assertEqual(len(completed), 1)
        out_dir = self.dst / "many"
        self.assertEqual(len(list(out_dir.iterdir())), file_count)
        self.assertEqual(
            (out_dir / "item_with_slightly_longer_manifest_name_1099.txt").read_text(encoding="utf-8"),
            "v1099",
        )
        self.assertEqual(list(self.dst.rglob("*.part")), [])

    def test_single_fd_cap_350_interleaved_files(self) -> None:
        # Interleave writes across 350 files while asserting at most 1 open handle inside _IncomingTransfer
        files = [{"rel": f"fd_{i:03d}.bin", "size": 4} for i in range(350)]
        xfer = file_transfer._IncomingTransfer(1, self.dst, files, 350 * 4)
        for i in range(350):
            self.assertTrue(xfer.write_chunk(i, b"AB"))
            self.assertIsNotNone(xfer._cur_fh)
        for i in range(350):
            self.assertTrue(xfer.write_chunk(i, b"CD"))
        ok, reason = xfer.finalize()
        self.assertTrue(ok, reason)
        self.assertIsNone(xfer._cur_fh)
        self.assertEqual((self.dst / "fd_349.bin").read_bytes(), b"ABCD")

    def test_sha256_verification_and_tamper_rejection(self) -> None:
        payload = os.urandom(128 * 1024)
        good_sha = hashlib.sha256(payload).hexdigest()
        bad_sha = hashlib.sha256(payload + b"!").hexdigest()
        rx = file_transfer.FileTransferReceiver(save_dir=self.dst, tag="Sha")

        # Tampered data with valid END hash must fail and clean up .part
        tampered = bytearray(payload)
        tampered[500] ^= 0xAA
        rx.handle(protocol.MSG_FILE_START, protocol.pack_file_start(1, [{"rel": "bad.bin", "size": len(payload)}], len(payload))[3:])
        rx.handle(protocol.MSG_FILE_DATA, protocol.pack_file_data(1, 0, bytes(tampered[:60000]))[3:])
        rx.handle(protocol.MSG_FILE_DATA, protocol.pack_file_data(1, 0, bytes(tampered[60000:120000]))[3:])
        rx.handle(protocol.MSG_FILE_DATA, protocol.pack_file_data(1, 0, bytes(tampered[120000:]))[3:])
        rx.handle(protocol.MSG_FILE_END, protocol.pack_file_end(1, ok=True, hashes={"0": good_sha})[3:])
        self.assertFalse((self.dst / "bad.bin").exists())
        self.assertEqual(list(self.dst.rglob("*.part")), [])

        # Conflicting manifest vs END hash rejected
        rx.handle(
            protocol.MSG_FILE_START,
            protocol.pack_file_start(2, [{"rel": "conflict.bin", "size": len(payload), "sha256": good_sha}], len(payload))[3:],
        )
        rx.handle(protocol.MSG_FILE_DATA, protocol.pack_file_data(2, 0, payload[:60000])[3:])
        rx.handle(protocol.MSG_FILE_DATA, protocol.pack_file_data(2, 0, payload[60000:120000])[3:])
        rx.handle(protocol.MSG_FILE_DATA, protocol.pack_file_data(2, 0, payload[120000:])[3:])
        rx.handle(protocol.MSG_FILE_END, protocol.pack_file_end(2, ok=True, hashes={"0": bad_sha})[3:])
        self.assertFalse((self.dst / "conflict.bin").exists())

        # Valid SHA-256 passes
        rx.handle(
            protocol.MSG_FILE_START,
            protocol.pack_file_start(3, [{"rel": "ok.bin", "size": len(payload), "sha256": good_sha}], len(payload))[3:],
        )
        rx.handle(protocol.MSG_FILE_DATA, protocol.pack_file_data(3, 0, payload[:60000])[3:])
        rx.handle(protocol.MSG_FILE_DATA, protocol.pack_file_data(3, 0, payload[60000:120000])[3:])
        rx.handle(protocol.MSG_FILE_DATA, protocol.pack_file_data(3, 0, payload[120000:])[3:])
        rx.handle(protocol.MSG_FILE_END, protocol.pack_file_end(3, ok=True, hashes={"0": good_sha})[3:])
        self.assertTrue((self.dst / "ok.bin").exists())
        self.assertEqual(_sha256_file(self.dst / "ok.bin"), good_sha)

    def test_rename_on_conflict_preserves_existing_files(self) -> None:
        rx = file_transfer.FileTransferReceiver(save_dir=self.dst, tag="NoOverwrite")
        for tid, content in ((1, b"first"), (2, b"second")):
            rx.handle(protocol.MSG_FILE_START, protocol.pack_file_start(tid, [{"rel": "dup.txt", "size": len(content)}], len(content))[3:])
            rx.handle(protocol.MSG_FILE_DATA, protocol.pack_file_data(tid, 0, content)[3:])
            rx.handle(protocol.MSG_FILE_END, protocol.pack_file_end(tid, ok=True)[3:])
        self.assertEqual((self.dst / "dup.txt").read_bytes(), b"first")
        self.assertEqual((self.dst / "dup (1).txt").read_bytes(), b"second")

        # Folder conflict also renames cleanly without clobbering
        for tid, content in ((3, b"orig-in-dir"), (4, b"new-in-dir")):
            rx.handle(
                protocol.MSG_FILE_START,
                protocol.pack_file_start(tid, [{"rel": "proj/readme.md", "size": len(content)}], len(content))[3:],
            )
            rx.handle(protocol.MSG_FILE_DATA, protocol.pack_file_data(tid, 0, content)[3:])
            rx.handle(protocol.MSG_FILE_END, protocol.pack_file_end(tid, ok=True)[3:])
        self.assertEqual((self.dst / "proj" / "readme.md").read_bytes(), b"orig-in-dir")
        self.assertEqual((self.dst / "proj (1)" / "readme.md").read_bytes(), b"new-in-dir")

    def test_receiver_quota_and_orphan_part_gc(self) -> None:
        rx = file_transfer.FileTransferReceiver(
            save_dir=self.dst,
            tag="Quota",
            max_transfer_bytes=100,
            max_active_transfers=2,
            max_files_per_transfer=3,
        )
        # Exceeds max_transfer_bytes
        rx.handle(protocol.MSG_FILE_START, protocol.pack_file_start(1, [{"rel": "big.bin", "size": 101}], 101)[3:])
        rx.handle(protocol.MSG_FILE_DATA, protocol.pack_file_data(1, 0, b"x" * 10)[3:])
        rx.handle(protocol.MSG_FILE_END, protocol.pack_file_end(1, ok=True)[3:])
        self.assertFalse((self.dst / "big.bin").exists())

        # Exceeds max_files_per_transfer
        rx.handle(
            protocol.MSG_FILE_START,
            protocol.pack_file_start(2, [{"rel": f"f{i}.txt", "size": 1} for i in range(4)], 4)[3:],
        )
        self.assertFalse(rx._active)

        # Declared size overflow mid-stream
        rx.handle(protocol.MSG_FILE_START, protocol.pack_file_start(3, [{"rel": "liar.bin", "size": 5}], 5)[3:])
        rx.handle(protocol.MSG_FILE_DATA, protocol.pack_file_data(3, 0, b"123456")[3:])
        rx.handle(protocol.MSG_FILE_END, protocol.pack_file_end(3, ok=True)[3:])
        self.assertFalse((self.dst / "liar.bin").exists())

        # Orphan .part GC removes stale files and preserves fresh/normal files
        stale_part = self.dst / ".old.macwin-1-1.part"
        fresh_part = self.dst / ".new.macwin-2-1.part"
        normal = self.dst / "keep.txt"
        stale_part.write_bytes(b"stale")
        fresh_part.write_bytes(b"fresh")
        normal.write_bytes(b"keep")
        old_ts = time.time() - 7200
        os.utime(stale_part, (old_ts, old_ts))
        removed = file_transfer.cleanup_orphaned_parts(self.dst, max_age_sec=3600)
        self.assertEqual(removed, 1)
        self.assertFalse(stale_part.exists())
        self.assertTrue(fresh_part.exists())
        self.assertTrue(normal.exists())

    def test_25mib_nested_and_empty_roundtrip_sha256(self) -> None:
        folder = self.src / "bundle"
        (folder / "nested").mkdir(parents=True)
        big = folder / "big_25m.bin"
        big_bytes = os.urandom(25 * 1024 * 1024)
        big.write_bytes(big_bytes)
        expected_big = hashlib.sha256(big_bytes).hexdigest()
        empty = folder / "nested" / "empty.txt"
        empty.write_bytes(b"")
        uni = folder / "España_ñ.txt"
        uni.write_text("Configuración completa ✓", encoding="utf-8")

        completed: list[list[str]] = []
        rx = file_transfer.FileTransferReceiver(
            on_complete=lambda p: completed.append(p),
            save_dir=self.dst,
            tag="Test",
        )

        def pump(pkt: bytes) -> None:
            mtype, length = protocol.HEADER_STRUCT.unpack(pkt[:3])
            self.assertEqual(length, len(pkt) - 3)
            rx.handle(mtype, pkt[3:])

        t0 = time.monotonic()
        th = file_transfer.send_files_async([str(folder)], pump, tag="Test")
        assert th is not None
        th.join(timeout=30)
        elapsed = time.monotonic() - t0
        self.assertFalse(th.is_alive())
        self.assertEqual(len(completed), 1)

        out_big = self.dst / "bundle" / "big_25m.bin"
        out_empty = self.dst / "bundle" / "nested" / "empty.txt"
        out_uni = self.dst / "bundle" / "España_ñ.txt"
        self.assertEqual(_sha256_file(out_big), expected_big)
        self.assertTrue(out_empty.exists() and out_empty.stat().st_size == 0)
        self.assertEqual(out_uni.read_text(encoding="utf-8"), "Configuración completa ✓")
        self.assertEqual(list(self.dst.rglob("*.part")), [])
        print(f"  [perf] 25 MiB + nested + empty + unicode transfer: {elapsed:.2f}s ({25/elapsed:.1f} MiB/s)")

    def test_abort_disconnect_and_size_mismatch_cleanup_partials(self) -> None:
        rx = file_transfer.FileTransferReceiver(save_dir=self.dst, tag="Test")
        for pkt in (
            protocol.pack_file_start(1, [{"rel": "abort.bin", "size": 100}], 100),
            protocol.pack_file_data(1, 0, b"x" * 40),
            protocol.pack_file_end(1, ok=False),
        ):
            rx.handle(pkt[0], pkt[3:])
        self.assertFalse((self.dst / "abort.bin").exists())
        self.assertEqual(list(self.dst.rglob("*.part")), [])

        for pkt in (
            protocol.pack_file_start(2, [{"rel": "trunc.bin", "size": 100}], 100),
            protocol.pack_file_data(2, 0, b"y" * 10),
            protocol.pack_file_end(2, ok=True),
        ):
            rx.handle(pkt[0], pkt[3:])
        self.assertFalse((self.dst / "trunc.bin").exists())
        self.assertEqual(list(self.dst.rglob("*.part")), [])

        for pkt in (
            protocol.pack_file_start(3, [{"rel": "drop.bin", "size": 100}], 100),
            protocol.pack_file_data(3, 0, b"z" * 20),
        ):
            rx.handle(pkt[0], pkt[3:])
        rx.close_all()
        self.assertFalse((self.dst / "drop.bin").exists())
        self.assertEqual(list(self.dst.rglob("*.part")), [])

        evil_pkt = protocol.pack_file_start(4, [{"rel": "../escaped.txt", "size": 3}], 3)
        rx.handle(evil_pkt[0], evil_pkt[3:])
        self.assertFalse((self.tmp / "escaped.txt").exists())

    def test_concurrent_interleaved_transfers(self) -> None:
        rx = file_transfer.FileTransferReceiver(
            save_dir=self.dst,
            tag="Test",
            max_active_transfers=16,
        )
        done: list[str] = []
        rx.on_complete = lambda paths: done.extend(paths)

        def send_one(tid: int) -> str:
            data = os.urandom(256 * 1024)
            name = f"conc_{tid}.bin"
            rx.handle(
                protocol.MSG_FILE_START,
                protocol.pack_file_start(tid, [{"rel": name, "size": len(data)}], len(data))[3:],
            )
            for off in range(0, len(data), 16384):
                pkt = protocol.pack_file_data(tid, 0, data[off : off + 16384])
                rx.handle(protocol.MSG_FILE_DATA, pkt[3:])
            rx.handle(protocol.MSG_FILE_END, protocol.pack_file_end(tid, ok=True)[3:])
            return hashlib.sha256(data).hexdigest()

        threads: list[threading.Thread] = []
        hashes: dict[int, str] = {}
        lock = threading.Lock()

        def worker(tid: int) -> None:
            h = send_one(tid)
            with lock:
                hashes[tid] = h

        for i in range(1, 13):
            t = threading.Thread(target=worker, args=(i,))
            threads.append(t)
            t.start()
        for t in threads:
            t.join(timeout=15)

        for i in range(1, 13):
            self.assertEqual(_sha256_file(self.dst / f"conc_{i}.bin"), hashes[i])
        self.assertEqual(len(done), 12)
        self.assertEqual(list(self.dst.rglob("*.part")), [])


class DiscoveryTests(unittest.TestCase):
    def test_dedicated_discovery_port_and_beacon_auth(self) -> None:
        self.assertEqual(discovery.get_discovery_port(24800), 24802)
        self.assertEqual(discovery.get_discovery_port(25000), 25002)
        self.assertEqual(
            discovery.parse_beacon(b"LAN_KVM_CLIENT:24800:workstation:Windows"),
            (24800, "workstation", "Windows"),
        )
        for bad in (
            b"GARBAGE",
            b"LAN_KVM_CLIENT:notaport:h:os",
            b"LAN_KVM_CLIENT:99999:h:os",
            b"LAN_KVM_CLIENT:0:h:os",
        ):
            self.assertIsNone(discovery.parse_beacon(bad))

        # Control character sanitization
        parsed = discovery.parse_beacon(b"LAN_KVM_CLIENT:24800:host\x1b[31m\n:Win\r")
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertNotIn("\x1b", parsed[1])
        self.assertNotIn("\n", parsed[1])
        self.assertNotIn("\r", parsed[2])

        # PSK-authenticated beacon
        psk = "test-beacon-psk"
        auth_beacon = discovery.build_beacon_payload(24800, psk=psk)
        self.assertIsNotNone(discovery.parse_beacon(auth_beacon, psk=psk))
        self.assertIsNone(discovery.parse_beacon(auth_beacon, psk="wrong-psk"))
        self.assertIsNone(discovery.parse_beacon(b"LAN_KVM_CLIENT:24800:workstation:Windows", psk=psk))

    def test_custom_port_scan_finds_local_listener(self) -> None:
        port = _free_tcp_port()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", port))
        srv.listen(1)
        try:
            res = discovery._scan_subnet_for_client(port=port, candidates=["127.0.0.1"])
            self.assertIsNotNone(res)
            self.assertEqual(res[0], "127.0.0.1")
            self.assertEqual(res[1], port)
        finally:
            srv.close()


class KvmEndToEndStressTests(unittest.TestCase):
    def _make_client(
        self,
        port: int,
        rx_timeout: float = 10.0,
        psk: str | None = None,
        save_dir: Path | None = None,
    ) -> KvmClient:
        with mock.patch("lan_kvm.client.InputInjector", FakeInjector), mock.patch(
            "lan_kvm.client.get_clipboard_text", return_value=None
        ), mock.patch("lan_kvm.client.get_clipboard_files", return_value=[]):
            return KvmClient(
                port=port,
                beacon=False,
                rx_timeout=rx_timeout,
                bind_host="127.0.0.1",
                psk=psk,
                enable_image_clipboard=False,
                save_dir=save_dir,
            )

    def test_psk_auth_session_rejects_unauth_without_displacing_active(self) -> None:
        port = _free_tcp_port()
        psk = security.generate_psk(32)
        client = self._make_client(port, rx_timeout=5.0, psk=psk)
        srv_thread = threading.Thread(target=client.run, daemon=True)
        srv_thread.start()
        time.sleep(0.2)
        try:
            # Legitimate authenticated host connects
            good = socket.create_connection(("127.0.0.1", port), timeout=3)
            protocol.configure_socket(good)
            good.settimeout(3)
            udp_key = _client_psk_handshake(good, psk)
            self.assertEqual(protocol.recv_msg(good)[0], protocol.MSG_HELLO)
            good.sendall(protocol.pack_hello({"os": "darwin", "hostname": "mac", "width": 1440, "height": 900, "edge": "left"}))
            good.sendall(protocol.pack_enter(protocol.EDGE_LEFT, 0.5))
            time.sleep(0.05)

            # Unauthenticated peer (wrong PSK) tries to connect -> MUST fail without displacing good session
            bad = socket.create_connection(("127.0.0.1", port), timeout=3)
            bad.settimeout(3)
            chal = protocol.recv_msg(bad)
            self.assertIsNotNone(chal)
            assert chal is not None
            self.assertEqual(chal[0], protocol.MSG_AUTH_CHALLENGE)
            bad_nonce = security.generate_nonce()
            bad_sk = security.derive_session_key("wrong-psk", bytes.fromhex(json.loads(chal[1])["nonce"]), bad_nonce)
            bad.sendall(protocol.pack_auth_response(bad_nonce, security.sign_auth(bad_sk, "host", bytes.fromhex(json.loads(chal[1])["nonce"]), bad_nonce)))
            self.assertIsNone(protocol.recv_msg(bad))
            bad.close()

            # Active session MUST still be alive and responsive
            good.sendall(protocol.pack_ping())
            self.assertEqual(protocol.recv_msg(good)[0], protocol.MSG_PONG)

            # Authenticated UDP moves accepted, replay & wrong-key rejected
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            before = client.injector.moves
            pkt1 = security.pack_udp_move_auth(3, 0, 1, udp_key)
            wrong_pkt = security.pack_udp_move_auth(3, 0, 2, b"\x00" * 32)
            udp.sendto(pkt1, ("127.0.0.1", port + 1))
            time.sleep(0.05)
            after_1 = client.injector.moves
            self.assertEqual(after_1 - before, 1)
            # Replay same seq=1 + wrong key + legacy 4B
            udp.sendto(pkt1, ("127.0.0.1", port + 1))
            udp.sendto(wrong_pkt, ("127.0.0.1", port + 1))
            udp.sendto(protocol.MOVE_STRUCT.pack(4, 0), ("127.0.0.1", port + 1))
            time.sleep(0.05)
            self.assertEqual(client.injector.moves, after_1)
            # Scroll 5B (pixel unit) & 4B legacy compat over TCP
            good.sendall(protocol.pack_scroll(2, -4, unit=1))
            good.sendall(protocol.pack_msg(protocol.MSG_MOUSE_SCROLL, struct.pack(">hh", 1, -2)))
            good.sendall(protocol.pack_ping())
            self.assertEqual(protocol.recv_msg(good)[0], protocol.MSG_PONG)
            time.sleep(0.05)
            self.assertIn((2, -4, 1), client.injector.scrolls)
            self.assertIn((1, -2, 0), client.injector.scrolls)
            udp.close()
            good.close()
        finally:
            client._stop_event.set()
            srv_thread.join(timeout=3)

    def test_20x_reconnect_storm_plus_udp_burst_and_fuzz(self) -> None:
        port = _free_tcp_port()
        tmp = Path(tempfile.mkdtemp(prefix="mecawin_e2e_"))
        client = self._make_client(port, rx_timeout=5.0, save_dir=tmp / "rx")
        srv_thread = threading.Thread(target=client.run, daemon=True)
        srv_thread.start()
        time.sleep(0.2)

        try:
            t0 = time.monotonic()
            for i in range(20):
                sock = socket.create_connection(("127.0.0.1", port), timeout=3)
                protocol.configure_socket(sock)
                sock.settimeout(3)
                hello = protocol.recv_msg(sock)
                self.assertEqual(hello[0], protocol.MSG_HELLO)
                sock.sendall(protocol.pack_hello({"os": "darwin", "hostname": "mac", "width": 1440, "height": 900, "edge": "left"}))
                sock.sendall(protocol.pack_enter(protocol.EDGE_LEFT, 0.5))
                sock.sendall(protocol.pack_key(10 + (i % 5), True))
                sock.sendall(protocol.pack_btn(protocol.BTN_LEFT, True))
                sock.sendall(protocol.pack_msg(protocol.MSG_HELLO, b"{broken"))
                sock.sendall(protocol.pack_msg(protocol.MSG_FILE_START, b"\xff\xfe"))
                sock.sendall(protocol.pack_msg(protocol.MSG_FILE_END, b"[]"))
                sock.sendall(protocol.pack_ping())
                pong = protocol.recv_msg(sock)
                self.assertEqual(pong[0], protocol.MSG_PONG)
                sock.close()
                deadline = time.monotonic() + 2.0
                while client._session is not None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertIsNone(client._session)
                self.assertEqual(len(client._held_keys), 0)
                self.assertEqual(len(client._held_buttons), 0)
                self.assertFalse(client._active)
            print(f"  [perf] 20x reconnect + fuzz + ping/pong storm: {time.monotonic()-t0:.2f}s")

            # 5,000x UDP mouse burst while streaming 4 MiB file over TCP concurrently with PING/PONG
            src_file = tmp / "concurrent_4m.bin"
            payload = os.urandom(4 * 1024 * 1024)
            src_file.write_bytes(payload)
            expected_sha = hashlib.sha256(payload).hexdigest()
            got_done = threading.Event()

            sock = socket.create_connection(("127.0.0.1", port), timeout=3)
            protocol.configure_socket(sock)
            sock.settimeout(5)
            self.assertEqual(protocol.recv_msg(sock)[0], protocol.MSG_HELLO)
            # Wait briefly for client._session to be visible so we can attach on_complete
            deadline = time.monotonic() + 2.0
            while client._session is None and time.monotonic() < deadline:
                time.sleep(0.01)
            assert client._session is not None
            client._session.file_rx.on_complete = lambda _p: got_done.set()

            sock.sendall(protocol.pack_hello({"os": "darwin", "hostname": "mac", "width": 1440, "height": 900, "edge": "left"}))
            sock.sendall(protocol.pack_enter(protocol.EDGE_LEFT, 0.5))
            time.sleep(0.05)

            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            send_lock = threading.Lock()
            stop = threading.Event()

            def send_tcp(pkt: bytes) -> None:
                with send_lock:
                    sock.sendall(pkt)

            ft = file_transfer.send_files_async([str(src_file)], send_tcp, tag="Stress", stop_event=stop)
            assert ft is not None

            moves_before = client.injector.moves
            for i in range(5000):
                dx = 1 if (i % 2 == 0) else -1
                udp.sendto(protocol.MOVE_STRUCT.pack(dx, 0), ("127.0.0.1", port + 1))

            with send_lock:
                sock.sendall(protocol.pack_ping())
            self.assertEqual(protocol.recv_msg(sock)[0], protocol.MSG_PONG)

            ft.join(timeout=20)
            self.assertTrue(got_done.wait(timeout=10), "4 MiB concurrent file transfer did not finish")
            self.assertEqual(_sha256_file(tmp / "rx" / "concurrent_4m.bin"), expected_sha)
            self.assertGreater(client.injector.moves - moves_before, 0)
            udp.close()
            sock.close()
            print(
                f"  [perf] 5,000 UDP moves + 4 MiB TCP transfer concurrent: "
                f"moves_applied={client.injector.moves - moves_before}"
            )
        finally:
            client._stop_event.set()
            srv_thread.join(timeout=3)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_client_heartbeat_timeout_recovers(self) -> None:
        port = _free_tcp_port()
        client = self._make_client(port, rx_timeout=0.6)
        srv_thread = threading.Thread(target=client.run, daemon=True)
        srv_thread.start()
        time.sleep(0.15)
        try:
            silent = socket.create_connection(("127.0.0.1", port), timeout=2)
            _ = protocol.recv_msg(silent)
            time.sleep(0.95)
            self.assertIsNone(client._session)
            silent.close()
            fresh = socket.create_connection(("127.0.0.1", port), timeout=2)
            self.assertEqual(protocol.recv_msg(fresh)[0], protocol.MSG_HELLO)
            fresh.close()
        finally:
            client._stop_event.set()
            srv_thread.join(timeout=3)

    def test_host_heartbeat_detects_dead_peer(self) -> None:
        a, b = socket.socketpair()
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sess = _HostSession(a, udp, ("127.0.0.1", 24801), on_files_received=lambda _p: None)
        sess.last_rx = time.monotonic() - 2.0
        with mock.patch("lan_kvm.host.InputCapture"), mock.patch(
            "lan_kvm.host.get_screen_size", return_value=(1440, 900)
        ), mock.patch("lan_kvm.host.get_displays", return_value=[(0.0, 0.0, 1440.0, 900.0)]), mock.patch(
            "lan_kvm.host.get_clipboard_text", return_value=None
        ), mock.patch("lan_kvm.host.get_clipboard_files", return_value=[]):
            host = KvmHost(peer_ip="127.0.0.1", ping_interval=0.1, dead_peer_timeout=0.5)
        host._heartbeat_loop(sess)
        self.assertTrue(sess.stop_event.is_set())
        sess.close()
        b.close()


class ConfigCliAnticoAndLauncherTests(unittest.TestCase):
    def test_config_corrupt_vs_missing_and_bom(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="mecawin_cfg_"))
        try:
            missing = tmp / "nope.json"
            _, status, err = config.load_config_with_status(missing)
            self.assertEqual(status, "missing")
            self.assertIsNone(err)

            corrupt = tmp / "bad.json"
            corrupt.write_text("{not valid json", encoding="utf-8")
            _, status, err = config.load_config_with_status(corrupt)
            self.assertEqual(status, "corrupt")
            self.assertIsNotNone(err)
            _, a_status, a_err, _ = antico_link.load_antico_config_with_status(corrupt)
            self.assertEqual(a_status, "corrupt")
            self.assertIsNotNone(a_err)

            bom = tmp / "bom.json"
            bom.write_bytes(b"\xef\xbb\xbf" + json.dumps({"port": 24810}).encode("utf-8"))
            cfg, status, err = config.load_config_with_status(bom)
            self.assertEqual(status, "ok")
            self.assertIsNone(err)
            self.assertEqual(cfg["port"], 24810)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_cli_validation_version_and_pair_no_leak(self) -> None:
        ver = subprocess.run([sys.executable, str(ROOT / "run.py"), "--version"], capture_output=True, text=True)
        self.assertEqual(ver.returncode, 0)
        self.assertIn(__version__, ver.stdout)

        for bad_port in ("65534", "0", "70000"):
            res = subprocess.run(
                [sys.executable, str(ROOT / "run.py"), "client", "--port", bad_port],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 2, f"expected exit 2 for --port {bad_port}, got {res.returncode}")

        for bad_speed in ("-1", "0", "nan", "inf"):
            res = subprocess.run(
                [sys.executable, str(ROOT / "run.py"), "host", "--speed", bad_speed],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 2, f"expected exit 2 for --speed {bad_speed}, got {res.returncode}")

        tmp = Path(tempfile.mkdtemp(prefix="mecawin_pair_"))
        try:
            psk_path = tmp / "psk"
            pair = subprocess.run(
                [sys.executable, str(ROOT / "run.py"), "pair", "--output", str(psk_path)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(pair.returncode, 0, pair.stdout + pair.stderr)
            self.assertTrue(psk_path.is_file())
            secret = psk_path.read_text(encoding="utf-8").strip()
            self.assertGreater(len(secret), 20)
            self.assertNotIn(secret, pair.stdout)
            self.assertNotIn(secret, pair.stderr)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(psk_path.stat().st_mode), 0o600)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_antico_health_doctor_and_dead_configured_peer_url(self) -> None:
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/healthz":
                    body = json.dumps({"ok": True, "node_id": "mock-node", "protocol_version": "1.0.0"}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, format: str, *args) -> None:
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        dead_port = _free_tcp_port()
        tmp = Path(tempfile.mkdtemp(prefix="mecawin_doc_"))
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            ok = antico_link.probe_antico_health(f"http://127.0.0.1:{port}/mcp")
            self.assertTrue(ok["ok"])
            self.assertEqual(ok["body"]["node_id"], "mock-node")

            proc_ok = subprocess.run(
                [sys.executable, str(ROOT / "run.py"), "doctor", "--peer-url", f"http://127.0.0.1:{port}", "--antico-port", str(port), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stdout + proc_ok.stderr)
            self.assertTrue(json.loads(proc_ok.stdout)["ok"])

            # Dead effective_peer_url from config.json MUST report ok=False even when local is healthy
            cfg_dead = tmp / "antico_dead_peer.json"
            cfg_dead.write_text(
                json.dumps({"port": port, "peer_url": f"http://127.0.0.1:{dead_port}"}),
                encoding="utf-8",
            )
            summary = antico_link.antico_status_summary(
                config_path=cfg_dead,
                local_port=port,
                run_antico_cli=False,
            )
            self.assertTrue(summary["antico_local"]["ok"])
            self.assertFalse(summary["ok"])

            # Corrupt config.json MUST report config_status="corrupt" and ok=False
            cfg_bad = tmp / "corrupt.json"
            cfg_bad.write_text("{broken", encoding="utf-8")
            bad_summary = antico_link.antico_status_summary(config_path=cfg_bad, run_antico_cli=False)
            self.assertEqual(bad_summary["config_status"], "corrupt")
            self.assertFalse(bad_summary["ok"])
        finally:
            srv.shutdown()
            srv.server_close()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_live_real_antico_binary_health_and_doctor(self) -> None:
        antico_bin = _find_live_antico_binary()
        if antico_bin is None:
            self.skipTest("local antico binary not present (set ANTICO_BIN to run)")

        tmp = Path(tempfile.mkdtemp(prefix="mecawin_antico_"))
        port = _free_tcp_port()
        proc = None
        try:
            subprocess.run(
                [
                    str(antico_bin),
                    "init",
                    "--node-id",
                    "macwin-smoke",
                    "--peer-url",
                    f"http://127.0.0.1:{port}",
                    "--port",
                    str(port),
                    "--tailscale-user",
                    "owner@example.com",
                    "--data-dir",
                    str(tmp),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            proc = subprocess.Popen(
                [str(antico_bin), "serve", "--config", str(tmp / "config.json")],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            deadline = time.monotonic() + 10
            health = None
            while time.monotonic() < deadline:
                health = antico_link.probe_antico_health(f"http://127.0.0.1:{port}", timeout=0.5)
                if health["ok"]:
                    break
                time.sleep(0.1)
            self.assertIsNotNone(health)
            assert health is not None
            self.assertTrue(health["ok"], f"real antico failed healthz: {health}")

            env = dict(os.environ)
            env["ANTICO_BIN"] = str(antico_bin)
            env["HOME"] = str(tmp)
            env["USERPROFILE"] = str(tmp)
            doc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "run.py"),
                    "doctor",
                    "--config",
                    str(tmp / "config.json"),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            self.assertEqual(doc.returncode, 0, doc.stdout + doc.stderr)
            parsed = json.loads(doc.stdout)
            self.assertTrue(parsed["antico_local"]["ok"])
            self.assertEqual(parsed["antico_local"]["body"]["node_id"], "macwin-smoke")
            print(f"  [live] real Rust antico binary /healthz + doctor --json: OK (port {port})")
        finally:
            if proc is not None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_launchers_clean_and_antico_only(self) -> None:
        targets = [
            ROOT / "Start-Win-Mac-Link.ps1",
            ROOT / "Start-Win-Mac-Link.bat",
            ROOT / "Start-Win-Mac-Link.command",
            ROOT / "README.md",
            ROOT / "lan_kvm" / "antico_link.py",
            ROOT / "lan_kvm" / "cli.py",
        ]
        for p in targets:
            text = p.read_text(encoding="utf-8")
            self.assertNotIn("antigravity-bridge", text.lower(), f"legacy ref in {p.name}")
            self.assertNotIn("perfboostmode", text.lower(), f"forbidden perfboost ref in {p.name}")

        if sys.platform != "win32":
            res = subprocess.run(["bash", "-n", str(ROOT / "Start-Win-Mac-Link.command")], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)

        ps1 = (ROOT / "Start-Win-Mac-Link.ps1").read_text(encoding="utf-8")
        self.assertEqual(ps1.count("{"), ps1.count("}"), "unbalanced {} in Start-Win-Mac-Link.ps1")
        self.assertEqual(ps1.count("("), ps1.count(")"), "unbalanced () in Start-Win-Mac-Link.ps1")
        for token in ("AnticoDaemon", "AnticoBootPort", "antico-boot", "tailscale", r"\bserve\b", "PskFile", "Bind", "LogFile"):
            self.assertIn(token, ps1, f"missing {token!r} in Start-Win-Mac-Link.ps1")


if __name__ == "__main__":
    unittest.main(verbosity=2)
