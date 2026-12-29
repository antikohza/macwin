"""Host mode: captures local mouse/keyboard and streams to Client over TCP/UDP."""

from __future__ import annotations

import json
import math
import platform
import queue
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .clipboard import (
    get_clipboard_files,
    get_clipboard_text,
    set_clipboard_files,
    set_clipboard_text,
)
from .discovery import DEFAULT_DISCOVER_TIMEOUT_SEC, discover_client, save_last_peer
from .file_transfer import DEFAULT_SAVE_DIR, FileTransferReceiver, send_files_async
from .keymap import ALT_CIDS, CTRL_CIDS, KEY_S_CID, META_CIDS, swap_cmd_ctrl
from .protocol import (
    DEFAULT_PORT,
    EDGE_BOTTOM,
    EDGE_LEFT,
    EDGE_NAME_TO_ID,
    EDGE_RIGHT,
    EDGE_TOP,
    ENTER_LEAVE_STRUCT,
    MAX_CLIPBOARD_BYTES,
    MAX_IMAGE_BYTES,
    MSG_AUTH_CHALLENGE,
    MSG_AUTH_RESPONSE,
    MSG_CLIPBOARD,
    MSG_CLIPBOARD_CHUNK,
    MSG_CLIPBOARD_IMAGE,
    MSG_FILE_DATA,
    MSG_FILE_END,
    MSG_FILE_MANIFEST_CHUNK,
    MSG_FILE_MANIFEST_END,
    MSG_FILE_START,
    MSG_HELLO,
    MSG_LEAVE,
    MSG_PING,
    MSG_PONG,
    ChunkReassembler,
    configure_socket,
    pack_auth_response,
    pack_btn,
    pack_clipboard_chunks,
    pack_enter,
    pack_hello,
    pack_image_chunks,
    pack_key,
    pack_ping,
    pack_pong,
    pack_scroll,
    recv_msg,
)
from .security import (
    derive_session_key,
    derive_udp_key,
    generate_nonce,
    pack_udp_move_auth,
    sign_auth,
    verify_auth,
)

try:
    from .clipboard import get_clipboard_image, set_clipboard_image
except ImportError:  # pragma: no cover - graceful fallback
    def get_clipboard_image() -> bytes | None:
        return None

    def set_clipboard_image(png_bytes: bytes) -> None:
        pass

try:
    from .keymap import SNAP_HOTKEY_CIDS
except ImportError:  # pragma: no cover - graceful fallback
    SNAP_HOTKEY_CIDS = (96, 98)

PING_INTERVAL_SEC = 3.0
DEAD_PEER_TIMEOUT_SEC = 10.0
AUTH_HANDSHAKE_TIMEOUT_SEC = 2.5
DEFAULT_SEND_TIMEOUT_SEC = 5.0
HIGH_PRIO_BURST_LIMIT = 8
UDP_MIN_INTERVAL_SEC = 0.002  # ~500 Hz cap for 1000Hz+ mice
_FILE_MSG_TYPES = frozenset(
    {
        MSG_FILE_START,
        MSG_FILE_DATA,
        MSG_FILE_END,
        MSG_FILE_MANIFEST_CHUNK,
        MSG_FILE_MANIFEST_END,
    }
)

if sys.platform == "darwin":
    from .os_mac import MacInputCapture as InputCapture
    from .os_mac import get_displays, get_screen_size
elif sys.platform == "win32":
    from .os_win import WinInputCapture as InputCapture
    from .os_win import get_displays, get_screen_size
else:
    class InputCapture:  # type: ignore[no-redef]
        def __init__(self, *args: object, **kwargs: object) -> None:
            raise RuntimeError(f"Unsupported platform: {sys.platform}")

    def get_displays() -> list[tuple[float, float, float, float]]:
        raise RuntimeError(f"Unsupported platform: {sys.platform}")

    def get_screen_size() -> tuple[int, int]:
        raise RuntimeError(f"Unsupported platform: {sys.platform}")


def _safe_shutdown_close(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


class _HostSession:
    """Isolated per-connection state so stale reconnect threads never affect new sessions."""

    def __init__(
        self,
        sock: socket.socket,
        udp_sock: socket.socket,
        udp_addr: tuple[str, int],
        on_files_received: Callable[[list[str]], None],
        save_dir: Path = DEFAULT_SAVE_DIR,
        udp_key: bytes | None = None,
    ) -> None:
        self.sock = sock
        self.udp_sock = udp_sock
        self.udp_addr = udp_addr
        self.udp_key = udp_key
        self.stop_event = threading.Event()
        self.send_q: queue.Queue[bytes | None] = queue.Queue()
        self.low_q: queue.Queue[bytes] = queue.Queue(maxsize=128)
        self.work_q: queue.Queue[Callable[[], None] | None] = queue.Queue(maxsize=256)
        self.io_q: queue.Queue[Callable[[], None] | None] = queue.Queue(maxsize=4096)
        self.send_cv = threading.Condition()
        self.last_rx = time.monotonic()

        # Per-session move accumulator & rate state
        self.move_lock = threading.Lock()
        self.move_event = threading.Event()
        self.pending_dx = 0
        self.pending_dy = 0
        self.speed_rem_x = 0.0
        self.speed_rem_y = 0.0
        self.udp_seq = 0

        # Per-session transfer & capture ownership
        self.file_rx = FileTransferReceiver(
            on_complete=on_files_received,
            save_dir=save_dir,
            tag="Host/File",
        )
        self.clip_rx = ChunkReassembler(max_bytes=MAX_CLIPBOARD_BYTES)
        self.img_rx = ChunkReassembler(max_bytes=MAX_IMAGE_BYTES)
        self.capture: Any = None
        self.peer_os: str | None = None
        self.threads: list[threading.Thread] = []
        self._closed = False
        self._close_lock = threading.Lock()

    def enqueue(self, data: bytes) -> None:
        if not self.stop_event.is_set():
            with self.send_cv:
                self.send_q.put(data)
                self.send_cv.notify()

    def enqueue_low(self, data: bytes) -> None:
        while not self.stop_event.is_set():
            try:
                self.low_q.put(data, timeout=0.1)
                with self.send_cv:
                    self.send_cv.notify()
                return
            except queue.Full:
                continue

    def enqueue_work(self, fn: Callable[[], None]) -> bool:
        if self.stop_event.is_set():
            return False
        try:
            self.work_q.put_nowait(fn)
            return True
        except queue.Full:
            return False

    def enqueue_io(self, fn: Callable[[], None]) -> bool:
        while not self.stop_event.is_set():
            try:
                self.io_q.put(fn, timeout=0.1)
                return True
            except queue.Full:
                continue
        return False

    def close(self) -> None:
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
        self.stop_event.set()
        self.move_event.set()
        with self.send_cv:
            self.send_q.put(None)
            self.send_cv.notify_all()
        try:
            self.work_q.put_nowait(None)
        except queue.Full:
            pass
        try:
            self.io_q.put_nowait(None)
        except queue.Full:
            pass
        _safe_shutdown_close(self.sock)
        try:
            self.udp_sock.close()
        except OSError:
            pass
        capture = self.capture
        if capture is not None:
            try:
                capture.stop()
            except Exception:
                pass

    def join_threads(self, timeout: float = 3.0) -> None:
        cur = threading.current_thread()
        deadline = time.monotonic() + timeout
        for t in list(self.threads):
            if t is cur:
                continue
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            t.join(timeout=rem)


class KvmHost:
    def __init__(
        self,
        peer_ip: str | None,
        port: int = DEFAULT_PORT,
        edge: str = "right",
        swap_cmd: bool | None = None,
        speed: float = 1.0,
        invert_scroll: bool = False,
        ping_interval: float = PING_INTERVAL_SEC,
        dead_peer_timeout: float = DEAD_PEER_TIMEOUT_SEC,
        psk: str | None = None,
        enable_snap_hotkey: bool = False,
        enable_image_clipboard: bool = True,
        save_dir: Path | None = None,
    ) -> None:
        self.peer_ip = peer_ip
        self.port = port
        self.edge = EDGE_NAME_TO_ID[edge]
        self.edge_name = edge
        self.swap_cmd = swap_cmd
        self.speed = float(speed)
        self.invert_scroll = invert_scroll
        self.ping_interval = float(ping_interval)
        self.dead_peer_timeout = float(dead_peer_timeout)
        self.psk = psk or None
        self.enable_snap_hotkey = bool(enable_snap_hotkey)
        self.enable_image_clipboard = bool(enable_image_clipboard)
        self.save_dir = Path(save_dir) if save_dir is not None else DEFAULT_SAVE_DIR

        self.width, self.height = get_screen_size()
        self._displays = get_displays()
        self._last_display_check = time.monotonic()
        self._display_refresh_pending = False
        self._exit_display: tuple[float, float, float, float] = self._displays[0]

        self._session: _HostSession | None = None
        self._remote = False
        self._state_lock = threading.Lock()
        self._last_switch = 0.0
        self._last_clip: str | None = get_clipboard_text()
        self._last_clip_files: list[str] = get_clipboard_files()
        self._last_clip_img: bytes | None = (
            get_clipboard_image() if self.enable_image_clipboard else None
        )
        self._pressed_cids: set[int] = set()
        self._swallowed_snap_cids: set[int] = set()

        # Opt-in only: NEVER hijack Cmd+, / Cmd+' or auto-load daemons unless explicitly enabled.
        if self.enable_snap_hotkey and sys.platform == "darwin":
            try:
                import subprocess

                if (
                    subprocess.run(
                        ["pgrep", "-f", "laptop-snap-daemon"],
                        capture_output=True,
                    ).returncode
                    != 0
                ):
                    plist = Path.home() / "Library/LaunchAgents/com.antikohza.laptop-snap.plist"
                    if plist.exists():
                        subprocess.Popen(["/bin/launchctl", "load", str(plist)])
                    else:
                        snap_bin = Path.home() / ".local/bin/laptop-snap-daemon"
                        if snap_bin.exists():
                            subprocess.Popen([str(snap_bin)])
            except Exception:
                pass

    def _effective_swap_cmd(self, sess: _HostSession | None = None) -> bool:
        if self.swap_cmd is not None:
            return self.swap_cmd
        target = sess if sess is not None else self._session
        peer_os = target.peer_os if target is not None else None
        if peer_os is None:
            return False
        local_os = "darwin" if sys.platform == "darwin" else "windows"
        return local_os != peer_os

    def _enqueue(self, data: bytes) -> None:
        sess = self._session
        if sess is not None:
            sess.enqueue(data)

    def _on_files_received(self, saved_paths: list[str]) -> None:
        with self._state_lock:
            self._last_clip_files = saved_paths
        set_clipboard_files(saved_paths)

    def _find_display(self, x: float, y: float) -> tuple[float, float, float, float]:
        displays = self._displays
        for dx0, dy0, dw, dh in displays:
            if dx0 <= x <= dx0 + dw and dy0 <= y <= dy0 + dh:
                return dx0, dy0, dw, dh
        return displays[0]

    def _has_adjacent_display(
        self, cur: tuple[float, float, float, float], x: float, y: float
    ) -> bool:
        dx0, dy0, dw, dh = cur
        for ox0, oy0, ow, oh in self._displays:
            if (ox0, oy0, ow, oh) == cur:
                continue
            if self.edge == EDGE_RIGHT and abs(ox0 - (dx0 + dw)) <= 2 and oy0 <= y <= oy0 + oh:
                return True
            if self.edge == EDGE_LEFT and abs((ox0 + ow) - dx0) <= 2 and oy0 <= y <= oy0 + oh:
                return True
            if self.edge == EDGE_TOP and abs((oy0 + oh) - dy0) <= 2 and ox0 <= x <= ox0 + ow:
                return True
            if self.edge == EDGE_BOTTOM and abs(oy0 - (dy0 + dh)) <= 2 and ox0 <= x <= ox0 + ow:
                return True
        return False

    def _hit_edge(self, x: float, y: float, dx: int, dy: int) -> tuple[bool, float]:
        cur = self._find_display(x, y)
        dx0, dy0, dw, dh = cur
        if self._has_adjacent_display(cur, x, y):
            return False, 0.5

        if self.edge == EDGE_RIGHT and x >= dx0 + dw - 1.5 and dx > 0:
            self._exit_display = cur
            return True, max(0.0, min(1.0, (y - dy0) / max(1.0, dh - 1.0)))
        if self.edge == EDGE_LEFT and x <= dx0 + 0.5 and dx < 0:
            self._exit_display = cur
            return True, max(0.0, min(1.0, (y - dy0) / max(1.0, dh - 1.0)))
        if self.edge == EDGE_TOP and y <= dy0 + 0.5 and dy < 0:
            self._exit_display = cur
            return True, max(0.0, min(1.0, (x - dx0) / max(1.0, dw - 1.0)))
        if self.edge == EDGE_BOTTOM and y >= dy0 + dh - 1.5 and dy > 0:
            self._exit_display = cur
            return True, max(0.0, min(1.0, (x - dx0) / max(1.0, dw - 1.0)))
        return False, 0.5

    def _restore_pos_for_ratio(self, ratio: float) -> tuple[float, float]:
        dx0, dy0, dw, dh = self._exit_display
        inset = 10.0
        ratio = max(0.0, min(1.0, ratio))
        if self.edge == EDGE_RIGHT:
            return dx0 + dw - inset, dy0 + ratio * (dh - 1.0)
        if self.edge == EDGE_LEFT:
            return dx0 + inset, dy0 + ratio * (dh - 1.0)
        if self.edge == EDGE_TOP:
            return dx0 + ratio * (dw - 1.0), dy0 + inset
        return dx0 + ratio * (dw - 1.0), dy0 + dh - inset

    def _enter_remote(self, ratio: float) -> None:
        with self._state_lock:
            sess = self._session
            if self._remote or sess is None or sess.stop_event.is_set():
                return
            self._remote = True
            self._last_switch = time.monotonic()
            capture = sess.capture
            last_clip = self._last_clip
            last_files = list(self._last_clip_files)
            last_img = self._last_clip_img

        if capture is not None:
            capture.set_locked(True)

        # Offload clipboard reads off the OS input-tap callback onto the session worker thread.
        # Everything is sent strictly onto the snapshotted `sess` (never split across sessions).
        def _sync_and_enter() -> None:
            if sess.stop_event.is_set():
                return
            try:
                files = get_clipboard_files()
                if files and files != last_files:
                    with self._state_lock:
                        self._last_clip_files = files
                    send_files_async(
                        files,
                        sess.enqueue_low,
                        tag="Host/File",
                        stop_event=sess.stop_event,
                    )
                else:
                    sent_image = False
                    if self.enable_image_clipboard:
                        img = get_clipboard_image()
                        if img and img != last_img:
                            with self._state_lock:
                                self._last_clip_img = img
                            try:
                                for pkt in pack_image_chunks(img):
                                    sess.enqueue_low(pkt)
                                sent_image = True
                            except ValueError as exc:
                                print(f"[Host] Skipped clipboard image: {exc}", flush=True)
                    if not sent_image:
                        clip = get_clipboard_text()
                        if clip is not None and clip != last_clip:
                            with self._state_lock:
                                self._last_clip = clip
                            pkts = pack_clipboard_chunks(clip)
                            send_fn = sess.enqueue if len(pkts) == 1 else sess.enqueue_low
                            for pkt in pkts:
                                send_fn(pkt)
            except Exception as exc:
                print(f"[Host] Clipboard sync error on enter: {exc}", flush=True)
            if not sess.stop_event.is_set():
                sess.enqueue(pack_enter(self.edge, ratio))

        if not sess.enqueue_work(_sync_and_enter):
            sess.enqueue(pack_enter(self.edge, ratio))
        print(f"[Host] -> REMOTE (edge={self.edge_name})", flush=True)

    def _exit_remote(self, ratio: float = 0.5, expected_sess: _HostSession | None = None) -> None:
        with self._state_lock:
            sess = self._session
            if expected_sess is not None and sess is not expected_sess:
                return
            if not self._remote:
                return
            self._remote = False
            self._last_switch = time.monotonic()
            released = list(self._pressed_cids)
            self._pressed_cids.clear()
            restore = self._restore_pos_for_ratio(ratio)
            capture = sess.capture if sess is not None else None
        swap = self._effective_swap_cmd(sess)
        if sess is not None:
            for cid in released:
                out_cid = swap_cmd_ctrl(cid) if swap else cid
                sess.enqueue(pack_key(out_cid, False))
        if capture is not None:
            try:
                capture.set_locked(False, restore_pos=restore)
            except Exception:
                pass
        print("[Host] <- LOCAL", flush=True)

    def _schedule_display_refresh(self, sess: _HostSession) -> None:
        if self._display_refresh_pending:
            return
        self._display_refresh_pending = True

        def _refresh() -> None:
            try:
                displays = get_displays()
                if displays:
                    self._displays = displays
            except Exception:
                pass
            finally:
                self._display_refresh_pending = False

        if not sess.enqueue_work(_refresh):
            self._display_refresh_pending = False

    def _on_move(self, x: float, y: float, dx: int, dy: int) -> None:
        sess = self._session
        if sess is None or sess.stop_event.is_set():
            return
        if self._remote:
            if dx or dy:
                with sess.move_lock:
                    if self.speed != 1.0:
                        fx = dx * self.speed + sess.speed_rem_x
                        fy = dy * self.speed + sess.speed_rem_y
                        sdx = int(fx)
                        sdy = int(fy)
                        sess.speed_rem_x = fx - sdx
                        sess.speed_rem_y = fy - sdy
                    else:
                        sdx, sdy = dx, dy
                    if sdx or sdy:
                        sess.pending_dx += sdx
                        sess.pending_dy += sdy
                        sess.move_event.set()
            return

        now = time.monotonic()
        if now - self._last_display_check > 2.0:
            self._last_display_check = now
            self._schedule_display_refresh(sess)
        if now - self._last_switch < 0.25:
            return
        hit, ratio = self._hit_edge(x, y, dx, dy)
        if hit:
            self._enter_remote(ratio)

    def _on_button(self, button: int, down: bool) -> None:
        sess = self._session
        if self._remote and sess is not None:
            sess.enqueue(pack_btn(button, down))

    def _on_scroll(self, dx: int, dy: int, unit: int = 0) -> None:
        sess = self._session
        if self._remote and sess is not None:
            if self.invert_scroll:
                dx, dy = -dx, -dy
            sess.enqueue(pack_scroll(dx, dy, unit=unit))

    def _on_key(self, cid: int, down: bool) -> bool:
        with self._state_lock:
            if down:
                self._pressed_cids.add(cid)
            else:
                self._pressed_cids.discard(cid)
            pressed = set(self._pressed_cids)
            is_remote = self._remote
            sess = self._session
            was_swallowed = not down and cid in self._swallowed_snap_cids
            if was_swallowed:
                self._swallowed_snap_cids.discard(cid)

        # Always swallow the matching key-up for a swallowed snap hotkey
        if was_swallowed:
            return True

        # Emergency / manual toggle hotkey: Ctrl + Alt + S
        if down and cid == KEY_S_CID and (pressed & CTRL_CIDS) and (pressed & ALT_CIDS):
            if is_remote:
                self._exit_remote(0.5)
            else:
                self._enter_remote(0.5)
            return True

        # Strictly opt-in laptop-snap hotkey (never active while _remote=True)
        if (
            self.enable_snap_hotkey
            and not is_remote
            and down
            and (cid in SNAP_HOTKEY_CIDS)
            and (pressed & META_CIDS)
        ):
            import subprocess

            snap_bin = Path.home() / ".local/bin/laptop-snap"
            if snap_bin.exists():
                subprocess.Popen([str(snap_bin)])
                with self._state_lock:
                    self._swallowed_snap_cids.add(cid)
                return True

        if is_remote and sess is not None:
            out_cid = swap_cmd_ctrl(cid) if self._effective_swap_cmd(sess) else cid
            sess.enqueue(pack_key(out_cid, down))
            return True
        return False

    def _worker_loop(self, sess: _HostSession) -> None:
        while not sess.stop_event.is_set():
            try:
                job = sess.work_q.get(timeout=0.2)
            except queue.Empty:
                continue
            if job is None:
                break
            try:
                job()
            except Exception as exc:
                print(f"[Host] Worker job error: {exc}", flush=True)

    def _io_loop(self, sess: _HostSession) -> None:
        while not sess.stop_event.is_set():
            try:
                job = sess.io_q.get(timeout=0.2)
            except queue.Empty:
                continue
            if job is None:
                break
            try:
                job()
            except Exception as exc:
                print(f"[Host] IO job error: {exc}", flush=True)

    def _move_sender_loop(self, sess: _HostSession) -> None:
        last_send = 0.0
        while not sess.stop_event.is_set():
            sess.move_event.wait(0.05)
            if sess.stop_event.is_set():
                break
            # Coalesce high-polling-rate mice (~500 Hz cap)
            wait_rem = UDP_MIN_INTERVAL_SEC - (time.monotonic() - last_send)
            if wait_rem > 0:
                if sess.stop_event.wait(wait_rem):
                    break
            with sess.move_lock:
                sess.move_event.clear()
                dx, dy = sess.pending_dx, sess.pending_dy
                sess.pending_dx = 0
                sess.pending_dy = 0
            if dx or dy:
                if sess.udp_key is not None:
                    sess.udp_seq += 1
                    seq = sess.udp_seq
                else:
                    seq = 0
                pkt = pack_udp_move_auth(dx, dy, seq, sess.udp_key)
                try:
                    sess.udp_sock.sendto(pkt, sess.udp_addr)
                    last_send = time.monotonic()
                except OSError:
                    pass

    def _sender_loop(self, sess: _HostSession) -> None:
        """Fair priority writer: prevents send_q bursts from starving low_q transfers."""
        high_streak = 0
        try:
            while not sess.stop_event.is_set():
                item: bytes | None = None
                with sess.send_cv:
                    while (
                        not sess.stop_event.is_set()
                        and sess.send_q.empty()
                        and sess.low_q.empty()
                    ):
                        sess.send_cv.wait(timeout=0.2)
                    if sess.stop_event.is_set() and sess.send_q.empty():
                        break
                    has_high = not sess.send_q.empty()
                    has_low = not sess.low_q.empty()
                    if has_high and has_low and high_streak >= HIGH_PRIO_BURST_LIMIT:
                        item = sess.low_q.get_nowait()
                        high_streak = 0
                    elif has_high:
                        item = sess.send_q.get_nowait()
                        high_streak += 1
                    elif has_low:
                        item = sess.low_q.get_nowait()
                        high_streak = 0
                    else:
                        continue
                if item is None:
                    break
                sess.sock.sendall(item)
        except OSError:
            sess.close()

    def _heartbeat_loop(self, sess: _HostSession) -> None:
        while not sess.stop_event.wait(self.ping_interval):
            if time.monotonic() - sess.last_rx > self.dead_peer_timeout:
                print("[Host] Heartbeat timeout — peer unresponsive, reconnecting...", flush=True)
                sess.close()
                return
            sess.enqueue(pack_ping())

    def _receiver_loop(self, sess: _HostSession) -> None:
        try:
            while not sess.stop_event.is_set():
                msg = recv_msg(sess.sock)
                if msg is None:
                    break
                msg_type, payload = msg
                if msg_type == MSG_HELLO:
                    try:
                        info = json.loads(payload.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        continue
                    if not isinstance(info, dict):
                        continue
                    sess.last_rx = time.monotonic()
                    sess.peer_os = info.get("os")
                    print(
                        f"[Host] Connected to {info.get('hostname', 'peer')} "
                        f"({info.get('os')}, {info.get('width')}x{info.get('height')}), "
                        f"swap_cmd_ctrl={self._effective_swap_cmd(sess)}",
                        flush=True,
                    )
                elif msg_type == MSG_LEAVE and len(payload) == ENTER_LEAVE_STRUCT.size:
                    _, ratio = ENTER_LEAVE_STRUCT.unpack(payload)
                    if not math.isfinite(ratio):
                        continue
                    sess.last_rx = time.monotonic()
                    self._exit_remote(ratio, expected_sess=sess)
                elif msg_type == MSG_CLIPBOARD:
                    sess.last_rx = time.monotonic()
                    text = payload.decode("utf-8", errors="replace")

                    def _set_clip(t: str = text) -> None:
                        with self._state_lock:
                            self._last_clip = t
                        set_clipboard_text(t)

                    sess.enqueue_io(_set_clip)
                elif msg_type == MSG_CLIPBOARD_CHUNK:
                    assembled = sess.clip_rx.feed(payload)
                    sess.last_rx = time.monotonic()
                    if assembled is not None:
                        text = assembled.decode("utf-8", errors="replace")

                        def _set_clip_chunk(t: str = text) -> None:
                            with self._state_lock:
                                self._last_clip = t
                            set_clipboard_text(t)

                        sess.enqueue_io(_set_clip_chunk)
                elif msg_type == MSG_CLIPBOARD_IMAGE:
                    sess.last_rx = time.monotonic()
                    if self.enable_image_clipboard:
                        assembled = sess.img_rx.feed(payload)
                        if assembled is not None:
                            def _set_img(data: bytes = assembled) -> None:
                                with self._state_lock:
                                    self._last_clip_img = data
                                set_clipboard_image(data)

                            sess.enqueue_io(_set_img)
                elif msg_type == MSG_PING:
                    sess.last_rx = time.monotonic()
                    sess.enqueue(pack_pong())
                elif msg_type == MSG_PONG:
                    sess.last_rx = time.monotonic()
                elif msg_type in _FILE_MSG_TYPES:
                    sess.last_rx = time.monotonic()

                    def _handle_file(mt: int = msg_type, pl: bytes = payload) -> None:
                        sess.file_rx.handle(mt, pl)

                    sess.enqueue_io(_handle_file)
        except OSError:
            pass
        finally:
            sess.file_rx.close_all()
            sess.clip_rx.clear()
            sess.img_rx.clear()
            print("[Host] Peer disconnected, returning to LOCAL.", flush=True)
            self._exit_remote(0.5, expected_sess=sess)
            sess.close()

    def _authenticate_as_host(self, sock: socket.socket) -> bytes | None:
        """Perform mutual HMAC-SHA256 PSK handshake with Client. Returns udp_key or None."""
        assert self.psk is not None
        sock.settimeout(AUTH_HANDSHAKE_TIMEOUT_SEC)
        msg = recv_msg(sock)
        if msg is None or msg[0] != MSG_AUTH_CHALLENGE:
            raise PermissionError("Missing MSG_AUTH_CHALLENGE from client")
        try:
            ch = json.loads(msg[1].decode("utf-8"))
            client_nonce = bytes.fromhex(ch["nonce"])
            if len(client_nonce) < 16:
                raise ValueError("client nonce too short")
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            raise PermissionError(f"Malformed auth challenge: {exc}") from exc

        host_nonce = generate_nonce()
        session_key = derive_session_key(self.psk, client_nonce, host_nonce)
        host_tag = sign_auth(session_key, "host", client_nonce, host_nonce)
        sock.sendall(pack_auth_response(host_nonce, host_tag, role="host"))

        resp = recv_msg(sock)
        if resp is None or resp[0] != MSG_AUTH_RESPONSE:
            raise PermissionError("Missing mutual MSG_AUTH_RESPONSE from client")
        try:
            data = json.loads(resp[1].decode("utf-8"))
            client_tag = bytes.fromhex(data["tag"])
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            raise PermissionError(f"Malformed client auth response: {exc}") from exc

        if not verify_auth(session_key, "client", client_nonce, host_nonce, client_tag):
            raise PermissionError("Client PSK authentication failed")
        return derive_udp_key(session_key)

    def run(self) -> None:
        try:
            while True:
                try:
                    self._run_once()
                except KeyboardInterrupt:
                    raise
                except Exception as exc:
                    print(f"[Host] Connection lost/unavailable ({exc}). Retrying in 2s...", flush=True)
                self._exit_remote(0.5)
                time.sleep(2.0)
        except KeyboardInterrupt:
            print("\n[Host] Stopped.", flush=True)

    def _run_once(self) -> None:
        # Ensure any previous session and its threads are completely stopped before starting a new one.
        old_sess = self._session
        if old_sess is not None:
            self._exit_remote(0.5, expected_sess=old_sess)
            old_sess.close()
            old_sess.join_threads(timeout=3.0)
            self._session = None

        with self._state_lock:
            self._pressed_cids.clear()
            self._swallowed_snap_cids.clear()

        ip = self.peer_ip
        port = self.port
        if not ip:
            print("[Host] Searching for Client on local Wi-Fi & Tailscale...", flush=True)
            found = discover_client(
                timeout=DEFAULT_DISCOVER_TIMEOUT_SEC,
                port=self.port,
                psk=self.psk,
            )
            if not found:
                raise RuntimeError("No Client discovered on LAN or Tailscale yet")
            ip, port, hostname, os_name = found
            print(f"[Host] Discovered {hostname} ({os_name}) at {ip}:{port}", flush=True)
            save_last_peer(ip, port, hostname, os_name)

        print(f"[Host] Connecting to {ip}:{port} ...", flush=True)
        sock: socket.socket | None = None
        udp_sock: socket.socket | None = None
        sess: _HostSession | None = None
        try:
            sock = socket.create_connection((ip, port), timeout=5.0)
            configure_socket(sock, send_timeout=DEFAULT_SEND_TIMEOUT_SEC)
            udp_key: bytes | None = None
            if self.psk:
                udp_key = self._authenticate_as_host(sock)
                print("[Host] Mutual PSK authentication succeeded.", flush=True)
            sock.settimeout(None)
            udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sess = _HostSession(
                sock,
                udp_sock,
                (ip, port + 1),
                on_files_received=self._on_files_received,
                save_dir=self.save_dir,
                udp_key=udp_key,
            )
            self._session = sess

            local_os = "darwin" if sys.platform == "darwin" else "windows"
            sock.sendall(
                pack_hello(
                    {
                        "os": local_os,
                        "hostname": platform.node(),
                        "width": self.width,
                        "height": self.height,
                        "edge": self.edge_name,
                        "auth": bool(self.psk),
                    }
                )
            )
        except Exception:
            if sess is not None:
                sess.close()
                self._session = None
            else:
                if sock is not None:
                    _safe_shutdown_close(sock)
                if udp_sock is not None:
                    try:
                        udp_sock.close()
                    except OSError:
                        pass
            raise

        threads = [
            threading.Thread(target=self._worker_loop, args=(sess,), daemon=True, name="host-worker"),
            threading.Thread(target=self._io_loop, args=(sess,), daemon=True, name="host-io"),
            threading.Thread(target=self._sender_loop, args=(sess,), daemon=True, name="host-sender"),
            threading.Thread(target=self._move_sender_loop, args=(sess,), daemon=True, name="host-move"),
            threading.Thread(target=self._heartbeat_loop, args=(sess,), daemon=True, name="host-hb"),
            threading.Thread(target=self._receiver_loop, args=(sess,), daemon=True, name="host-recv"),
        ]
        sess.threads = threads
        for t in threads:
            t.start()

        print(
            f"[Host] Active! Screen={self.width}x{self.height}, edge={self.edge_name}. "
            "Move to edge or press Ctrl+Alt+S to switch.",
            flush=True,
        )
        capture = InputCapture(
            on_move=self._on_move,
            on_button=self._on_button,
            on_scroll=self._on_scroll,
            on_key=self._on_key,
        )
        sess.capture = capture
        try:
            capture.run()
        finally:
            self._exit_remote(0.5, expected_sess=sess)
            sess.close()
            sess.join_threads(timeout=3.0)
            if self._session is sess:
                self._session = None
