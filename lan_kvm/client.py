"""Client mode: listens for Host connection and injects mouse/keyboard events."""

from __future__ import annotations

import inspect
import json
import math
import platform
import queue
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Callable

from .clipboard import (
    get_clipboard_files,
    get_clipboard_text,
    set_clipboard_files,
    set_clipboard_text,
)
from .discovery import start_client_beacon
from .file_transfer import DEFAULT_SAVE_DIR, FileTransferReceiver, send_files_async
from .protocol import (
    BTN_STRUCT,
    DEFAULT_PORT,
    EDGE_BOTTOM,
    EDGE_LEFT,
    EDGE_NAME_TO_ID,
    EDGE_RIGHT,
    EDGE_TOP,
    ENTER_LEAVE_STRUCT,
    KEY_STRUCT,
    MAX_CLIPBOARD_BYTES,
    MAX_IMAGE_BYTES,
    MOVE_STRUCT,
    MSG_AUTH_RESPONSE,
    MSG_CLIPBOARD,
    MSG_CLIPBOARD_CHUNK,
    MSG_CLIPBOARD_IMAGE,
    MSG_ENTER,
    MSG_FILE_DATA,
    MSG_FILE_END,
    MSG_FILE_MANIFEST_CHUNK,
    MSG_FILE_MANIFEST_END,
    MSG_FILE_START,
    MSG_HELLO,
    MSG_KEY,
    MSG_MOUSE_BTN,
    MSG_MOUSE_MOVE,
    MSG_MOUSE_SCROLL,
    MSG_PING,
    MSG_PONG,
    OPPOSITE_EDGE,
    ChunkReassembler,
    configure_socket,
    pack_auth_challenge,
    pack_auth_response,
    pack_clipboard_chunks,
    pack_hello,
    pack_image_chunks,
    pack_leave,
    pack_pong,
    recv_msg,
    unpack_scroll,
)
from .security import (
    derive_session_key,
    derive_udp_key,
    generate_nonce,
    sign_auth,
    unpack_udp_move_auth,
    verify_auth,
)

try:
    from .clipboard import get_clipboard_image, set_clipboard_image
except ImportError:  # pragma: no cover - graceful fallback
    def get_clipboard_image() -> bytes | None:
        return None

    def set_clipboard_image(png_bytes: bytes) -> None:
        pass

CLIENT_RX_TIMEOUT_SEC = 12.0
AUTH_HANDSHAKE_TIMEOUT_SEC = 2.0
DEFAULT_SEND_TIMEOUT_SEC = 5.0
HIGH_PRIO_BURST_LIMIT = 8
MAX_CONCURRENT_AUTH = 8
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
    from .os_mac import MacInputInjector as InputInjector
elif sys.platform == "win32":
    from .os_win import WinInputInjector as InputInjector
else:
    class InputInjector:  # type: ignore[no-redef]
        def __init__(self, *args: object, **kwargs: object) -> None:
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


def _get_lan_ip() -> str:
    """Best-effort local IPv4 lookup without probing external internet hosts."""
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith("127.") and not ip.startswith("169.254."):
                return ip
    except OSError:
        pass
    # Platform interface fallback via discovery helper
    try:
        from .discovery import _get_local_network_info

        local_ips, _, _ = _get_local_network_info()
        for ip in sorted(local_ips):
            if ip and not ip.startswith("127.") and not ip.startswith("169.254."):
                return ip
    except Exception:
        pass
    return "127.0.0.1"


class _ClientSession:
    """Isolated per-connection state with priority writer and async disk/clipboard worker."""

    def __init__(
        self,
        conn: socket.socket,
        peer_ip: str,
        udp_key: bytes | None,
        on_files_received: Callable[[list[str]], None],
        save_dir: Path = DEFAULT_SAVE_DIR,
    ) -> None:
        self.conn = conn
        self.peer_ip = peer_ip
        self.udp_key = udp_key
        self.last_udp_seq = -1
        self.stop_event = threading.Event()
        self.send_q: queue.Queue[bytes | None] = queue.Queue()
        self.low_q: queue.Queue[bytes] = queue.Queue(maxsize=128)
        self.work_q: queue.Queue[Callable[[], None] | None] = queue.Queue(maxsize=256)
        self.io_q: queue.Queue[Callable[[], None] | None] = queue.Queue(maxsize=4096)
        self.send_cv = threading.Condition()
        self.file_rx = FileTransferReceiver(
            on_complete=on_files_received,
            save_dir=save_dir,
            tag="Client/File",
        )
        self.clip_rx = ChunkReassembler(max_bytes=MAX_CLIPBOARD_BYTES)
        self.img_rx = ChunkReassembler(max_bytes=MAX_IMAGE_BYTES)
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
        _safe_shutdown_close(self.conn)

    def join_threads(self, timeout: float = 2.0) -> None:
        cur = threading.current_thread()
        deadline = time.monotonic() + timeout
        for t in list(self.threads):
            if t is cur:
                continue
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            t.join(timeout=rem)


class KvmClient:
    def __init__(
        self,
        port: int = DEFAULT_PORT,
        beacon: bool = True,
        rx_timeout: float = CLIENT_RX_TIMEOUT_SEC,
        bind_host: str | None = None,
        psk: str | None = None,
        enable_image_clipboard: bool = True,
        save_dir: Path | None = None,
    ) -> None:
        self.port = port
        self.beacon = beacon
        self.rx_timeout = float(rx_timeout)
        self.bind_host = bind_host or "0.0.0.0"
        self.psk = psk or None
        self.enable_image_clipboard = bool(enable_image_clipboard)
        self.save_dir = Path(save_dir) if save_dir is not None else DEFAULT_SAVE_DIR

        self.injector = InputInjector()
        try:
            sig = inspect.signature(self.injector.scroll)
            self._scroll_accepts_unit = len(sig.parameters) >= 3 or any(
                p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values()
            )
        except (TypeError, ValueError):
            self._scroll_accepts_unit = False

        self._stop_event = threading.Event()
        self._state_lock = threading.Lock()
        self._active = False
        self._return_edge = EDGE_LEFT
        self._last_enter = 0.0
        self._last_clip: str | None = get_clipboard_text()
        self._last_clip_files: list[str] = get_clipboard_files()
        self._last_clip_img: bytes | None = (
            get_clipboard_image() if self.enable_image_clipboard else None
        )
        self._session: _ClientSession | None = None
        self._held_keys: set[int] = set()
        self._held_buttons: set[int] = set()
        self._auth_sem = threading.BoundedSemaphore(MAX_CONCURRENT_AUTH)

    def _on_files_received(self, saved_paths: list[str]) -> None:
        with self._state_lock:
            self._last_clip_files = saved_paths
        set_clipboard_files(saved_paths)

    def _release_all_inputs(self) -> None:
        with self._state_lock:
            buttons = list(self._held_buttons)
            self._held_buttons.clear()
            keys = list(self._held_keys)
            self._held_keys.clear()
        for btn in buttons:
            try:
                self.injector.mouse_button(btn, False)
            except Exception as exc:
                print(f"[Client] Failed to release button {btn}: {exc}", flush=True)
        for cid in keys:
            try:
                self.injector.key(cid, False)
            except Exception as exc:
                print(f"[Client] Failed to release key {cid}: {exc}", flush=True)

    def _inject_scroll(self, dx: int, dy: int, unit: int) -> None:
        if self._scroll_accepts_unit:
            self.injector.scroll(dx, dy, unit)
        else:
            self.injector.scroll(dx, dy)

    def _apply_move(self, dx: int, dy: int) -> None:
        with self._state_lock:
            if not self._active:
                return
            last_enter = self._last_enter
            return_edge = self._return_edge
            sess = self._session

        # Release OS lock before calling injector
        nx, ny = self.injector.move_rel(dx, dy)

        should_leave = False
        ratio = 0.5
        last_clip: str | None = None
        last_files: list[str] = []
        last_img: bytes | None = None

        if time.monotonic() - last_enter > 0.25:
            hit, ratio = self._hit_return_edge(return_edge, nx, ny)
            if hit and sess is not None:
                with self._state_lock:
                    if self._active and self._session is sess:
                        self._active = False
                        last_clip = self._last_clip
                        last_files = list(self._last_clip_files)
                        last_img = self._last_clip_img
                        should_leave = True

        if should_leave and sess is not None:
            self._release_all_inputs()
            # Always send LEAVE immediately on high-priority queue (never blocked by files!)
            sess.enqueue(pack_leave(return_edge, ratio))

            def _sync_clip_on_leave() -> None:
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
                            tag="Client/File",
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
                                    print(f"[Client] Skipped clipboard image: {exc}", flush=True)
                        if not sent_image:
                            clip = get_clipboard_text()
                            if clip is not None and clip != last_clip:
                                with self._state_lock:
                                    self._last_clip = clip
                                for pkt in pack_clipboard_chunks(clip):
                                    sess.enqueue_low(pkt)
                except Exception as exc:
                    print(f"[Client] Clipboard sync error on leave: {exc}", flush=True)

            sess.enqueue_work(_sync_clip_on_leave)

    def _udp_move_loop(self) -> None:
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            udp.bind((self.bind_host, self.port + 1))
            udp.settimeout(0.5)
            while not self._stop_event.is_set():
                try:
                    data, addr = udp.recvfrom(128)
                except socket.timeout:
                    continue
                except OSError:
                    break
                sess = self._session
                if sess is None or sess.stop_event.is_set():
                    continue
                # Validate source IP matches active authenticated peer IP
                if addr[0] != sess.peer_ip:
                    continue
                parsed = unpack_udp_move_auth(data, sess.udp_key, sess.last_udp_seq)
                if parsed is None:
                    continue
                dx, dy, seq = parsed
                if sess.udp_key is not None:
                    sess.last_udp_seq = seq
                self._apply_move(dx, dy)
        finally:
            udp.close()

    def _entry_pos(self, from_edge: int, ratio: float) -> tuple[float, float]:
        mx = float(getattr(self.injector, "min_x", 0.0))
        my = float(getattr(self.injector, "min_y", 0.0))
        w, h = float(self.injector.width), float(self.injector.height)
        inset = 8.0
        ratio = max(0.0, min(1.0, ratio))
        entry_edge = OPPOSITE_EDGE.get(from_edge, EDGE_LEFT)
        if entry_edge == EDGE_LEFT:
            return mx + inset, my + ratio * (h - 1.0)
        if entry_edge == EDGE_RIGHT:
            return mx + w - inset, my + ratio * (h - 1.0)
        if entry_edge == EDGE_TOP:
            return mx + ratio * (w - 1.0), my + inset
        return mx + ratio * (w - 1.0), my + h - inset

    def _hit_return_edge(self, return_edge: int, x: float, y: float) -> tuple[bool, float]:
        mx = float(getattr(self.injector, "min_x", 0.0))
        my = float(getattr(self.injector, "min_y", 0.0))
        w, h = float(self.injector.width), float(self.injector.height)
        if return_edge == EDGE_LEFT and x <= mx:
            return True, max(0.0, min(1.0, (y - my) / max(1.0, h - 1.0)))
        if return_edge == EDGE_RIGHT and x >= mx + w - 1:
            return True, max(0.0, min(1.0, (y - my) / max(1.0, h - 1.0)))
        if return_edge == EDGE_TOP and y <= my:
            return True, max(0.0, min(1.0, (x - mx) / max(1.0, w - 1.0)))
        if return_edge == EDGE_BOTTOM and y >= my + h - 1:
            return True, max(0.0, min(1.0, (x - mx) / max(1.0, w - 1.0)))
        return False, 0.5

    def _sender_loop(self, sess: _ClientSession) -> None:
        """Priority writer: PONG/LEAVE/HELLO never starved by bulk file/image transfers."""
        high_streak = 0
        try:
            while not sess.stop_event.is_set() and not self._stop_event.is_set():
                item: bytes | None = None
                with sess.send_cv:
                    while (
                        not sess.stop_event.is_set()
                        and not self._stop_event.is_set()
                        and sess.send_q.empty()
                        and sess.low_q.empty()
                    ):
                        sess.send_cv.wait(timeout=0.2)
                    if (sess.stop_event.is_set() or self._stop_event.is_set()) and sess.send_q.empty():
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
                sess.conn.sendall(item)
        except OSError:
            sess.close()

    def _worker_loop(self, sess: _ClientSession) -> None:
        while not sess.stop_event.is_set() and not self._stop_event.is_set():
            try:
                job = sess.work_q.get(timeout=0.2)
            except queue.Empty:
                continue
            if job is None:
                break
            try:
                job()
            except Exception as exc:
                print(f"[Client] Worker job error: {exc}", flush=True)

    def _io_loop(self, sess: _ClientSession) -> None:
        while not sess.stop_event.is_set() and not self._stop_event.is_set():
            try:
                job = sess.io_q.get(timeout=0.2)
            except queue.Empty:
                continue
            if job is None:
                break
            try:
                job()
            except Exception as exc:
                print(f"[Client] IO job error: {exc}", flush=True)

    def _authenticate_conn(self, conn: socket.socket) -> tuple[bool, bytes | None]:
        """Mutual PSK HMAC-SHA256 authentication BEFORE displacing active session state."""
        if not self.psk:
            return True, None
        conn.settimeout(AUTH_HANDSHAKE_TIMEOUT_SEC)
        try:
            client_nonce = generate_nonce()
            conn.sendall(pack_auth_challenge(client_nonce, role="client"))
            resp = recv_msg(conn)
            if resp is None or resp[0] != MSG_AUTH_RESPONSE:
                return False, None
            data = json.loads(resp[1].decode("utf-8"))
            host_nonce = bytes.fromhex(data["nonce"])
            host_tag = bytes.fromhex(data["tag"])
            if len(host_nonce) < 16:
                return False, None
            session_key = derive_session_key(self.psk, client_nonce, host_nonce)
            if not verify_auth(session_key, "host", client_nonce, host_nonce, host_tag):
                return False, None
            client_tag = sign_auth(session_key, "client", client_nonce, host_nonce)
            conn.sendall(pack_auth_response(host_nonce, client_tag, role="client"))
            return True, derive_udp_key(session_key)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError):
            return False, None

    def _handle_connection(self, conn: socket.socket, addr: tuple[str, int]) -> None:
        try:
            configure_socket(conn, send_timeout=DEFAULT_SEND_TIMEOUT_SEC)
            ok, udp_key = self._authenticate_conn(conn)
            if not ok:
                print(f"[Client] Rejected unauthenticated connection from {addr[0]}:{addr[1]}", flush=True)
                _safe_shutdown_close(conn)
                return

            conn.settimeout(self.rx_timeout)
            print(f"[Client] Host connected from {addr[0]}:{addr[1]}", flush=True)

            sess = _ClientSession(
                conn=conn,
                peer_ip=addr[0],
                udp_key=udp_key,
                on_files_received=self._on_files_received,
                save_dir=self.save_dir,
            )

            # Displace any previous session cleanly ONLY after authentication succeeded
            with self._state_lock:
                prev_sess = self._session
                self._session = sess
                self._active = False
                self._return_edge = EDGE_LEFT
                self._last_enter = 0.0
            if prev_sess is not None:
                prev_sess.close()
                prev_sess.join_threads(timeout=1.5)
            self._release_all_inputs()

            # Read initial clipboard snapshot asynchronously so connect stays snappy
            def _snapshot_clip() -> None:
                try:
                    t = get_clipboard_text()
                    f = get_clipboard_files()
                    img = get_clipboard_image() if self.enable_image_clipboard else None
                    with self._state_lock:
                        self._last_clip = t
                        self._last_clip_files = f
                        self._last_clip_img = img
                except Exception:
                    pass

            sess.enqueue_work(_snapshot_clip)

            local_os = "darwin" if sys.platform == "darwin" else "windows"
            sess.enqueue(
                pack_hello(
                    {
                        "os": local_os,
                        "hostname": platform.node(),
                        "width": self.injector.width,
                        "height": self.injector.height,
                        "auth": bool(self.psk),
                    }
                )
            )

            threads = [
                threading.Thread(target=self._sender_loop, args=(sess,), daemon=True, name="client-sender"),
                threading.Thread(target=self._worker_loop, args=(sess,), daemon=True, name="client-worker"),
                threading.Thread(target=self._io_loop, args=(sess,), daemon=True, name="client-io"),
            ]
            sess.threads = threads
            for t in threads:
                t.start()

            try:
                while not self._stop_event.is_set() and not sess.stop_event.is_set():
                    msg = recv_msg(conn)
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
                        host_edge = EDGE_NAME_TO_ID.get(info.get("edge", "right"), EDGE_RIGHT)
                        with self._state_lock:
                            if self._session is sess:
                                self._return_edge = OPPOSITE_EDGE[host_edge]
                        print(
                            f"[Client] Paired with {info.get('hostname', 'host')} ({info.get('os')}, "
                            f"{info.get('width')}x{info.get('height')}).",
                            flush=True,
                        )

                    elif msg_type == MSG_ENTER and len(payload) == ENTER_LEAVE_STRUCT.size:
                        from_edge, ratio = ENTER_LEAVE_STRUCT.unpack(payload)
                        if not math.isfinite(ratio):
                            continue
                        ex, ey = self._entry_pos(from_edge, ratio)
                        # Move cursor outside state lock
                        try:
                            self.injector.set_cursor_pos(ex, ey)
                        except Exception:
                            pass
                        with self._state_lock:
                            if self._session is sess:
                                self._return_edge = OPPOSITE_EDGE.get(from_edge, EDGE_LEFT)
                                self._active = True
                                self._last_enter = time.monotonic()

                    elif msg_type == MSG_MOUSE_MOVE and len(payload) == MOVE_STRUCT.size:
                        dx, dy = MOVE_STRUCT.unpack(payload)
                        self._apply_move(dx, dy)

                    elif msg_type == MSG_MOUSE_BTN and len(payload) == BTN_STRUCT.size:
                        btn, down = BTN_STRUCT.unpack(payload)
                        with self._state_lock:
                            if down:
                                self._held_buttons.add(btn)
                            else:
                                self._held_buttons.discard(btn)
                        try:
                            self.injector.mouse_button(btn, bool(down))
                        except Exception as exc:
                            print(f"[Client] mouse_button error: {exc}", flush=True)

                    elif msg_type == MSG_MOUSE_SCROLL:
                        parsed_scroll = unpack_scroll(payload)
                        if parsed_scroll is not None:
                            dx, dy, unit = parsed_scroll
                            try:
                                self._inject_scroll(dx, dy, unit)
                            except Exception as exc:
                                print(f"[Client] scroll error: {exc}", flush=True)

                    elif msg_type == MSG_KEY and len(payload) == KEY_STRUCT.size:
                        cid, down = KEY_STRUCT.unpack(payload)
                        with self._state_lock:
                            if down:
                                self._held_keys.add(cid)
                            else:
                                self._held_keys.discard(cid)
                        try:
                            self.injector.key(cid, bool(down))
                        except Exception as exc:
                            print(f"[Client] key error: {exc}", flush=True)

                    elif msg_type == MSG_CLIPBOARD:
                        text = payload.decode("utf-8", errors="replace")

                        def _set_clip(t: str = text) -> None:
                            with self._state_lock:
                                self._last_clip = t
                            set_clipboard_text(t)

                        sess.enqueue_io(_set_clip)

                    elif msg_type == MSG_CLIPBOARD_CHUNK:
                        assembled = sess.clip_rx.feed(payload)
                        if assembled is not None:
                            text = assembled.decode("utf-8", errors="replace")

                            def _set_clip_chunk(t: str = text) -> None:
                                with self._state_lock:
                                    self._last_clip = t
                                set_clipboard_text(t)

                            sess.enqueue_io(_set_clip_chunk)

                    elif msg_type == MSG_CLIPBOARD_IMAGE:
                        if self.enable_image_clipboard:
                            assembled = sess.img_rx.feed(payload)
                            if assembled is not None:
                                def _set_img(data: bytes = assembled) -> None:
                                    with self._state_lock:
                                        self._last_clip_img = data
                                    set_clipboard_image(data)

                                sess.enqueue_io(_set_img)

                    elif msg_type == MSG_PING:
                        sess.enqueue(pack_pong())

                    elif msg_type == MSG_PONG:
                        pass

                    elif msg_type in _FILE_MSG_TYPES:
                        def _handle_file(mt: int = msg_type, pl: bytes = payload) -> None:
                            sess.file_rx.handle(mt, pl)

                        sess.enqueue_io(_handle_file)
            except socket.timeout:
                print("[Client] Host heartbeat timed out, resetting connection.", flush=True)
            except OSError as exc:
                print(f"[Client] Connection error: {exc}", flush=True)
            finally:
                sess.close()
                sess.join_threads(timeout=2.0)
                sess.file_rx.close_all()
                sess.clip_rx.clear()
                sess.img_rx.clear()
                is_current = False
                with self._state_lock:
                    if self._session is sess:
                        self._active = False
                        self._session = None
                        is_current = True
                if is_current:
                    self._release_all_inputs()
                print("[Client] Host disconnected.", flush=True)
        finally:
            self._auth_sem.release()

    def run(self) -> None:
        if self.beacon:
            start_client_beacon(self.port, self._stop_event, psk=self.psk)
        threading.Thread(target=self._udp_move_loop, daemon=True, name="lan-kvm-udp-move").start()

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.bind_host, self.port))
        srv.listen(4)
        srv.settimeout(1.0)

        display_ip = self.bind_host if self.bind_host != "0.0.0.0" else _get_lan_ip()
        print(
            f"[Client] Listening on {self.bind_host}:{self.port} "
            f"(connect IP={display_ip}, udp_move={self.port + 1}, discovery={self.port + 2}, "
            f"screen={self.injector.width}x{self.injector.height}, auth={'psk' if self.psk else 'none'})",
            flush=True,
        )
        print(f"[Client] On your Host machine, run: python run.py host --host {display_ip}", flush=True)

        try:
            while not self._stop_event.is_set():
                try:
                    conn, addr = srv.accept()
                except socket.timeout:
                    continue
                if not self._auth_sem.acquire(blocking=False):
                    _safe_shutdown_close(conn)
                    continue
                threading.Thread(
                    target=self._handle_connection,
                    args=(conn, addr),
                    daemon=True,
                    name=f"client-conn-{addr[0]}",
                ).start()
        except KeyboardInterrupt:
            pass
        finally:
            self._stop_event.set()
            sess = self._session
            if sess is not None:
                sess.close()
                sess.join_threads(timeout=2.0)
            srv.close()
