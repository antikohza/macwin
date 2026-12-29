"""Windows ctypes backend for input capture (LL hooks) and injection (SendInput)."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import inspect
import logging
import threading
import time
from typing import Any, Callable

from .keymap import CANONICAL_TO_WIN, is_altgr_lctrl_pair, win_vk_to_canonical
from .protocol import BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, BTN_X1, BTN_X2

logger = logging.getLogger("mecawin.os_win")

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32

SM_CXSCREEN = 0
SM_CYSCREEN = 1
SM_XVIRTUALSCREEN = 76
SM_YVIRTUALSCREEN = 77
SM_CXVIRTUALSCREEN = 78
SM_CYVIRTUALSCREEN = 79

WH_KEYBOARD_LL = 13
WH_MOUSE_LL = 14

WM_QUIT = 0x0012
WM_MOUSEMOVE = 0x0200
WM_LBUTTONDOWN = 0x0201
WM_LBUTTONUP = 0x0202
WM_RBUTTONDOWN = 0x0204
WM_RBUTTONUP = 0x0205
WM_MBUTTONDOWN = 0x0207
WM_MBUTTONUP = 0x0208
WM_MOUSEWHEEL = 0x020A
WM_XBUTTONDOWN = 0x020B
WM_XBUTTONUP = 0x020C
WM_MOUSEHWHEEL = 0x020E

WM_KEYDOWN = 0x0100
WM_KEYUP = 0x0101
WM_SYSKEYDOWN = 0x0104
WM_SYSKEYUP = 0x0105

PM_NOREMOVE = 0x0000

INPUT_MOUSE = 0
INPUT_KEYBOARD = 1

MOUSEEVENTF_MOVE = 0x0001
MOUSEEVENTF_ABSOLUTE = 0x8000
MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004
MOUSEEVENTF_RIGHTDOWN = 0x0008
MOUSEEVENTF_RIGHTUP = 0x0010
MOUSEEVENTF_MIDDLEDOWN = 0x0020
MOUSEEVENTF_MIDDLEUP = 0x0040
MOUSEEVENTF_XDOWN = 0x0080
MOUSEEVENTF_XUP = 0x0100
MOUSEEVENTF_WHEEL = 0x0800
MOUSEEVENTF_HWHEEL = 0x1000

KEYEVENTF_EXTENDEDKEY = 0x0001
KEYEVENTF_KEYUP = 0x0002

LLKHF_EXTENDED = 0x01
LLKHF_INJECTED = 0x10

MAPVK_VK_TO_VSC = 0

EXTENDED_VKS = {
    0x21,  # VK_PRIOR
    0x22,  # VK_NEXT
    0x23,  # VK_END
    0x24,  # VK_HOME
    0x25,  # VK_LEFT
    0x26,  # VK_UP
    0x27,  # VK_RIGHT
    0x28,  # VK_DOWN
    0x2C,  # VK_SNAPSHOT
    0x2D,  # VK_INSERT
    0x2E,  # VK_DELETE
    0x5B,  # VK_LWIN
    0x5C,  # VK_RWIN
    0x6F,  # VK_DIVIDE
    0x90,  # VK_NUMLOCK
    0xA3,  # VK_RCONTROL
    0xA5,  # VK_RMENU
}

_BOUNDS_REFRESH_SEC = 2.0
_CURSOR_RESYNC_IDLE_SEC = 0.25
_MAX_SCROLL_DATA = 12000
_MAX_SHOW_CURSOR_ITERS = 16

LRESULT = ctypes.c_ssize_t
ULONG_PTR = ctypes.c_size_t
HOOKPROC = ctypes.WINFUNCTYPE(LRESULT, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)
MONITORENUMPROC = ctypes.WINFUNCTYPE(
    wintypes.BOOL,
    wintypes.HMONITOR,
    wintypes.HDC,
    ctypes.POINTER(wintypes.RECT),
    wintypes.LPARAM,
)


class MSLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [
        ("pt", wintypes.POINT),
        ("mouseData", wintypes.DWORD),
        ("flags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class KBDLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [
        ("vkCode", wintypes.DWORD),
        ("scanCode", wintypes.DWORD),
        ("flags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", wintypes.LONG),
        ("dy", wintypes.LONG),
        ("mouseData", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", wintypes.WORD),
        ("wScan", wintypes.WORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT)]


class INPUT(ctypes.Structure):
    _fields_ = [("type", wintypes.DWORD), ("union", _INPUT_UNION)]


# Declare argtypes/restype once at module initialization to avoid 64-bit truncation.
user32.SetWindowsHookExW.argtypes = [ctypes.c_int, HOOKPROC, wintypes.HINSTANCE, wintypes.DWORD]
user32.SetWindowsHookExW.restype = wintypes.HHOOK
user32.CallNextHookEx.argtypes = [wintypes.HHOOK, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM]
user32.CallNextHookEx.restype = LRESULT
user32.UnhookWindowsHookEx.argtypes = [wintypes.HHOOK]
user32.UnhookWindowsHookEx.restype = wintypes.BOOL
user32.SendInput.argtypes = [wintypes.UINT, ctypes.POINTER(INPUT), ctypes.c_int]
user32.SendInput.restype = wintypes.UINT
user32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
user32.GetCursorPos.restype = wintypes.BOOL
user32.SetCursorPos.argtypes = [ctypes.c_int, ctypes.c_int]
user32.SetCursorPos.restype = wintypes.BOOL
user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
user32.GetMessageW.restype = wintypes.BOOL
user32.PeekMessageW.argtypes = [
    ctypes.POINTER(wintypes.MSG),
    wintypes.HWND,
    wintypes.UINT,
    wintypes.UINT,
    wintypes.UINT,
]
user32.PeekMessageW.restype = wintypes.BOOL
user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
user32.TranslateMessage.restype = wintypes.BOOL
user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
user32.DispatchMessageW.restype = LRESULT
user32.PostThreadMessageW.argtypes = [wintypes.DWORD, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
user32.PostThreadMessageW.restype = wintypes.BOOL
user32.GetSystemMetrics.argtypes = [ctypes.c_int]
user32.GetSystemMetrics.restype = ctypes.c_int
user32.EnumDisplayMonitors.argtypes = [
    wintypes.HDC,
    ctypes.POINTER(wintypes.RECT),
    MONITORENUMPROC,
    wintypes.LPARAM,
]
user32.EnumDisplayMonitors.restype = wintypes.BOOL
user32.MapVirtualKeyW.argtypes = [wintypes.UINT, wintypes.UINT]
user32.MapVirtualKeyW.restype = wintypes.UINT
user32.ShowCursor.argtypes = [wintypes.BOOL]
user32.ShowCursor.restype = ctypes.c_int
if hasattr(user32, "SetProcessDpiAwarenessContext"):
    user32.SetProcessDpiAwarenessContext.argtypes = [ctypes.c_void_p]
    user32.SetProcessDpiAwarenessContext.restype = wintypes.BOOL

kernel32.GetCurrentThreadId.argtypes = []
kernel32.GetCurrentThreadId.restype = wintypes.DWORD

# Enable DPI awareness so coordinates match physical pixels
try:
    user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))  # PER_MONITOR_AWARE_V2
except Exception:
    try:
        user32.SetProcessDPIAware()
    except Exception as exc:
        logger.debug("DPI awareness setup failed: %s", exc)


def _accepts_three_args(fn: Callable[..., Any]) -> bool:
    try:
        sig = inspect.signature(fn)
        params = list(sig.parameters.values())
        if any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params):
            return True
        pos_count = sum(
            1
            for p in params
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        )
        return pos_count >= 3
    except (TypeError, ValueError):
        return False


def get_virtual_bounds() -> tuple[int, int, int, int]:
    vw = int(user32.GetSystemMetrics(SM_CXVIRTUALSCREEN))
    vh = int(user32.GetSystemMetrics(SM_CYVIRTUALSCREEN))
    if vw > 0 and vh > 0:
        vx = int(user32.GetSystemMetrics(SM_XVIRTUALSCREEN))
        vy = int(user32.GetSystemMetrics(SM_YVIRTUALSCREEN))
        return vx, vy, vw, vh
    return 0, 0, int(user32.GetSystemMetrics(SM_CXSCREEN)), int(user32.GetSystemMetrics(SM_CYSCREEN))


def get_screen_size() -> tuple[int, int]:
    _, _, w, h = get_virtual_bounds()
    return w, h


def get_displays() -> list[tuple[float, float, float, float]]:
    """Return list of active monitor rects (x, y, width, height) via EnumDisplayMonitors."""
    rects: list[tuple[float, float, float, float]] = []

    def _enum_cb(_hmon, _hdc, lprect, _lparam) -> bool:
        r = lprect.contents
        w = float(r.right - r.left)
        h = float(r.bottom - r.top)
        if w > 0 and h > 0:
            rects.append((float(r.left), float(r.top), w, h))
        return True

    try:
        cb = MONITORENUMPROC(_enum_cb)
        user32.EnumDisplayMonitors(None, None, cb, 0)
    except Exception as exc:
        logger.debug("EnumDisplayMonitors failed: %s", exc)

    if rects:
        return rects
    vx, vy, vw, vh = get_virtual_bounds()
    return [(float(vx), float(vy), float(vw), float(vh))]


def get_cursor_pos() -> tuple[float, float]:
    pt = wintypes.POINT()
    if not user32.GetCursorPos(ctypes.byref(pt)):
        return 0.0, 0.0
    return float(pt.x), float(pt.y)


def warp_cursor(x: float, y: float) -> None:
    user32.SetCursorPos(int(x), int(y))


def _send_input_checked(inp: INPUT, desc: str) -> bool:
    sent = int(user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT)))
    if sent < 1:
        logger.warning(
            "SendInput(%s) returned %d (target window may be elevated / blocked by UIPI).",
            desc,
            sent,
        )
        return False
    return True


class WinInputCapture:
    """Captures and optionally suppresses mouse/keyboard events on Windows."""

    def __init__(
        self,
        on_move: Callable[[float, float, int, int], None],
        on_button: Callable[[int, bool], None],
        on_scroll: Callable[..., None],
        on_key: Callable[[int, bool], bool],
    ) -> None:
        self._on_move = on_move
        self._on_button = on_button
        self._on_scroll = on_scroll
        self._scroll_accepts_unit = _accepts_three_args(on_scroll)
        self._on_key = on_key
        self._locked = False
        self._lock = threading.Lock()
        self._cursor_hidden_count = 0
        self._scroll_rem_x = 0.0
        self._scroll_rem_y = 0.0
        self._altgr_lctrl_suppressed = False
        self._anchor_x, self._anchor_y = self._compute_anchor()
        self._mouse_hook = None
        self._kbd_hook = None
        self._thread_id: int | None = None
        self._loop_ready = threading.Event()
        self._stop_requested = False
        # Keep references to prevent GC of callbacks
        self._mouse_proc = HOOKPROC(self._mouse_callback)
        self._kbd_proc = HOOKPROC(self._kbd_callback)

    def _compute_anchor(self, cur_x: float | None = None, cur_y: float | None = None) -> tuple[int, int]:
        """Center the lock anchor inside the monitor containing the cursor or primary monitor."""
        displays = get_displays()
        if cur_x is None or cur_y is None:
            cur_x, cur_y = get_cursor_pos()

        chosen = None
        for dx0, dy0, dw, dh in displays:
            if dx0 <= cur_x < dx0 + dw and dy0 <= cur_y < dy0 + dh:
                chosen = (dx0, dy0, dw, dh)
                break
        if chosen is None:
            # Prefer monitor containing origin (0, 0) (the primary monitor).
            for dx0, dy0, dw, dh in displays:
                if dx0 <= 0.0 < dx0 + dw and dy0 <= 0.0 < dy0 + dh:
                    chosen = (dx0, dy0, dw, dh)
                    break
        if chosen is None:
            chosen = displays[0]

        dx0, dy0, dw, dh = chosen
        return int(dx0 + dw // 2), int(dy0 + dh // 2)

    def _hide_cursor_locked(self) -> None:
        try:
            for _ in range(_MAX_SHOW_CURSOR_ITERS):
                count = int(user32.ShowCursor(False))
                self._cursor_hidden_count += 1
                if count < 0:
                    break
        except Exception as exc:
            logger.debug("ShowCursor(False) failed: %s", exc)

    def _restore_cursor_locked(self) -> None:
        try:
            while self._cursor_hidden_count > 0:
                user32.ShowCursor(True)
                self._cursor_hidden_count -= 1
        except Exception as exc:
            logger.debug("ShowCursor(True) failed: %s", exc)
            self._cursor_hidden_count = 0

    @property
    def locked(self) -> bool:
        with self._lock:
            return self._locked

    def set_locked(self, locked: bool, restore_pos: tuple[float, float] | None = None) -> None:
        with self._lock:
            if self._locked == locked:
                return
            self._locked = locked
            self._scroll_rem_x = 0.0
            self._scroll_rem_y = 0.0
            if locked:
                self._anchor_x, self._anchor_y = self._compute_anchor()
                self._hide_cursor_locked()
                user32.SetCursorPos(self._anchor_x, self._anchor_y)
            else:
                if restore_pos is not None:
                    user32.SetCursorPos(int(restore_pos[0]), int(restore_pos[1]))
                self._restore_cursor_locked()

    def release_all(self) -> None:
        """Unlock capture, restore cursor visibility, and reset scroll remainders."""
        self.set_locked(False)

    def run(self) -> None:
        msg = wintypes.MSG()
        # Ensure this thread has a message queue before exposing _thread_id.
        user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, PM_NOREMOVE)
        self._thread_id = int(kernel32.GetCurrentThreadId())

        self._mouse_hook = user32.SetWindowsHookExW(WH_MOUSE_LL, self._mouse_proc, None, 0)
        if not self._mouse_hook:
            self._loop_ready.set()
            raise RuntimeError("Failed to install Windows low-level mouse hook.")

        self._kbd_hook = user32.SetWindowsHookExW(WH_KEYBOARD_LL, self._kbd_proc, None, 0)
        if not self._kbd_hook:
            user32.UnhookWindowsHookEx(self._mouse_hook)
            self._mouse_hook = None
            self._loop_ready.set()
            raise RuntimeError("Failed to install Windows low-level keyboard hook.")

        self._loop_ready.set()
        try:
            if self._stop_requested:
                return
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        finally:
            self._loop_ready.clear()
            self.set_locked(False)
            if self._mouse_hook:
                user32.UnhookWindowsHookEx(self._mouse_hook)
                self._mouse_hook = None
            if self._kbd_hook:
                user32.UnhookWindowsHookEx(self._kbd_hook)
                self._kbd_hook = None

    def stop(self) -> None:
        self._stop_requested = True
        self.set_locked(False)
        if self._thread_id is None:
            self._loop_ready.wait(timeout=0.5)
        tid = self._thread_id
        if tid is not None:
            user32.PostThreadMessageW(tid, WM_QUIT, 0, 0)

    def _emit_scroll(self, dx: int, dy: int) -> None:
        if not (dx or dy):
            return
        if self._scroll_accepts_unit:
            self._on_scroll(dx, dy, 0)
        else:
            self._on_scroll(dx, dy)

    def _mouse_callback(self, nCode: int, wParam: int, lParam: int) -> int:
        if nCode < 0:
            return user32.CallNextHookEx(self._mouse_hook, nCode, wParam, lParam)

        info = ctypes.cast(lParam, ctypes.POINTER(MSLLHOOKSTRUCT)).contents
        # Ignore injected events
        if info.flags & 0x01:
            return user32.CallNextHookEx(self._mouse_hook, nCode, wParam, lParam)

        with self._lock:
            locked = self._locked
            anchor_x = self._anchor_x
            anchor_y = self._anchor_y

        if wParam == WM_MOUSEMOVE:
            if locked:
                dx = int(info.pt.x - anchor_x)
                dy = int(info.pt.y - anchor_y)
                if dx or dy:
                    self._on_move(float(info.pt.x), float(info.pt.y), dx, dy)
                return 1
            self._on_move(float(info.pt.x), float(info.pt.y), 0, 0)
            return user32.CallNextHookEx(self._mouse_hook, nCode, wParam, lParam)

        if locked:
            if wParam == WM_LBUTTONDOWN:
                self._on_button(BTN_LEFT, True)
                return 1
            if wParam == WM_LBUTTONUP:
                self._on_button(BTN_LEFT, False)
                return 1
            if wParam == WM_RBUTTONDOWN:
                self._on_button(BTN_RIGHT, True)
                return 1
            if wParam == WM_RBUTTONUP:
                self._on_button(BTN_RIGHT, False)
                return 1
            if wParam == WM_MBUTTONDOWN:
                self._on_button(BTN_MIDDLE, True)
                return 1
            if wParam == WM_MBUTTONUP:
                self._on_button(BTN_MIDDLE, False)
                return 1
            if wParam in (WM_XBUTTONDOWN, WM_XBUTTONUP):
                xbtn = (info.mouseData >> 16) & 0xFFFF
                btn = BTN_X1 if xbtn == 1 else BTN_X2
                self._on_button(btn, wParam == WM_XBUTTONDOWN)
                return 1
            if wParam == WM_MOUSEWHEEL:
                delta = ctypes.c_short((info.mouseData >> 16) & 0xFFFF).value
                with self._lock:
                    fy = (delta / 120.0) + self._scroll_rem_y
                    steps = int(fy)
                    self._scroll_rem_y = fy - steps
                self._emit_scroll(0, steps)
                return 1
            if wParam == WM_MOUSEHWHEEL:
                # Invert horizontal scroll sign so Windows matches macOS directionality.
                delta = -ctypes.c_short((info.mouseData >> 16) & 0xFFFF).value
                with self._lock:
                    fx = (delta / 120.0) + self._scroll_rem_x
                    steps = int(fx)
                    self._scroll_rem_x = fx - steps
                self._emit_scroll(steps, 0)
                return 1

        return user32.CallNextHookEx(self._mouse_hook, nCode, wParam, lParam)

    def _kbd_callback(self, nCode: int, wParam: int, lParam: int) -> int:
        if nCode < 0:
            return user32.CallNextHookEx(self._kbd_hook, nCode, wParam, lParam)

        info = ctypes.cast(lParam, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
        flags = int(info.flags)
        if flags & LLKHF_INJECTED:
            return user32.CallNextHookEx(self._kbd_hook, nCode, wParam, lParam)

        with self._lock:
            locked = self._locked

        down = wParam in (WM_KEYDOWN, WM_SYSKEYDOWN)
        up = wParam in (WM_KEYUP, WM_SYSKEYUP)
        if down or up:
            vk = int(info.vkCode)
            scancode = int(info.scanCode)

            # Skip Windows synthetic LCTRL emitted immediately before AltGr (RALT)
            # so international layouts keep working when swap_cmd_ctrl is active.
            if vk == 0xA2:
                if down and is_altgr_lctrl_pair(flags, scancode):
                    self._altgr_lctrl_suppressed = True
                    return 1 if locked else user32.CallNextHookEx(self._kbd_hook, nCode, wParam, lParam)
                if up and self._altgr_lctrl_suppressed:
                    self._altgr_lctrl_suppressed = False
                    return 1 if locked else user32.CallNextHookEx(self._kbd_hook, nCode, wParam, lParam)

            extended = bool(flags & LLKHF_EXTENDED)
            cid = win_vk_to_canonical(vk, extended=extended)
            if cid is not None:
                consumed = self._on_key(cid, down)
                if locked or consumed:
                    return 1
        return 1 if locked else user32.CallNextHookEx(self._kbd_hook, nCode, wParam, lParam)


class WinInputInjector:
    """Injects mouse and keyboard events on Windows via SendInput / SetCursorPos.

    Args:
        use_relative_sendinput: When True, ``move_rel`` injects relative
            ``SendInput(MOUSEEVENTF_MOVE)`` deltas so raw-input games and 3D
            viewports receive motion directly, then re-syncs ``(x, y)`` via
            ``GetCursorPos``. Defaults to False (``SetCursorPos``) for reliable
            multi-monitor desktop positioning without pointer-acceleration drift.
    """

    def __init__(self, use_relative_sendinput: bool = False) -> None:
        self.use_relative_sendinput = bool(use_relative_sendinput)
        self.min_x, self.min_y, self.width, self.height = get_virtual_bounds()
        self._last_bounds_refresh = time.monotonic()
        self.x, self.y = get_cursor_pos()
        self._last_move_ts = time.monotonic()
        self._held_buttons: set[int] = set()
        self._held_keys: set[int] = set()

    def _refresh_bounds_if_needed(self) -> None:
        now = time.monotonic()
        if now - self._last_bounds_refresh < _BOUNDS_REFRESH_SEC:
            return
        self._last_bounds_refresh = now
        self.min_x, self.min_y, self.width, self.height = get_virtual_bounds()

    def _clamp_pos(self, x: float, y: float) -> tuple[float, float]:
        max_x = self.min_x + max(1, self.width) - 1.0
        max_y = self.min_y + max(1, self.height) - 1.0
        return (
            max(float(self.min_x), min(max_x, float(x))),
            max(float(self.min_y), min(max_y, float(y))),
        )

    def _resync_cursor_if_drifted(self) -> None:
        now = time.monotonic()
        gx, gy = get_cursor_pos()
        if (
            now - self._last_move_ts >= _CURSOR_RESYNC_IDLE_SEC
            or abs(gx - self.x) > 2.0
            or abs(gy - self.y) > 2.0
        ):
            self.x, self.y = self._clamp_pos(gx, gy)

    def set_cursor_pos(self, x: float, y: float) -> None:
        self._refresh_bounds_if_needed()
        self.x, self.y = self._clamp_pos(x, y)
        self._last_move_ts = time.monotonic()
        user32.SetCursorPos(int(self.x), int(self.y))

    def move_rel(self, dx: int, dy: int) -> tuple[float, float]:
        self._refresh_bounds_if_needed()
        self._resync_cursor_if_drifted()
        self._last_move_ts = time.monotonic()

        if self.use_relative_sendinput:
            inp = INPUT(type=INPUT_MOUSE)
            inp.union.mi = MOUSEINPUT(
                dx=int(dx),
                dy=int(dy),
                mouseData=0,
                dwFlags=MOUSEEVENTF_MOVE,
                time=0,
                dwExtraInfo=0,
            )
            _send_input_checked(inp, "move_rel")
            self.x, self.y = self._clamp_pos(*get_cursor_pos())
            return self.x, self.y

        self.x, self.y = self._clamp_pos(self.x + dx, self.y + dy)
        user32.SetCursorPos(int(round(self.x)), int(round(self.y)))
        return self.x, self.y

    def mouse_button(self, button: int, down: bool) -> None:
        if down:
            self._held_buttons.add(button)
        else:
            self._held_buttons.discard(button)

        flag = 0
        data = 0
        if button == BTN_LEFT:
            flag = MOUSEEVENTF_LEFTDOWN if down else MOUSEEVENTF_LEFTUP
        elif button == BTN_RIGHT:
            flag = MOUSEEVENTF_RIGHTDOWN if down else MOUSEEVENTF_RIGHTUP
        elif button == BTN_MIDDLE:
            flag = MOUSEEVENTF_MIDDLEDOWN if down else MOUSEEVENTF_MIDDLEUP
        elif button == BTN_X1:
            flag = MOUSEEVENTF_XDOWN if down else MOUSEEVENTF_XUP
            data = 1
        elif button == BTN_X2:
            flag = MOUSEEVENTF_XDOWN if down else MOUSEEVENTF_XUP
            data = 2
        if flag:
            inp = INPUT(type=INPUT_MOUSE)
            inp.union.mi = MOUSEINPUT(dx=0, dy=0, mouseData=data, dwFlags=flag, time=0, dwExtraInfo=0)
            _send_input_checked(inp, f"mouse_button({button})")

    def scroll(self, dx: int, dy: int, unit: int = 0) -> None:
        scale = 2 if unit == 1 else 10
        if dy:
            raw_dy = max(-_MAX_SCROLL_DATA, min(_MAX_SCROLL_DATA, int(dy) * scale))
            inp = INPUT(type=INPUT_MOUSE)
            inp.union.mi = MOUSEINPUT(
                dx=0,
                dy=0,
                mouseData=ctypes.c_uint32(raw_dy).value,
                dwFlags=MOUSEEVENTF_WHEEL,
                time=0,
                dwExtraInfo=0,
            )
            _send_input_checked(inp, "scroll_v")
        if dx:
            # Invert horizontal sign to match macOS natural horizontal wheel polarity.
            raw_dx = max(-_MAX_SCROLL_DATA, min(_MAX_SCROLL_DATA, -int(dx) * scale))
            inp = INPUT(type=INPUT_MOUSE)
            inp.union.mi = MOUSEINPUT(
                dx=0,
                dy=0,
                mouseData=ctypes.c_uint32(raw_dx).value,
                dwFlags=MOUSEEVENTF_HWHEEL,
                time=0,
                dwExtraInfo=0,
            )
            _send_input_checked(inp, "scroll_h")

    def key(self, cid: int, down: bool) -> None:
        vk = CANONICAL_TO_WIN.get(cid)
        if vk is None:
            return
        if down:
            self._held_keys.add(cid)
        else:
            self._held_keys.discard(cid)
        flags = 0 if down else KEYEVENTF_KEYUP
        if vk in EXTENDED_VKS:
            flags |= KEYEVENTF_EXTENDEDKEY
        scan = int(user32.MapVirtualKeyW(vk, MAPVK_VK_TO_VSC)) & 0xFFFF
        inp = INPUT(type=INPUT_KEYBOARD)
        inp.union.ki = KEYBDINPUT(wVk=vk, wScan=scan, dwFlags=flags, time=0, dwExtraInfo=0)
        _send_input_checked(inp, f"key({cid})")

    def release_all(self) -> None:
        """Release all currently held mouse buttons and keys."""
        for btn in list(self._held_buttons):
            self.mouse_button(btn, False)
        self._held_buttons.clear()
        for cid in list(self._held_keys):
            self.key(cid, False)
        self._held_keys.clear()
