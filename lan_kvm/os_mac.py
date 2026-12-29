"""macOS Quartz backend for input capture and injection."""

from __future__ import annotations

import ctypes
import inspect
import logging
import threading
import time
from typing import Any, Callable

import Quartz

from .keymap import CANONICAL_TO_MAC, CAPS_LOCK_CID, MAC_TO_CANONICAL
from .protocol import BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, BTN_X1, BTN_X2

logger = logging.getLogger("mecawin.os_mac")

# Modifier keycode -> Quartz event flag mask
_MAC_MOD_FLAG = {
    56: Quartz.kCGEventFlagMaskShift,       # LSHIFT
    60: Quartz.kCGEventFlagMaskShift,       # RSHIFT
    59: Quartz.kCGEventFlagMaskControl,     # LCTRL
    62: Quartz.kCGEventFlagMaskControl,     # RCTRL
    58: Quartz.kCGEventFlagMaskAlternate,   # LALT
    61: Quartz.kCGEventFlagMaskAlternate,   # RALT
    55: Quartz.kCGEventFlagMaskCommand,     # LMETA
    54: Quartz.kCGEventFlagMaskCommand,     # RMETA
    57: Quartz.kCGEventFlagMaskAlphaShift,  # CAPS_LOCK
}

_DISPLAY_REFRESH_SEC = 2.0
_CURSOR_RESYNC_IDLE_SEC = 0.25
_DOUBLE_CLICK_INTERVAL_SEC = 0.5
_DOUBLE_CLICK_RADIUS_PX = 5.0

_OTHER_BTN_NUM = {
    BTN_MIDDLE: 2,
    BTN_X1: 3,
    BTN_X2: 4,
}


def check_macos_permissions() -> dict[str, bool]:
    """Check Accessibility and Input Monitoring permissions safely without raising."""
    accessibility = False
    input_monitoring = False

    try:
        app_services = ctypes.CDLL(
            "/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices"
        )
        app_services.AXIsProcessTrusted.argtypes = []
        app_services.AXIsProcessTrusted.restype = ctypes.c_bool
        accessibility = bool(app_services.AXIsProcessTrusted())
    except Exception as exc:
        logger.debug("AXIsProcessTrusted check failed: %s", exc)

    try:
        cg = ctypes.CDLL("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics")
        cg.CGPreflightListenEventAccess.argtypes = []
        cg.CGPreflightListenEventAccess.restype = ctypes.c_bool
        input_monitoring = bool(cg.CGPreflightListenEventAccess())
    except Exception as exc:
        logger.debug("CGPreflightListenEventAccess check failed: %s", exc)

    return {
        "accessibility": accessibility,
        "input_monitoring": input_monitoring,
    }


def get_screen_size() -> tuple[int, int]:
    bounds = Quartz.CGDisplayBounds(Quartz.CGMainDisplayID())
    return int(bounds.size.width), int(bounds.size.height)


def get_displays() -> list[tuple[float, float, float, float]]:
    """Return list of active display rects (x, y, width, height)."""
    err, ids, count = Quartz.CGGetActiveDisplayList(16, None, None)
    if err != 0 or not count:
        w, h = get_screen_size()
        return [(0.0, 0.0, float(w), float(h))]
    rects = []
    for d in ids[:count]:
        b = Quartz.CGDisplayBounds(d)
        rects.append((float(b.origin.x), float(b.origin.y), float(b.size.width), float(b.size.height)))
    return rects


def _union_bounds(displays: list[tuple[float, float, float, float]]) -> tuple[float, float, float, float]:
    """Compute bounding box (min_x, min_y, width, height) across all displays."""
    if not displays:
        w, h = get_screen_size()
        return 0.0, 0.0, float(w), float(h)
    min_x = min(x for x, _, _, _ in displays)
    min_y = min(y for _, y, _, _ in displays)
    max_x = max(x + w for x, _, w, _ in displays)
    max_y = max(y + h for _, y, _, h in displays)
    return float(min_x), float(min_y), float(max_x - min_x), float(max_y - min_y)


def get_cursor_pos() -> tuple[float, float]:
    ev = Quartz.CGEventCreate(None)
    if ev is None:
        return 0.0, 0.0
    loc = Quartz.CGEventGetLocation(ev)
    return float(loc.x), float(loc.y)


def warp_cursor(x: float, y: float) -> None:
    Quartz.CGWarpMouseCursorPosition((float(x), float(y)))


def _enable_background_cursor_hiding() -> None:
    """Allow CGDisplayHideCursor to actually hide the cursor from a background CLI."""
    cf = None
    key = None
    try:
        cg = ctypes.CDLL("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics")
        cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        cg.CGSMainConnectionID.argtypes = []
        cg.CGSMainConnectionID.restype = ctypes.c_uint32
        cg.CGSSetConnectionProperty.argtypes = [
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        cg.CGSSetConnectionProperty.restype = ctypes.c_int32
        cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
        cf.CFStringCreateWithCString.restype = ctypes.c_void_p
        cf.CFRelease.argtypes = [ctypes.c_void_p]
        cf.CFRelease.restype = None
        kCFBooleanTrue = ctypes.c_void_p.in_dll(cf, "kCFBooleanTrue")
        conn = cg.CGSMainConnectionID()
        key = cf.CFStringCreateWithCString(None, b"SetsCursorInBackground", 0x08000100)
        if key:
            rc = cg.CGSSetConnectionProperty(conn, conn, key, kCFBooleanTrue)
            if rc != 0:
                logger.debug("CGSSetConnectionProperty(SetsCursorInBackground) returned %d", rc)
    except Exception as exc:
        logger.debug("Background cursor hiding setup failed: %s", exc)
    finally:
        if cf is not None and key:
            try:
                cf.CFRelease(key)
            except Exception as exc:
                logger.debug("CFRelease failed: %s", exc)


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


class MacInputCapture:
    """Captures and optionally suppresses mouse/keyboard events on macOS."""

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
        self._cursor_hidden = False
        self._tap = None
        self._loop = None
        self._lock = threading.Lock()
        self._rem_x = 0.0
        self._rem_y = 0.0
        self.last_scroll_meta: dict[str, Any] = {
            "phase": 0,
            "momentum_phase": 0,
            "continuous": False,
        }
        _enable_background_cursor_hiding()

    @property
    def locked(self) -> bool:
        with self._lock:
            return self._locked

    def set_locked(self, locked: bool, restore_pos: tuple[float, float] | None = None) -> None:
        with self._lock:
            if self._locked == locked:
                return
            self._locked = locked
            if locked:
                self._rem_x = 0.0
                self._rem_y = 0.0
                if not self._cursor_hidden:
                    err = Quartz.CGDisplayHideCursor(Quartz.CGMainDisplayID())
                    if err != 0:
                        logger.debug("CGDisplayHideCursor returned %s", err)
                    self._cursor_hidden = True
                Quartz.CGAssociateMouseAndMouseCursorPosition(False)
            else:
                self._rem_x = 0.0
                self._rem_y = 0.0
                if restore_pos is not None:
                    Quartz.CGWarpMouseCursorPosition((float(restore_pos[0]), float(restore_pos[1])))
                Quartz.CGAssociateMouseAndMouseCursorPosition(True)
                if self._cursor_hidden:
                    err = Quartz.CGDisplayShowCursor(Quartz.CGMainDisplayID())
                    if err != 0:
                        logger.debug("CGDisplayShowCursor returned %s", err)
                    self._cursor_hidden = False

    def release_all(self) -> None:
        """Unlock capture and reset accumulated motion remainders."""
        self.set_locked(False)

    def run(self) -> None:
        mask = (
            Quartz.CGEventMaskBit(Quartz.kCGEventMouseMoved)
            | Quartz.CGEventMaskBit(Quartz.kCGEventLeftMouseDown)
            | Quartz.CGEventMaskBit(Quartz.kCGEventLeftMouseUp)
            | Quartz.CGEventMaskBit(Quartz.kCGEventLeftMouseDragged)
            | Quartz.CGEventMaskBit(Quartz.kCGEventRightMouseDown)
            | Quartz.CGEventMaskBit(Quartz.kCGEventRightMouseUp)
            | Quartz.CGEventMaskBit(Quartz.kCGEventRightMouseDragged)
            | Quartz.CGEventMaskBit(Quartz.kCGEventOtherMouseDown)
            | Quartz.CGEventMaskBit(Quartz.kCGEventOtherMouseUp)
            | Quartz.CGEventMaskBit(Quartz.kCGEventOtherMouseDragged)
            | Quartz.CGEventMaskBit(Quartz.kCGEventScrollWheel)
            | Quartz.CGEventMaskBit(Quartz.kCGEventKeyDown)
            | Quartz.CGEventMaskBit(Quartz.kCGEventKeyUp)
            | Quartz.CGEventMaskBit(Quartz.kCGEventFlagsChanged)
        )
        self._tap = Quartz.CGEventTapCreate(
            Quartz.kCGSessionEventTap,
            Quartz.kCGHeadInsertEventTap,
            Quartz.kCGEventTapOptionDefault,
            mask,
            self._callback,
            None,
        )
        if self._tap is None:
            raise RuntimeError(
                "Failed to create macOS CGEventTap. Grant Accessibility and Input Monitoring "
                "permissions to your Terminal/Python in System Settings -> Privacy & Security."
            )
        source = Quartz.CFMachPortCreateRunLoopSource(None, self._tap, 0)
        self._loop = Quartz.CFRunLoopGetCurrent()
        Quartz.CFRunLoopAddSource(self._loop, source, Quartz.kCFRunLoopCommonModes)
        Quartz.CGEventTapEnable(self._tap, True)
        try:
            Quartz.CFRunLoopRun()
        finally:
            self.set_locked(False)

    def stop(self) -> None:
        self.set_locked(False)
        if self._loop is not None:
            Quartz.CFRunLoopStop(self._loop)

    def _callback(self, proxy, event_type, event, refcon):
        if event_type in (
            Quartz.kCGEventTapDisabledByTimeout,
            Quartz.kCGEventTapDisabledByUserInput,
        ):
            if self._tap is not None:
                logger.debug("CGEventTap disabled (type=%s), re-enabling", event_type)
                Quartz.CGEventTapEnable(self._tap, True)
            return event

        with self._lock:
            locked = self._locked

        if event_type in (
            Quartz.kCGEventMouseMoved,
            Quartz.kCGEventLeftMouseDragged,
            Quartz.kCGEventRightMouseDragged,
            Quartz.kCGEventOtherMouseDragged,
        ):
            loc = Quartz.CGEventGetLocation(event)
            raw_dx = float(Quartz.CGEventGetDoubleValueField(event, Quartz.kCGMouseEventDeltaX))
            raw_dy = float(Quartz.CGEventGetDoubleValueField(event, Quartz.kCGMouseEventDeltaY))
            with self._lock:
                fx = raw_dx + self._rem_x
                fy = raw_dy + self._rem_y
                dx = int(fx)
                dy = int(fy)
                self._rem_x = fx - dx
                self._rem_y = fy - dy
            self._on_move(float(loc.x), float(loc.y), dx, dy)
            return None if locked else event

        if event_type == Quartz.kCGEventLeftMouseDown:
            if locked:
                self._on_button(BTN_LEFT, True)
                return None
            return event
        if event_type == Quartz.kCGEventLeftMouseUp:
            if locked:
                self._on_button(BTN_LEFT, False)
                return None
            return event
        if event_type == Quartz.kCGEventRightMouseDown:
            if locked:
                self._on_button(BTN_RIGHT, True)
                return None
            return event
        if event_type == Quartz.kCGEventRightMouseUp:
            if locked:
                self._on_button(BTN_RIGHT, False)
                return None
            return event
        if event_type in (Quartz.kCGEventOtherMouseDown, Quartz.kCGEventOtherMouseUp):
            if locked:
                btn_num = int(Quartz.CGEventGetIntegerValueField(event, Quartz.kCGMouseEventButtonNumber))
                btn = {2: BTN_MIDDLE, 3: BTN_X1, 4: BTN_X2}.get(btn_num, BTN_MIDDLE)
                self._on_button(btn, event_type == Quartz.kCGEventOtherMouseDown)
                return None
            return event

        if event_type == Quartz.kCGEventScrollWheel:
            if locked:
                is_cont_field = getattr(Quartz, "kCGScrollWheelEventIsContinuous", None)
                phase_field = getattr(Quartz, "kCGScrollWheelEventScrollPhase", None)
                mom_field = getattr(Quartz, "kCGScrollWheelEventMomentumPhase", None)
                is_continuous = (
                    bool(Quartz.CGEventGetIntegerValueField(event, is_cont_field))
                    if is_cont_field is not None
                    else False
                )
                scroll_phase = (
                    int(Quartz.CGEventGetIntegerValueField(event, phase_field))
                    if phase_field is not None
                    else 0
                )
                momentum_phase = (
                    int(Quartz.CGEventGetIntegerValueField(event, mom_field))
                    if mom_field is not None
                    else 0
                )
                self.last_scroll_meta = {
                    "phase": scroll_phase,
                    "momentum_phase": momentum_phase,
                    "continuous": is_continuous,
                }
                if self._scroll_accepts_unit:
                    if is_continuous:
                        dy = int(
                            Quartz.CGEventGetIntegerValueField(
                                event, Quartz.kCGScrollWheelEventPointDeltaAxis1
                            )
                        )
                        dx = int(
                            Quartz.CGEventGetIntegerValueField(
                                event, Quartz.kCGScrollWheelEventPointDeltaAxis2
                            )
                        )
                        unit = 1
                    else:
                        dy = int(
                            Quartz.CGEventGetIntegerValueField(
                                event, Quartz.kCGScrollWheelEventDeltaAxis1
                            )
                        )
                        dx = int(
                            Quartz.CGEventGetIntegerValueField(
                                event, Quartz.kCGScrollWheelEventDeltaAxis2
                            )
                        )
                        unit = 0
                    if dx or dy:
                        self._on_scroll(dx, dy, unit)
                else:
                    dy = int(
                        Quartz.CGEventGetIntegerValueField(
                            event, Quartz.kCGScrollWheelEventPointDeltaAxis1
                        )
                    )
                    dx = int(
                        Quartz.CGEventGetIntegerValueField(
                            event, Quartz.kCGScrollWheelEventPointDeltaAxis2
                        )
                    )
                    if not dy and not dx:
                        dy = (
                            int(
                                Quartz.CGEventGetIntegerValueField(
                                    event, Quartz.kCGScrollWheelEventDeltaAxis1
                                )
                            )
                            * 12
                        )
                        dx = (
                            int(
                                Quartz.CGEventGetIntegerValueField(
                                    event, Quartz.kCGScrollWheelEventDeltaAxis2
                                )
                            )
                            * 12
                        )
                    if dx or dy:
                        self._on_scroll(dx, dy)
                return None
            return event

        if event_type in (Quartz.kCGEventKeyDown, Quartz.kCGEventKeyUp):
            if event_type == Quartz.kCGEventKeyDown:
                is_repeat = bool(
                    Quartz.CGEventGetIntegerValueField(event, Quartz.kCGKeyboardEventAutorepeat)
                )
                if is_repeat:
                    return None if locked else event
            keycode = int(Quartz.CGEventGetIntegerValueField(event, Quartz.kCGKeyboardEventKeycode))
            cid = MAC_TO_CANONICAL.get(keycode)
            if cid is not None:
                consumed = self._on_key(cid, event_type == Quartz.kCGEventKeyDown)
                if locked or consumed:
                    return None
            return None if locked else event

        if event_type == Quartz.kCGEventFlagsChanged:
            keycode = int(Quartz.CGEventGetIntegerValueField(event, Quartz.kCGKeyboardEventKeycode))
            cid = MAC_TO_CANONICAL.get(keycode)
            flag_mask = _MAC_MOD_FLAG.get(keycode)
            if cid is not None and flag_mask is not None:
                if cid == CAPS_LOCK_CID:
                    # macOS emits flags-changed on toggle without a matching key-up;
                    # send a synthetic tap so Windows never sticks VK_CAPITAL down.
                    self._on_key(cid, True)
                    self._on_key(cid, False)
                else:
                    flags = Quartz.CGEventGetFlags(event)
                    down = bool(flags & flag_mask)
                    self._on_key(cid, down)
            return None if locked else event

        return event


class MacInputInjector:
    """Injects mouse and keyboard events on macOS via Quartz CGEventPost."""

    def __init__(self) -> None:
        self._displays = get_displays()
        self.min_x, self.min_y, self.width, self.height = _union_bounds(self._displays)
        self._last_display_refresh = time.monotonic()
        self.x, self.y = get_cursor_pos()
        self._last_move_ts = time.monotonic()
        self._held_buttons: set[int] = set()
        self._held_mods: set[int] = set()
        self._mod_flags: int = 0
        self._last_click_time = 0.0
        self._last_click_btn: int | None = None
        self._last_click_pos: tuple[float, float] = (self.x, self.y)
        self._click_state = 1

    def _refresh_displays_if_needed(self) -> None:
        now = time.monotonic()
        if now - self._last_display_refresh < _DISPLAY_REFRESH_SEC:
            return
        self._last_display_refresh = now
        self._displays = get_displays()
        self.min_x, self.min_y, self.width, self.height = _union_bounds(self._displays)

    def _clamp_pos(self, x: float, y: float) -> tuple[float, float]:
        max_x = self.min_x + max(1.0, self.width) - 1.0
        max_y = self.min_y + max(1.0, self.height) - 1.0
        cx = max(self.min_x, min(max_x, float(x)))
        cy = max(self.min_y, min(max_y, float(y)))
        return cx, cy

    def _recompute_mod_flags(self) -> int:
        flags = 0
        for cid in self._held_mods:
            mac_code = CANONICAL_TO_MAC.get(cid)
            if mac_code is not None:
                flags |= _MAC_MOD_FLAG.get(mac_code, 0)
        self._mod_flags = flags
        return flags

    def _resync_cursor_if_stale(self) -> None:
        now = time.monotonic()
        if now - self._last_move_ts >= _CURSOR_RESYNC_IDLE_SEC:
            self.x, self.y = self._clamp_pos(*get_cursor_pos())

    def set_cursor_pos(self, x: float, y: float) -> None:
        self._refresh_displays_if_needed()
        self.x, self.y = self._clamp_pos(x, y)
        self._last_move_ts = time.monotonic()
        Quartz.CGWarpMouseCursorPosition((self.x, self.y))

    def move_rel(self, dx: int, dy: int) -> tuple[float, float]:
        self._refresh_displays_if_needed()
        self._resync_cursor_if_stale()
        self.x, self.y = self._clamp_pos(self.x + dx, self.y + dy)
        self._last_move_ts = time.monotonic()

        other_btn_num: int | None = None
        if BTN_LEFT in self._held_buttons:
            ev_type, btn = Quartz.kCGEventLeftMouseDragged, Quartz.kCGMouseButtonLeft
        elif BTN_RIGHT in self._held_buttons:
            ev_type, btn = Quartz.kCGEventRightMouseDragged, Quartz.kCGMouseButtonRight
        elif self._held_buttons:
            # Prefer middle, then X1, then X2 for deterministic other-button drags.
            held_other = next(
                (b for b in (BTN_MIDDLE, BTN_X1, BTN_X2) if b in self._held_buttons),
                BTN_MIDDLE,
            )
            other_btn_num = _OTHER_BTN_NUM[held_other]
            ev_type, btn = Quartz.kCGEventOtherMouseDragged, other_btn_num
        else:
            ev_type, btn = Quartz.kCGEventMouseMoved, Quartz.kCGMouseButtonLeft

        ev = Quartz.CGEventCreateMouseEvent(None, ev_type, (self.x, self.y), btn)
        if ev is not None:
            if other_btn_num is not None:
                Quartz.CGEventSetIntegerValueField(ev, Quartz.kCGMouseEventButtonNumber, other_btn_num)
            Quartz.CGEventSetIntegerValueField(ev, Quartz.kCGMouseEventDeltaX, int(dx))
            Quartz.CGEventSetIntegerValueField(ev, Quartz.kCGMouseEventDeltaY, int(dy))
            Quartz.CGEventSetFlags(ev, self._mod_flags)
            Quartz.CGEventPost(Quartz.kCGHIDEventTap, ev)
        return self.x, self.y

    def mouse_button(self, button: int, down: bool) -> None:
        self._refresh_displays_if_needed()
        now = time.monotonic()
        if down:
            self._held_buttons.add(button)
            dist = abs(self.x - self._last_click_pos[0]) + abs(self.y - self._last_click_pos[1])
            if (
                self._last_click_btn == button
                and (now - self._last_click_time) <= _DOUBLE_CLICK_INTERVAL_SEC
                and dist <= _DOUBLE_CLICK_RADIUS_PX
            ):
                self._click_state = min(3, self._click_state + 1)
            else:
                self._click_state = 1
            self._last_click_time = now
            self._last_click_btn = button
            self._last_click_pos = (self.x, self.y)
        else:
            self._held_buttons.discard(button)

        if button == BTN_LEFT:
            ev_type = Quartz.kCGEventLeftMouseDown if down else Quartz.kCGEventLeftMouseUp
            cg_btn = Quartz.kCGMouseButtonLeft
        elif button == BTN_RIGHT:
            ev_type = Quartz.kCGEventRightMouseDown if down else Quartz.kCGEventRightMouseUp
            cg_btn = Quartz.kCGMouseButtonRight
        else:
            ev_type = Quartz.kCGEventOtherMouseDown if down else Quartz.kCGEventOtherMouseUp
            cg_btn = _OTHER_BTN_NUM.get(button, 2)

        ev = Quartz.CGEventCreateMouseEvent(None, ev_type, (self.x, self.y), cg_btn)
        if ev is not None:
            if button in (BTN_MIDDLE, BTN_X1, BTN_X2):
                Quartz.CGEventSetIntegerValueField(ev, Quartz.kCGMouseEventButtonNumber, cg_btn)
            Quartz.CGEventSetIntegerValueField(ev, Quartz.kCGMouseEventClickState, self._click_state)
            Quartz.CGEventSetFlags(ev, self._mod_flags)
            Quartz.CGEventPost(Quartz.kCGHIDEventTap, ev)

    def scroll(self, dx: int, dy: int, unit: int = 0) -> None:
        cg_unit = (
            Quartz.kCGScrollEventUnitPixel
            if unit == 1
            else Quartz.kCGScrollEventUnitLine
        )
        ev = Quartz.CGEventCreateScrollWheelEvent(
            None,
            cg_unit,
            2,
            int(dy),
            int(dx),
        )
        if ev is not None:
            Quartz.CGEventSetFlags(ev, self._mod_flags)
            Quartz.CGEventPost(Quartz.kCGHIDEventTap, ev)

    def key(self, cid: int, down: bool) -> None:
        mac_code = CANONICAL_TO_MAC.get(cid)
        if mac_code is None:
            return
        if mac_code in _MAC_MOD_FLAG:
            if down:
                self._held_mods.add(cid)
            else:
                self._held_mods.discard(cid)
            self._recompute_mod_flags()
        ev = Quartz.CGEventCreateKeyboardEvent(None, mac_code, down)
        if ev is not None:
            Quartz.CGEventSetFlags(ev, self._mod_flags)
            Quartz.CGEventPost(Quartz.kCGHIDEventTap, ev)

    def release_all(self) -> None:
        """Release all currently held mouse buttons and modifier keys."""
        for btn in list(self._held_buttons):
            self.mouse_button(btn, False)
        self._held_buttons.clear()
        for cid in list(self._held_mods):
            self.key(cid, False)
        self._held_mods.clear()
        self._mod_flags = 0
