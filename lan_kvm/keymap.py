"""Canonical key IDs and macOS <-> Windows keycode translation."""

from __future__ import annotations

# Canonical key IDs:
# 1..26: A..Z
# 30..39: 0..9
# 40..51: F1..F12
# 60+: special & punctuation keys

KEY_TABLE = [
    # (canonical_id, name, mac_keycode, win_vk)
    (1, "A", 0, 0x41),
    (2, "B", 11, 0x42),
    (3, "C", 8, 0x43),
    (4, "D", 2, 0x44),
    (5, "E", 14, 0x45),
    (6, "F", 3, 0x46),
    (7, "G", 5, 0x47),
    (8, "H", 4, 0x48),
    (9, "I", 34, 0x49),
    (10, "J", 38, 0x4A),
    (11, "K", 40, 0x4B),
    (12, "L", 37, 0x4C),
    (13, "M", 46, 0x4D),
    (14, "N", 45, 0x4E),
    (15, "O", 31, 0x4F),
    (16, "P", 35, 0x50),
    (17, "Q", 12, 0x51),
    (18, "R", 15, 0x52),
    (19, "S", 1, 0x53),
    (20, "T", 17, 0x54),
    (21, "U", 32, 0x55),
    (22, "V", 9, 0x56),
    (23, "W", 13, 0x57),
    (24, "X", 7, 0x58),
    (25, "Y", 16, 0x59),
    (26, "Z", 6, 0x5A),
    (30, "0", 29, 0x30),
    (31, "1", 18, 0x31),
    (32, "2", 19, 0x32),
    (33, "3", 20, 0x33),
    (34, "4", 21, 0x34),
    (35, "5", 23, 0x35),
    (36, "6", 22, 0x36),
    (37, "7", 26, 0x37),
    (38, "8", 28, 0x38),
    (39, "9", 25, 0x39),
    (40, "F1", 122, 0x70),
    (41, "F2", 120, 0x71),
    (42, "F3", 99, 0x72),
    (43, "F4", 118, 0x73),
    (44, "F5", 96, 0x74),
    (45, "F6", 97, 0x75),
    (46, "F7", 98, 0x76),
    (47, "F8", 100, 0x77),
    (48, "F9", 101, 0x78),
    (49, "F10", 109, 0x79),
    (50, "F11", 103, 0x7A),
    (51, "F12", 111, 0x7B),
    (60, "RETURN", 36, 0x0D),
    (61, "TAB", 48, 0x09),
    (62, "SPACE", 49, 0x20),
    (63, "BACKSPACE", 51, 0x08),
    (64, "ESCAPE", 53, 0x1B),
    (65, "DELETE", 117, 0x2E),
    (66, "HOME", 115, 0x24),
    (67, "END", 119, 0x23),
    (68, "PAGE_UP", 116, 0x21),
    (69, "PAGE_DOWN", 121, 0x22),
    (70, "LEFT", 123, 0x25),
    (71, "RIGHT", 124, 0x27),
    (72, "DOWN", 125, 0x28),
    (73, "UP", 126, 0x26),
    (74, "CAPS_LOCK", 57, 0x14),
    # Modifiers
    (80, "LSHIFT", 56, 0xA0),
    (81, "RSHIFT", 60, 0xA1),
    (82, "LCTRL", 59, 0xA2),
    (83, "RCTRL", 62, 0xA3),
    (84, "LALT", 58, 0xA4),
    (85, "RALT", 61, 0xA5),
    (86, "LMETA", 55, 0x5B),
    (87, "RMETA", 54, 0x5C),
    # Punctuation
    (90, "MINUS", 27, 0xBD),
    (91, "EQUAL", 24, 0xBB),
    (92, "LBRACKET", 33, 0xDB),
    (93, "RBRACKET", 30, 0xDD),
    (94, "BACKSLASH", 42, 0xDC),
    (95, "SEMICOLON", 41, 0xBA),
    (96, "QUOTE", 39, 0xDE),
    (97, "GRAVE", 50, 0xC0),
    (98, "COMMA", 43, 0xBC),
    (99, "PERIOD", 47, 0xBE),
    (100, "SLASH", 44, 0xBF),
    # Extra, ISO & Lock keys
    (101, "INSERT", 114, 0x2D),
    (102, "PRINT_SCREEN", 105, 0x2C),
    (103, "ISO_SECTION", 10, 0xE2),   # kVK_ISO_Section / VK_OEM_102
    (104, "NUMLOCK", 71, 0x90),       # kVK_ANSI_KeypadClear / VK_NUMLOCK
    (105, "SCROLL_LOCK", 107, 0x91),  # F14 / VK_SCROLL
    (106, "PAUSE", 113, 0x13),        # F15 / VK_PAUSE
    (107, "APPS", 110, 0x5D),         # kVK_ContextualMenu / VK_APPS (MENU)
    # Numpad
    (110, "KP_0", 82, 0x60),
    (111, "KP_1", 83, 0x61),
    (112, "KP_2", 84, 0x62),
    (113, "KP_3", 85, 0x63),
    (114, "KP_4", 86, 0x64),
    (115, "KP_5", 87, 0x65),
    (116, "KP_6", 88, 0x66),
    (117, "KP_7", 89, 0x67),
    (118, "KP_8", 91, 0x68),
    (119, "KP_9", 92, 0x69),
    (120, "KP_DECIMAL", 65, 0x6E),
    (121, "KP_PLUS", 69, 0x6B),
    (122, "KP_MINUS", 78, 0x6D),
    (123, "KP_MULTIPLY", 67, 0x6A),
    (124, "KP_DIVIDE", 75, 0x6F),
    (125, "KP_ENTER", 76, 0x0D),
]

MAC_TO_CANONICAL: dict[int, int] = {}
for _cid, _, _mac, _ in KEY_TABLE:
    MAC_TO_CANONICAL.setdefault(_mac, _cid)

CANONICAL_TO_MAC: dict[int, int] = {cid: mac for cid, _, mac, _ in KEY_TABLE}

# Use setdefault so shared VK 0x0D resolves to RETURN (60), never KP_ENTER (125).
WIN_TO_CANONICAL: dict[int, int] = {}
for _cid, _, _, _win in KEY_TABLE:
    WIN_TO_CANONICAL.setdefault(_win, _cid)
# Also map generic Windows VK_SHIFT/CONTROL/MENU if ever emitted
WIN_TO_CANONICAL.setdefault(0x10, 80)
WIN_TO_CANONICAL.setdefault(0x11, 82)
WIN_TO_CANONICAL.setdefault(0x12, 84)

# Disambiguate Windows virtual keys whose identity depends on LLKHF_EXTENDED.
EXTENDED_WIN_TO_CANONICAL: dict[tuple[int, bool], int] = {
    (0x0D, False): 60,   # RETURN
    (0x0D, True): 125,   # KP_ENTER
}

CANONICAL_TO_WIN: dict[int, int] = {cid: win for cid, _, _, win in KEY_TABLE}

CANONICAL_NAMES: dict[int, str] = {cid: name for cid, name, _, _ in KEY_TABLE}

MODIFIER_CIDS = {80, 81, 82, 83, 84, 85, 86, 87}
KEY_S_CID = 19
CAPS_LOCK = 74
CAPS_LOCK_CID = 74
MENU_CID = 107
SNAP_HOTKEY_CIDS = (96, 98)
CTRL_CIDS = {82, 83}
ALT_CIDS = {84, 85}
META_CIDS = {86, 87}
SHIFT_CIDS = {80, 81}


def win_vk_to_canonical(vk: int, extended: bool = False) -> int | None:
    """Translate a Windows VK code + LLKHF_EXTENDED flag to a canonical key ID."""
    ext_cid = EXTENDED_WIN_TO_CANONICAL.get((vk, bool(extended)))
    if ext_cid is not None:
        return ext_cid
    return WIN_TO_CANONICAL.get(vk)


def is_altgr_lctrl_pair(flags: int, scancode: int) -> bool:
    """Return True if a Windows LL VK_LCONTROL event is the synthetic AltGr prefix.

    On international Windows layouts, AltGr emits a synthetic VK_LCONTROL
    with scanCode 0x21D (541), typically accompanied by LLKHF_ALTDOWN (0x20),
    immediately before VK_RMENU (RALT). Matching strictly on scanCode 0x21D
    avoids false positives on genuine Alt+LCtrl chords (scanCode 0x1D).
    """
    _ = flags  # Retained in signature for callers passing full KBDLLHOOKSTRUCT flags
    return scancode == 0x21D


def swap_cmd_ctrl(cid: int) -> int:
    """Swap LCTRL/RCTRL with LMETA/RMETA for ergonomic Mac <-> Windows shortcuts."""
    return {
        82: 86,
        83: 87,
        86: 82,
        87: 83,
    }.get(cid, cid)
