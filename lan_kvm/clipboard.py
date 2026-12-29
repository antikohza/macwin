"""Cross-platform clipboard read/write for text, images, and files (macOS & Windows)."""

from __future__ import annotations

import logging
import os
import struct
import subprocess
import sys
import threading
import time
from typing import Any

logger = logging.getLogger("mecawin.clipboard")

CLIPBOARD_OPEN_RETRIES = 8
CLIPBOARD_RETRY_DELAY = 0.015
MAX_WIN_CLIPBOARD_BYTES = 16 * 1024 * 1024
MAX_IMAGE_BYTES = 8 * 1024 * 1024
MAX_CLIPBOARD_FILES = 10000
_UTF16_SCAN_CHUNK = 4096

# Lazy module-level cache for Win32 ctypes bindings
_win_api_lock = threading.Lock()
_win_api_ready = False
_win_user32: Any = None
_win_kernel32: Any = None
_win_shell32: Any = None

# Lazy module-level cache for macOS NSPasteboard + changeCount()
_mac_cache_lock = threading.Lock()
_mac_appkit_checked = False
_mac_appkit: dict[str, Any] | None = None
_mac_text_change_count: int | None = None
_mac_text_cache: str | None = None
_mac_img_change_count: int | None = None
_mac_img_cache: bytes | None = None


def _get_win_api() -> tuple[Any, Any, Any]:
    """Initialize and cache Win32 ctypes function signatures once."""
    global _win_api_ready, _win_user32, _win_kernel32, _win_shell32
    if _win_api_ready:
        return _win_user32, _win_kernel32, _win_shell32
    with _win_api_lock:
        if _win_api_ready:
            return _win_user32, _win_kernel32, _win_shell32
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        shell32 = ctypes.windll.shell32

        user32.OpenClipboard.argtypes = [wintypes.HWND]
        user32.OpenClipboard.restype = wintypes.BOOL
        user32.EmptyClipboard.argtypes = []
        user32.EmptyClipboard.restype = wintypes.BOOL
        user32.GetClipboardData.argtypes = [wintypes.UINT]
        user32.GetClipboardData.restype = wintypes.HANDLE
        user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
        user32.SetClipboardData.restype = wintypes.HANDLE
        user32.CloseClipboard.argtypes = []
        user32.CloseClipboard.restype = wintypes.BOOL
        user32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
        user32.RegisterClipboardFormatW.restype = wintypes.UINT

        kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
        kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
        kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
        kernel32.GlobalLock.restype = wintypes.LPVOID
        kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
        kernel32.GlobalUnlock.restype = wintypes.BOOL
        kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]
        kernel32.GlobalFree.restype = wintypes.HGLOBAL
        kernel32.GlobalSize.argtypes = [wintypes.HGLOBAL]
        kernel32.GlobalSize.restype = ctypes.c_size_t

        shell32.DragQueryFileW.argtypes = [
            wintypes.HANDLE,
            wintypes.UINT,
            wintypes.LPWSTR,
            wintypes.UINT,
        ]
        shell32.DragQueryFileW.restype = wintypes.UINT

        _win_user32 = user32
        _win_kernel32 = kernel32
        _win_shell32 = shell32
        _win_api_ready = True
        return user32, kernel32, shell32


def _get_mac_appkit() -> dict[str, Any] | None:
    """Lazily import AppKit/Foundation pasteboard symbols, or None if unavailable."""
    global _mac_appkit_checked, _mac_appkit
    if _mac_appkit_checked:
        return _mac_appkit
    with _mac_cache_lock:
        if _mac_appkit_checked:
            return _mac_appkit
        try:
            from AppKit import (
                NSPasteboard,
                NSPasteboardTypePNG,
                NSPasteboardTypeString,
                NSPasteboardURLReadingFileURLsOnlyKey,
            )
            from Foundation import NSData, NSURL

            _mac_appkit = {
                "NSPasteboard": NSPasteboard,
                "NSPasteboardTypeString": NSPasteboardTypeString,
                "NSPasteboardTypePNG": NSPasteboardTypePNG,
                "NSPasteboardURLReadingFileURLsOnlyKey": NSPasteboardURLReadingFileURLsOnlyKey,
                "NSData": NSData,
                "NSURL": NSURL,
            }
        except Exception as exc:
            logger.debug("AppKit unavailable, falling back to pbpaste/pbcopy: %s", exc)
            _mac_appkit = None
        _mac_appkit_checked = True
        return _mac_appkit


def _open_clipboard_retry(user32: Any) -> bool:
    for attempt in range(CLIPBOARD_OPEN_RETRIES):
        if user32.OpenClipboard(None):
            return True
        if attempt + 1 < CLIPBOARD_OPEN_RETRIES:
            time.sleep(CLIPBOARD_RETRY_DELAY)
    return False


def _win_alloc_fill(kernel32: Any, data: bytes, flags: int = 0x0002) -> Any:
    """Allocate a moveable global buffer and copy bytes BEFORE emptying clipboard."""
    import ctypes

    h_mem = kernel32.GlobalAlloc(flags, len(data))
    if not h_mem:
        return None
    ptr = kernel32.GlobalLock(h_mem)
    if not ptr:
        kernel32.GlobalFree(h_mem)
        return None
    try:
        ctypes.memmove(ptr, data, len(data))
    except Exception:
        kernel32.GlobalUnlock(h_mem)
        kernel32.GlobalFree(h_mem)
        raise
    kernel32.GlobalUnlock(h_mem)
    return h_mem


def _win_set_format_bytes(fmt: int, data: bytes, alloc_flags: int = 0x0002) -> bool:
    """Safely populate a clipboard format without emptying existing data on failure."""
    user32, kernel32, _ = _get_win_api()
    h_mem = _win_alloc_fill(kernel32, data, flags=alloc_flags)
    if not h_mem:
        return False

    ownership_transferred = False
    try:
        if not _open_clipboard_retry(user32):
            return False
        try:
            if not user32.EmptyClipboard():
                return False
            if user32.SetClipboardData(fmt, h_mem):
                ownership_transferred = True
                return True
            return False
        finally:
            user32.CloseClipboard()
    finally:
        if not ownership_transferred:
            kernel32.GlobalFree(h_mem)


def _encode_utf16le_capped(text: str, max_bytes: int = MAX_WIN_CLIPBOARD_BYTES) -> bytes:
    """Encode text as null-terminated UTF-16-LE, replacing lone surrogates and capping size."""
    safe_text = text.encode("utf-8", errors="replace").decode("utf-8")
    encoded = safe_text.encode("utf-16-le", errors="replace")
    limit = max(0, (max_bytes - 2) & ~1)
    if len(encoded) > limit:
        encoded = encoded[:limit]
        # Avoid splitting a UTF-16 surrogate pair at the truncation boundary.
        if len(encoded) >= 2:
            last_unit = int.from_bytes(encoded[-2:], "little")
            if 0xD800 <= last_unit <= 0xDBFF:
                encoded = encoded[:-2]
    return encoded + b"\x00\x00"


def _decode_utf16le_until_nul(ptr: Any, size: int) -> str:
    """Slice a UTF-16-LE global memory block up to the first aligned NUL without 16MB copy."""
    import ctypes

    byte_len = size & ~1
    if byte_len <= 0:
        return ""
    raw_view = memoryview((ctypes.c_char * byte_len).from_address(ptr))
    end = byte_len
    for offset in range(0, byte_len, _UTF16_SCAN_CHUNK):
        chunk = raw_view[offset : min(offset + _UTF16_SCAN_CHUNK, byte_len)].tobytes()
        idx = chunk.find(b"\x00\x00")
        while idx != -1 and (idx & 1) == 1:
            idx = chunk.find(b"\x00\x00", idx + 1)
        if idx != -1:
            end = offset + idx
            break
    if end <= 0:
        return ""
    return raw_view[:end].tobytes().decode("utf-16-le", errors="replace")


def _mac_get_clipboard_text() -> str | None:
    global _mac_text_change_count, _mac_text_cache
    ak = _get_mac_appkit()
    if ak is not None:
        pb = ak["NSPasteboard"].generalPasteboard()
        cc = int(pb.changeCount())
        with _mac_cache_lock:
            if cc == _mac_text_change_count:
                return _mac_text_cache
        val = pb.stringForType_(ak["NSPasteboardTypeString"])
        result = str(val) if val is not None else None
        with _mac_cache_lock:
            _mac_text_change_count = cc
            _mac_text_cache = result
        return result

    res = subprocess.run(
        ["pbpaste"],
        capture_output=True,
        timeout=0.5,
    )
    if res.returncode != 0 or not res.stdout:
        return None
    return res.stdout.decode("utf-8", errors="replace")


def _mac_set_clipboard_text(text: str) -> None:
    global _mac_text_change_count, _mac_text_cache
    clean = text.encode("utf-8", errors="replace").decode("utf-8")
    ak = _get_mac_appkit()
    if ak is not None:
        pb = ak["NSPasteboard"].generalPasteboard()
        pb.clearContents()
        ok = pb.setString_forType_(clean, ak["NSPasteboardTypeString"])
        if ok:
            with _mac_cache_lock:
                _mac_text_change_count = int(pb.changeCount())
                _mac_text_cache = clean
        else:
            logger.debug("NSPasteboard.setString_forType_ returned False")
        return

    subprocess.run(
        ["pbcopy"],
        input=clean.encode("utf-8", errors="replace"),
        timeout=0.5,
        check=False,
    )


def get_clipboard_text() -> str | None:
    """Return clipboard text, or None if the clipboard holds no text (e.g. image only)."""
    try:
        if sys.platform == "darwin":
            return _mac_get_clipboard_text()
        if sys.platform == "win32":
            return _win_get_clipboard()
    except Exception as exc:
        logger.debug("get_clipboard_text failed: %s", exc)
        return None
    return None


def set_clipboard_text(text: str) -> None:
    try:
        if sys.platform == "darwin":
            _mac_set_clipboard_text(text)
        elif sys.platform == "win32":
            _win_set_clipboard(text)
    except Exception as exc:
        logger.debug("set_clipboard_text failed: %s", exc)


def _win_get_clipboard() -> str | None:
    CF_UNICODETEXT = 13
    user32, kernel32, _ = _get_win_api()
    if not _open_clipboard_retry(user32):
        return None
    try:
        handle = user32.GetClipboardData(CF_UNICODETEXT)
        if not handle:
            return None
        size = int(kernel32.GlobalSize(handle))
        if size <= 0 or size > MAX_WIN_CLIPBOARD_BYTES:
            return None
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            return None
        try:
            return _decode_utf16le_until_nul(ptr, size)
        finally:
            kernel32.GlobalUnlock(handle)
    finally:
        user32.CloseClipboard()


def _win_set_clipboard(text: str) -> None:
    CF_UNICODETEXT = 13
    GMEM_MOVEABLE = 0x0002
    data = _encode_utf16le_capped(text, MAX_WIN_CLIPBOARD_BYTES)
    if not _win_set_format_bytes(CF_UNICODETEXT, data, alloc_flags=GMEM_MOVEABLE):
        logger.debug("Failed to write CF_UNICODETEXT (%d bytes)", len(data))


def get_clipboard_image() -> bytes | None:
    """Return PNG bytes from the OS clipboard (capped at 8 MiB), or None."""
    try:
        if sys.platform == "darwin":
            return _mac_get_clipboard_image()
        if sys.platform == "win32":
            return _win_get_clipboard_image()
    except Exception as exc:
        logger.debug("get_clipboard_image failed: %s", exc)
        return None
    return None


def set_clipboard_image(png_bytes: bytes) -> None:
    """Place PNG image bytes (capped at 8 MiB) onto the OS clipboard."""
    if not png_bytes or len(png_bytes) > MAX_IMAGE_BYTES:
        if len(png_bytes) > MAX_IMAGE_BYTES:
            logger.debug("Refusing to write clipboard image larger than %d bytes", MAX_IMAGE_BYTES)
        return
    try:
        if sys.platform == "darwin":
            _mac_set_clipboard_image(png_bytes)
        elif sys.platform == "win32":
            _win_set_clipboard_image(png_bytes)
    except Exception as exc:
        logger.debug("set_clipboard_image failed: %s", exc)


def _mac_get_clipboard_image() -> bytes | None:
    global _mac_img_change_count, _mac_img_cache
    ak = _get_mac_appkit()
    if ak is None:
        return None
    pb = ak["NSPasteboard"].generalPasteboard()
    cc = int(pb.changeCount())
    with _mac_cache_lock:
        if cc == _mac_img_change_count:
            return _mac_img_cache
    data = pb.dataForType_(ak["NSPasteboardTypePNG"])
    result: bytes | None = None
    if data is not None:
        length = int(data.length())
        if 0 < length <= MAX_IMAGE_BYTES:
            result = bytes(data)
    with _mac_cache_lock:
        _mac_img_change_count = cc
        _mac_img_cache = result
    return result


def _mac_set_clipboard_image(png_bytes: bytes) -> None:
    global _mac_img_change_count, _mac_img_cache
    ak = _get_mac_appkit()
    if ak is None:
        return
    ns_data = ak["NSData"].dataWithBytes_length_(png_bytes, len(png_bytes))
    if ns_data is None:
        return
    pb = ak["NSPasteboard"].generalPasteboard()
    pb.clearContents()
    ok = pb.setData_forType_(ns_data, ak["NSPasteboardTypePNG"])
    if ok:
        with _mac_cache_lock:
            _mac_img_change_count = int(pb.changeCount())
            _mac_img_cache = png_bytes
    else:
        logger.debug("NSPasteboard.setData_forType_(PNG) returned False")


def _win_get_clipboard_image() -> bytes | None:
    import ctypes

    user32, kernel32, _ = _get_win_api()
    png_fmt = int(user32.RegisterClipboardFormatW("PNG"))
    if not png_fmt:
        return None
    if not _open_clipboard_retry(user32):
        return None
    try:
        handle = user32.GetClipboardData(png_fmt)
        if not handle:
            return None
        size = int(kernel32.GlobalSize(handle))
        if size <= 0 or size > MAX_IMAGE_BYTES:
            return None
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            return None
        try:
            return ctypes.string_at(ptr, size)
        finally:
            kernel32.GlobalUnlock(handle)
    finally:
        user32.CloseClipboard()


def _win_set_clipboard_image(png_bytes: bytes) -> None:
    GMEM_MOVEABLE = 0x0002
    user32, _, _ = _get_win_api()
    png_fmt = int(user32.RegisterClipboardFormatW("PNG"))
    if not png_fmt:
        return
    if not _win_set_format_bytes(png_fmt, png_bytes, alloc_flags=GMEM_MOVEABLE):
        logger.debug("Failed to write PNG clipboard format (%d bytes)", len(png_bytes))


def get_clipboard_files() -> list[str]:
    """Return existing local file/directory paths currently on the OS clipboard."""
    try:
        if sys.platform == "darwin":
            return _mac_get_clipboard_files()
        if sys.platform == "win32":
            return _win_get_clipboard_files()
    except Exception as exc:
        logger.debug("get_clipboard_files failed: %s", exc)
        return []
    return []


def set_clipboard_files(paths: list[str]) -> None:
    """Place local file/directory paths onto the OS clipboard for Cmd+V / Ctrl+V."""
    valid = [os.path.abspath(p) for p in paths if os.path.exists(p)]
    if not valid:
        return
    try:
        if sys.platform == "darwin":
            _mac_set_clipboard_files(valid)
        elif sys.platform == "win32":
            _win_set_clipboard_files(valid)
    except Exception as exc:
        logger.debug("set_clipboard_files failed: %s", exc)


def _mac_get_clipboard_files() -> list[str]:
    ak = _get_mac_appkit()
    if ak is None:
        return []
    pb = ak["NSPasteboard"].generalPasteboard()
    urls = pb.readObjectsForClasses_options_(
        [ak["NSURL"]],
        {ak["NSPasteboardURLReadingFileURLsOnlyKey"]: True},
    )
    if not urls:
        return []
    out: list[str] = []
    for u in urls:
        p = u.path()
        if p and os.path.exists(p):
            out.append(str(p))
    return out


def _mac_set_clipboard_files(paths: list[str]) -> None:
    ak = _get_mac_appkit()
    if ak is None:
        return
    pb = ak["NSPasteboard"].generalPasteboard()
    pb.clearContents()
    urls = [ak["NSURL"].fileURLWithPath_(p) for p in paths]
    pb.writeObjects_(urls)


def _win_get_clipboard_files() -> list[str]:
    import ctypes

    CF_HDROP = 15
    user32, _, shell32 = _get_win_api()
    if not _open_clipboard_retry(user32):
        return []

    raw_paths: list[str] = []
    try:
        hdrop = user32.GetClipboardData(CF_HDROP)
        if not hdrop:
            return []
        count = int(shell32.DragQueryFileW(hdrop, 0xFFFFFFFF, None, 0))
        if count <= 0 or count > MAX_CLIPBOARD_FILES:
            logger.debug("Ignoring invalid CF_HDROP file count: %d", count)
            return []
        for i in range(count):
            length = int(shell32.DragQueryFileW(hdrop, i, None, 0))
            if length <= 0:
                continue
            buf = ctypes.create_unicode_buffer(length + 1)
            shell32.DragQueryFileW(hdrop, i, buf, length + 1)
            if buf.value:
                raw_paths.append(buf.value)
    finally:
        user32.CloseClipboard()

    # Check filesystem existence strictly AFTER releasing the OS clipboard lock.
    return [p for p in raw_paths if os.path.exists(p)]


def _win_set_clipboard_files(paths: list[str]) -> None:
    CF_HDROP = 15
    GMEM_MOVEABLE = 0x0002
    GMEM_ZEROINIT = 0x0040
    # DROPFILES header: pFiles (I=20), pt.x (i=0), pt.y (i=0), fNC (i=0), fWide (I=1)
    header = struct.pack("<IiiiI", 20, 0, 0, 0, 1)
    body = b"".join(p.encode("utf-16-le", errors="replace") + b"\x00\x00" for p in paths) + b"\x00\x00"
    data = header + body
    if not _win_set_format_bytes(CF_HDROP, data, alloc_flags=GMEM_MOVEABLE | GMEM_ZEROINIT):
        logger.debug("Failed to write CF_HDROP (%d files)", len(paths))
