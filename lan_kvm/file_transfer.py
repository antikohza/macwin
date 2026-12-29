"""Cross-platform chunked, atomic, integrity-verified file sharing over LAN-KVM."""

from __future__ import annotations

import hashlib
import itertools
import json
import os
import shutil
import threading
import time
from pathlib import Path, PurePosixPath
from typing import Any, Callable

from .protocol import (
    CHUNK_HDR,
    FILE_DATA_HDR,
    MANIFEST_CHUNK_SIZE,
    MAX_PAYLOAD_BYTES,
    MSG_FILE_DATA,
    MSG_FILE_END,
    MSG_FILE_MANIFEST_CHUNK,
    MSG_FILE_MANIFEST_END,
    MSG_FILE_START,
    ChunkReassembler,
    pack_file_data,
    pack_file_end,
    pack_file_start,
    pack_msg,
)

DEFAULT_SAVE_DIR = Path.home() / "Downloads" / "Macwin"
FILE_CHUNK_SIZE = 32768
MAX_CLIPBOARD_TRANSFER_BYTES = 512 * 1024 * 1024  # 512 MiB
MAX_ACTIVE_TRANSFERS = 8
MAX_FILES_PER_TRANSFER = 10000
MAX_MANIFEST_BYTES = 8 * 1024 * 1024  # 8 MiB
DISK_FREE_MARGIN_BYTES = 64 * 1024 * 1024  # 64 MiB

_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
_WINDOWS_ILLEGAL_CHARS = frozenset('<>:"|?*')

_TRANSFER_SEQ = itertools.count(1)


def _format_bytes(n: int) -> str:
    val = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024.0 or unit == "GB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{n} B"


def _sanitize_rel(rel: str) -> PurePosixPath | None:
    """Reject traversal, absolute paths, drive letters, reserved names, illegal chars, trailing dots/spaces."""
    if not rel or "\x00" in rel or len(rel) > 1024:
        return None
    normalized = rel.replace("\\", "/")
    # Reject Windows drive letters like "C:/..." or "C:foo" and NTFS ADS colons
    if ":" in normalized or normalized.startswith("/"):
        return None
    raw_parts = normalized.split("/")
    cleaned: list[str] = []
    for p in raw_parts:
        if p == "":
            continue
        if p in (".", "..", "~"):
            return None
        if len(p) > 255:
            return None
        # Reject trailing dots or spaces (Windows aliasing hazard)
        if p.endswith(".") or p.endswith(" "):
            return None
        # Reject control chars and Windows illegal characters
        if any(ord(c) < 32 or ord(c) == 127 or c in _WINDOWS_ILLEGAL_CHARS for c in p):
            return None
        # Reject Windows reserved device names (e.g. CON, NUL.txt, COM1.tar.gz)
        stem = p.split(".", 1)[0].upper()
        if stem in _WINDOWS_RESERVED_NAMES:
            return None
        cleaned.append(p)
    if not cleaned:
        return None
    return PurePosixPath(*cleaned)


def _has_symlink_component(base: Path, target: Path) -> bool:
    """Return True if any component under base up to target is a symlink."""
    try:
        rel = target.relative_to(base)
    except ValueError:
        return True
    cur = base
    for part in rel.parts:
        cur = cur / part
        try:
            if cur.is_symlink():
                return True
        except OSError:
            return True
    return False


def _open_read_nofollow(fp: Path):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(str(fp), flags)
    return os.fdopen(fd, "rb")


def _open_write_nofollow(tmp_dest: Path, append: bool = False):
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | (os.O_APPEND if append else os.O_TRUNC)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(str(tmp_dest), flags, 0o600)
    return os.fdopen(fd, "ab" if append else "wb")


def _unique_path(dest: Path) -> Path:
    """Return a non-conflicting path using 'name (1).ext' style renaming."""
    if not dest.exists() and not dest.is_symlink():
        return dest
    stem = dest.stem
    suffix = dest.suffix
    parent = dest.parent
    counter = 1
    while True:
        cand = parent / f"{stem} ({counter}){suffix}"
        if not cand.exists() and not cand.is_symlink():
            return cand
        counter += 1


def cleanup_orphaned_parts(save_dir: Path, max_age_sec: float = 3600.0) -> int:
    """Remove stale orphaned .macwin-*.part files and .macwin-staging-* dirs older than max_age_sec."""
    if not save_dir.exists() or not save_dir.is_dir():
        return 0
    removed = 0
    now = time.time()
    try:
        for entry in list(save_dir.iterdir()):
            if entry.is_symlink():
                continue
            if entry.is_dir() and entry.name.startswith(".macwin-staging-"):
                try:
                    if now - entry.stat().st_mtime > max_age_sec:
                        shutil.rmtree(entry, ignore_errors=True)
                        removed += 1
                except OSError:
                    continue
        for dirpath, dirnames, filenames in os.walk(save_dir, followlinks=False):
            # Do not descend into symlinked directories
            dirnames[:] = [d for d in dirnames if not (Path(dirpath) / d).is_symlink()]
            for fn in filenames:
                if ".macwin-" not in fn or not fn.endswith(".part"):
                    continue
                fp = Path(dirpath) / fn
                try:
                    if fp.is_symlink():
                        continue
                    st = fp.stat()
                    if now - st.st_mtime > max_age_sec:
                        fp.unlink(missing_ok=True)
                        removed += 1
                except OSError:
                    continue
    except OSError:
        pass
    return removed


def _disk_free_bytes(save_dir: Path) -> int | None:
    """Return free bytes on save_dir's filesystem (checking nearest existing parent)."""
    probe = save_dir
    while not probe.exists():
        parent = probe.parent
        if parent == probe:
            return None
        probe = parent
    try:
        return shutil.disk_usage(probe).free
    except OSError:
        return None


def collect_paths(paths: list[str]) -> list[tuple[Path, str, int]]:
    """Expand files/directories into (abs_path, posix_rel_path, size_bytes), skipping symlinks."""
    entries: list[tuple[Path, str, int]] = []
    for raw in paths:
        p = Path(raw)
        try:
            if p.is_symlink() or not p.exists():
                continue
            if p.is_file():
                rel = _sanitize_rel(p.name)
                if rel is None:
                    continue
                entries.append((p, str(rel), p.stat().st_size))
            elif p.is_dir():
                root_name = p.name
                for dirpath, dirnames, filenames in os.walk(p, followlinks=False):
                    dp = Path(dirpath)
                    dirnames[:] = [d for d in sorted(dirnames) if not (dp / d).is_symlink()]
                    for fn in sorted(filenames):
                        fp = dp / fn
                        if fp.is_symlink() or not fp.is_file():
                            continue
                        try:
                            raw_rel = str(PurePosixPath(root_name) / fp.relative_to(p).as_posix())
                            rel = _sanitize_rel(raw_rel)
                            if rel is None:
                                continue
                            entries.append((fp, str(rel), fp.stat().st_size))
                        except OSError:
                            continue
        except OSError:
            continue
    return entries


def _build_manifest_packets(transfer_id: int, meta: list[dict[str, Any]], total_bytes: int) -> list[bytes]:
    """Build single MSG_FILE_START or chunked MSG_FILE_MANIFEST_CHUNK/END packets."""
    manifest_bytes = json.dumps(
        {"id": transfer_id, "files": meta, "total": total_bytes},
        separators=(",", ":"),
    ).encode("utf-8")
    if len(manifest_bytes) <= MANIFEST_CHUNK_SIZE:
        return [pack_msg(MSG_FILE_START, manifest_bytes)]
    if len(manifest_bytes) > MAX_MANIFEST_BYTES:
        raise ValueError(f"manifest too large: {len(manifest_bytes)} bytes (max {MAX_MANIFEST_BYTES})")
    eff_chunk = max(1, min(MANIFEST_CHUNK_SIZE, MAX_PAYLOAD_BYTES - CHUNK_HDR.size))
    total_chunks = (len(manifest_bytes) + eff_chunk - 1) // eff_chunk
    pkts: list[bytes] = []
    for idx in range(total_chunks):
        piece = manifest_bytes[idx * eff_chunk : (idx + 1) * eff_chunk]
        pkts.append(pack_msg(MSG_FILE_MANIFEST_CHUNK, CHUNK_HDR.pack(transfer_id, idx, total_chunks) + piece))
    pkts.append(pack_msg(MSG_FILE_MANIFEST_END, json.dumps({"id": transfer_id}).encode("utf-8")))
    return pkts


def send_files_async(
    paths: list[str],
    enqueue_low: Callable[[bytes], None],
    max_bytes: int | None = MAX_CLIPBOARD_TRANSFER_BYTES,
    tag: str = "File",
    stop_event: threading.Event | None = None,
    progress_cb: Callable[[int, int, int], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> threading.Thread | None:
    """Spawn a background thread to stream files over enqueue_low with SHA-256 verification."""
    entries = collect_paths(paths)
    if not entries:
        return None
    if len(entries) > MAX_FILES_PER_TRANSFER:
        print(
            f"[{tag}] Skipped clipboard file sync ({len(entries)} > {MAX_FILES_PER_TRANSFER} files).",
            flush=True,
        )
        return None

    total_bytes = sum(size for _, _, size in entries)
    if max_bytes is not None and total_bytes > max_bytes:
        print(
            f"[{tag}] Skipped clipboard file sync ({_format_bytes(total_bytes)} > "
            f"{_format_bytes(max_bytes)} limit).",
            flush=True,
        )
        return None

    transfer_id = next(_TRANSFER_SEQ)
    meta = [{"rel": rel, "size": size} for _, rel, size in entries]
    try:
        manifest_pkts = _build_manifest_packets(transfer_id, meta, total_bytes)
    except ValueError as exc:
        print(f"[{tag}] Too many files in a single clipboard batch ({exc}).", flush=True)
        return None

    def _cancelled() -> bool:
        return (stop_event is not None and stop_event.is_set()) or (
            cancel_event is not None and cancel_event.is_set()
        )

    def _worker() -> None:
        ok = True
        sent_total = 0
        hashes: dict[str, str] = {}
        try:
            print(
                f"[{tag}] Sending {len(entries)} file(s) ({_format_bytes(total_bytes)})...",
                flush=True,
            )
            for pkt in manifest_pkts:
                if _cancelled():
                    ok = False
                    break
                enqueue_low(pkt)
            for idx, (fp, _, expected_size) in enumerate(entries):
                if _cancelled():
                    ok = False
                    break
                hasher = hashlib.sha256()
                sent_for_file = 0
                with _open_read_nofollow(fp) as fh:
                    while True:
                        if _cancelled():
                            ok = False
                            break
                        chunk = fh.read(FILE_CHUNK_SIZE)
                        if not chunk:
                            break
                        # Ensure we never exceed the declared manifest size if file grew mid-send
                        if sent_for_file + len(chunk) > expected_size:
                            chunk = chunk[: max(0, expected_size - sent_for_file)]
                            if not chunk:
                                break
                        hasher.update(chunk)
                        enqueue_low(pack_file_data(transfer_id, idx, chunk))
                        sent_for_file += len(chunk)
                        sent_total += len(chunk)
                        if progress_cb is not None:
                            try:
                                progress_cb(transfer_id, sent_total, total_bytes)
                            except Exception:
                                pass
                if not ok:
                    break
                if sent_for_file != expected_size:
                    ok = False
                    break
                if expected_size == 0 and sent_for_file == 0:
                    enqueue_low(pack_file_data(transfer_id, idx, b""))
                hashes[str(idx)] = hasher.hexdigest()
            if ok:
                try:
                    end_pkt = pack_file_end(transfer_id, ok=True, hashes=hashes)
                except ValueError:
                    # Large batches (>~850 files) exceed 65KB for a flat hashes dict;
                    # send a composite SHA-256 over all ordered per-file digests instead.
                    combo = hashlib.sha256()
                    for idx_i in sorted(int(k) for k in hashes):
                        combo.update(f"{idx_i}:{hashes[str(idx_i)]}\n".encode("ascii"))
                    end_pkt = pack_file_end(transfer_id, ok=True, hashes_digest=combo.hexdigest())
                enqueue_low(end_pkt)
                print(f"[{tag}] Sent {len(entries)} file(s).", flush=True)
            else:
                try:
                    enqueue_low(pack_file_end(transfer_id, ok=False))
                except Exception:
                    pass
        except OSError as exc:
            print(f"[{tag}] Send failed: {exc}", flush=True)
            try:
                enqueue_low(pack_file_end(transfer_id, ok=False))
            except Exception:
                pass

    t = threading.Thread(target=_worker, daemon=True, name=f"macwin-send-{transfer_id}")
    t.start()
    return t


class _IncomingTransfer:
    def __init__(
        self,
        transfer_id: int,
        save_dir: Path,
        files: list[dict[str, Any]],
        total: int,
        max_transfer_bytes: int = MAX_CLIPBOARD_TRANSFER_BYTES,
        max_files: int = MAX_FILES_PER_TRANSFER,
        overwrite: bool = False,
    ) -> None:
        self.transfer_id = transfer_id
        self.save_dir = save_dir.resolve()
        self.stage_dir = self.save_dir / f".macwin-staging-{transfer_id}-{os.getpid()}"
        self.total = max(0, int(total))
        self.max_transfer_bytes = max_transfer_bytes
        self.overwrite = overwrite
        self.received = 0
        self.rel_paths: list[PurePosixPath] = []
        self.file_paths: list[Path] = []
        self.temp_paths: list[Path] = []
        self.expected_sizes: list[int | None] = []
        self.expected_hashes: list[str | None] = []
        self.received_sizes: list[int] = []
        self._hashers: list[Any] = []
        self._started: set[int] = set()
        self._cur_idx: int | None = None
        self._cur_fh: Any = None
        self.top_paths: list[Path] = []
        self.final_top_paths: list[Path] = []
        self.rejected = False
        self.reject_reason = ""
        self.created_at = time.monotonic()

        if len(files) > max_files:
            self.rejected = True
            self.reject_reason = f"too many files ({len(files)} > {max_files})"
            return

        if self.total > max_transfer_bytes:
            self.rejected = True
            self.reject_reason = f"transfer too large ({self.total} > {max_transfer_bytes})"
            return

        seen_top: set[str] = set()
        sum_declared = 0
        for item in files:
            if not isinstance(item, dict):
                self.rejected = True
                self.reject_reason = "malformed file entry"
                return
            rel_obj = _sanitize_rel(str(item.get("rel", "")))
            if rel_obj is None:
                self.rejected = True
                self.reject_reason = "unsafe path in manifest"
                return
            dest = self.save_dir.joinpath(*rel_obj.parts).resolve()
            try:
                dest.relative_to(self.save_dir)
            except ValueError:
                self.rejected = True
                self.reject_reason = "path escapes save directory"
                return

            raw_size = item.get("size")
            if raw_size is not None and (not isinstance(raw_size, int) or raw_size < 0):
                self.rejected = True
                self.reject_reason = "invalid file size"
                return
            exp_size = raw_size
            if exp_size is not None:
                sum_declared += exp_size
                if sum_declared > max_transfer_bytes:
                    self.rejected = True
                    self.reject_reason = f"declared file sum exceeds limit ({max_transfer_bytes})"
                    return

            raw_hash = item.get("sha256")
            exp_hash = raw_hash.lower() if isinstance(raw_hash, str) and len(raw_hash) == 64 else None
            if raw_hash is not None and exp_hash is None:
                self.rejected = True
                self.reject_reason = "invalid sha256 in manifest"
                return

            # Stage temp files in a per-transfer directory inside save_dir so real
            # target directories are never created before finalize() conflict checks.
            tmp_dest = self.stage_dir.joinpath(*rel_obj.parts[:-1], f".{rel_obj.name}.macwin-{transfer_id}-{os.getpid()}.part")
            self.rel_paths.append(rel_obj)
            self.file_paths.append(dest)
            self.temp_paths.append(tmp_dest)
            self.expected_sizes.append(exp_size)
            self.expected_hashes.append(exp_hash)
            self.received_sizes.append(0)
            self._hashers.append(hashlib.sha256())

            top = rel_obj.parts[0]
            if top not in seen_top:
                seen_top.add(top)
                self.top_paths.append(self.save_dir / top)

    def _close_current(self) -> None:
        fh = self._cur_fh
        self._cur_fh = None
        self._cur_idx = None
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass

    def write_chunk(self, file_idx: int, data: bytes) -> bool:
        """Write a chunk using at most ONE open file handle at a time."""
        if self.rejected or file_idx < 0 or file_idx >= len(self.file_paths):
            return False
        if self.received + len(data) > self.max_transfer_bytes:
            self.rejected = True
            self.reject_reason = "received bytes exceed transfer quota"
            self.cleanup_temps()
            return False
        exp_size = self.expected_sizes[file_idx]
        if exp_size is not None and self.received_sizes[file_idx] + len(data) > exp_size:
            self.rejected = True
            self.reject_reason = f"file {file_idx} exceeded declared size ({exp_size})"
            self.cleanup_temps()
            return False

        if self._cur_idx != file_idx or self._cur_fh is None:
            self._close_current()
            tmp_dest = self.temp_paths[file_idx]
            if _has_symlink_component(self.save_dir, tmp_dest.parent):
                self.rejected = True
                self.reject_reason = "symlink detected in destination directory"
                self.cleanup_temps()
                return False
            tmp_dest.parent.mkdir(parents=True, exist_ok=True)
            already_started = file_idx in self._started
            self._cur_fh = _open_write_nofollow(tmp_dest, append=already_started)
            self._cur_idx = file_idx
            self._started.add(file_idx)

        if data:
            self._cur_fh.write(data)
            self._hashers[file_idx].update(data)
            self.received += len(data)
            self.received_sizes[file_idx] += len(data)
        return True

    def close_handles(self) -> None:
        self._close_current()

    def _cleanup_stage_dir(self) -> None:
        try:
            if self.stage_dir.exists() and not self.stage_dir.is_symlink():
                shutil.rmtree(self.stage_dir, ignore_errors=True)
        except OSError:
            pass

    def cleanup_temps(self) -> None:
        self.close_handles()
        for tmp_dest in self.temp_paths:
            try:
                if not tmp_dest.is_symlink():
                    tmp_dest.unlink(missing_ok=True)
            except OSError:
                pass
        self._cleanup_stage_dir()

    def _compute_final_targets(self) -> list[Path]:
        """Resolve non-destructive rename-on-conflict targets (never deletes existing data)."""
        if self.overwrite:
            self.final_top_paths = list(self.top_paths)
            return list(self.file_paths)

        top_remap: dict[str, str] = {}
        final_targets: list[Path] = []
        final_tops: list[Path] = []
        seen_final_tops: set[str] = set()

        for rel_obj, orig_dest in zip(self.rel_paths, self.file_paths):
            parts = rel_obj.parts
            top = parts[0]
            if len(parts) == 1:
                chosen = _unique_path(orig_dest)
                final_targets.append(chosen)
                top_name = chosen.name
            else:
                if top not in top_remap:
                    top_dir = self.save_dir / top
                    if top_dir.exists() or top_dir.is_symlink():
                        chosen_top = _unique_path(top_dir)
                        top_remap[top] = chosen_top.name
                    else:
                        top_remap[top] = top
                remapped_top = top_remap[top]
                chosen = self.save_dir.joinpath(remapped_top, *parts[1:])
                if chosen.exists() or chosen.is_symlink():
                    chosen = _unique_path(chosen)
                final_targets.append(chosen)
                top_name = remapped_top

            if top_name not in seen_final_tops:
                seen_final_tops.add(top_name)
                final_tops.append(self.save_dir / top_name)

        self.final_top_paths = final_tops
        return final_targets

    def finalize(
        self,
        end_hashes: dict[str, str] | None = None,
        end_hashes_digest: str | None = None,
    ) -> tuple[bool, str]:
        """Verify declared byte counts + SHA-256 digests, then atomically move files."""
        self.close_handles()
        if self.rejected:
            self.cleanup_temps()
            return False, self.reject_reason or "invalid transfer"

        end_map: dict[int, str] = {}
        if isinstance(end_hashes, dict):
            for k, v in end_hashes.items():
                try:
                    ki = int(k)
                except (TypeError, ValueError):
                    self.cleanup_temps()
                    return False, "invalid hash index in MSG_FILE_END"
                if not isinstance(v, str) or len(v) != 64:
                    self.cleanup_temps()
                    return False, f"invalid sha256 digest for file {ki}"
                end_map[ki] = v.lower()

        if end_hashes_digest is not None:
            if not isinstance(end_hashes_digest, str) or len(end_hashes_digest) != 64:
                self.cleanup_temps()
                return False, "invalid composite hashes_digest in MSG_FILE_END"

        for idx, (dest, tmp_dest, exp_size, got_size) in enumerate(
            zip(self.file_paths, self.temp_paths, self.expected_sizes, self.received_sizes)
        ):
            if exp_size is not None and got_size != exp_size:
                self.cleanup_temps()
                return False, f"size mismatch on file {idx}: expected {exp_size}, got {got_size}"
            if not tmp_dest.exists():
                if exp_size in (None, 0):
                    if _has_symlink_component(self.save_dir, tmp_dest.parent):
                        self.cleanup_temps()
                        return False, f"symlink detected in destination for file {idx}"
                    tmp_dest.parent.mkdir(parents=True, exist_ok=True)
                    with _open_write_nofollow(tmp_dest, append=False):
                        pass
                else:
                    self.cleanup_temps()
                    return False, f"missing data for file {idx}"

            actual_hash = self._hashers[idx].hexdigest()
            manifest_hash = self.expected_hashes[idx]
            end_hash = end_map.get(idx)
            if manifest_hash is not None and end_hash is not None and manifest_hash != end_hash:
                self.cleanup_temps()
                return False, f"conflicting sha256 digests for file {idx}"
            expected_hash = manifest_hash if manifest_hash is not None else end_hash
            if expected_hash is not None and actual_hash != expected_hash:
                self.cleanup_temps()
                return False, f"sha256 mismatch on file {idx}"

        if end_hashes_digest is not None:
            combo = hashlib.sha256()
            for idx in range(len(self.file_paths)):
                combo.update(f"{idx}:{self._hashers[idx].hexdigest()}\n".encode("ascii"))
            if combo.hexdigest() != end_hashes_digest.lower():
                self.cleanup_temps()
                return False, "composite sha256 digest mismatch"

        final_targets = self._compute_final_targets()
        for final_dest, tmp_dest in zip(final_targets, self.temp_paths):
            if _has_symlink_component(self.save_dir, final_dest.parent):
                self.cleanup_temps()
                return False, "symlink detected in target directory"
            final_dest.parent.mkdir(parents=True, exist_ok=True)
            if self.overwrite and final_dest.is_dir() and not final_dest.is_symlink():
                self.cleanup_temps()
                return False, f"target is a directory: {final_dest.name}"
            os.replace(tmp_dest, final_dest)
        self._cleanup_stage_dir()
        return True, "ok"


class FileTransferReceiver:
    """Thread-safe atomic reassembler for incoming file transfers."""

    def __init__(
        self,
        on_complete: Callable[[list[str]], None] | None = None,
        save_dir: Path = DEFAULT_SAVE_DIR,
        tag: str = "File",
        max_transfer_bytes: int = MAX_CLIPBOARD_TRANSFER_BYTES,
        max_active_transfers: int = MAX_ACTIVE_TRANSFERS,
        max_files_per_transfer: int = MAX_FILES_PER_TRANSFER,
        overwrite: bool = False,
        progress_cb: Callable[[int, int, int], None] | None = None,
    ) -> None:
        self.save_dir = Path(save_dir)
        self.on_complete = on_complete
        self.tag = tag
        self.max_transfer_bytes = max_transfer_bytes
        self.max_active_transfers = max_active_transfers
        self.max_files_per_transfer = max_files_per_transfer
        self.overwrite = overwrite
        self.progress_cb = progress_cb
        self._lock = threading.Lock()
        self._active: dict[int, _IncomingTransfer] = {}
        self._manifest_rx = ChunkReassembler(max_bytes=MAX_MANIFEST_BYTES, max_active=max_active_transfers)
        cleanup_orphaned_parts(self.save_dir)

    def _start_transfer(self, payload: bytes) -> None:
        try:
            info = json.loads(payload.decode("utf-8"))
            tid = int(info["id"])
            files = info.get("files", [])
            if not isinstance(files, list):
                raise ValueError("files must be a list")
            total = int(info.get("total", 0))
            if total < 0:
                raise ValueError("negative total")
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError):
            print(f"[{self.tag}] Ignored malformed file manifest.", flush=True)
            return

        # Validate manifest BEFORE creating save_dir!
        xfer = _IncomingTransfer(
            tid,
            self.save_dir,
            files,
            total,
            max_transfer_bytes=self.max_transfer_bytes,
            max_files=self.max_files_per_transfer,
            overwrite=self.overwrite,
        )
        if xfer.rejected:
            print(f"[{self.tag}] Rejected transfer #{tid}: {xfer.reject_reason}.", flush=True)
            return

        free = _disk_free_bytes(self.save_dir)
        if free is not None and total + DISK_FREE_MARGIN_BYTES > free:
            print(
                f"[{self.tag}] Rejected transfer #{tid}: insufficient disk space "
                f"(need {_format_bytes(total + DISK_FREE_MARGIN_BYTES)}, free {_format_bytes(free)}).",
                flush=True,
            )
            return

        with self._lock:
            if tid not in self._active and len(self._active) >= self.max_active_transfers:
                print(
                    f"[{self.tag}] Rejected transfer #{tid}: max active transfers "
                    f"({self.max_active_transfers}) reached.",
                    flush=True,
                )
                return
            self.save_dir.mkdir(parents=True, exist_ok=True)
            prev = self._active.pop(tid, None)
            if prev is not None:
                prev.cleanup_temps()
            self._active[tid] = xfer

        print(
            f"[{self.tag}] Receiving {len(files)} file(s) ({_format_bytes(total)}) -> {self.save_dir}",
            flush=True,
        )

    def handle(self, msg_type: int, payload: bytes) -> bool:
        try:
            if msg_type == MSG_FILE_START:
                self._start_transfer(payload)
                return True

            if msg_type == MSG_FILE_MANIFEST_CHUNK:
                assembled = self._manifest_rx.feed(payload)
                if assembled is not None:
                    self._start_transfer(assembled)
                return True

            if msg_type == MSG_FILE_MANIFEST_END:
                # Manifest is already finalized when all chunks arrive; ignore cleanly.
                return True

            if msg_type == MSG_FILE_DATA and len(payload) >= FILE_DATA_HDR.size:
                tid, file_idx = FILE_DATA_HDR.unpack(payload[: FILE_DATA_HDR.size])
                cb_args: tuple[int, int, int] | None = None
                with self._lock:
                    xfer = self._active.get(tid)
                    if xfer is not None:
                        ok = xfer.write_chunk(file_idx, payload[FILE_DATA_HDR.size :])
                        if not ok:
                            reason = xfer.reject_reason
                            self._active.pop(tid, None)
                            print(f"[{self.tag}] Transfer #{tid} rejected mid-stream: {reason}", flush=True)
                        elif self.progress_cb is not None:
                            cb_args = (tid, xfer.received, xfer.total)
                if cb_args is not None and self.progress_cb is not None:
                    try:
                        self.progress_cb(*cb_args)
                    except Exception:
                        pass
                return True

            if msg_type == MSG_FILE_END:
                try:
                    info = json.loads(payload.decode("utf-8"))
                    tid = int(info["id"])
                    ok = bool(info.get("ok", True))
                    hashes = info.get("hashes")
                    hashes_digest = info.get("hashes_digest")
                except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError):
                    print(f"[{self.tag}] Ignored malformed MSG_FILE_END.", flush=True)
                    return True
                with self._lock:
                    xfer = self._active.pop(tid, None)
                if xfer is not None:
                    if ok:
                        done, reason = xfer.finalize(
                            end_hashes=hashes,
                            end_hashes_digest=hashes_digest,
                        )
                        if done:
                            tops = xfer.final_top_paths or xfer.top_paths
                            saved = [str(p) for p in tops if p.exists()]
                            print(
                                f"[{self.tag}] Saved {len(xfer.file_paths)} file(s) "
                                f"({_format_bytes(xfer.received)}) to {self.save_dir} (ready to paste!)",
                                flush=True,
                            )
                            if saved and self.on_complete is not None:
                                try:
                                    self.on_complete(saved)
                                except Exception as exc:
                                    print(f"[{self.tag}] on_complete error: {exc}", flush=True)
                        else:
                            print(f"[{self.tag}] Transfer #{tid} failed verification: {reason}", flush=True)
                    else:
                        xfer.cleanup_temps()
                        print(f"[{self.tag}] Transfer #{tid} aborted by sender (cleaned up).", flush=True)
                return True
        except Exception as exc:
            print(f"[{self.tag}] Error handling msg_type={msg_type}: {exc}", flush=True)
            return True

        return False

    def close_all(self) -> None:
        self._manifest_rx.clear()
        with self._lock:
            pending = list(self._active.values())
            self._active.clear()
        for xfer in pending:
            xfer.cleanup_temps()
