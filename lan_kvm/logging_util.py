"""Structured rotating file + stderr logging for Mecawin."""

from __future__ import annotations

import logging
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

DEFAULT_LOG_DIR = Path.home() / ".mecawin" / "logs"
DEFAULT_LOG_FILE = DEFAULT_LOG_DIR / "mecawin.log"
MAX_LOG_BYTES = 5 * 1024 * 1024  # 5 MiB
BACKUP_COUNT = 3

_HANDLER_TAG = "_mecawin_managed"


def _resolve_level(level: str | int | None) -> int:
    if isinstance(level, int):
        return level
    name = (level or "INFO").strip().upper()
    return getattr(logging, name, logging.INFO)


def setup_logging(
    log_file: str | Path | None = None,
    level: str | int = "INFO",
    *,
    stderr: bool = True,
) -> Path | None:
    """Configure rotating file logs (5 MiB x 3) and clean stderr logging.

    Safe to call multiple times: replaces previously managed handlers on the
    ``lan_kvm`` logger instead of duplicating log lines.
    """
    log_level = _resolve_level(level)
    logger = logging.getLogger("lan_kvm")
    logger.setLevel(log_level)
    logger.propagate = False

    for existing in list(logger.handlers):
        if getattr(existing, _HANDLER_TAG, False):
            logger.removeHandler(existing)
            try:
                existing.close()
            except Exception:
                pass

    resolved_path: Path | None = None
    target = Path(log_file).expanduser() if log_file else DEFAULT_LOG_FILE
    file_error: Exception | None = None
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        fh = RotatingFileHandler(
            str(target),
            maxBytes=MAX_LOG_BYTES,
            backupCount=BACKUP_COUNT,
            encoding="utf-8",
        )
        fh.setLevel(log_level)
        fh.setFormatter(
            logging.Formatter(
                fmt="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            )
        )
        setattr(fh, _HANDLER_TAG, True)
        logger.addHandler(fh)
        resolved_path = target
    except OSError as exc:
        file_error = exc

    if stderr:
        sh = logging.StreamHandler(sys.stderr)
        sh.setLevel(log_level)
        sh.setFormatter(
            logging.Formatter(
                fmt="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
                datefmt="%H:%M:%S",
            )
        )
        setattr(sh, _HANDLER_TAG, True)
        logger.addHandler(sh)

    if file_error is not None:
        logger.warning("File logging disabled (%s): %s", target, file_error)

    return resolved_path
