"""Persistent configuration and PSK management for Mecawin (~/.mecawin/)."""

from __future__ import annotations

import json
import logging
import os
import secrets
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

MECAWIN_HOME = Path.home() / ".mecawin"
DEFAULT_CONFIG_PATH = MECAWIN_HOME / "config.json"
DEFAULT_PSK_PATH = MECAWIN_HOME / "psk"

DEFAULTS: dict[str, Any] = {
    "peer_ip": None,
    "bind_host": None,
    "port": 24800,
    "edge": "left",
    "speed": 1.0,
    "swap_cmd": None,
    "invert_scroll": False,
    "psk": None,
    "psk_file": None,
    "enable_snap_hotkey": False,
    "enable_image_clipboard": True,
    "antico_port": 8765,
    "antico_boot_port": 8767,
    "antico_config": None,
    "antico_peer_url": None,
    "log_file": None,
    "log_level": "INFO",
}


def load_config_with_status(
    config_path: str | Path | None = None,
) -> tuple[dict[str, Any], str, str | None]:
    """Load ~/.mecawin/config.json (BOM-safe).

    Returns ``(config, status, error)`` where ``status`` is one of
    ``"ok"``, ``"missing"``, or ``"corrupt"``.
    Corrupt/unreadable files emit a warning instead of masquerading as missing.
    """
    path = Path(config_path).expanduser() if config_path else DEFAULT_CONFIG_PATH
    cfg = dict(DEFAULTS)
    if not path.exists():
        return cfg, "missing", None
    if not path.is_file():
        msg = f"Config path is not a regular file: {path}"
        log.warning(msg)
        return cfg, "corrupt", msg
    try:
        raw = path.read_text(encoding="utf-8-sig")
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        msg = f"Failed to parse config {path}: {exc}"
        log.warning(msg)
        return cfg, "corrupt", msg
    if not isinstance(data, dict):
        msg = f"Config {path} must contain a JSON object at top level."
        log.warning(msg)
        return cfg, "corrupt", msg
    cfg.update(data)
    return cfg, "ok", None


def load_config(config_path: str | Path | None = None) -> dict[str, Any]:
    """Return merged Mecawin config dict (falls back to defaults with warning on error)."""
    cfg, _status, _err = load_config_with_status(config_path)
    return cfg


def resolve_psk(
    *,
    psk: str | None = None,
    psk_file: str | Path | None = None,
    env_var: str = "MACWIN_PSK",
    use_default_file: bool = True,
) -> str | None:
    """Resolve a shared PSK from explicit value, env var, or file without logging it."""
    if psk is not None:
        val = psk.strip()
        return val or None

    env_val = os.environ.get(env_var)
    if env_val:
        val = env_val.strip()
        if val:
            return val

    candidate_path: Path | None = None
    if psk_file:
        candidate_path = Path(psk_file).expanduser()
        if not candidate_path.is_file():
            raise FileNotFoundError(f"PSK file not found: {candidate_path}")
    elif use_default_file and DEFAULT_PSK_PATH.is_file():
        candidate_path = DEFAULT_PSK_PATH

    if candidate_path is None:
        return None

    try:
        val = candidate_path.read_text(encoding="utf-8-sig").strip()
    except OSError as exc:
        raise OSError(f"Failed to read PSK file {candidate_path}: {exc}") from exc
    return val or None


def generate_and_save_psk(
    path: str | Path | None = None,
    *,
    force: bool = False,
) -> Path:
    """Generate a 32-byte URL-safe PSK and save it with chmod 0600 permissions."""
    target = Path(path).expanduser() if path else DEFAULT_PSK_PATH
    if target.exists() and not force:
        raise FileExistsError(f"PSK file already exists at {target} (use --force to overwrite).")

    target.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(target.parent, 0o700)
        except OSError:
            pass

    token = secrets.token_urlsafe(32)
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if force else os.O_EXCL)
    fd = os.open(str(target), flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(token + "\n")
    except Exception:
        try:
            target.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    if os.name == "posix":
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
    return target
