"""CLI entrypoint for Mecawin (LAN-KVM)."""

from __future__ import annotations

import argparse
import inspect
import logging
import math
import os
import subprocess
import sys
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from . import __version__
from .antico_link import run_doctor
from .config import (
    DEFAULT_CONFIG_PATH,
    DEFAULT_PSK_PATH,
    generate_and_save_psk,
    load_config_with_status,
    resolve_psk,
)
from .logging_util import setup_logging
from .protocol import DEFAULT_PORT

log = logging.getLogger(__name__)

MAX_KVM_PORT = 65533  # TCP=port, UDP moves=port+1, UDP discovery=port+2


def _validate_kvm_port(port: int) -> None:
    if isinstance(port, bool) or not (1 <= port <= MAX_KVM_PORT):
        print(
            f"Error: --port must be between 1 and {MAX_KVM_PORT} "
            f"(UDP moves use port+1 and discovery uses port+2); got {port}.",
            file=sys.stderr,
        )
        sys.exit(2)


def _validate_speed(speed: float) -> None:
    if isinstance(speed, bool) or not math.isfinite(speed) or speed <= 0:
        print(
            f"Error: --speed must be a finite number > 0; got {speed!r}.",
            file=sys.stderr,
        )
        sys.exit(2)


def _validate_single_port(port: int | None, flag: str) -> None:
    if port is None:
        return
    if isinstance(port, bool) or not (1 <= port <= 65535):
        print(f"Error: {flag} must be between 1 and 65535; got {port}.", file=sys.stderr)
        sys.exit(2)


def _filter_kwargs(cls: type, kwargs: dict[str, Any]) -> dict[str, Any]:
    """Pass only kwargs supported by target constructor (handles optional features cleanly)."""
    try:
        sig = inspect.signature(cls.__init__)
    except (TypeError, ValueError):
        return kwargs
    params = sig.parameters
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return kwargs
    return {k: v for k, v in kwargs.items() if k in params}


def _add_logging_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--log-file", default=argparse.SUPPRESS, help="Path to rotating log file.")
    p.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        default=argparse.SUPPRESS,
        help="Logging verbosity (default: INFO).",
    )


def _add_doctor_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--port", type=int, default=argparse.SUPPRESS, help=f"KVM TCP port (default {DEFAULT_PORT}).")
    p.add_argument("--peer-ip", default=argparse.SUPPRESS, help="Optional remote KVM peer IP to probe via TCP.")
    p.add_argument("--peer-url", default=argparse.SUPPRESS, help="Remote antico URL (e.g. https://node.tailnet.ts.net).")
    p.add_argument(
        "--config",
        dest="antico_config",
        default=argparse.SUPPRESS,
        help="Path to antico config.json (default ~/.antico/config.json).",
    )
    p.add_argument(
        "--mecawin-config",
        default=argparse.SUPPRESS,
        help=f"Path to Mecawin config.json (default {DEFAULT_CONFIG_PATH}).",
    )
    p.add_argument(
        "--antico-port",
        type=int,
        default=argparse.SUPPRESS,
        help="Local antico port override (defaults to antico config.json port, else 8765).",
    )
    p.add_argument(
        "--antico-boot-port",
        type=int,
        default=argparse.SUPPRESS,
        help="Local antico-boot port override (defaults to antico config.json boot_port, else 8767).",
    )
    p.add_argument("--json", action="store_true", help="Emit structured JSON output.")
    _add_logging_args(p)


def _render_launchagent_plist(
    *,
    label: str,
    python_exe: str,
    repo_root: Path,
    role: str,
    port: int,
    edge: str,
    peer_ip: str | None,
) -> str:
    args = [python_exe, "-u", str(repo_root / "run.py"), role, "--port", str(port)]
    if role == "host":
        args.extend(["--edge", edge])
        if peer_ip:
            args.extend(["--host", peer_ip])
    arg_xml = "\n".join(f"        <string>{xml_escape(a)}</string>" for a in args)
    log_dir = Path.home() / ".mecawin" / "logs"
    out_log = log_dir / "launchd.out.log"
    err_log = log_dir / "launchd.err.log"
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{xml_escape(label)}</string>
    <key>ProgramArguments</key>
    <array>
{arg_xml}
    </array>
    <key>WorkingDirectory</key>
    <string>{xml_escape(str(repo_root))}</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>StandardOutPath</key>
    <string>{xml_escape(str(out_log))}</string>
    <key>StandardErrorPath</key>
    <string>{xml_escape(str(err_log))}</string>
</dict>
</plist>
"""


def _render_windows_task_xml(
    *,
    python_exe: str,
    repo_root: Path,
    role: str,
    port: int,
    edge: str,
    peer_ip: str | None,
) -> str:
    cmd_args = [f'-u "{repo_root / "run.py"}"', role, "--port", str(port)]
    if role == "host":
        cmd_args.extend(["--edge", edge])
        if peer_ip:
            cmd_args.extend(["--host", peer_ip])
    joined = " ".join(cmd_args)
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>3</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{xml_escape(python_exe)}</Command>
      <Arguments>{xml_escape(joined)}</Arguments>
      <WorkingDirectory>{xml_escape(str(repo_root))}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


def _handle_autostart(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    platform = args.platform
    if platform == "auto":
        if sys.platform == "darwin":
            platform = "macos"
        elif sys.platform == "win32":
            platform = "windows"
        else:
            print("Error: autostart only supports macOS and Windows (pass --platform to preview).", file=sys.stderr)
            return 2

    role = args.role if args.role != "auto" else ("host" if platform == "macos" else "client")
    port = getattr(args, "port", cfg["port"])
    _validate_kvm_port(port)
    edge = getattr(args, "edge", cfg["edge"])
    peer_ip = getattr(args, "peer_ip", cfg["peer_ip"])
    repo_root = Path(__file__).resolve().parent.parent
    python_exe = sys.executable

    if platform == "macos":
        label = args.label or f"com.mecawin.{role}"
        plist_path = Path.home() / "Library" / "LaunchAgents" / f"{label}.plist"
        plist_xml = _render_launchagent_plist(
            label=label,
            python_exe=python_exe,
            repo_root=repo_root,
            role=role,
            port=port,
            edge=edge,
            peer_ip=peer_ip,
        )
        uid = os.getuid() if hasattr(os, "getuid") else 0
        if args.action == "install":
            if args.dry_run:
                print(plist_xml)
                print(f"# Target: {plist_path}")
                print(f"# Load:   launchctl bootstrap gui/{uid} {plist_path}")
                return 0
            plist_path.parent.mkdir(parents=True, exist_ok=True)
            (Path.home() / ".mecawin" / "logs").mkdir(parents=True, exist_ok=True)
            plist_path.write_text(plist_xml, encoding="utf-8")
            print(f"Wrote {plist_path}")
            if sys.platform == "darwin":
                subprocess.run(
                    ["launchctl", "bootout", f"gui/{uid}/{label}"],
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
                rc = subprocess.run(["launchctl", "bootstrap", f"gui/{uid}", str(plist_path)], check=False).returncode
                if rc != 0:
                    print(f"Warning: launchctl bootstrap exited {rc}. Run manually:", file=sys.stderr)
                    print(f"  launchctl bootstrap gui/{uid} {plist_path}", file=sys.stderr)
                    return rc
                print(f"Loaded LaunchAgent {label}")
            else:
                print(f"Next (on macOS): launchctl bootstrap gui/<uid> {plist_path}")
            return 0
        else:
            if args.dry_run:
                print(f"# Would unload {label} and delete {plist_path}")
                return 0
            if sys.platform == "darwin":
                subprocess.run(
                    ["launchctl", "bootout", f"gui/{uid}/{label}"],
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
            if plist_path.exists():
                plist_path.unlink()
                print(f"Removed {plist_path}")
            else:
                print(f"No LaunchAgent found at {plist_path}")
            return 0

    # Windows Scheduled Task
    task_name = args.label or f"Mecawin{role.capitalize()}"
    xml_path = Path.home() / ".mecawin" / f"{task_name}.xml"
    task_xml = _render_windows_task_xml(
        python_exe=python_exe,
        repo_root=repo_root,
        role=role,
        port=port,
        edge=edge,
        peer_ip=peer_ip,
    )
    if args.action == "install":
        if args.dry_run:
            print(task_xml)
            print(f"# Target: {xml_path}")
            print(f'# Create: schtasks /Create /TN "{task_name}" /XML "{xml_path}" /F')
            return 0
        xml_path.parent.mkdir(parents=True, exist_ok=True)
        xml_path.write_text(task_xml, encoding="utf-16")
        print(f"Wrote {xml_path}")
        if sys.platform == "win32":
            rc = subprocess.run(
                ["schtasks", "/Create", "/TN", task_name, "/XML", str(xml_path), "/F"],
                check=False,
            ).returncode
            if rc != 0:
                print(f"Warning: schtasks /Create exited {rc}. Run manually:", file=sys.stderr)
                print(f'  schtasks /Create /TN "{task_name}" /XML "{xml_path}" /F', file=sys.stderr)
                return rc
            print(f"Registered Scheduled Task {task_name}")
        else:
            print(f'Next (on Windows): schtasks /Create /TN "{task_name}" /XML "{xml_path}" /F')
        return 0

    if args.dry_run:
        print(f'# Would run: schtasks /Delete /TN "{task_name}" /F')
        return 0
    if sys.platform == "win32":
        rc = subprocess.run(["schtasks", "/Delete", "/TN", task_name, "/F"], check=False).returncode
        if rc != 0:
            return rc
    if xml_path.exists():
        xml_path.unlink()
    print(f"Uninstalled Scheduled Task {task_name}")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lan-kvm",
        description="Cross-platform Software KVM (macOS <-> Windows) paired with antico over Tailscale.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--config",
        dest="mecawin_config",
        default=argparse.SUPPRESS,
        help=f"Path to Mecawin config.json (default {DEFAULT_CONFIG_PATH}).",
    )
    _add_logging_args(parser)

    sub = parser.add_subparsers(dest="mode", required=True)

    p_host = sub.add_parser("host", help="Run on the machine with the physical mouse & keyboard.")
    p_host.add_argument(
        "--config",
        dest="mecawin_config",
        default=argparse.SUPPRESS,
        help=f"Path to Mecawin config.json (default {DEFAULT_CONFIG_PATH}).",
    )
    p_host.add_argument(
        "--host",
        dest="peer_ip",
        default=argparse.SUPPRESS,
        help="Client IP address (if omitted, auto-discovers on LAN via UDP broadcast).",
    )
    p_host.add_argument("--bind", dest="bind_host", default=argparse.SUPPRESS, help="Local bind IP/interface.")
    p_host.add_argument("--port", type=int, default=argparse.SUPPRESS, help=f"TCP port (default {DEFAULT_PORT}).")
    p_host.add_argument(
        "--edge",
        choices=["left", "right", "top", "bottom"],
        default=argparse.SUPPRESS,
        help="Screen edge that switches control to the Client (default: left).",
    )
    p_host.add_argument(
        "--no-swap-cmd",
        action="store_true",
        help="Do not swap Cmd/Win and Ctrl when Host and Client run different OSes.",
    )
    p_host.add_argument(
        "--speed",
        type=float,
        default=argparse.SUPPRESS,
        help="Cursor speed multiplier on the remote screen (default: 1.0).",
    )
    p_host.add_argument(
        "--invert-scroll",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Invert scroll direction on the remote screen.",
    )
    p_host.add_argument("--psk", default=argparse.SUPPRESS, help="Pre-shared key for session/UDP authentication.")
    p_host.add_argument("--psk-file", default=argparse.SUPPRESS, help=f"Path to PSK file (default {DEFAULT_PSK_PATH} if present).")
    p_host.add_argument("--no-psk", action="store_true", help="Disable PSK even if ~/.mecawin/psk exists.")
    p_host.add_argument(
        "--enable-snap-hotkey",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Enable optional laptop-snap screenshot hotkey (off by default).",
    )
    p_host.add_argument(
        "--no-image-clipboard",
        action="store_true",
        help="Disable image clipboard syncing across screen transitions.",
    )
    _add_logging_args(p_host)

    p_client = sub.add_parser("client", help="Run on the machine to be controlled remotely.")
    p_client.add_argument(
        "--config",
        dest="mecawin_config",
        default=argparse.SUPPRESS,
        help=f"Path to Mecawin config.json (default {DEFAULT_CONFIG_PATH}).",
    )
    p_client.add_argument("--bind", dest="bind_host", default=argparse.SUPPRESS, help="Local bind IP/interface.")
    p_client.add_argument("--port", type=int, default=argparse.SUPPRESS, help=f"TCP port (default {DEFAULT_PORT}).")
    p_client.add_argument("--no-beacon", action="store_true", help="Disable UDP auto-discovery beacon.")
    p_client.add_argument("--psk", default=argparse.SUPPRESS, help="Pre-shared key for session/UDP authentication.")
    p_client.add_argument("--psk-file", default=argparse.SUPPRESS, help=f"Path to PSK file (default {DEFAULT_PSK_PATH} if present).")
    p_client.add_argument("--no-psk", action="store_true", help="Disable PSK even if ~/.mecawin/psk exists.")
    p_client.add_argument(
        "--no-image-clipboard",
        action="store_true",
        help="Disable image clipboard syncing.",
    )
    _add_logging_args(p_client)

    p_doc = sub.add_parser("doctor", help="Check Mecawin KVM port, antico daemon health, and Tailscale status.")
    _add_doctor_args(p_doc)

    p_status = sub.add_parser("status", help="Concise status summary (alias for compact doctor).")
    _add_doctor_args(p_status)

    p_pair = sub.add_parser("pair", help="Generate and save a 32-byte URL-safe PSK (~/.mecawin/psk, chmod 0600).")
    p_pair.add_argument("--output", default=str(DEFAULT_PSK_PATH), help=f"Target PSK path (default {DEFAULT_PSK_PATH}).")
    p_pair.add_argument("--force", action="store_true", help="Overwrite existing PSK file.")
    p_pair.add_argument(
        "--print",
        dest="print_key",
        action="store_true",
        help="Print the generated PSK to stdout (never written to logs).",
    )
    _add_logging_args(p_pair)

    p_auto = sub.add_parser("autostart", help="Install or uninstall macOS LaunchAgent / Windows Scheduled Task.")
    p_auto.add_argument("action", choices=["install", "uninstall"], help="Install or remove autostart unit.")
    p_auto.add_argument("--platform", choices=["auto", "macos", "windows"], default="auto")
    p_auto.add_argument("--role", choices=["auto", "host", "client"], default="auto")
    p_auto.add_argument("--port", type=int, default=argparse.SUPPRESS)
    p_auto.add_argument("--edge", choices=["left", "right", "top", "bottom"], default=argparse.SUPPRESS)
    p_auto.add_argument("--peer-ip", dest="peer_ip", default=argparse.SUPPRESS)
    p_auto.add_argument("--label", default=None, help="Custom LaunchAgent label or Task name.")
    p_auto.add_argument("--dry-run", action="store_true", help="Print generated manifest and commands without applying.")
    _add_logging_args(p_auto)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = _build_parser()
    args = parser.parse_args(argv)

    cfg_path = getattr(args, "mecawin_config", None)
    cfg, cfg_status, cfg_error = load_config_with_status(cfg_path)

    log_file = getattr(args, "log_file", cfg.get("log_file"))
    log_level = getattr(args, "log_level", cfg.get("log_level") or "INFO")
    setup_logging(log_file=log_file, level=log_level)

    if cfg_status == "corrupt":
        log.warning("Mecawin config is corrupt (%s); falling back to defaults/CLI flags.", cfg_error)

    if args.mode == "pair":
        try:
            saved = generate_and_save_psk(args.output, force=args.force)
        except (FileExistsError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            sys.exit(1)
        if args.print_key:
            print(saved.read_text(encoding="utf-8").strip())
        else:
            print(f"Saved new PSK to {saved} (mode 0600). Copy it to the peer's {DEFAULT_PSK_PATH}.")
        return

    if args.mode == "autostart":
        sys.exit(_handle_autostart(args, cfg))

    if args.mode in ("doctor", "status"):
        kvm_port = getattr(args, "port", cfg.get("port", DEFAULT_PORT))
        _validate_kvm_port(kvm_port)
        antico_port = getattr(args, "antico_port", None)
        antico_boot_port = getattr(args, "antico_boot_port", None)
        _validate_single_port(antico_port, "--antico-port")
        _validate_single_port(antico_boot_port, "--antico-boot-port")
        code = run_doctor(
            kvm_port=kvm_port,
            peer_ip=getattr(args, "peer_ip", cfg.get("peer_ip")),
            peer_url=getattr(args, "peer_url", cfg.get("antico_peer_url")),
            config_path=getattr(args, "antico_config", cfg.get("antico_config")),
            local_port=antico_port,
            boot_port=antico_boot_port,
            as_json=args.json,
            concise=(args.mode == "status"),
        )
        sys.exit(code)

    if args.mode == "host":
        port = getattr(args, "port", cfg.get("port", DEFAULT_PORT))
        speed = getattr(args, "speed", cfg.get("speed", 1.0))
        _validate_kvm_port(port)
        _validate_speed(speed)
        peer_ip = getattr(args, "peer_ip", cfg.get("peer_ip"))
        bind_host = getattr(args, "bind_host", cfg.get("bind_host"))
        edge = getattr(args, "edge", cfg.get("edge", "left"))
        swap = False if args.no_swap_cmd else cfg.get("swap_cmd")
        invert_scroll = bool(getattr(args, "invert_scroll", cfg.get("invert_scroll", False)))
        enable_snap = bool(getattr(args, "enable_snap_hotkey", cfg.get("enable_snap_hotkey", False)))
        enable_img_clip = (
            False if args.no_image_clipboard else bool(cfg.get("enable_image_clipboard", True))
        )

        psk: str | None = None
        if not args.no_psk:
            try:
                psk = resolve_psk(
                    psk=getattr(args, "psk", cfg.get("psk")),
                    psk_file=getattr(args, "psk_file", cfg.get("psk_file")),
                )
            except (FileNotFoundError, OSError) as exc:
                print(f"Error: {exc}", file=sys.stderr)
                sys.exit(2)

        from .host import KvmHost

        host_kwargs = _filter_kwargs(
            KvmHost,
            {
                "peer_ip": peer_ip,
                "bind_host": bind_host,
                "port": port,
                "edge": edge,
                "swap_cmd": swap,
                "speed": speed,
                "invert_scroll": invert_scroll,
                "psk": psk,
                "enable_snap_hotkey": enable_snap,
                "enable_image_clipboard": enable_img_clip,
            },
        )
        KvmHost(**host_kwargs).run()
        return

    if args.mode == "client":
        port = getattr(args, "port", cfg.get("port", DEFAULT_PORT))
        _validate_kvm_port(port)
        bind_host = getattr(args, "bind_host", cfg.get("bind_host"))
        enable_img_clip = (
            False if args.no_image_clipboard else bool(cfg.get("enable_image_clipboard", True))
        )

        psk = None
        if not args.no_psk:
            try:
                psk = resolve_psk(
                    psk=getattr(args, "psk", cfg.get("psk")),
                    psk_file=getattr(args, "psk_file", cfg.get("psk_file")),
                )
            except (FileNotFoundError, OSError) as exc:
                print(f"Error: {exc}", file=sys.stderr)
                sys.exit(2)

        from .client import KvmClient

        client_kwargs = _filter_kwargs(
            KvmClient,
            {
                "port": port,
                "beacon": not args.no_beacon,
                "bind_host": bind_host,
                "psk": psk,
                "enable_image_clipboard": enable_img_clip,
            },
        )
        KvmClient(**client_kwargs).run()


if __name__ == "__main__":
    main()
