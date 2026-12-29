<p align="center">
  <img src="assets/banner.gif" alt="Mecawin — Mac ↔ Windows Cross-Link & Software KVM" width="100%" />
</p>

# Mecawin — Mac ↔ Windows Cross-Link & Software KVM

**Mecawin** is a low-latency, cross-platform Software KVM and 1-click link suite for sharing one mouse, keyboard, clipboard, and files between **macOS** and **Windows** over local Wi-Fi — paired with **1-click recovery for [`antico`](https://github.com/antikohza/antico)** and **Tailscale** after Wi-Fi restarts or sleep.

---

## Launch Film

<p align="center">
  <a href="assets/mecawin-launch.mp4">
    <img src="assets/mecawin-launch-preview.gif" alt="Mecawin Product Launch Film Preview" width="100%" />
  </a>
</p>

<p align="center">
  <a href="assets/mecawin-launch.mp4"><strong>Watch full 1080p 60fps MP4 with audio (<code>assets/mecawin-launch.mp4</code>)</strong></a>
</p>

> **Note on media size:** `assets/` contains ~47 MB of launch media (`mecawin-launch.mp4` ~36 MB, `mecawin-launch-preview.gif` ~8.8 MB, `banner.png` ~1.9 MB). App icons (`mac_icon.icns`, `win_icon.ico`) are under 64 KB; `mac_icon.iconset/` is the source set compiled into `mac_icon.icns`.

---

## Features

- **Seamless multi-monitor screen-edge switching** (`left`, `right`, `top`, `bottom`):
  - Uses `CGGetActiveDisplayList` on macOS and `EnumDisplayMonitors` on Windows so internal monitor borders never misfire — only the **outer edge** of your current display switches to the peer.
  - Proportional cursor handoff along the orthogonal axis, restoring your cursor when returning.
- **Hidden Host cursor while remote**:
  - Uses `SetsCursorInBackground` + `CGDisplayHideCursor` + `CGAssociateMouseAndMouseCursorPosition(False)` on macOS so the Host cursor vanishes cleanly while controlling Windows.
- **Sub-pixel trackpad & mouse smoothing**:
  - Streams coalesced `(dx, dy)` over **UDP (`24801`)** for smooth motion without TCP head-of-line blocking.
- **Full keyboard + `Cmd ↔ Ctrl` auto-mapping**:
  - Canonical keycode translation across macOS `CGKeyCode` and Windows `VK_*` codes (`--no-swap-cmd` to disable), including `RETURN` vs `KP_ENTER`, ISO/lock keys, and `AltGr` protection.
- **Optional PSK pairing & authenticated UDP**:
  - Generate a 32-byte URL-safe key with `python run.py pair` (saved to `~/.mecawin/psk`, mode `0600`) for challenge/response TCP auth and replay-protected authenticated UDP mouse moves.
- **Atomic clipboard text, image & file sharing**:
  - Copy text, images, or files/folders across screen transitions (saved to `~/Downloads/Macwin/`).
  - Writes to `.part` temp files, verifies sizes/SHA-256 digests, renames on conflict instead of overwriting, and cleans up orphaned partials automatically.
  - Rejects path traversal (`..`), Windows reserved names, colons, and NUL bytes.
- **Dedicated discovery, heartbeat & reconnect**:
  - Client broadcasts a UDP presence beacon on port **`24802`** (never collides with UDP moves on `24801`).
  - Priority `PING`/`PONG` heartbeat (`3s` interval) + OS TCP keepalive clears zombie sockets after Wi-Fi sleep/restart.
- **Persistent config, rotating logs & `doctor` diagnostics**:
  - Reads defaults from `~/.mecawin/config.json` (CLI overrides config), writes rotating logs to `~/.mecawin/logs/mecawin.log` (5 MiB × 3 backups).
  - `python run.py doctor` / `status` checks KVM ports, local/remote `antico` `/healthz`, delegates to `antico doctor --json` when installed, checks token file permissions (never prints secrets), macOS permissions, and Tailscale peer status.

---

## Architecture & Ports

| Channel | Protocol / Port | Purpose |
| :--- | :--- | :--- |
| KVM Control, Input, Auth & Files | TCP `24800` (`TCP_NODELAY`) | `HELLO`, PSK auth, `ENTER`/`LEAVE`, clicks, scroll, keystrokes, `PING`/`PONG`, chunked clipboard & files |
| KVM Mouse Motion | UDP `24801` | Coalesced `(dx, dy)` mouse deltas (optionally authenticated via HKDF-derived key) |
| LAN Auto-Discovery Beacon | UDP `24802` | Client LAN presence broadcast (`port + 2` when using custom `--port`) |
| `antico` Daemon (Windows) | TCP `127.0.0.1:8765` + Tailscale `443` | Zero-dep Rust remote node daemon (`AnticoDaemon` task + `tailscale serve`) |
| `antico-boot` Pre-Login (optional) | TCP `127.0.0.1:8767` + Tailscale `8443` | Headless `SYSTEM` boot task reachable before Windows sign-in |

---

## Configuration & Pairing

### Persistent config (`~/.mecawin/config.json`)
CLI flags always override values loaded from `~/.mecawin/config.json`:

```json
{
  "peer_ip": null,
  "bind_host": null,
  "port": 24800,
  "edge": "left",
  "speed": 1.0,
  "swap_cmd": null,
  "invert_scroll": false,
  "psk_file": "~/.mecawin/psk",
  "enable_snap_hotkey": false,
  "enable_image_clipboard": true,
  "antico_port": 8765,
  "antico_boot_port": 8767,
  "antico_config": null,
  "antico_peer_url": null,
  "log_file": null,
  "log_level": "INFO"
}
```

### PSK Pairing (Recommended)
Generate a shared secret on one machine and copy it to the peer's `~/.mecawin/psk`:

```bash
python run.py pair                # creates ~/.mecawin/psk (mode 0600)
python run.py pair --force --print
```

You can also pass `--psk <key>`, `--psk-file <path>`, or set the `MACWIN_PSK` environment variable. Pass `--no-psk` to disable PSK even if `~/.mecawin/psk` exists.

---

## Pairing with `antico` & Tailscale

1. **Install `antico` on Windows** (via [`antico-setup-windows-x64.exe`](https://github.com/antikohza/antico/releases/latest)).
   - Binds strictly to `http://127.0.0.1:8765` and registers the `AnticoDaemon` scheduled task (plus optional `antico-boot` on `8767`).
2. **Automatic recovery in `Start-Win-Mac-Link.ps1`**:
   - Stops stale KVM client processes only (never terminates `antico-boot` on `-RestartAntico`).
   - Checks `http://127.0.0.1:8765/healthz`; if down, starts `AnticoDaemon` (or `antico.exe serve` with logs under `%USERPROFILE%\.mecawin\logs\antico_start.log`).
   - Inspects `tailscale serve status --json` first and only adds missing routes (never clobbers unrelated routes); prints actionable remediation if operator/admin rights are needed.
   - Launches `run.py client` (or `lan-kvm.exe client`) with Python >=3.9 verification.
3. **KVM fallback over Tailscale** (if Wi-Fi router uses AP isolation):
   ```bash
   .venv/bin/python -u run.py host --host <tailscale-ip> --edge left
   ```
4. **Health check (`doctor` / `status`)**:
   ```bash
   python run.py doctor --peer-ip <peer-ip> --peer-url https://<node>.<tailnet>.ts.net --json
   python run.py status
   ```
5. **Autostart (LaunchAgent / Scheduled Task)**:
   ```bash
   python run.py autostart install --dry-run
   python run.py autostart install
   python run.py autostart uninstall
   ```

---

## Directory Structure

```text
mecawin/
├── README.md
├── pyproject.toml
├── .gitignore
├── .github/workflows/ci.yml      # GitHub Actions CI (py_compile + tests + launcher checks)
├── run.py
├── make_icons.py                 # Optional icon generator (requires `.[icons]`)
├── Start-Win-Mac-Link.command    # Mac 1-click launcher (PID file + Quartz/perm preflight + doctor)
├── Start-Win-Mac-Link.ps1        # Windows 1-click antico + Tailscale + KVM client launcher
├── Start-Win-Mac-Link.bat        # Windows batch wrapper (pauses on error when double-clicked)
├── tests/
│   └── stress_test.py            # Zero-dep unit + concurrency + soak stress test suite
├── assets/
│   ├── mac_icon.icns
│   ├── win_icon.ico
│   └── ...                       # Launch media (~47 MB)
└── lan_kvm/
    ├── __init__.py               # __version__ = "0.2.0"
    ├── config.py                 # ~/.mecawin/config.json loader (BOM-safe) + PSK helpers
    ├── logging_util.py           # RotatingFileHandler (5 MiB x 3) + stderr logging
    ├── security.py               # PSK challenge/response auth + HKDF + authenticated UDP
    ├── antico_link.py            # antico config/binary/doctor/token & Tailscale diagnostics
    ├── cli.py                    # host / client / doctor / status / pair / autostart CLI
    ├── protocol.py               # Binary wire framing, chunked clipboard, PING/PONG, keepalive
    ├── file_transfer.py          # Atomic chunked transfer + SHA-256 + traversal guards
    ├── keymap.py                 # Canonical <-> macOS CGKeyCode & Windows VK_*
    ├── clipboard.py              # Text, image & file clipboard with Win32 retry + GlobalFree
    ├── discovery.py              # UDP beacon (port+2) + Tailscale/LAN subnet fallback
    ├── os_mac.py                 # Quartz CGEventTap capture, CGEventPost inject & permission checks
    ├── os_win.py                 # ctypes WH_MOUSE_LL/WH_KEYBOARD_LL & SendInput
    ├── host.py                   # Per-session Host state machine + non-blocking hooks + reconnect
    └── client.py                 # Per-session Client listener + priority writer + auth
```

---

## Setup

### 1. macOS (Host)
```bash
cd mecawin
uv venv
uv pip install pyobjc-framework-Quartz
# Optional (only to regenerate icons via make_icons.py):
uv pip install -e ".[icons]"
```
Grant **Accessibility** and **Input Monitoring** in **System Settings → Privacy & Security** to your terminal app and/or the Python binary inside `.venv` (and to `Win-Mac Link.app` if you wrap `Start-Win-Mac-Link.command` as an app).

To create a clickable **`Win-Mac Link.app`** on macOS:
1. Open **Automator** → **New Document** → **Application**.
2. Add **Run Shell Script**: `exec "/path/to/mecawin/Start-Win-Mac-Link.command"`
3. Save as **`Win-Mac Link.app`** in `/Applications/` (optionally paste `assets/mac_icon.icns` onto its **Get Info** icon).

### 2. Windows (Client)
Requires **Python 3.9+** with **zero** third-party pip packages. Allow inbound ports on **Private** networks in Admin PowerShell:
```powershell
New-NetFirewallRule -DisplayName "Mecawin-TCP" -Direction Inbound -Protocol TCP -LocalPort 24800 -Action Allow -Profile Private
New-NetFirewallRule -DisplayName "Mecawin-UDP-Moves" -Direction Inbound -Protocol UDP -LocalPort 24801 -Action Allow -Profile Private
New-NetFirewallRule -DisplayName "Mecawin-UDP-Discovery" -Direction Inbound -Protocol UDP -LocalPort 24802 -Action Allow -Profile Private
```
> **Tailscale / Public Wi-Fi note:** Tailscale's virtual adapter is often classified as **Private** or **Public** depending on Windows settings. If connecting strictly over Tailscale and blocked by the firewall, add the rule scoped to your Tailscale interface/profile (`-InterfaceAlias "Tailscale"` or `-Profile Private,Public` restricted with `-RemoteAddress 100.64.0.0/10`).

---

## Usage

- **Windows:** double-click **`Start-Win-Mac-Link.bat`** (or run `.\Start-Win-Mac-Link.ps1`). Flags: `-Port <n>`, `-AnticoPort <n>`, `-AnticoBootPort <n>`, `-RestartAntico`, `-NoKvm`, `-NoBeacon`, `-Bind <ip>`, `-PskFile <path>`, `-LogFile <path>`.
- **Mac:** double-click **`Start-Win-Mac-Link.command`** (or `Win-Mac Link.app`). Extra arguments are forwarded to `run.py host` (e.g. `./Start-Win-Mac-Link.command --edge right --speed 1.2`).
- **Optional screenshot hotkey:** disabled by default so `Cmd+,` and `Cmd+'` are never hijacked. Enable explicitly via `--enable-snap-hotkey` (or `enable_snap_hotkey: true` in `~/.mecawin/config.json`, plus `MACWIN_ENABLE_SNAP=1` for launcher auto-start).
- **Switch Mac ↔ Windows:** move cursor past the configured screen edge, or press **`Ctrl + Option + S`** (Mac) / **`Ctrl + Alt + S`** (Windows).
- **Version:** `python run.py --version`
- **Stress test:**
  ```bash
  python3 tests/stress_test.py
  ```
