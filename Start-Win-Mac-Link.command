#!/bin/bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"

STATE_DIR="$HOME/.mecawin"
PID_FILE="$STATE_DIR/host.pid"
mkdir -p "$STATE_DIR"

# Pick Python consistently across doctor, preflight, and exec
if [ -x "$DIR/.venv/bin/python" ]; then
    PYTHON="$DIR/.venv/bin/python"
elif command -v python3 >/dev/null 2>&1; then
    PYTHON="$(command -v python3)"
else
    echo "ERROR: Python 3.9+ not found (.venv/bin/python or python3)." >&2
    exit 1
fi

echo "=== Cleaning up any previous Mecawin host process ==="
if [ -f "$PID_FILE" ]; then
    OLD_PID="$(tr -d '[:space:]' < "$PID_FILE" || true)"
    if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null; then
        OLD_CMD="$(ps -p "$OLD_PID" -o command= 2>/dev/null || true)"
        if printf '%s' "$OLD_CMD" | grep -Eq '(run\.py|lan_kvm\.cli|lan-kvm).*host'; then
            echo "Stopping existing host PID $OLD_PID..."
            kill -TERM "$OLD_PID" 2>/dev/null || true
            for _ in $(seq 1 20); do
                if ! kill -0 "$OLD_PID" 2>/dev/null; then
                    break
                fi
                sleep 0.25
            done
            if kill -0 "$OLD_PID" 2>/dev/null; then
                echo "Host PID $OLD_PID did not exit in 5s; sending KILL..."
                kill -KILL "$OLD_PID" 2>/dev/null || true
            fi
        fi
    fi
    rm -f "$PID_FILE"
fi

echo "=== Preflight: checking Quartz and macOS permissions ==="
if ! "$PYTHON" -c "import Quartz" >/dev/null 2>&1; then
    echo "ERROR: pyobjc-framework-Quartz is not importable by $PYTHON." >&2
    echo "Install it with: uv pip install pyobjc-framework-Quartz" >&2
    exit 1
fi

"$PYTHON" -c '
try:
    from lan_kvm.os_mac import check_macos_permissions
    perms = check_macos_permissions()
    if not perms.get("accessibility"):
        print("WARNING: Accessibility permission missing for this terminal/Python.")
        print("  System Settings -> Privacy & Security -> Accessibility")
    if not perms.get("input_monitoring"):
        print("WARNING: Input Monitoring permission missing for this terminal/Python.")
        print("  System Settings -> Privacy & Security -> Input Monitoring")
except Exception:
    pass
' || true

echo "=== Checking antico / Tailscale status ==="
"$PYTHON" -u run.py doctor --antico-port 8765 || true

# Optional laptop-snap check (strictly opt-in via MACWIN_ENABLE_SNAP=1 or config.json)
SNAP_ENABLED="${MACWIN_ENABLE_SNAP:-0}"
if [ "$SNAP_ENABLED" != "1" ]; then
    SNAP_ENABLED="$("$PYTHON" -c '
from lan_kvm.config import load_config
print("1" if load_config().get("enable_snap_hotkey") else "0")
' 2>/dev/null || echo "0")"
fi

if [ "$SNAP_ENABLED" = "1" ]; then
    echo "=== Ensuring optional laptop-snap-daemon is active ==="
    if ! pgrep -f "laptop-snap-daemon" >/dev/null 2>&1; then
        if [ -f "$HOME/Library/LaunchAgents/com.antikohza.laptop-snap.plist" ]; then
            launchctl load "$HOME/Library/LaunchAgents/com.antikohza.laptop-snap.plist" 2>/dev/null || true
        elif [ -x "$HOME/.local/bin/laptop-snap-daemon" ]; then
            "$HOME/.local/bin/laptop-snap-daemon" >/dev/null 2>&1 &
        fi
    fi
fi

# Record PID before exec (exec preserves $$)
printf '%s\n' "$$" > "$PID_FILE"
echo "=== Starting Mecawin KVM Host (auto-discover + auto-reconnect) ==="
echo "Press Ctrl+C to stop."

if [ "$#" -gt 0 ]; then
    exec "$PYTHON" -u run.py host "$@"
else
    exec "$PYTHON" -u run.py host --edge left
fi
