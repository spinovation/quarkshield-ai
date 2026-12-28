#!/usr/bin/env bash
# ==============================================================================
# QuarkShield Post-Quantum Guard — Linux 1-Click Installer
# ==============================================================================
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  echo "Usage: sudo ./install.sh [--token <TOKEN> | --token=<TOKEN> | <TOKEN>]"
  echo "       The fleet enrollment token may also be given as the QS_TOKEN environment variable."
}

usage_error() {
  echo "❌ Error: $1" >&2
  usage >&2
  exit 2
}

# Command line wins over $QS_TOKEN. A bare positional token is still accepted.
CLI_TOKEN=""
while [ "$#" -gt 0 ]; do
  VALUE=""
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --token)
      { [ "$#" -ge 2 ] && [ -n "$2" ] && [ "${2#-}" = "$2" ]; } || usage_error "--token requires a value"
      VALUE="$2"; shift ;;
    --token=*)
      VALUE="${1#--token=}"
      { [ -n "$VALUE" ] && [ "${VALUE#-}" = "$VALUE" ]; } || usage_error "--token requires a value" ;;
    -*) usage_error "unknown option: $1" ;;
    *) VALUE="$1" ;;
  esac
  if [ -n "$VALUE" ]; then
    [ -z "$CLI_TOKEN" ] || usage_error "more than one token given"
    CLI_TOKEN="$VALUE"
  fi
  shift
done
QS_TOKEN="${CLI_TOKEN:-${QS_TOKEN:-}}"

echo "=================================================="
echo " 🛡️ QuarkShield.ai Post-Quantum Guard (Linux)"
echo "=================================================="

ARCH="$(uname -m)"
BINARY_SOURCE=""

if [ "$ARCH" = "x86_64" ]; then
  if [ -f "$SCRIPT_DIR/quarkshield-scanner-linux-amd64" ]; then
    BINARY_SOURCE="$SCRIPT_DIR/quarkshield-scanner-linux-amd64"
  elif [ -f "$SCRIPT_DIR/quarkshield-scanner" ]; then
    BINARY_SOURCE="$SCRIPT_DIR/quarkshield-scanner"
  fi
elif [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then
  if [ -f "$SCRIPT_DIR/quarkshield-scanner-linux-arm64" ]; then
    BINARY_SOURCE="$SCRIPT_DIR/quarkshield-scanner-linux-arm64"
  elif [ -f "$SCRIPT_DIR/quarkshield-scanner" ]; then
    BINARY_SOURCE="$SCRIPT_DIR/quarkshield-scanner"
  fi
fi

if [ -z "$BINARY_SOURCE" ]; then
  echo "❌ Error: Could not find matching Linux binary for architecture: $ARCH"
  exit 1
fi

INSTALL_DIR="/usr/local/bin"
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then
    SUDO="sudo"
  else
    INSTALL_DIR="$HOME/.local/bin"
    mkdir -p "$INSTALL_DIR"
    SUDO=""
  fi
else
  SUDO=""
fi

# System-wide installs keep the binary in its own root-only directory and link it
# into PATH. The daemon is sandboxed (ProtectSystem=full → /usr is read-only to
# it), so a console push-upgrade can only swap the binary if it lives in a
# directory the unit explicitly allows: ReadWritePaths=$APP_DIR below.
APP_DIR="/opt/quarkshield"
if [ "$INSTALL_DIR" = "/usr/local/bin" ]; then
  echo "📦 Installing binary to: $APP_DIR/quarkshield-scanner (linked from $INSTALL_DIR)..."
  $SUDO mkdir -p "$APP_DIR"
  $SUDO chown root:root "$APP_DIR"
  $SUDO chmod 755 "$APP_DIR"
  # Install via a temp name + rename so a running daemon is never half-overwritten.
  $SUDO cp -f "$BINARY_SOURCE" "$APP_DIR/quarkshield-scanner.install"
  $SUDO chmod 755 "$APP_DIR/quarkshield-scanner.install"
  $SUDO mv -f "$APP_DIR/quarkshield-scanner.install" "$APP_DIR/quarkshield-scanner"
  $SUDO rm -f "$INSTALL_DIR/quarkshield-scanner"
  $SUDO ln -s "$APP_DIR/quarkshield-scanner" "$INSTALL_DIR/quarkshield-scanner"
else
  echo "📦 Installing binary to: $INSTALL_DIR/quarkshield-scanner..."
  cp -f "$BINARY_SOURCE" "$INSTALL_DIR/quarkshield-scanner"
  chmod +x "$INSTALL_DIR/quarkshield-scanner"
fi

# Install Desktop Entry if GUI environment exists. Under sudo the launcher belongs
# to the person who ran the installer, not to root, and is written as that user so
# nothing in their home directory ends up owned by root.
DESKTOP_HOME="$HOME"
AS_USER=""
if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ] && command -v sudo >/dev/null 2>&1; then
  USER_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
  if [ -n "$USER_HOME" ] && [ -d "$USER_HOME" ]; then
    DESKTOP_HOME="$USER_HOME"
    AS_USER="sudo -u $SUDO_USER"
  fi
fi
if [ -n "$XDG_CURRENT_DESKTOP" ] || [ -d "$DESKTOP_HOME/.local/share/applications" ]; then
  # Own variable: APP_DIR is the binary's install directory and is written into
  # the systemd unit (ReadWritePaths) further down.
  DESKTOP_DIR="$DESKTOP_HOME/.local/share/applications"
  if $AS_USER mkdir -p "$DESKTOP_DIR" && $AS_USER tee "$DESKTOP_DIR/quarkshield.desktop" >/dev/null << 'EOF'
[Desktop Entry]
Type=Application
Name=QuarkShield Post-Quantum Guard
Comment=Post-Quantum Cryptographic Vulnerability Scanner
Exec=/usr/local/bin/quarkshield-scanner --gui
Icon=security-high
Terminal=false
Categories=Security;System;
EOF
  then
    $AS_USER chmod +x "$DESKTOP_DIR/quarkshield.desktop" 2>/dev/null || true
    echo "✓ Desktop application launcher registered."
  fi
fi

# ---------------------------------------------------------------------------
# DEF-39: install the persistent daemon as a systemd service so admin "Pull
# Telemetry" / bulk pulls and scheduled syncs run continuously (no GUI needed).
# The token is parsed at the top of this script. Without one (and no earlier
# enrollment) the unit is installed but not started: the daemon would only exit
# and be restarted by systemd in a loop.
# ---------------------------------------------------------------------------
DAEMON_STATE="skipped"   # skipped | running | failed | no-token
ENROLL_FAILED=0
RERUN="sudo bash $SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}") --token <TOKEN>"
if command -v systemctl >/dev/null 2>&1 && { [ "$(id -u)" -eq 0 ] || [ -n "${SUDO}" ]; }; then
  # The enrollment token is a bearer credential. Keep it OUT of the unit file and
  # the process argument list (both world-readable); the daemon reads QS_TOKEN
  # from a root-only EnvironmentFile instead.
  EXEC="$INSTALL_DIR/quarkshield-scanner --daemon --server https://quarkshield.ai"
  $SUDO mkdir -p /etc/quarkshield
  $SUDO chmod 700 /etc/quarkshield
  if [ -n "$QS_TOKEN" ]; then
    printf 'QS_TOKEN=%s\n' "$QS_TOKEN" | $SUDO tee /etc/quarkshield/env >/dev/null
  else
    $SUDO touch /etc/quarkshield/env
  fi
  $SUDO chmod 600 /etc/quarkshield/env
  echo "🛠️  Installing persistent daemon (systemd service quarkshield)..."
  $SUDO tee /etc/systemd/system/quarkshield.service >/dev/null << EOF
[Unit]
Description=QuarkShield Post-Quantum Guard Cryptographic Auditor (persistent daemon)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
# systemd sets no HOME without User=; give the daemon a dedicated state dir so its
# enrollment/config/scan records live in /var/lib/quarkshield (not "/.quarkshield").
StateDirectory=quarkshield
StateDirectoryMode=0700
Environment=HOME=/var/lib/quarkshield
EnvironmentFile=-/etc/quarkshield/env
ExecStart=$EXEC
Restart=always
RestartSec=30
StandardOutput=journal
StandardError=journal
NoNewPrivileges=true
ProtectSystem=full
PrivateTmp=true
# The one place the sandboxed daemon may write outside its state directory: its
# own install directory, so a verified console push-upgrade can swap the binary.
ReadWritePaths=$APP_DIR

[Install]
WantedBy=multi-user.target
EOF
  $SUDO systemctl daemon-reload

  # A value starting with "-" is what older installers stored for "--token X".
  if $SUDO grep -q '^QS_TOKEN=-' /etc/quarkshield/env; then
    : | $SUDO tee /etc/quarkshield/env >/dev/null
  fi
  HAS_ENV_TOKEN=0
  if $SUDO grep -q '^QS_TOKEN=.' /etc/quarkshield/env; then HAS_ENV_TOKEN=1; fi
  HAS_ENROLLMENT=0
  if $SUDO grep -q '"token": *"[^"]' /var/lib/quarkshield/.quarkshield/enrollment.json 2>/dev/null; then
    HAS_ENROLLMENT=1
  fi

  # The daemon does not enroll a new host by itself, so do it here, as the
  # server's one-line installer does. HOME is the daemon's state directory so
  # both share one enrollment record; the token is read from the env file to keep
  # it out of the process argument list.
  if [ "$HAS_ENV_TOKEN" -eq 1 ]; then
    echo "📡 Enrolling this host into the fleet (initial quick scan)..."
    $SUDO mkdir -p /var/lib/quarkshield
    $SUDO chmod 700 /var/lib/quarkshield
    # shellcheck disable=SC2016  # expanded by the inner shell, not this one
    if ! $SUDO sh -c 'QS_TOKEN="$(sed -n "s/^QS_TOKEN=//p" /etc/quarkshield/env | tail -n 1)"
      HOME=/var/lib/quarkshield
      export QS_TOKEN HOME
      exec "$1" --server https://quarkshield.ai --register --quick' sh "$INSTALL_DIR/quarkshield-scanner"; then
      ENROLL_FAILED=1
      echo "❌ Enrollment failed (see the message above)."
    fi
  fi

  # A token the server just rejected must not start the service: it would run
  # with a credential that cannot upload anything. An earlier enrollment still counts.
  if { [ "$HAS_ENV_TOKEN" -eq 1 ] && [ "$ENROLL_FAILED" -eq 0 ]; } || [ "$HAS_ENROLLMENT" -eq 1 ]; then
    # restart (not "enable --now") so a re-install applies the new token and binary.
    $SUDO systemctl enable quarkshield.service >/dev/null 2>&1 || true
    $SUDO systemctl restart quarkshield.service || true
    sleep 5
    if $SUDO systemctl is-active --quiet quarkshield.service; then
      DAEMON_STATE="running"
      echo "✓ Daemon enabled & running (journalctl -u quarkshield -f to watch)."
    else
      DAEMON_STATE="failed"
      echo "❌ The quarkshield service is not running. Last log lines:"
      $SUDO journalctl -u quarkshield -n 20 --no-pager || true
    fi
  else
    # Also stops a service left restart-looping by an earlier install.
    $SUDO systemctl disable --now quarkshield.service >/dev/null 2>&1 || true
    DAEMON_STATE="no-token"
    if [ "$ENROLL_FAILED" -eq 1 ]; then DAEMON_STATE="not-enrolled"; fi
  fi
else
  echo "ℹ️  systemd not available or not root — skipping persistent-daemon install."
  echo "    To enroll this host: quarkshield-scanner --token <TOKEN> --register --quick"
  echo "    To run the daemon manually: quarkshield-scanner --daemon --token <TOKEN>"
fi

echo "=================================================="
if [ "$ENROLL_FAILED" -eq 1 ] || [ "$DAEMON_STATE" = "failed" ]; then
  echo "⚠️ QuarkShield was installed, but setup did NOT complete."
  if [ "$ENROLL_FAILED" -eq 1 ]; then
    echo "   • This host was not enrolled. Check the token and network access."
    if [ "$DAEMON_STATE" = "not-enrolled" ]; then
      echo "   • The background service was not started."
    fi
  fi
  if [ "$DAEMON_STATE" = "failed" ]; then
    echo "   • The background service is not running."
  fi
  echo "   Then re-run: $RERUN"
  echo "=================================================="
  exit 1
fi
echo "✅ QuarkShield Linux Agent successfully installed!"
echo "   Command: quarkshield-scanner"
if [ "$DAEMON_STATE" = "no-token" ]; then
  echo ""
  echo "⚠️ The background service is NOT running: no fleet enrollment token was given."
  echo "   To enroll this host and start the service:"
  echo "   $RERUN"
fi
echo ""
echo "🚀 Quick Start:"
echo "   • Launch interactive Web GUI: quarkshield-scanner --gui"
echo "   • Run fast cryptographic audit: quarkshield-scanner --quick"
echo "   • Probe TLS endpoint: quarkshield-scanner --probe <hostname>:443"
echo "   • Export CycloneDX CBOM: quarkshield-scanner --cbom -o cbom.json"
echo "=================================================="
