#!/usr/bin/env bash
# ==============================================================================
# QuarkShield Post-Quantum Guard — Linux Uninstaller
# ==============================================================================
set -e

usage() {
  echo "Usage: sudo ./uninstall.sh [--purge]"
  echo "       --purge  also delete per-user scan data (~/.quarkshield)"
}

PURGE=0
for arg in "$@"; do
  case "$arg" in
    --purge) PURGE=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "❌ Error: unknown option: $arg" >&2; usage >&2; exit 2 ;;
  esac
done

echo "=================================================="
echo " 🗑️ QuarkShield.ai Post-Quantum Guard Uninstaller"
echo "=================================================="

SUDO=""
if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
  SUDO="sudo"
fi

# Under sudo, $HOME is usually root's: include the invoking user's home too.
HOMES=("$HOME")
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
  USER_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
  if [ -n "$USER_HOME" ] && [ "$USER_HOME" != "$HOME" ]; then
    HOMES+=("$USER_HOME")
  fi
fi
if [ "$(id -u)" -eq 0 ] && [ "$HOME" != "/root" ]; then
  HOMES+=("/root")
fi

# Remember what is there now, so the summary reports what was actually removed.
CANDIDATES=(
  /usr/local/bin/quarkshield-scanner
  /usr/local/bin/pqc-scanner
  /opt/quarkshield
  /etc/quarkshield
  /var/lib/quarkshield
  /etc/systemd/system/quarkshield.service
)
for h in "${HOMES[@]}"; do
  [ -n "$h" ] || continue
  CANDIDATES+=(
    "$h/.local/bin/quarkshield-scanner"
    "$h/.local/share/applications/quarkshield.desktop"
    "$h/Desktop/quarkshield.desktop"
  )
  if [ "$PURGE" -eq 1 ]; then
    CANDIDATES+=("$h/.quarkshield")
  fi
done
FOUND=()
for path in "${CANDIDATES[@]}"; do
  if $SUDO test -e "$path" || $SUDO test -L "$path"; then
    FOUND+=("$path")
  fi
done

echo "Stopping services and processes..."
if [ -f /etc/systemd/system/quarkshield.service ]; then
  $SUDO systemctl stop quarkshield 2>/dev/null || true
  $SUDO systemctl disable quarkshield 2>/dev/null || true
  $SUDO rm -f /etc/systemd/system/quarkshield.service 2>/dev/null || true
  $SUDO systemctl daemon-reload 2>/dev/null || true
fi
# Match the process name, not the command line: this script's own path may contain
# "quarkshield-scanner". Linux truncates process names to 15 characters.
$SUDO pkill -x "quarkshield-sca" 2>/dev/null || true

echo "Removing binaries, shortcuts and service data..."
$SUDO rm -f /usr/local/bin/quarkshield-scanner /usr/local/bin/pqc-scanner 2>/dev/null || true
$SUDO rm -rf /opt/quarkshield 2>/dev/null || true
$SUDO rm -rf /etc/quarkshield 2>/dev/null || true
$SUDO rm -rf /var/lib/quarkshield 2>/dev/null || true
for h in "${HOMES[@]}"; do
  [ -n "$h" ] || continue
  $SUDO rm -f "$h/.local/bin/quarkshield-scanner" "$h/.local/share/applications/quarkshield.desktop" "$h/Desktop/quarkshield.desktop" 2>/dev/null || true
  if [ "$PURGE" -eq 1 ]; then
    $SUDO rm -rf "${h:?}/.quarkshield" 2>/dev/null || true
  fi
done

echo "=================================================="
LEFT=0
if [ "${#FOUND[@]}" -eq 0 ]; then
  echo "Nothing to remove was found."
else
  for path in "${FOUND[@]}"; do
    if $SUDO test -e "$path" || $SUDO test -L "$path"; then
      echo "   ❌ Could not remove: $path"
      LEFT=1
    else
      echo "   Removed: $path"
    fi
  done
fi
for h in "${HOMES[@]}"; do
  if [ -n "$h" ] && $SUDO test -d "$h/.quarkshield" && [ "$PURGE" -eq 0 ]; then
    echo "   Kept (scan records and settings): $h/.quarkshield  — re-run with --purge to delete"
  fi
done
echo "=================================================="
if [ "$LEFT" -eq 1 ]; then
  echo "⚠️ QuarkShield was only partly removed. Re-run with sudo."
  exit 1
fi
echo "✅ QuarkShield has been uninstalled from this Linux system."
echo "=================================================="
