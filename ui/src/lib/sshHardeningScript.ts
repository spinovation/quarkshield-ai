/**
 * Script that turns on hybrid post-quantum key exchange for SSH.
 *
 * Rules it follows: change nothing if hybrid is already preferred, keep every
 * method the host allows today as a fallback, never touch keys, and put the
 * original file back if any check fails.
 *
 * Returns null where there is no script (Windows and unknown platforms).
 */

// The hostname comes from the endpoint, so it must not be able to add shell code.
const safeHost = (h: string) => (h || '').replace(/[^A-Za-z0-9._-]/g, '').slice(0, 253) || 'this host';

// Shared helpers. $1 is always a comma-separated KexAlgorithms value.
const COMMON = `HYBRID_NAMES="mlkem768x25519-sha256 sntrup761x25519-sha512@openssh.com sntrup761x25519-sha512"

is_hybrid() { case "$1" in mlkem*|sntrup*) return 0 ;; *) return 1 ;; esac; }
field() { printf '%s\\n' "$2" | awk -v k="$1" '$1==k && !n++ {print $2}'; }
has() { case ",$2," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }

# Hybrid methods this OpenSSH supports, best first
SUPPORTED=",$(ssh -Q kex | tr '\\n' ',')"
HYBRID=""
for k in $HYBRID_NAMES; do
  if has "$k" "$SUPPORTED"; then HYBRID="$HYBRID\${HYBRID:+,}$k"; fi
done
if [ -z "$HYBRID" ]; then
  echo "This OpenSSH has no hybrid key exchange. Upgrade OpenSSH first (9.9 or later is best). Nothing was changed."
  exit 1
fi

# Everything allowed today, minus the hybrid names that will go in front
classical_of() {
  local out="" k
  for k in $(printf '%s' "$1" | tr ',' ' '); do
    has "$k" "$HYBRID" || out="$out\${out:+,}$k"
  done
  printf '%s' "$out"
}
`;

const macScript = (host: string) => `#!/bin/bash
# QuarkShield: hybrid post-quantum key exchange for the SSH client
# Target: ${host} (macOS). Run as the user who uses SSH, without sudo.
set -euo pipefail

CONFIG="$HOME/.ssh/config"
BACKUP="$CONFIG.quarkshield-$(date +%Y%m%d%H%M%S)"

${COMMON}
current() { field kexalgorithms "$(ssh -G pqc-check.invalid)"; }

BEFORE="$(current)"
if [ -z "$BEFORE" ]; then echo "Could not read the SSH client settings. Nothing was changed."; exit 1; fi
if is_hybrid "$BEFORE"; then echo "Hybrid key exchange is already preferred. Nothing to change."; exit 0; fi

mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh"
HAD_CONFIG=no
if [ -f "$CONFIG" ]; then HAD_CONFIG=yes; cp -p "$CONFIG" "$BACKUP"; fi
restore() {
  if [ "$HAD_CONFIG" = yes ]; then cat "$BACKUP" > "$CONFIG"; else rm -f "$CONFIG"; fi
}

CLASSICAL="$(classical_of "$BEFORE")"
printf '\\n# QuarkShield: hybrid key exchange first, existing methods as fallback\\nHost *\\n    KexAlgorithms %s\\n' \\
  "$HYBRID\${CLASSICAL:+,$CLASSICAL}" >> "$CONFIG"
chmod 600 "$CONFIG"

AFTER="$(current || true)"
if ! is_hybrid "$AFTER"; then
  restore
  echo "The change did not take effect, so the original file was restored."
  echo "An earlier KexAlgorithms line in $CONFIG probably overrides it. Edit that line by hand."
  exit 1
fi
echo "Done. SSH now prefers: $HYBRID"
if [ "$HAD_CONFIG" = yes ]; then echo "Backup: $BACKUP"; fi
`;

const linuxScript = (host: string) => `#!/bin/bash
# QuarkShield: hybrid post-quantum key exchange for the SSH server
# Target: ${host} (Linux). Run with sudo, and keep your current SSH session open.
set -euo pipefail

CONFIG=/etc/ssh/sshd_config
BACKUP="$CONFIG.quarkshield-$(date +%Y%m%d%H%M%S)"
SSHD="$(command -v sshd || echo /usr/sbin/sshd)"

if [ "$(id -u)" -ne 0 ]; then echo "Run this script with sudo."; exit 1; fi

${COMMON}
if ! SETTINGS="$("$SSHD" -T)"; then echo "Could not read the SSH server settings. Nothing was changed."; exit 1; fi
BEFORE="$(field kexalgorithms "$SETTINGS")"
PORT="$(field port "$SETTINGS")"
if [ -z "$BEFORE" ]; then echo "Could not read KexAlgorithms. Nothing was changed."; exit 1; fi
if is_hybrid "$BEFORE"; then echo "Hybrid key exchange is already preferred. Nothing to change."; exit 0; fi

reload_sshd() { systemctl reload sshd 2>/dev/null || systemctl reload ssh; }
restore() {
  cat "$BACKUP" > "$CONFIG"
  reload_sshd || true
  echo "$1 The original file was restored."
  exit 1
}
# Completes a key exchange on this machine using only the given methods. No login.
can_connect() {
  case "$(ssh -F /dev/null -v -o BatchMode=yes -o ConnectTimeout=5 -o PreferredAuthentications=none \\
      -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \\
      -o KexAlgorithms="$1" -p "$PORT" 127.0.0.1 true 2>&1 || true)" in
    *"SSH2_MSG_NEWKEYS received"*) return 0 ;;
    *) return 1 ;;
  esac
}

# sshd uses the first KexAlgorithms line it reads, so the new one goes at the top.
CLASSICAL="$(classical_of "$BEFORE")"
cp -p "$CONFIG" "$BACKUP"
{
  echo "# QuarkShield: hybrid key exchange first, existing methods as fallback"
  echo "KexAlgorithms $HYBRID\${CLASSICAL:+,$CLASSICAL}"
  cat "$BACKUP"
} > "$CONFIG"

"$SSHD" -t || restore "The new configuration is not valid."
reload_sshd || restore "The SSH service did not reload."
sleep 1
can_connect "$HYBRID" || restore "A hybrid connection test failed."
if [ -n "$CLASSICAL" ]; then
  can_connect "$CLASSICAL" || restore "Older clients could no longer connect."
fi

echo "Done. SSH now prefers: $HYBRID"
echo "Backup: $BACKUP"
echo "Before closing this session, open a second one and confirm you can log in."
`;

export const sshHardeningScript = (os: string, hostname: string): string | null => {
  const host = safeHost(hostname);
  const platform = (os || '').toLowerCase();
  if (platform === 'darwin' || platform.includes('mac')) return macScript(host);
  if (platform.includes('linux')) return linuxScript(host);
  return null;
};
