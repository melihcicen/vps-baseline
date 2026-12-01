#!/usr/bin/env bash
# First-boot baseline for Ubuntu 22.04 / 24.04 VPS instances.
# Make sure an SSH public key is already in ~/.ssh/authorized_keys before running without --dry-run.

set -euo pipefail

DRY_RUN=0
SSH_PORT=22

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --ssh-port)
      SSH_PORT="${2:?missing port number}"
      shift 2
      ;;
    *)
      echo "usage: $0 [--dry-run] [--ssh-port 22]" >&2
      exit 1
      ;;
  esac
done

run() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@"
  fi
}

if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
  echo "error: run as root (or pass --dry-run)" >&2
  exit 1
fi

SSHD_DROPIN="/etc/ssh/sshd_config.d/90-baseline.conf"
SYSCTL_DROPIN="/etc/sysctl.d/90-net-baseline.conf"

echo "1/4 checking ssh key presence before disabling password auth..."
if [[ "$DRY_RUN" -eq 0 ]]; then
  KEY_COUNT=$(find /root /home -maxdepth 3 -path '*/.ssh/authorized_keys' -size +10c 2>/dev/null | wc -l | tr -d ' ')
  if [[ "$KEY_COUNT" -eq 0 ]]; then
    echo "aborting: no non-empty authorized_keys found under /root or /home." >&2
    echo "add your public key first so disabling password auth does not lock you out." >&2
    exit 1
  fi
fi

echo "2/4 writing sshd drop-in ($SSHD_DROPIN)..."
SSHD_CONTENT="Port ${SSH_PORT}
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
MaxAuthTries 3
X11Forwarding no
ClientAliveInterval 300
ClientAliveCountMax 2
"

if [[ "$DRY_RUN" -eq 1 ]]; then
  printf '%s\n' "$SSHD_CONTENT"
else
  cp -a /etc/ssh/sshd_config "/etc/ssh/sshd_config.bak.$(date +%Y%m%d%H%M%S)"
  printf '%s\n' "$SSHD_CONTENT" > "$SSHD_DROPIN"
  if ! sshd -t; then
    rm -f "$SSHD_DROPIN"
    echo "error: sshd -t failed, rolled back $SSHD_DROPIN" >&2
    exit 1
  fi
  systemctl reload ssh 2>/dev/null || systemctl reload sshd
fi

echo "3/4 configuring ufw rules (ssh port ${SSH_PORT} rate-limited)..."
if command -v ufw >/dev/null 2>&1 || [[ "$DRY_RUN" -eq 1 ]]; then
  run ufw default deny incoming
  run ufw default allow outgoing
  run ufw limit "${SSH_PORT}/tcp"
  run ufw --force enable
else
  echo "ufw not found, skipping firewall step (install ufw and re-run)"
fi

echo "4/4 applying basic network sysctl settings ($SYSCTL_DROPIN)..."
SYSCTL_CONTENT="net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
"

if [[ "$DRY_RUN" -eq 1 ]]; then
  printf '%s\n' "$SYSCTL_CONTENT"
else
  printf '%s\n' "$SYSCTL_CONTENT" > "$SYSCTL_DROPIN"
  sysctl --system >/dev/null
fi

echo "done."
