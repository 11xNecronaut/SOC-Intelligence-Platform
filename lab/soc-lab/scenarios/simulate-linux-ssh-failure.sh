#!/usr/bin/env bash
set -euo pipefail
if ! command -v logger >/dev/null 2>&1; then
  echo "logger is required" >&2
  exit 1
fi
# Synthetic log only. No SSH connection or password attempt is made.
logger -p authpriv.notice -t sshd 'Failed password for invalid user aegis_lab_test from 192.0.2.55 port 45454 ssh2'
echo "Synthetic sshd-style message written to the local auth logging pipeline."
