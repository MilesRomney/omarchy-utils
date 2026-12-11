#!/usr/bin/env bash
# Install Zen App for the current desktop user; no root or browser preference changes.
set -euo pipefail
root="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
if (( EUID == 0 )); then
  echo 'Run this as your desktop user, without sudo.' >&2
  exit 1
fi
command -v python3 >/dev/null || { echo 'Python 3 is required.' >&2; exit 1; }
exec python3 "$root/zen-app/install.py" "$@"
