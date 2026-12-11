#!/usr/bin/env bash
# Install the native Omarchy tray applet and its per-user shader supervisor.
set -euo pipefail
root="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
exec /usr/bin/python3 "$root/shader-watcher/install.py" "$@"
