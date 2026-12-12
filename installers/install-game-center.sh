#!/usr/bin/env bash
# Install one Game Center UI and retain its existing optimizer/shader engines.
set -euo pipefail
root="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
exec /usr/bin/python3 "$root/gaming/game-center/install.py" "$@"
