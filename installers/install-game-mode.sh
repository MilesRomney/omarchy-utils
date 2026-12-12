#!/usr/bin/env bash
# Keep engine-specific removal compatible; installation now opens Game Center.
set -euo pipefail
root="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
for argument in "$@"; do
  if [[ $argument == --uninstall ]]; then
    exec /usr/bin/python3 "$root/gaming/game-mode/install.py" "$@"
  fi
done
exec /bin/bash "$root/installers/install-game-center.sh" "$@"
