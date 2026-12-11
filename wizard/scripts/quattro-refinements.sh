#!/bin/bash
# Apply desktop refinements, remember floating geometry, and optionally restore login apps.
set -euo pipefail
root="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
exec /usr/bin/python3 "$root/floating-desktop/refine.py" "$@"
