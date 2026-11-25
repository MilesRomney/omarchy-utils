#!/bin/bash
# Apply the dock/focus refinements and optionally capture a login app snapshot.
set -euo pipefail
root="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
exec /usr/bin/python3 "$root/floating-desktop/refine.py" "$@"
