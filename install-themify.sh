#!/usr/bin/env bash
# Build and install the native app, bundled artwork, launcher, menu and hook.
set -euo pipefail
root="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if (( EUID == 0 )); then
  echo 'Run this as your desktop user. Package installation will request sudo.' >&2
  exit 1
fi
if [[ ${1:-} == --integrate-only ]]; then
  shift
else
  for tool in qmake6 make g++ makepkg python3; do
    command -v "$tool" >/dev/null || { echo "Missing $tool; install base-devel qt6-base qt6-declarative qt6-svg qt6-wayland python." >&2; exit 1; }
  done
  (cd "$root/themify/pkgbuild" && makepkg -fsi --noconfirm "$@")
fi
command -v themify >/dev/null || { echo 'Themify is not installed.' >&2; exit 1; }
python3 "$root/themify/bin/install-menu.py"
if command -v omarchy >/dev/null; then
  hook="$HOME/.config/omarchy/hooks/theme-set.d/80-themify"
  if [[ -f $hook ]] && ! cmp -s "$hook" "$root/themify/hooks/80-themify"; then
    backups="${XDG_STATE_HOME:-$HOME/.local/state}/themify/integration-backups"
    mkdir -p "$backups"
    cp -p -- "$hook" "$backups/80-themify-$(date +%s%N)"
  fi
  omarchy hook install theme-set "$root/themify/hooks/80-themify"
else
  echo 'Omarchy command missing; menu saved, but theme hook was not installed.' >&2
fi
themify bootstrap import --yes --json
echo 'Installed Themify. Open the Omarchy menu → Themify (or Super+Space → Themify).'
echo 'Bundled artwork is cached automatically. Themify asks before applying icons or calling an AI.'
