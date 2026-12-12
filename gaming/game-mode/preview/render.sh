#!/usr/bin/env bash
# Render the actual applet with sample data without touching the desktop.
set -euo pipefail
preview_root=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
preview_temp=$(mktemp -d /tmp/game-mode-preview.XXXXXX)
trap 'rm -rf -- "$preview_temp"' EXIT
cp "$preview_root/shell.qml" "$preview_temp/shell.qml"
cp -R "$preview_root/../plugin" "$preview_temp/Applet"
for part in Commons Ui; do ln -s "/usr/share/omarchy/shell/$part" "$preview_temp/$part"; done
mkdir -m 700 "$preview_temp/runtime"
export XDG_RUNTIME_DIR="$preview_temp/runtime"
export QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software QT_FORCE_STDERR_LOGGING=1
export QT_QPA_PLATFORMTHEME=generic QT_STYLE_OVERRIDE=Basic
unset WAYLAND_DISPLAY DISPLAY
export GAME_MODE_PREVIEW_OUTPUT="${1:-$preview_root/../preview.png}"
timeout 15 quickshell --no-color -p "$preview_temp/shell.qml"
