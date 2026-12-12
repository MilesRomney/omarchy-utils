#!/usr/bin/env bash
# Render real Game Center QML with sample data, outside the live desktop.
set -euo pipefail
preview_root=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
preview_temp=$(mktemp -d /tmp/game-center-preview.XXXXXX)
trap 'rm -rf -- "$preview_temp"' EXIT
cp "$preview_root/shell.qml" "$preview_temp/shell.qml"
cp -R "$preview_root/../plugin" "$preview_temp/Applet"
for part in Commons Ui; do ln -s "/usr/share/omarchy/shell/$part" "$preview_temp/$part"; done
mkdir -m 700 "$preview_temp/runtime"
export XDG_RUNTIME_DIR="$preview_temp/runtime"
export QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software QT_FORCE_STDERR_LOGGING=1
export QT_QPA_PLATFORMTHEME=generic QT_STYLE_OVERRIDE=Basic
unset WAYLAND_DISPLAY DISPLAY
export GAME_CENTER_PREVIEW_OUTPUT="${1:-$preview_root/../preview-optimizer.png}"
timeout 15 quickshell --no-color -p "$preview_temp/shell.qml"
