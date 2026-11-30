#!/bin/bash
# Set up the media-first function row on the late-2020 Razer Blade Stealth.
set -euo pipefail

die() {
    printf '%s\n' "$*" >&2
    exit 1
}

(( EUID != 0 )) || die 'Run this as your desktop user. The driver setup uses sudo.'

shopt -s nullglob
keyboards=(/sys/bus/hid/devices/0003:1532:0259.*)
(( ${#keyboards[@]} > 0 )) || die 'This optimizer requires the Razer Blade Stealth keyboard with USB ID 1532:0259.'

bindings="${XDG_CONFIG_HOME:-$HOME/.config}/hypr/bindings.lua"
helper="$HOME/.local/bin/razer-keyboard-brightness"
script_dir=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
fn_rule="$script_dir/99-omarchyutils-razer-fn-row.rules"
installed_fn_rule=/etc/udev/rules.d/99-omarchyutils-razer-fn-row.rules
[[ -f $bindings ]] || die "Omarchy Hyprland bindings not found at $bindings."
bindings=$(realpath -- "$bindings")

for tool in omarchy omarchy-osd hyprctl jq sudo udevadm; do
    command -v "$tool" >/dev/null || die "Missing required command: $tool."
done
udevadm verify "$fn_rule" || die 'The Razer Fn-row rule failed validation.'
active_binds=$(hyprctl -j binds) || die 'Run this from an active Hyprland session.'
existing_binds=$(jq -r '
    .[] | select(.modmask == 0 and (.submap // "") == "")
    | select(.key == "XF86KbdBrightnessDown" or .key == "XF86KbdBrightnessUp")
    | "  \(.key)  \(if .description == "" then "\(.dispatcher) \(.arg)" else .description end)"
' <<< "$active_binds")

cat <<'PLAN'
This will configure keyboard lighting on the late-2020 Razer Blade Stealth.

  Install the OpenRazer kernel driver through Omarchy, load it, and add your
  account to the openrazer group so the brightness helper can use the driver.
  Make the built-in keyboard's audio, playback, display brightness and
  keyboard brightness keys work without Fn. Hold Fn to send those F-keys
  to applications. Install a helper for F10 and F11 keyboard brightness.
  Back up any files it replaces and reload Hyprland.
  AC and battery brightness will still be remembered separately by the laptop.
PLAN
if [[ -n $existing_binds ]]; then
    printf '\nExisting shortcuts the new bindings will override:\n%s\n' "$existing_binds"
fi
printf '\nApply these changes? Type Yes to proceed: '
if ! read -r reply || [[ ${reply,,} != yes ]]; then
    echo 'Cancelled.'
    exit 0
fi

kernel=$(uname -r)
if ! modinfo -k "$kernel" razerkbd >/dev/null 2>&1 && [[ ! -r /usr/lib/modules/$kernel/build/Makefile ]]; then
    die "Matching kernel headers are required for $kernel. Install them, then rerun this script."
fi

omarchy pkg add openrazer-driver-dkms
sudo modprobe razerkbd
desktop_user=$(id -un)
if ! id -nG "$desktop_user" | tr ' ' '\n' | grep -Fxq openrazer; then
    sudo gpasswd -a "$desktop_user" openrazer
fi
sudo udevadm trigger --action=add --subsystem-match=hid --sysname-match='*1532:0259*'
udevadm settle --timeout=10
controls=(/sys/bus/hid/devices/0003:1532:0259.*/matrix_brightness)
(( ${#controls[@]} == 1 )) || die 'OpenRazer did not expose exactly one keyboard brightness control.'
[[ $(stat -c %G -- "${controls[0]}") == openrazer ]] || die 'OpenRazer did not grant group access to the keyboard brightness control.'

mkdir -p -- "$(dirname -- "$helper")"
stage_bindings=$(mktemp -- "${bindings}.XXXXXX")
stage_helper=''
trap 'rm -f -- "$stage_bindings" "${stage_helper:-}"' EXIT
stage_helper=$(mktemp -- "${helper}.XXXXXX")

cat > "$stage_helper" <<'HELPER'
#!/usr/bin/bash
set -euo pipefail

case "${1:-}" in
  down) step=-25 ;;
  up) step=25 ;;
  *) exit 2 ;;
esac

shopt -s nullglob
devices=(/sys/bus/hid/devices/0003:1532:0259.*/matrix_brightness)
if (( ${#devices[@]} != 1 )); then
  printf '%s\n' 'Razer Blade keyboard brightness control is unavailable.' >&2
  exit 1
fi
device=${devices[0]}

# The current desktop session may predate the OpenRazer group enrollment.
if [[ ! -w $device ]]; then
  if [[ ${2:-} == retry ]]; then
    printf '%s\n' 'OpenRazer keyboard brightness control is not writable.' >&2
    exit 1
  fi
  exec newgrp openrazer <<< "exec \"\$HOME/.local/bin/razer-keyboard-brightness\" $1 retry"
fi

exec 9>"${XDG_RUNTIME_DIR:?}/razer-keyboard-brightness.lock"
flock 9
# This model occasionally reports zero on a failed brightness query.
for attempt in {1..5}; do
  read -r brightness < "$device"
  [[ $brightness =~ ^[0-9]+$ ]] || exit 1
  (( brightness > 0 || attempt == 5 )) && break
  sleep 0.05
done
level=$((brightness + step))
if (( level < 0 )); then
  level=0
elif (( level > 255 )); then
  level=255
fi
printf '%s\n' "$level" > "$device"
omarchy-osd -i keyboard -p "$((level * 100 / 255))"
HELPER
chmod 755 "$stage_helper"
bash -n "$stage_helper"

# Replace this installer's block on repeat runs and preserve personal bindings.
awk '
    $0 == "-- BEGIN OMARCHYUTILS RAZER BLADE" { if (managed) exit 1; managed = 1; next }
    $0 == "-- END OMARCHYUTILS RAZER BLADE" { if (!managed) exit 1; managed = 0; next }
    /^o\.bind\("F1[01]", "Keyboard brightness (down|up)", "~\/\.local\/bin\/razer-keyboard-brightness (down|up)", \{ locked = true, repeating = true \}\)$/ { next }
    !managed { print }
    END { if (managed) exit 1 }
' "$bindings" > "$stage_bindings" || die "Incomplete Razer binding block in $bindings."
cat >> "$stage_bindings" <<'LUA'
-- BEGIN OMARCHYUTILS RAZER BLADE
o.rebind("XF86KbdBrightnessDown", "Keyboard brightness down", "~/.local/bin/razer-keyboard-brightness down", { locked = true, repeating = true })
o.rebind("XF86KbdBrightnessUp", "Keyboard brightness up", "~/.local/bin/razer-keyboard-brightness up", { locked = true, repeating = true })
-- END OMARCHYUTILS RAZER BLADE
LUA
chmod --reference="$bindings" "$stage_bindings"

stamp=$(date +%s%N)
helper_backup=''
helper_changed=false
if [[ ! -x $helper || -L $helper ]] || ! cmp -s -- "$stage_helper" "$helper"; then
    if [[ -e $helper || -L $helper ]]; then
        helper_backup="${helper}.bak.$stamp"
        cp -a -- "$helper" "$helper_backup"
    fi
    helper_changed=true
fi
bindings_backup=''
if ! cmp -s -- "$stage_bindings" "$bindings"; then
    bindings_backup="${bindings}.bak.$stamp"
    cp -a -- "$bindings" "$bindings_backup"
fi

if $helper_changed; then
    mv -fT -- "$stage_helper" "$helper"
fi
if [[ -n $bindings_backup ]]; then
    mv -fT -- "$stage_bindings" "$bindings"
fi

if ! hyprctl reload || ! errors=$(hyprctl configerrors) || [[ $errors =~ [^[:space:]] ]]; then
    if [[ -n $bindings_backup ]]; then
        cp -a -- "$bindings_backup" "$stage_bindings"
        mv -fT -- "$stage_bindings" "$bindings"
    fi
    if [[ -n $helper_backup ]]; then
        cp -a -- "$helper_backup" "$stage_helper"
        mv -fT -- "$stage_helper" "$helper"
    elif $helper_changed; then
        rm -f -- "$helper"
    fi
    hyprctl reload || true
    [[ -z ${errors:-} ]] || printf '%s\n' "$errors" >&2
    die 'Hyprland validation failed. Desktop files were restored. The OpenRazer driver setup is still installed.'
fi

# The rule is applied on every boot and only to the built-in keyboard.
if ! cmp -s -- "$fn_rule" "$installed_fn_rule"; then
    if [[ -e $installed_fn_rule ]]; then
        sudo cp -a -- "$installed_fn_rule" "${installed_fn_rule}.bak.$stamp"
    fi
    sudo install -Dm644 -- "$fn_rule" "$installed_fn_rule"
fi
events=()
for keyboard in "${keyboards[@]}"; do
    events+=("$keyboard"/input/input*/event*)
done
(( ${#events[@]} > 0 )) || die 'Could not find the built-in Razer input devices.'
sudo udevadm control --reload
sudo udevadm trigger --action=change --settle "${events[@]}"

echo 'Razer audio and brightness keys are media-first. Hold Fn to use the corresponding F-keys in applications.'
