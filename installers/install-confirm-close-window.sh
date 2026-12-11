#!/bin/bash
################################################################################
# Confirm Close Window (Super+W) — Omarchy / Hyprland installer
# Adapted from Max Baruch Romney's max branch (67df8ea).
#
# Installs a GTK confirmation dialog for Super+W so the key closes the window
# that was focused when you pressed it — not whichever window is focused later.
#
# Yes / Enter / y  — close that window
# No  / Escape / n — cancel
#
# Usage:
#   ./installers/install-confirm-close-window.sh           # install / update
#   ./installers/install-confirm-close-window.sh --uninstall
################################################################################

set -euo pipefail

GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

HYPR_DIR="${HOME}/.config/hypr"
SCRIPT_DIR="${HYPR_DIR}/scripts"
SCRIPT_PATH="${SCRIPT_DIR}/confirm-close-window"
BINDINGS_CONF="${HYPR_DIR}/bindings.conf"
BINDINGS_LUA="${HYPR_DIR}/bindings.lua"
HYPRLAND_CONF="${HYPR_DIR}/hyprland.conf"
HYPRLAND_LUA="${HYPR_DIR}/hyprland.lua"

CONF_BEGIN="# BEGIN omarchy-utils confirm-close-window"
CONF_END="# END omarchy-utils confirm-close-window"
LUA_BEGIN="-- BEGIN omarchy-utils confirm-close-window"
LUA_END="-- END omarchy-utils confirm-close-window"

AUTO_CONFIRM=false
if [[ ${1:-} == --yes ]]; then AUTO_CONFIRM=true; shift; fi
ACTION="install"
if [[ "${1:-}" == "--uninstall" ]]; then
    ACTION="uninstall"
elif [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    cat <<'HELP'
Confirm Close Window (Super+W) — Omarchy / Hyprland installer

Installs a GTK confirmation dialog for Super+W so the key closes the window
that was focused when you pressed it — not whichever window is focused later.

Yes / Enter / y  — close that window
No  / Escape / n — cancel

Usage:
  ./installers/install-confirm-close-window.sh           # install / update
  ./installers/install-confirm-close-window.sh --uninstall
HELP
    exit 0
elif [[ $# -gt 0 ]]; then
    echo -e "${RED}Unknown argument:${NC} $1"
    echo "Usage: $0 [--uninstall]"
    exit 1
fi

echo -e "${BLUE}"
cat << "EOF"
╔═══════════════════════════════════════════════════════════════╗
║     CONFIRM CLOSE WINDOW (Super+W)                            ║
║     GTK confirm dialog for Hyprland on Omarchy                ║
╚═══════════════════════════════════════════════════════════════╝
EOF
echo -e "${NC}"

################################################################################
# Helpers
################################################################################

TRACKED_FILES=()
TRACKED_BACKUPS=()
ROLLBACK_ON_ERROR=false
rollback_failed_install() {
    local status=$? i
    if [[ $status -ne 0 && $ROLLBACK_ON_ERROR == true ]]; then
        for ((i=${#TRACKED_FILES[@]}-1; i>=0; i--)); do
            if [[ -n ${TRACKED_BACKUPS[$i]} ]]; then
                cp -p -- "${TRACKED_BACKUPS[$i]}" "${TRACKED_FILES[$i]}"
            else
                rm -f -- "${TRACKED_FILES[$i]}"
            fi
        done
        echo "Installation failed; original files were restored." >&2
        hyprctl reload >/dev/null 2>&1 || true
    fi
    return "$status"
}
trap rollback_failed_install EXIT

backup_file() {
    local file="$1" previous dest=""
    for previous in "${TRACKED_FILES[@]}"; do
        [[ "$previous" != "$file" ]] || return 0
    done
    if [[ -f "$file" ]]; then
        dest="${file}.bak.$(date +%s%N)"
        cp -p -- "$file" "$dest"
        echo "Backed up $(basename "$file") → $dest"
    fi
    TRACKED_FILES+=("$file")
    TRACKED_BACKUPS+=("$dest")
}

strip_marked_block() {
    local file="$1" start="$2" end="$3"
    [[ -f "$file" ]] || return 0
    /usr/bin/python3 - "$file" "$start" "$end" <<'STRIP_PY'
from pathlib import Path
import os,re,stat,sys,tempfile
path=Path(sys.argv[1]);start,end=sys.argv[2:];text=path.read_text()
if text.count(start) != text.count(end):
    raise SystemExit('Incomplete confirm-close block: '+str(path))
pattern=r'^'+re.escape(start)+r'\n.*?^'+re.escape(end)+r'(?:\n|$)'
updated=re.sub(pattern,'',text,flags=re.M|re.S)
if updated!=text:
    fd,temporary=tempfile.mkstemp(prefix='.confirm-close-',dir=path.parent)
    try:
        with os.fdopen(fd,'w') as output: output.write(updated);output.flush();os.fsync(output.fileno())
        os.chmod(temporary,stat.S_IMODE(path.stat().st_mode));os.replace(temporary,path)
    finally: Path(temporary).unlink(missing_ok=True)
STRIP_PY
}

append_block() {
    local file="$1"
    mkdir -p "$(dirname "$file")"
    touch "$file"
    if [[ -s "$file" && -n "$(tail -c 1 "$file" 2>/dev/null)" ]]; then
        printf '\n' >> "$file"
    fi
    if [[ -s "$file" ]]; then
        printf '\n' >> "$file"
    fi
    cat >> "$file"
}

file_mentions_script() {
    local file="$1"
    [[ -f "$file" ]] && grep -q 'confirm-close-window' "$file"
}

################################################################################
# Embedded confirm-close-window (GTK4)
################################################################################

write_confirm_script() {
    mkdir -p "$SCRIPT_DIR"
    cat > "$SCRIPT_PATH" << 'PY'
#!/usr/bin/python3
"""Confirm Super+W against the window that had focus when the key was pressed."""

from __future__ import annotations

import json
import re
import subprocess
import sys

import gi

gi.require_version("Gdk", "4.0")
gi.require_version("Gtk", "4.0")
from gi.repository import Gdk, Gio, Gtk


APP_ID = "hypr.confirm-close-window"


def hyprctl(*args: str) -> str:
    return subprocess.check_output(["hyprctl", *args], text=True)


def focused_window() -> dict | None:
    try:
        data = json.loads(hyprctl("activewindow", "-j"))
    except (OSError, subprocess.CalledProcessError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    address = data.get("address")
    if not address or address in {"0x0", "null"}:
        return None
    return data


def close_window(target: dict) -> None:
    address = str(target.get("address", ""))
    if not re.fullmatch(r"0x[0-9a-fA-F]+", address):
        return
    # A dialog can outlive its target. Stable IDs prevent a reused address
    # from closing a different window, even if the process/class is the same.
    windows = json.loads(hyprctl("-j", "clients"))
    current = next((w for w in windows if w.get("address") == address), None)
    if current is None:
        return
    identity = ["stableId"] if target.get("stableId") is not None else ["pid", "class"]
    if any(current.get(key) != target.get(key) for key in identity):
        return
    probe = subprocess.run(["hyprctl", "eval", "return true"], capture_output=True, text=True)
    # `eval` reports successful execution as "ok" on Omarchy 4.5;
    # unlike `repl`, it does not print the Lua return value.
    if probe.returncode == 0 and probe.stdout.strip() in {"ok", "true"}:
        if isinstance(target.get("stableId"), int):
            identity_check = 'w.stable_id == ' + str(target["stableId"])
        elif isinstance(target.get("pid"), int):
            identity_check = 'w.pid == ' + str(target["pid"]) + ' and w.class == ' + json.dumps(target.get("class", ""), ensure_ascii=False)
        else:
            return
        expression = ('for _, w in ipairs(hl.get_windows()) do if w.address == "' + address + '" and '
                      + identity_check + ' then hl.dispatch(hl.dsp.window.close({ window = w })); break end end')
        command = ["hyprctl", "eval", expression]
    else:
        command = ["hyprctl", "dispatch", "closewindow", "address:" + address]
    subprocess.run(command, check=True, stdout=subprocess.DEVNULL)


class ConfirmClose(Gtk.Application):
    def __init__(self, target: dict) -> None:
        super().__init__(
            application_id=APP_ID,
            flags=Gio.ApplicationFlags.NON_UNIQUE,
        )
        self.confirmed = False
        self.target = target

    def do_activate(self) -> None:  # noqa: N802 - Gtk override
        win = Gtk.ApplicationWindow(application=self, title="Close window")
        win.set_default_size(315, 140)
        win.set_resizable(False)

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        box.set_margin_top(20)
        box.set_margin_bottom(16)
        box.set_margin_start(20)
        box.set_margin_end(20)

        label = Gtk.Label(label="Close this window?\n" + str(self.target.get("title") or self.target.get("class") or "")[:160])
        label.set_wrap(True)
        label.set_xalign(0.0)

        buttons = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        buttons.set_halign(Gtk.Align.END)

        no_btn = Gtk.Button(label="No")
        yes_btn = Gtk.Button(label="Yes")
        yes_btn.add_css_class("suggested-action")

        no_btn.connect("clicked", self._choose, False)
        yes_btn.connect("clicked", self._choose, True)
        win.connect("close-request", self._on_close)

        key = Gtk.EventControllerKey()
        key.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
        key.connect("key-pressed", self._on_key)
        win.add_controller(key)

        buttons.append(no_btn)
        buttons.append(yes_btn)
        box.append(label)
        box.append(buttons)
        win.set_child(box)
        win.set_default_widget(yes_btn)
        win.present()
        yes_btn.grab_focus()

    def _choose(self, _widget, confirmed: bool) -> None:
        self.confirmed = confirmed
        self.quit()

    def _on_close(self, *_args) -> bool:
        self.confirmed = False
        self.quit()
        return False

    def _on_key(self, _controller, keyval, _keycode, _state) -> bool:
        if keyval in (Gdk.KEY_Escape, Gdk.KEY_n, Gdk.KEY_N):
            self.confirmed = False
            self.quit()
            return True
        # Let GTK activate the focused button on Enter, including No.
        if keyval in (Gdk.KEY_y, Gdk.KEY_Y):
            self.confirmed = True
            self.quit()
            return True
        return False


def main() -> int:
    # Capture the focused window immediately, before the dialog can steal focus.
    target = focused_window()
    if target is None:
        return 0
    if target.get("class") == APP_ID:
        return 0

    app = ConfirmClose(target)
    app.run(None)
    if app.confirmed:
        close_window(target)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        sys.exit("Confirm close: " + str(error))
PY
    chmod +x "$SCRIPT_PATH"
}

################################################################################
# Hyprland wiring
################################################################################

install_bindings_conf() {
    local target="$1"
    if file_mentions_script "$target" && ! grep -qF "$CONF_BEGIN" "$target"; then
        echo -e "${YELLOW}⚠${NC} $(basename "$target") already references confirm-close-window; leaving binds as-is"
        return 0
    fi
    backup_file "$target"
    strip_marked_block "$target" "$CONF_BEGIN" "$CONF_END"
    append_block "$target" <<EOF
${CONF_BEGIN}
# Super+W default is Close window (killactive). Confirm first, and close the
# window that had focus when Super+W was typed — not whichever is focused later.
unbind = SUPER, W
bindd = SUPER, W, Close window, exec, "${SCRIPT_PATH}"
${CONF_END}
EOF
    echo -e "${GREEN}✓${NC} Super+W binding written to ${target}"
}

install_window_rules() {
    if file_mentions_script "$HYPRLAND_CONF" && grep -q 'hypr.confirm-close-window' "$HYPRLAND_CONF" && ! grep -qF "$CONF_BEGIN" "$HYPRLAND_CONF"; then
        echo -e "${YELLOW}⚠${NC} hyprland.conf already has confirm-close window rules; leaving them as-is"
        return 0
    fi
    backup_file "$HYPRLAND_CONF"
    strip_marked_block "$HYPRLAND_CONF" "$CONF_BEGIN" "$CONF_END"
    append_block "$HYPRLAND_CONF" <<EOF
${CONF_BEGIN}
windowrule = float on, match:class hypr.confirm-close-window
windowrule = center on, match:class hypr.confirm-close-window
windowrule = dim_around on, match:class hypr.confirm-close-window
${CONF_END}
EOF
    echo -e "${GREEN}✓${NC} Window rules written to ${HYPRLAND_CONF}"
}

install_lua_bind() {
    local target="$HYPRLAND_LUA" lua_command
    if grep -Eq "^[[:space:]]*require[[:space:]]*\\([[:space:]]*['\"]hypr\\.bindings['\"][[:space:]]*\\)" "$HYPRLAND_LUA"; then
        target="$BINDINGS_LUA"
    fi
    # Migrate an earlier version's main-file block into the loaded user module.
    if [[ "$target" != "$HYPRLAND_LUA" ]] && grep -qF "$LUA_BEGIN" "$HYPRLAND_LUA"; then
        backup_file "$HYPRLAND_LUA"
        strip_marked_block "$HYPRLAND_LUA" "$LUA_BEGIN" "$LUA_END"
    fi
    backup_file "$target"
    strip_marked_block "$target" "$LUA_BEGIN" "$LUA_END"
    lua_command=$(/usr/bin/python3 - "$SCRIPT_PATH" <<'QUOTE_PY'
import json,shlex,sys
print(json.dumps(shlex.quote(sys.argv[1]),ensure_ascii=False))
QUOTE_PY
)
    append_block "$target" <<EOF
${LUA_BEGIN}
if o and o.rebind then
    o.rebind("SUPER + W", "Confirm close window", ${lua_command})
    o.window("^hypr[.]confirm-close-window$", { float = true, center = true, dim_around = true })
else
    hl.unbind("SUPER + W")
    hl.bind("SUPER + W", hl.dsp.exec_cmd(${lua_command}), { description = "Confirm close window" })
    hl.window_rule({ match = { class = "^hypr[.]confirm-close-window$" }, float = true, center = true, dim_around = true })
end
${LUA_END}
EOF
    luac -p "$target"
    echo "Super+W and dialog rules written to $target"
}

reload_hyprland() {
    if ! command -v hyprctl &>/dev/null; then
        echo -e "${YELLOW}⚠${NC} hyprctl not found; log out or reload Hyprland to apply bindings"
        return 0
    fi
    if ! hyprctl reload >/dev/null; then
        echo "Hyprland reload failed; restore the printed backups if needed." >&2
        return 1
    fi
    local errors
    errors=$(hyprctl configerrors 2>/dev/null || true)
    local normalized=${errors//[[:space:]]/}
    if [[ -n "$normalized" && "$normalized" != ok && "$normalized" != '[]' ]]; then
        echo -e "${YELLOW}⚠${NC} Hyprland reported config errors:"
        echo "$errors"
        return 1
    else
        echo -e "${GREEN}✓${NC} Hyprland reloaded (no config errors)"
    fi
}

################################################################################
# Uninstall
################################################################################

if [[ "$ACTION" == "uninstall" ]]; then
    echo "This will remove the Super+W confirm-close dialog and restore"
    echo "Omarchy's default Super+W (close window immediately), if no other"
    echo "override remains."
    echo ""
    echo "  Script:   $SCRIPT_PATH"
    echo "  Bindings: $BINDINGS_CONF"
    echo "  Rules:    $HYPRLAND_CONF"
    [[ -f "$HYPRLAND_LUA" ]] && echo "  Lua:      $HYPRLAND_LUA"
    echo ""
    if [[ $AUTO_CONFIRM == true ]]; then REPLY=y; else read -p "Proceed with uninstall? (y/N): " -n 1 -r; fi
    echo ""
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        echo -e "${RED}Uninstall cancelled.${NC}"
        exit 1
    fi

    ROLLBACK_ON_ERROR=true
    backup_file "$SCRIPT_PATH"
    [[ -f "$BINDINGS_CONF" ]] && backup_file "$BINDINGS_CONF"
    [[ -f "$HYPRLAND_CONF" ]] && backup_file "$HYPRLAND_CONF"
    [[ -f "$HYPRLAND_LUA" ]] && backup_file "$HYPRLAND_LUA"

    strip_marked_block "$BINDINGS_CONF" "$CONF_BEGIN" "$CONF_END"
    strip_marked_block "$HYPRLAND_CONF" "$CONF_BEGIN" "$CONF_END"
    strip_marked_block "$HYPRLAND_LUA" "$LUA_BEGIN" "$LUA_END"
    [[ ! -f "$BINDINGS_LUA" ]] || backup_file "$BINDINGS_LUA"
    strip_marked_block "$BINDINGS_LUA" "$LUA_BEGIN" "$LUA_END"

    if [[ -f "$SCRIPT_PATH" ]]; then
        rm -f "$SCRIPT_PATH"
        echo -e "${GREEN}✓${NC} Removed ${SCRIPT_PATH}"
    fi

    reload_hyprland
    echo -e "\n${GREEN}Uninstall complete.${NC}"
    echo "If you added Super+W binds by hand (without installer markers),"
    echo "remove those lines yourself from bindings.conf / hyprland.lua."
    exit 0
fi

################################################################################
# Pre-flight
################################################################################

if [[ ! -d "$HOME/.local/share/omarchy" && ! -x "$(command -v omarchy 2>/dev/null || true)" ]]; then
    echo -e "${YELLOW}Warning:${NC} Omarchy not detected. Continuing anyway (Hyprland-only install)."
    echo ""
fi

if [[ ! -d "$HYPR_DIR" ]]; then
    echo -e "${RED}Error:${NC} ${HYPR_DIR} not found. Is Hyprland configured for this user?"
    exit 1
fi

if [[ ! -f "$HYPRLAND_CONF" && ! -f "$HYPRLAND_LUA" ]]; then
    echo -e "${RED}Error:${NC} neither hyprland.conf nor hyprland.lua exists in ${HYPR_DIR}"
    exit 1
fi

MISSING_DEPS=()
[[ -x /usr/bin/python3 ]] || MISSING_DEPS+=("python3")
command -v luac &>/dev/null || MISSING_DEPS+=("lua (luac)")
command -v hyprctl &>/dev/null || MISSING_DEPS+=("hyprctl (Hyprland)")
if [[ -x /usr/bin/python3 ]]; then
    if ! /usr/bin/python3 - <<'PY' >/dev/null 2>&1
import gi
gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
from gi.repository import Gdk, Gio, Gtk
PY
    then
        MISSING_DEPS+=("GTK4 Python bindings (Arch: python-gobject gtk4)")
    fi
fi

if [[ ${#MISSING_DEPS[@]} -gt 0 ]]; then
    echo -e "${RED}Missing dependencies:${NC}"
    for dep in "${MISSING_DEPS[@]}"; do
        echo -e "   ${RED}•${NC} $dep"
    done
    echo ""
    echo "On Omarchy / Arch:"
    echo "  omarchy pkg add python python-gobject gtk4"
    exit 1
fi

echo "This will:"
echo -e "  • Install ${BLUE}${SCRIPT_PATH}${NC}"
echo "  • Override Super+W (Omarchy default: close window immediately)"
echo "    so it asks first, then closes the window that had focus"
if [[ -f "$HYPRLAND_LUA" ]]; then
    echo "  • Write the bind and floating dialog rules to the loaded Lua config"
    echo "    (keeps the Omarchy 4.5 bootstrap and creates no legacy .conf files)"
else
    echo "  • Write the bind and dialog rules to the legacy Hyprland config"
fi
echo ""
if [[ $AUTO_CONFIRM == true ]]; then REPLY=y; else read -p "Proceed with installation? (y/N): " -n 1 -r; fi
echo ""
if [[ ! $REPLY =~ ^[Yy]$ ]]; then
    echo -e "${RED}Installation cancelled.${NC}"
    exit 1
fi
echo ""

################################################################################
# Install
################################################################################

ROLLBACK_ON_ERROR=true
backup_file "$SCRIPT_PATH"
write_confirm_script
echo -e "${GREEN}✓${NC} Installed ${SCRIPT_PATH}"

if [[ -f "$HYPRLAND_LUA" ]]; then
    install_lua_bind
else
    if [[ -f "$BINDINGS_CONF" ]]; then
        install_bindings_conf "$BINDINGS_CONF"
    else
        install_bindings_conf "$HYPRLAND_CONF"
    fi
    install_window_rules
fi

reload_hyprland

echo -e "\n${GREEN}╔═══════════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║               Installation complete                        ║${NC}"
echo -e "${GREEN}╚═══════════════════════════════════════════════════════════╝${NC}"
echo -e "\nSuper+W now asks ${BLUE}Close this window?${NC}"
echo "  Yes / Enter / y  — close the window that was focused"
echo "  No  / Escape / n — cancel"
echo -e "\n${YELLOW}To uninstall:${NC}"
echo "  $0 --uninstall"
