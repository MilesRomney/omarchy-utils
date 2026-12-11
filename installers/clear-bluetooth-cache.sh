#!/bin/bash
################################################################################
# Clear WirePlumber state to repair audio/Bluetooth routing.
# Run as the desktop user. Honors XDG_STATE_HOME on Omarchy 4.5 and older.
################################################################################
set -euo pipefail
AUTO_CONFIRM=false
if [[ ${1:-} == --yes ]]; then AUTO_CONFIRM=true; elif [[ $# -gt 0 ]]; then echo "Usage: $0 [--yes]" >&2; exit 2; fi
CACHE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/wireplumber"

if [[ ! -d $CACHE_DIR ]]; then
    echo "Nothing to clear: $CACHE_DIR does not exist."
    exit 0
fi

printf 'This will remove the WirePlumber state cache at:\n  %s\n' "$CACHE_DIR"
if [[ $AUTO_CONFIRM == true ]]; then REPLY=y; else read -r -p "Proceed? (y/N): " -n 1 REPLY; fi
echo
if [[ ! $REPLY =~ ^[Yy]$ ]]; then
    echo "Cancelled."
    exit 1
fi

stopped=false
restart=false
# If removal fails after stopping, bring audio back rather than leaving the
# user with a stopped service. A failed restart still returns an error.
cleanup() {
    if [[ $stopped == true ]]; then
        systemctl --user start wireplumber
    fi
}
trap cleanup EXIT

if systemctl --user is-active --quiet wireplumber; then
    if [[ $AUTO_CONFIRM == true ]]; then REPLY=y; else read -r -p "WirePlumber is running. Restart it now? (y/N): " -n 1 REPLY; fi
    echo
    if [[ $REPLY =~ ^[Yy]$ ]]; then
        restart=true
        # WirePlumber flushes its in-memory state when stopping. Stop before
        # removing the files, so shutdown cannot immediately recreate them.
        systemctl --user stop wireplumber
        stopped=true
    fi
fi

BACKUP_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/omarchyutils/audio-backups/$(date +%s%N)"
mkdir -p -m 700 "$BACKUP_DIR"
cp -a -- "$CACHE_DIR" "$BACKUP_DIR/wireplumber"
echo "Backup: $BACKUP_DIR/wireplumber"
rm -rf -- "$CACHE_DIR"
echo "Cache cleared."
if [[ $restart == true ]]; then
    systemctl --user start wireplumber
    stopped=false
    echo "WirePlumber restarted."
else
    echo "WirePlumber may recreate state while running; restart it or log out/in if routing is still wrong."
fi
