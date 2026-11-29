#!/bin/bash
set -euo pipefail

source omarchy-shell-config

mkdir -p "$(dirname "$CONFIG_FILE")"
exec 9>"$CONFIG_FILE.omarchyutils-dock.lock"
flock 9

commit "$NORMALIZE"'
  | .dock = (.dock | object_or_empty)
  | .disabledPlugins = (.disabledPlugins | array_or_empty)
  | (if any(.plugins[]; .id == "omarchyutils.dock") then "omarchyutils.dock"
     else "omarchy.dock" end) as $dock
  | if (.disabledPlugins | index($dock)) != null then
      .disabledPlugins -= [$dock] | .dock.autohide = false
    elif .dock.autohide == true then
      .disabledPlugins += [$dock]
    else
      .dock.autohide = true
    end'
