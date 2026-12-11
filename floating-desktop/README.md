# Floating desktop refinements

The root [Textual wizard](../wizard/README.md) offers these options with explanations,
live status checks and a headless CLI.

Run `../wizard/scripts/quattro-refinements.sh` as your normal user inside an Omarchy
4.5 desktop session. It asks which refinements to apply, previews the result,
and backs up changed files before reloading Hyprland/the shell.

- Dock on floating workspaces: 95% theme background, no border, and 10px added
  inside padding. In the bottom position, the dock sits flush with the screen
  edge. The top corners use twice the theme radius. Set
  `dock.squareBottomCorners` to `false` in `~/.config/omarchy/shell.json` to
  use that radius on the bottom corners too. Standard icons use the theme
  accent, and Themify artwork keeps its own colors.
- The dock shows running apps across regular workspaces plus minimized windows.
  An accent dot under an icon indicates an open window.
- SUPER+TAB cycles the current workspace's windows in stable order.
- SUPER+grave cycles windows of the same app across workspaces. These replace
  Omarchy's default next-workspace and Quake-console bindings.
- The MacOS options swap left/right ALT and SUPER through `keyd`, using the
  key mapping formerly offered by unattended setup, and make SUPER+K send CTRL+K to the
  focused application. Keybindings Help moves to ALT+SUPER+K and Tmux Keybindings
  Help moves to CTRL+ALT+SUPER+K. SUPER+CTRL+K (Herdr Help) is preserved.
  Both questions default to Yes; the second uses the requested `[n/Y]` prompt.
- Double-click a floating window's Omarchy title bar to fit the usable monitor
  area. Double-click again to restore its previous position and size.
- Remember floating window position and size when a window is tiled then floated,
  a workspace leaves and re-enters Floating mode, or an app is closed and reopened.
  Windows from the same app reserve separate slots per workspace; reopening
  prefers the same initial window title, then the most recently used free slot.
  Saved rectangles are kept across config reloads and logins. If a monitor or its
  scale changes, rectangles are clamped into the current monitor's usable area.
  Fullscreen/maximized rectangles never replace the normal floating geometry.
- The focus and title-bar option also uses heavier caption symbols when an
  active monitor is below 1.6×. Hyprbars shares one button set across displays,
  so mixed-scale setups use the heavier symbols everywhere.
- Optional display scaling uses ALT+CTRL+SHIFT with minus or plus to scale the
  focused monitor through Omarchy. SUPER+K lists
  these chords when enabled and always lists CTRL+SHIFT with minus or plus
  for window content scaling in apps that support those shortcuts.
- The dock styling option also installs Themify and opens it afterward
  (skip opening it with `--no-launch`; the wizard uses this).
- Optional CTRL+SHIFT+D cycles hidden, visible, and auto-hidden dock modes.
- Optional Btop shortcut adds the system monitor to the Omarchy menu.
- Optional Htop shortcut adds the process monitor to the Omarchy menu and
  installs Htop if needed. Use `--htop` to select just this option.
- Optional Vesktop setup installs `vesktop-bin` through the AUR, gives its
  launcher the Discord artwork, and redirects existing Discord-family launchers
  and direct Discord keybindings to Vesktop. The menu shows Discord without a
  separate Vesktop entry.
- Optional corner rounding defaults to 5px. Enter another radius or skip it.
- Optional Neovim arrow-key configuration, moved from unattended setup,
  lets left/right arrows cross line boundaries in Normal and Insert modes.
  Down moves to the end of the final line when already on that line.
  It defaults to Yes and appends only missing settings in `options.lua` and
  `keymaps.lua`, preserving other Neovim configuration and backing up changed files.
- Optional natural scrolling explicitly enables both mouse and touchpad scrolling.
- Optional developer tooling installs Python environment/package tools, base-devel
  and system/GPU diagnostics; Docker access is a separate unattended setting.
- Optional persistent journals retain bounded logs across reboots (2GB cap, 2GB
  free-space reserve, 128MB files and one-month retention). Both setup flows share
  this implementation.
- The installer enables two-finger tap for right-click and extends mouse natural
  scrolling to the touchpad when mouse natural scrolling is enabled.
- Optional login snapshot: reopen the currently running apps on their current
  workspaces, including special workspaces such as the scratchpad. Nothing is
  enabled until the snapshot is shown and confirmed.

```bash
./wizard/scripts/quattro-refinements.sh
./wizard/scripts/quattro-refinements.sh --dock --bindings --dry-run
./wizard/scripts/quattro-refinements.sh --display-scale --dock-cycle --rounding 5 --dry-run
./wizard/scripts/quattro-refinements.sh --capture-session --dry-run
./wizard/scripts/quattro-refinements.sh --remember-geometry --yes
./wizard/scripts/quattro-refinements.sh --swap-alt-super --macos-super-k --yes
./wizard/scripts/quattro-refinements.sh --nvim --yes
./wizard/scripts/quattro-refinements.sh --natural-scroll --developer-tools --persistent-journal --dry-run
```

Explicit flags select the optional features. `--yes` confirms the selected actions,
and login restore requires `--capture-session`. The script requires the normal
Omarchy Lua entrypoint to load `hypr.bindings` and, for snapshots, `hypr.autostart`.
The title-bar and rounding overrides are added to the end of the user entrypoint.
The modifier swap is system-wide and installs `keyd` if missing. Existing keyd
settings are preserved and changed configs are backed up before activation.
It requests sudo in a terminal, or a graphical password prompt otherwise, only
when setup is needed; an already configured/running swap needs no restart.
The printed keyd backup/undo instructions are separate from the user-config
`--restore` backup. Shortcut remapping is installed in the loaded user bindings.
Geometry tracking loads from `hypr.bindings` before Omarchy restores workspace
modes. It uses Hyprland's Lua callbacks and timers; no background service is needed.
Its private data file is `$XDG_STATE_HOME/omarchyutils/floating-geometry/state.tsv`
(normally `~/.local/state/omarchyutils/floating-geometry/state.tsv`). Removing that
file while Hyprland is stopped resets the remembered rectangles. This option
restores placement when apps open; the separate login snapshot option launches apps.

Geometry checks: `lua tests/window-geometry-test.lua` from the repository root.
MacOS checks: `python tests/macos-refinements-test.py` and
`lua tests/macos-shortcuts-test.lua`.

Snapshots store one app per class/workspace pair. Desktop launchers identify the
apps, including browser web apps and Steam launchers; process command lines and
environments are not saved. Documents, browser tabs and terminal commands belong
to the apps' own session state. Ambiguous/missing launchers are reported and a
partial snapshot is not silently installed. Add/fix those desktop launchers before
capturing again.

At login, the helper reuses existing windows, uses desktop new-window actions when
an app appears on multiple workspaces, and moves windows by address through the
Hyprland Lua API. Apps that refuse additional windows are reported in the startup
log instead of being treated as restored. The helper waits up to 90 seconds for
startup. The earlier `omarchy-restore-startup-apps` invocation is replaced when a
new snapshot is selected; its script and other autostarts are preserved.

Snapshot data lives under `$XDG_STATE_HOME/omarchyutils` (normally
`~/.local/state/omarchyutils`) with private permissions. Backups live in
`floating-backups/` there. The script prints a `--restore BACKUP` command to undo
its file changes; a failed reload automatically restores them. Requires Python,
Lua (`luac`), Hyprland, the Omarchy shell, and `python-gobject`/`uwsm-app` for login
restore, all checked or exercised before completion.

The dock is a user-owned clone of Omarchy's dock, with its supported app-library
menu entry retained. It is derived from Omarchy 4.5 (David Heinemeier Hansson),
MIT license; see [the upstream notice](OMARCHY-LICENSE) and
[Omarchy](https://github.com/omacom/omarchy).
