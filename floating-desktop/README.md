# Floating desktop refinements

Run `../floating-desktop-refinements.sh` as your normal user inside an Omarchy
4.5 desktop session. It asks which refinements to apply, previews the result,
and backs up changed files before reloading Hyprland/the shell.

- Dock on floating workspaces: 50% theme background, 10px added edge padding,
  effective window border color/width and current rounding. Standard icons use
  the theme accent; active Themify artwork keeps its bespoke colors.
- SUPER+TAB cycles the current workspace's windows in stable order.
- SUPER+grave cycles windows of the same app across workspaces. These replace
  Omarchy's default next-workspace and Quake-console bindings.
- Optional login snapshot: reopen the currently running apps on their current
  workspaces, including special workspaces such as the scratchpad. Nothing is
  enabled until the snapshot is shown and confirmed.

```bash
./floating-desktop-refinements.sh
./floating-desktop-refinements.sh --dock --bindings --dry-run
./floating-desktop-refinements.sh --capture-session --dry-run
```

Explicit flags select only those features. `--yes` confirms the selected actions;
login restore still requires `--capture-session`. The script requires the normal
Omarchy Lua entrypoint to load `hypr.bindings` and, for snapshots, `hypr.autostart`.
It preserves that entrypoint and unrelated bindings, autostarts, dock pins and
shell plugins. It never modifies `/usr/share/omarchy`.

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
