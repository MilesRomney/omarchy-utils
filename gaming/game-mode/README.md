![Game mode with illustrative workloads](preview.png)

# Game mode

The tray interface is now **[Game Center](../game-center/README.md)** with
**Optimizer** and **Shader Workshop** tabs. The existing engine and CLI remain
available. Install or update the unified interface with
`./installers/install-game-center.sh`.


A native Omarchy tray control that makes CPU headroom for Steam games while
background applications and local CI builds keep running. Its panel follows
Omarchy’s theme, fonts, spacing and window corners live.

## Install

From the OmarchyUtils checkout, as your desktop user:

```bash
./installers/install-game-mode.sh
```

The installer enables a user service and adds the gamepad applet inside the
system-tray drawer. Open the drawer and select the gamepad to choose a mode or
adjust the background budget. Existing unrelated bar settings are preserved.

Requirements: Omarchy 4.5, systemd, Python 3 and `python-dbus`. Docker support is
optional and uses your existing local Docker access; installation does not grant
Docker privileges or install packages. If the Python D-Bus bindings are missing:

```bash
omarchy pkg add python-dbus
```

Preview the affected installation paths without changing anything:

```bash
./installers/install-game-mode.sh --dry-run
```

## Use

| Mode | Behavior |
| --- | --- |
| Automatic | Apply limits while a verified Steam game is running; restore them when the last game exits. |
| On | Keep limits active until you select another mode. |
| Off | Restore the previous limits and leave workloads running normally. |

Automatic is the default. The background CPU budget defaults to **400%: four
logical CPUs’ worth of time across the selected workloads**. A budget of 100%
means one logical CPU, not the whole machine. The panel offers a slider and
presets; preferences persist across logins.

The budget is divided among eligible applications and identified CI build
containers. Existing stricter limits are preserved. Each row shows the affected
workload and its assigned CPU limit, so you can see what game mode is controlling.

```bash
game-mode preview --json
game-mode auto --json
game-mode on --json
game-mode set-budget 400 --json
game-mode off --json
game-mode status --json
```

Limits apply to ordinary user application scopes and recognized background
indexers. Steam, game processes, Proton/Wine helpers, the compositor, audio,
input, D-Bus, credentials, voice chat, remote access and the controller remain
outside those limits. A mixed application scope that contains a protected
process is protected as a whole. The controller does not cap `app.slice`,
`session.slice`, `system.slice` or another broad ancestor that could contain a
game dependency.

Docker handling is limited to recognized local CI build workloads, including
runner build/service containers and BuildKit builders. It does not apply a
blanket cap to Docker or change unrelated application, proxy, database or
networking containers. No container is paused, stopped or restarted.

This feature controls CPU resources. It does not kill jobs, freeze processes,
impose memory limits, alter GPU clocks, or change the CPU governor. It works
alongside Feral GameMode. Builds and background work take longer under a small
budget; throttling alone is not a guarantee of improved FPS.

## Recovery

Before applying a change, the controller records the original resource limits
and workload identity in an atomic recovery journal. Turning game mode off,
leaving the last game in Automatic mode, or stopping the service restores the
previous CPU allowance. Systemd unit properties are restored to their recorded
values. Application processes stay in their original units.

Docker CPU settings keep their existing representation: a positive NanoCPU
limit stays a NanoCPU limit, and other containers use their CPU quota without
changing their period or shares. Docker treats zero-valued updates as “leave
unchanged,” so a previously unlimited zero quota is restored using its explicit
unlimited value, `CpuQuota=-1`. This preserves the previous CPU allowance; its
raw Docker metadata changes from zero to the equivalent explicit unlimited
setting. Other recorded positive quotas and limits are restored unchanged.

The service also runs an independent recovery command after its daemon exits,
including an unexpected failure. Startup checks for an interrupted session
before applying new limits. Recovery uses the unit invocation or container ID
to avoid applying an old setting to a replacement workload. Conflicting changes
or failed restoration remain visible as errors and retain the journal.

```bash
game-mode recover --json
systemctl --user status game-mode.service
journalctl --user -u game-mode.service -f
```

Use **Off** for normal operation; `recover` is the explicit repair command for a
stopped or interrupted controller.

Files:

- Settings: `${XDG_CONFIG_HOME:-~/.config}/game-mode/settings.json`.
- Live status: `$XDG_RUNTIME_DIR/game-mode/status.json`.
- Recovery journal: `${XDG_STATE_HOME:-~/.local/state}/game-mode/journal.json`.
- Installation backups: `${XDG_STATE_HOME:-~/.local/state}/game-mode/install-backups/`.

## Update or remove

Run the installer again after updating the checkout. It stops the old controller
and runs its installed recovery command before replacing the backend. Installed
files are copies, so moving the checkout does not break the applet.

```bash
./installers/install-game-mode.sh --uninstall
```

Removal restores the current limits before deleting the recovery program,
removes only this applet’s layout entries and installed files, and preserves
preferences and backups. If restoration fails, removal stops and leaves the
installed recovery code available.

For an isolated file-install test, use:

```bash
./installers/install-game-mode.sh --home /temporary/home --no-start
```

`--no-start` skips service and recovery actions and is intended for staging.
Do not use it to uninstall a running controller. Malformed Omarchy settings and
symlinked installation targets cause installation to stop before copying files.

## Development

```bash
python3 -m unittest discover -s gaming/game-mode/tests -v
python3 -m py_compile gaming/game-mode/game_mode.py gaming/game-mode/install.py
node gaming/game-mode/preview/test-model.cjs
gaming/game-mode/preview/render.sh
```

The screenshot uses illustrative data; live workload and game names come from
the local host. The feature makes no network requests beyond the existing local
Docker API when Docker workload control is available.
