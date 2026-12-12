![Shader workshop, with sample game progress and a shared CPU budget](preview.png)

# Shader workshop

The tray interface is now **[Game Center](../gaming/game-center/README.md)** with
**Optimizer** and **Shader Workshop** tabs. The existing engine and CLI remain
available. Install or update the unified interface with
`./installers/install-game-center.sh`.


An Omarchy tray applet that follows Steam’s Vulkan shader work and gives all of
its compiler workers one shared CPU budget. The panel uses Omarchy’s own colors,
fonts, spacing, corners and popup behavior, and follows theme changes live.

Steam remains responsible for downloading compatible shader data, choosing jobs
and compiling caches. Shader workshop observes those jobs; it does not launch
games, download data or alter Steam’s shader caches.

## Install

From the OmarchyUtils checkout, as your desktop user:

```bash
./installers/install-shader-watcher.sh
```

The installer adds the applet inside Omarchy’s system-tray drawer, preserves
unrelated bar settings, and enables its user service. Open the tray drawer and
select the shader icon. An existing applet moved to another bar section keeps its
chosen location on subsequent installs.

Prerequisites are **Omarchy 4.5**, **systemd 255 or newer**, **Python 3.9 or newer**,
`python-dbus`, and `util-linux` (`ionice`). Quickshell and systemd are already part
of Omarchy. If Python D-Bus bindings are missing:

```bash
omarchy pkg add python-dbus
```

In Steam, enable **Settings → Downloads → Shader Pre-Caching → Enable Shader
Pre-Caching** and **Allow background processing of Vulkan shaders**. Leave Steam
running so it can schedule jobs.

Preview the install without changing anything:

```bash
./installers/install-shader-watcher.sh --dry-run
```

## Use

The budget is shared across every monitored game and compiler worker. **100% is
one logical CPU’s worth of time**, rather than the entire machine. The default is
100%; the panel provides 25%, 50%, 100%, 200% and 400% presets and a slider. The
budget persists across logins and changes take effect while work is running.

| Budget | Aggregate ceiling |
| --- | --- |
| 25% | A quarter of one logical CPU |
| 50% | Half of one logical CPU |
| 100% | One logical CPU |
| 200% | Two logical CPUs |
| 400% | Four logical CPUs |

Game rows show Steam’s reported progress, pipeline counters when available, and
worker counts. Progress may arrive every ten seconds and its denominator can
change during a replay. When Steam supplies no percentage, the applet shows an
indeterminate indicator rather than an estimate. A stopped or interrupted replay
is not shown as successfully completed.

Rows include active compilation and up to 30 minutes of recent shader downloads
and outcomes. Downloaded shader data is labeled as available; it is not treated
as evidence that Steam has queued a compilation job.

The throttle applies only to verified Steam `fossilize_replay` processes. Games,
Steam itself and the desktop retain their existing scheduling. There is no pause
control: freezing a compiler can trip Steam’s replay watchdog. Launch-time shader
precompilation is also subject to the selected budget because Steam does not
reliably identify foreground replays separately. Raise the budget when you want
launch preparation to finish faster.

CPU limits do not cap GPU use, memory, or all disk traffic. The worker slice has
low scheduling weight, and workers receive idle I/O priority; Steam’s existing
per-process CPU priority is preserved. The kernel and storage driver determine
the effect of I/O priority. Errors appear in the panel; unavailable
resource controls are not presented as active throttling. This reduces contention
rather than promising zero performance impact while gaming.

Only shader data Steam already has can be prepared. Game updates, shader-cache
updates and driver updates do not necessarily arrive together, and some games
still compile additional shaders after launch.

## In-game shader activity

![In-game DXVK activity with illustrative data](preview-ingame.png)

The applet also reports named DXVK shader compiler threads inside Steam game
windows on any workspace. It verifies the process owner and Steam app ID and
samples CPU time across polls. Thread pools that exist but are idle are not
reported as compiling. PID/TID reuse resets the sample.

This detects activity, not completion: the panel shows active compiler threads
and CPU use, with completion explicitly unknown. Other engines may compile
without recognizable thread names, so no detected activity is not proof that
compilation is finished. In-game threads are observed only and never placed
under the Steam background CPU budget. Steam pre-caching cannot guarantee that
every runtime shader is already prepared.

## Commands

```bash
shader-watcher status --json
shader-watcher set-limit 50 --json
shader-watcher check --json
systemctl --user status shader-watcher.service
journalctl --user -u shader-watcher.service -f
```

The service polls local worker state and follows Steam’s shader log. The applet
reads its local status snapshot. Neither component makes network requests.

Backend details:

- Atomic preferences: `${XDG_CONFIG_HOME:-~/.config}/shader-watcher/settings.json`.
- Atomic live status: `$XDG_RUNTIME_DIR/shader-watcher/status.json`.
- One aggregate `shaderwatcher.slice` owns the CPU ceiling; individual worker
  scopes use process file descriptors to avoid acting on a reused PID.
- Replay executables, user ownership, Steam ancestry and shader-cache paths are
  checked before a worker is admitted. New workers inherit the budget as they
  join the slice.
- Stopping the watcher removes the CPU cap and leaves Steam’s workers running.
  It never stops the replay scopes to release resources.

## Remove or update

Run the installer again after updating the checkout. It installs copies of the
backend and applet, so moving the checkout does not break the installed version.

```bash
./installers/install-shader-watcher.sh --uninstall
```

Removal stops the watcher gracefully, removes only this applet’s layout entries,
launcher, plugin, backend and user unit, and preserves preferences and backups.
Changed files are backed up under
`${XDG_STATE_HOME:-~/.local/state}/shader-watcher/install-backups/`.

A malformed `shell.json` or a symlinked installation target causes the installer
to stop before copying files. It does not repair unrelated configuration.

For packaging or an isolated installation test, use `--no-start` to skip service
and shell IPC calls, or `--home /temporary/home --no-start` to stage every file in a
temporary home. Do not use `--no-start --uninstall` while the daemon is running;
normal uninstall releases its current CPU cap first.

## Development checks

```bash
python3 -m unittest discover -s shader-watcher/tests -v
python3 -m py_compile shader-watcher/shader_watcher.py shader-watcher/install.py
node shader-watcher/preview/test-model.cjs
shader-watcher/preview/render.sh
```

The screenshot above uses sample data. See `preview/` for the offscreen Quickshell
render harness; live game data always comes from local Steam logs and processes.
