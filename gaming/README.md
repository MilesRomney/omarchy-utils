# Steam and game optimization

Reviewed on 2026-12-11 against earlier Codex chats and the installed Omarchy 4.5
host. The observations below have different causes; they should not become a
single global “performance fix.” No games, containers, or agent/build jobs were
stopped during this review, and no game settings or GPU clocks were changed.

## Game Center is available

[Game Center](game-center/README.md) combines Optimizer and Shader Workshop in one native Omarchy tray control, with
reversible CPU limits for background applications and identified local CI builds.
Automatic mode follows verified Steam games; On and Off provide manual control.
The default shared background budget is four logical CPUs, with desktop, audio,
input, Steam, games and voice chat protected. The OmarchyUtils wizard includes
this as **Game Center**.

```bash
./installers/install-game-center.sh
game-mode auto --json
```

The controller records prior limits before changing them and restores them when
gaming ends, mode is turned off, or its service exits. It leaves jobs running.
See the applet documentation for selection rules, Docker restoration semantics,
and recovery commands.

## Findings from the earlier chats

| Evidence | Learning for OmarchyUtils |
| --- | --- |
| **Fix Steam launch failures** found different versions of the running NVIDIA kernel module and installed graphics libraries. A reboot was required after the package update. | Add a read-only driver-coherence check, including 32-bit Steam dependencies. Keep upgrades in Omarchy’s update workflow. A launch failure is not necessarily CPU starvation. |
| The same chat observed Steam’s separate replay ending while Overwatch continued compiling and writing its own shader cache. | Monitor Steam pre-caching and in-game compilation separately. Quiet CPU or a finished Steam replay cannot prove all runtime shaders are prepared. |
| **overwatch** reported a better result without gamescope, but still poor performance; several Proton/overlay/NVAPI changes were only suggestions, not verified fixes. | Provide per-game A/B profiles and frame-time measurements. Do not enable gamescope, Proton environment variables, overlays or clock overrides globally. |
| **Fix Overwatch mouse alignment** resolved one offset by selecting the physical display at its actual resolution. Another virtual-display change made the UI much smaller before the layout was restored. | Detect physical/virtual outputs and effective game size. Make monitor selection and resolution per-game, with a preview and rollback. Avoid automatically deleting virtual outputs. |
| The same chat found pytest, ESLint and other development work competing for CPU. Its Marvel Rivals resolution adjustment had no verified FPS result. | Background-workload controls are useful, but resolution changes need measured validation. Preserve the distinction between a proposed experiment and a confirmed improvement. |
| **Troubleshoot Steam X connection** found a missing X11 socket despite a valid DISPLAY value. Its session repair worked, but the original cause was not confirmed. | Add diagnostics for DISPLAY, XWayland and socket availability. Do not automatically recreate socket links as a permanent system tweak. |
| **Create kill-steam script** concerned a frozen Steam UI with remaining background processes. | A targeted recovery tool can be optional, with a process preview and confirmation. It should not run automatically or be part of gaming mode. |
| Container troubleshooting distinguished pause from stop: paused tasks remain allocated; stop/start preserves containers but does not preserve arbitrary in-memory application state. | Offer explicit workload policies. Do not assume pausing frees RAM/VRAM, and do not stop containers when the user asks for throttling. |

Source chat titles are reproduced above as returned by Codex. Earlier suggestions
included cache deletion, forced GPU clocks and broad process termination. Those
were troubleshooting ideas, not demonstrated portable improvements, and are not
included as defaults here.

## Live Overwatch finding

The current game (Steam AppID 2357570) exposed busy `dxvk-shader-*` threads. In one
sample thirteen compiler threads consumed most of the game’s CPU time, while the
RTX 3090 had substantial unused GPU capacity and free VRAM. No separate Steam
`fossilize_replay` worker was running in that sample. This directly establishes
in-game DXVK compilation; it does not establish that compilation is the only
cause of the reported 5 FPS, or that frame rate has recovered.

The shader watcher also had an unhealthy idle control path. It now avoids
unnecessary systemd transactions when there are no Steam replay workers, yields
between retries, and skips expensive parsing of irrelevant cache-fragment log
lines. After the update its heartbeat was fresh, its error list was empty, and it
reported Overwatch’s in-game compiler activity without throttling the game.

The watcher update and wizard integration are implemented. See
[Shader workshop](../shader-watcher/README.md).

## Recommended next additions

1. **Read-only gaming diagnostics.** Report driver coherence, XWayland/session
   health, active game size/output, frame-time capture availability, memory/CPU
   pressure, GPU utilization and competing workload units. Report uncertainty
   rather than guessing from average GPU usage alone.
2. **Measured per-game profiles.** Start with a clean launch command and actual
   display resolution. Compare plain Proton, an explicitly chosen Proton build,
   GameMode, overlay choices and optional gamescope individually. Store the
   previous per-game options and require Steam to be closed before editing its
   configuration. Use AppIDs rather than process-name guesses.
3. **Gaming mode for background workloads — implemented.** The native
   [Game mode applet](game-mode/README.md) applies reversible CPU limits and shows
   affected applications and CI builds. Broader container policies remain explicit.

[MangoHud](https://github.com/flightlessmango/MangoHud) provides frame-time/FPS
telemetry and logging for comparisons. [GameMode](https://github.com/FeralInteractive/gamemode)
provides on-demand game optimizations; it is a useful optional test, not a global
background CPU/RAM limiter. These are proposed integrations, not additional
packages installed by this change.

## Feasibility of gaming mode without killing jobs

Yes: Linux cgroups and systemd can constrain background CPU and memory while
leaving the game running normally. Start with CPU scheduling/quotas and low I/O
weight. Use a soft memory pressure threshold rather than a hard limit by default:
`MemoryHigh` causes reclaim/throttling, while `MemoryMax` can lead to OOM kills.
Memory pressure limits do not guarantee that all resident data or GPU allocations
can be released. See [systemd resource controls](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html).

For example, a **200% shared CPU budget** means two logical CPUs’ worth of time,
not 200% of the entire machine. A future mode should distinguish user jobs and
root-managed containers, reserve desktop/audio/input/IPC services, and keep Steam,
the game, Proton/Wine helpers and their required descendants outside capped
ancestors. A child cannot override a limit imposed on its ancestor, and migrating
a parent does not automatically move its existing children. These constraints
matter for safely adopting already-running agent sessions. See the
[Linux cgroup v2 documentation](https://docs.kernel.org/admin-guide/cgroup-v2.html).

Recommended design:

- Launch future background work in a managed background slice so descendants
  inherit its budget. Handle existing systemd units and Docker workloads through
  their own managers; do not blindly move every PID by name.
- Preview the selected workloads and budgets. Offer CPU-only control first, with
  soft memory pressure and container policies as separate choices.
- Save original runtime properties before applying limits. Restore those exact
  properties when the game exits or the user selects **End gaming mode**. Add an
  independent recovery path if the controller exits unexpectedly.
- Exclude active in-game shader compilers from the background shader budget. The
  current watcher already does this. Its in-game detector observes named DXVK
  compiler threads, reports CPU/thread activity, and makes no universal completion
  claim. Other engines can compile without an observable signal; consult
  [DXVK’s documentation](https://github.com/doitsujin/dxvk/blob/master/README.md)
  for renderer-specific cache/HUD controls.

A blanket cap on every non-game process is not recommended. It would include
services the game and desktop require and could worsen latency. The scoped
[Game mode applet](game-mode/README.md) implements CPU control with explicit
protection and restoration; the broader diagnostics and per-game experiments
above remain separate.
