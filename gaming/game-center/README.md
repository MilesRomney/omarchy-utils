![Game Center Optimizer with illustrative activity](preview-optimizer.png)

[Shader Workshop preview](preview-shaders.png)

# Game Center

One Omarchy tray applet for two jobs: **Optimizer** makes CPU headroom for games,
and **Shader Workshop** reports shader activity and controls Steam’s background
compiler budget. The applet follows Omarchy’s theme, fonts, spacing and corners
live.

## Install or update

From the OmarchyUtils checkout, as your desktop user:

```bash
./installers/install-game-center.sh
```

Open the system-tray drawer and select the gamepad icon. Both sections share the
same panel. Their budgets and preferences stay independent.

- **Optimizer:** Automatic follows running games; On applies background limits;
  Off restores the previous workload limits. The background budget is shared
  across the selected apps and CI builds.
- **Shader Workshop:** shows Steam pre-caching progress and observed in-game
  compiler activity. Its CPU budget applies to Steam’s separate background
  replay workers. In-game compiler threads are observed without being throttled.

For both controls, **100% means one logical CPU’s worth of time**, not the entire
machine. Limits and mode settings are unchanged by the UI migration.

The existing [Optimizer engine](../game-mode/README.md) and
[shader engine](../../shader-watcher/README.md) retain their separate services,
command-line tools, settings and recovery behavior. A fresh install ensures both
engines are present. When their installed backend, launcher and service files
already match, installation leaves their processes running. An actual engine
update uses that engine’s normal stop/recovery procedure before replacement.

```bash
./installers/install-game-center.sh --dry-run
game-mode status --json
shader-watcher status --json
```

Requirements are the same as the two engines: Omarchy 4.5, systemd, Python 3,
`python-dbus` and `util-linux`. Docker support for eligible CI builds uses your
existing local Docker access. Installation does not grant Docker privileges or
change Steam’s settings.

## Migration and removal

Installation removes the old Game mode and Shader Workshop bar entries and adds
one Game Center entry. Unrelated Omarchy configuration stays intact. If you move
Game Center to another bar section, later installs preserve that position.

The initial legacy positions, row settings and string/dictionary forms are saved
at `${XDG_STATE_HOME:-~/.local/state}/game-center/migration.json`. Changed files
are backed up under the adjacent `game-center/install-backups/` directory. The
migration record is kept across updates rather than replaced with a newer,
already-consolidated layout.

```bash
./installers/install-game-center.sh --uninstall
```

This removes **only Game Center’s UI**. Both engines keep running with their
existing settings and limits. Previous legacy tray positions are restored when
their legacy plugin files still exist. Engines deliberately uninstalled in the
meantime are not brought back as broken tray entries. If neither legacy control
was present before migration, removal does not invent legacy icons.

The old install wrappers remain compatible:

- Normal `install-game-mode.sh` and `install-shader-watcher.sh` invocations now
  install or update Game Center.
- Their `--uninstall` option still removes only the named legacy engine. Game
  Center remains available for the other section, and reports the missing
  engine as offline.

The legacy Python installers also support `--backend-only`, and automatically
use that behavior when Game Center is installed. Later backend maintenance does
not bring the two old tray icons back.

For isolated file-install tests, use
`--home /temporary/home --no-start`. The installer validates both backend
sources and the existing Omarchy settings before making changes. Malformed
settings or migration records and symlinked destination files stop installation
before either engine is changed.

## Development

```bash
python3 -m unittest discover -s gaming/game-center/tests -v
node gaming/game-center/preview/test-models.cjs
gaming/game-center/preview/render.sh
```

The screenshot uses illustrative data; the installed panel reads the two engines’
existing local status snapshots. The unified UI introduces no network requests
and no additional background service.
