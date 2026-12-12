# OmarchyUtils

Personal utilities for Omarchy. Start with the keyboard-driven wizard:

```bash
./wizard.sh
```

The wizard provides feature explanations, live status, selected installation and
undo. It also supports a headless CLI:

```bash
./wizard.sh list --json
./wizard.sh status game-center --json
./wizard.sh plan game-center --json
```

See [the wizard guide](wizard/README.md) for configuration and recovery.

## Game Center

One theme-aware tray applet with **Optimizer** and **Shader Workshop** sections.
Optimizer applies reversible CPU limits to background applications and recognized
local CI builds while protecting games and essential desktop services. Shader
Workshop shows Steam pre-cache progress and observed in-game DXVK activity, with
a separate background shader CPU budget.

```bash
./installers/install-game-center.sh
```

Existing optimizer and shader settings survive migration. Unchanged services keep
running while their two tray controls are combined. See
[Game Center](gaming/game-center/README.md) for controls, installation and removal,
[the optimizer engine](gaming/game-mode/README.md) for workload policies and
recovery, and [Shader Workshop](shader-watcher/README.md) for shader activity.

## Zen App

Standalone Zen app windows use existing browser profiles and shared logins, with
external links sent to regular browsing. One profile is selected automatically;
multiple profiles get a picker. Includes a CLI and **Create Zen App** launcher.

```bash
./installers/install-zen-app.sh
zen-app setup
zen-app create "Notion Mail" https://mail.notion.so
```

The helper extension needs one-time setup in each profile. The bundled development
build is unsigned; the installer does not change browser signature settings.
See [setup, signing, behavior and removal](zen-app/README.md).

## Themify

A native, theme-aware icon workshop: browse theme libraries, search app icons,
regenerate individual drawings, and choose Claude or Antigravity (`agy`) in the app.
Generated icons are cached per theme; originals and launcher files are backed up.
Includes 23 bootstrap libraries with 129 icons each (2,967 SVG/PNG pairs).

```bash
./installers/install-themify.sh
```

The installer adds the launcher, menu entry and theme-change confirmation hook,
and imports matching bundled artwork. No AI requests run during installation.
On a theme change, Themify asks before applying cached icons or generating
missing ones. See [Themify](themify/README.md) for AI setup, artwork and recovery.

## Desktop and system utilities

- [Floating desktop refinements](floating-desktop/README.md): optional dock,
  window-focus bindings, and a confirmed snapshot of apps and workspaces for
  future logins. Available through the wizard or
  `./wizard/scripts/quattro-refinements.sh`.
- `wizard/scripts/unattended-setup.sh`: interactive networking, SSH, packages,
  input preferences, optional disk auto-unlock and headless boot. Run
  `omarchy update` as your normal user before setup if package databases are absent;
  setup never synchronizes repositories or bypasses Omarchy's upgrade guard.
- `installers/install-confirm-close-window.sh`: optional SUPER+W confirmation,
  adapted from Max Baruch Romney's `max` branch. It verifies the originally focused
  window before closing. `--uninstall` removes its overrides.
- `installers/elephantize-omarchy-menu-favs.sh`: legacy Walker/Elephant launcher
  entries. It exits without changes on Omarchy 4+, which has the built-in menu.
- `installers/clear-bluetooth-cache.sh`: clears WirePlumber routing state while
  honoring `XDG_STATE_HOME`; optional restart stops WirePlumber before removal.

Individual installers live in [installers/](installers/README.md). Installing
Themify or Game Center does not apply unrelated desktop bindings.

## Checks

Validated against installed Omarchy **4.5.0-3** and its Lua/shell APIs. Host-changing
paths are exercised with temporary files and command stubs.

```bash
bash -n wizard.sh wizard/scripts/*.sh installers/*.sh
python3 -m unittest discover -s gaming/game-center/tests -v
node gaming/game-center/preview/test-models.cjs
python3 -m unittest discover -s gaming/game-mode/tests -v
python3 -m unittest discover -s shader-watcher/tests -v
python3 wizard/tests/game-center-test.py
python3 wizard/tests/wizard-test.py
python3 wizard/tests/history-test.py
bash tests/hypr-autolock-test.sh
python3 tests/omarchy-45-test.py
python3 tests/floating-desktop-test.py
python3 tests/confirm-close-test.py
lua tests/window-cycle-test.lua floating-desktop/window-cycle.lua
python3 -m unittest discover -s zen-app/tests -v
node --test zen-app/tests/routing.test.cjs
./themify/bin/test
python3 themify/tests/test_install_menu.py
python3 themify/tests/test_bootstrap_builder.py
```

System changes preserve current NetworkManager profiles, existing initramfs
`FILES` arrays, loaded user Lua modules and unrelated desktop settings. Recovery
procedures are documented with each utility.
