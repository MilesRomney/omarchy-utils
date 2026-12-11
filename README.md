# OmarchyUtils

Personal utilities for Omarchy.

## Setup wizard

```bash
./wizard.sh
```

A Tokyo Night Textual dashboard for 27 desktop, workstation and unattended setup
options, with explanations, editable parameters, live applied-state checks and a
review before making changes. The layout adapts to narrow terminals. Run as your
normal desktop user; system changes request authentication individually.

Agents can use the same catalog and validated backend without installing Textual:

```bash
./wizard.sh list --json
./wizard.sh status --json
./wizard.sh plan natural-scroll developer-tools persistent-journal --json
./wizard.sh apply natural-scroll developer-tools persistent-journal --yes --json
```

See [the wizard guide](wizard/README.md) for parameters, headless authentication, status
limits, backups and recovery. The shell flows have moved into `wizard/scripts/`;
Quattro owns input/editor preferences, while unattended setup owns remote access
and boot/login policy. Both offer the shared developer bundle and persistent logs.

The wizard’s code, setup scripts, documentation, lockfile and tests live together
in `wizard/`; `wizard.sh` is the only wizard entry point in the repository root.

## Themify

A native, theme-aware icon workshop: browse theme libraries, search every app icon,
regenerate individual drawings, and choose Claude or Antigravity (`agy`) in the app.
Generated icons are cached per theme; originals and launcher files are backed up.
Includes 23 bootstrap libraries with 129 icons each (2,967 SVG/PNG pairs).

```bash
./install-themify.sh
```

The installer builds an Arch package, adds **Themify** to the Omarchy menu and app
launcher, installs the theme-change confirmation hook, and imports matching bundled
artwork. No AI requests run during installation. On a theme change, Themify asks
before applying cached icons or generating missing ones.

See [Themify](themify/README.md) for the library, AI setup, CLI, artwork, and recovery.

## Floating desktop refinements

```bash
./wizard/scripts/quattro-refinements.sh
```

Optional dock styling, window-focus bindings, and a previewed/confirmed snapshot
of current apps and workspaces for future logins. Run as your desktop user.
See [details and rollback](floating-desktop/README.md).

## Other utilities

- `wizard/scripts/unattended-setup.sh`: interactive root setup for networking/SSH, package
  installation, optional disk auto-unlock, login security and headless boot.
  Supports legacy Omarchy 3 and the Omarchy 4.5 Lua/shell desktop. Run
  `omarchy update` as your normal user before setup if package databases are absent;
  setup never synchronizes repositories or bypasses Omarchy's upgrade guard.
- `install-confirm-close-window.sh`: optional SUPER+W confirmation, adapted from
  Max Baruch Romney's `max` branch. It confirms the originally focused window,
  verifies its identity before closing, and uses loaded Lua modules on 4.5.
  `--uninstall` removes its overrides. It is not installed automatically.
- `elephantize-omarchy-menu-favs.sh`: legacy Walker/Elephant launcher entries.
  It exits without changes on Omarchy 4+, which has the built-in menu.
- `clear-bluetooth-cache.sh`: clears WirePlumber routing state, honoring
  `XDG_STATE_HOME`; optional service restart stops WirePlumber before removal.

## Checks

Validated against installed Omarchy **4.5.0-3** and its packaged Lua/shell APIs.
Host-changing setup branches are exercised with temporary files and command stubs.

```bash
bash -n wizard/scripts/unattended-setup.sh elephantize-omarchy-menu-favs.sh clear-bluetooth-cache.sh
bash -n install-confirm-close-window.sh wizard/scripts/quattro-refinements.sh install-themify.sh
bash tests/hypr-autolock-test.sh
python tests/omarchy-45-test.py
python tests/floating-desktop-test.py
python tests/confirm-close-test.py
lua tests/window-cycle-test.lua floating-desktop/window-cycle.lua
./themify/bin/test
python themify/tests/test_install_menu.py
python themify/tests/test_bootstrap_builder.py
```

The review preserves current NetworkManager profiles, existing initramfs `FILES`
arrays, loaded user Lua modules, and unrelated desktop settings. The floating
refinement and confirm-close installers are opt-in; installing Themify does not
apply either set of bindings.
