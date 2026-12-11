# Installers and utilities

All former root shell installers/utilities live here. Start `../wizard.sh` from
this directory, or `./wizard.sh` from the checkout root, to inspect their status,
read explanations and review installation or undo.

| Script | Wizard option |
| --- | --- |
| `install-themify.sh` | `themify` |
| `install-confirm-close-window.sh` | `confirm-close` |
| `install-zen-app.sh` | `zen-app` |
| `install-shader-watcher.sh` | `steam-shaders` |
| `clear-bluetooth-cache.sh` | `bluetooth-cache` (on-demand repair) |
| `elephantize-omarchy-menu-favs.sh` | `legacy-menu-favs` (Omarchy 3 only) |

Run installers as the desktop user. Themify requests package-manager access when
needed. Zen browser extension registration remains a separate user step. The
routing repair saves a private backup and briefly restarts WirePlumber. The
legacy favourites installer is unavailable on Omarchy 4+, which already has
these menu actions.

For older direct installations, the confirmation, Zen and shader installers
support `--uninstall`. The wizard offers per-feature undo and explains when only
managed removal is available because no earlier baseline exists.
