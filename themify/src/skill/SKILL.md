---
name: themify
description: >
  Drive Themify's Omarchy icon libraries: inspect cached artwork, generate or
  regenerate icons with Claude or agy, apply a theme's icons, and restore originals.
---

# Themify

Themify creates validated SVG artwork and PNG desktop icons, cached per theme.
It changes only user launcher overrides and keeps originals/backups. The GUI
follows Omarchy's live theme; browsing another library does not switch the desktop.

Commands print JSON on stdout with `--json`, progress/errors on stderr, and exit
zero only on success. Discover the installed CLI with `themify --help`.

| Command | Purpose |
| --- | --- |
| `themify status --json` | Current theme, resolved AI, cache counts and activation. Read-only. |
| `themify inventory --json` | Installed apps, original references and cache state. Read-only. |
| `themify library --json` | Available themes. Read-only. |
| `themify generate --yes [--theme SLUG] [--provider default\|claude\|agy\|codex] [--limit N] [--apply] --json` | Generate missing artwork. |
| `themify generate --yes --theme SLUG --id APP --provider agy --json` | Regenerate one icon even when cached. |
| `themify apply --yes [--partial \| --id APP] --json` | Use cached artwork for the current desktop theme. |
| `themify restore --yes --json` | Restore originals; keep artwork libraries. |
| `themify bootstrap import --yes [--theme SLUG] --json` | Seed missing artwork from matching bundles without AI calls. |
| `themify bootstrap export --yes --theme SLUG --directory PATH --json` | Export portable SVGs, PNGs and theme metadata. |

Generation uses the signed-in CLI account, sending app names/IDs/descriptions,
icon reference sheets, palette and a small wallpaper reference. Honor the user's
provider and generation scope, including limits on which themes to generate.
Proceed under existing authorization; request confirmation only when spending or
activation has not already been authorized. `--yes` records that decision.

Themify's saved AI choice is separate from Omarchy's global default. `--provider`
overrides only one command. Themify uses the default model for each CLI invocation.
`--theme` targets a library without switching the desktop. `--apply` is restricted
to the current desktop palette. A failed regeneration preserves the old drawing.
`--id` is a desktop ID without `.desktop`, which may contain spaces; pass it as one
argument. `--limit 6` is useful for a trial. Omit `--apply` to leave launchers alone.

Bundled libraries import automatically when browsed or used for generation, preserve
custom drawings, and bind portable IDs to local app metadata. Theme changes open a
confirmation modal; they do not silently spend account usage or activate artwork.
Artwork lives in `~/.local/share/themify/themes/`, backups/manifest/job logs in
`~/.local/state/themify/`, and active icon paths in that directory's `active.json`.
