# Themify

![The Themify icon workshop](screenshot.png)

An Omarchy icon workshop built with C++ and Qt Quick. Its chrome follows the current
desktop palette and effective Hyprland corner radius live. Preview another theme's
artwork without switching the desktop; search by app name or desktop ID; filter ready
and missing icons; compare a selected drawing with its original; regenerate one icon
or fill the gaps in a library.

## Install

From the OmarchyUtils checkout, as your desktop user:

```bash
./install-themify.sh
```

Requires Arch/Omarchy, `base-devel`, `qt6-base`, `qt6-declarative`, `qt6-svg`,
`qt6-wayland`, and Python 3. The installer uses `makepkg -fsi` and sudo for the
package transaction. It installs the binary, desktop entry, icon, and artwork;
adds a **Themify** menu entry while preserving existing JSONC and comments;
and installs `80-themify` with `omarchy hook install`.

After installing a built package separately, run `./install-themify.sh --integrate-only`
to add the per-user menu entry and hook. `bin/install` is a shortcut to the root installer.

## AI

Use the AI selector in the window to choose **Omarchy default**, **Claude**, or
**Antigravity**. The selector controls future generations. This preference belongs to Themify; it does not change Omarchy's
global default. Install and sign in to the corresponding `claude` or `agy` CLI first.
Themify retains that CLI/account's configured model; it does not use a separate API key.

A confirmation identifies the theme, provider, and requested icon count before any
AI call. Requests include app names, desktop IDs, descriptions, original-icon contact
sheets, palette, and a small wallpaper reference. Generation uses your account's usage
or billing. Stop cancels the current request; completed artwork stays cached.

Both providers return hand-designed SVG vector artwork. The app rejects active or
external content and invalid SVGs, renders approved drawings locally, and keeps a PNG
revision for the desktop. An unsuccessful regeneration leaves the previous drawing
and active launcher paths intact.

## Bundled libraries

![A selection from all 23 theme libraries](bootstraps/preview.png)

`bootstraps/<theme>/theme.json` contains a palette, style version, and portable app
metadata; `icons/` contains every SVG and PNG. All **23** themes available on the
reference Omarchy 4.5 installation have **129 icons each**: **2,967 drawings** in
both SVG and PNG. Tokyo Night preserves the original Claude drawings; the other
22 libraries were generated with the Antigravity CLI (`agy`).

| Theme libraries | | |
| --- | --- | --- |
| Catppuccin | Catppuccin Latte | Ethereal |
| Everforest | Flexoki Light | Gruvbox |
| Hackerman | Jade Horse | Kanagawa |
| Last Horizon | Lumon | Lupine |
| Matte Black | Miasma | Nord |
| Retro 82 | Ristretto | Rose Pine |
| Solitude | Starship | Tokyo Night |
| Vantablack | White | |

A matching library is imported automatically on install, first browse, or
generation; no AI request is needed for those IDs, even on a different host.

Imports bind desktop IDs to the receiving machine's original-icon metadata. They never
overwrite an existing custom drawing. Uninstalled apps remain browsable in the library,
and their drawings can be regenerated from the cached reference. New apps without
bundled artwork remain available for generation. A changed palette or house style uses
a separate cache so artwork for a different palette is never silently reused.

Checking out the repo alone does not run software. Once installed, bundled libraries
bootstrap matching themes automatically. A theme-change modal still confirms before
applying icons or generating missing ones. Generating a non-current theme never changes
the desktop. Other theme caches remain available when switching back.

To publish one additional bootstrap library from a checkout, use:

```bash
./bin/generate-bootstrap.py THEME --yes --jobs 3
```

The builder uses `agy` in isolated worker directories, merges validated exports,
and imports the result without applying it. It retains the CLI's configured model
and uses low reasoning effort for the vector drawing pass. It handles stock and
user-installed themes. `--output` may name another directory whose basename matches
the theme slug; an existing output is never replaced. Worker caches and logs stay
under ignored `work/` so interrupted runs can resume without repeating finished art.

## Files and recovery

- `~/.config/themify/settings.json`: Themify's AI choice.
- `~/.local/share/themify/themes/`: drawings and immutable PNG revisions per theme.
- `~/.local/share/themify/originals/`: reference snapshots.
- `~/.local/state/themify/`: original launcher backups, activation manifest, job logs.
- `~/.config/omarchy/hooks/theme-set.d/80-themify`: confirmation hook.

Only user desktop-entry overrides change. Packaged launchers and icon files stay
untouched. **Restore originals** restores the original overrides and keeps the artwork;
later user edits are preserved. Keep the state/backup directory until you have restored
icons if you plan to uninstall. Remove the hook and the `themify` menu extension to
remove the per-user integration. Menu edits are backed up next to the JSONC file.

## CLI

Headless commands print JSON with `--json`. Generation, activation, restore, and
bootstrap writes require `--yes`.

```bash
themify status --json
themify inventory --json
themify library --json
themify generate --yes --provider agy --theme catppuccin --json
themify generate --yes --provider agy --theme catppuccin --id firefox --json
themify generate --yes --limit 6 --apply --json
themify apply --yes --partial --json
themify restore --yes --json
themify bootstrap import --yes --theme tokyo-night --json
themify bootstrap export --yes --theme tokyo-night --directory ./tokyo-night --json
themify skill install
```

`--id` regenerates that icon even if it is already cached. `--theme` is optional and
defaults to the current desktop. `--provider default|claude|agy` overrides only this
command. `--apply` is allowed only for the current desktop palette. `status` and
`inventory` are read-only. CLI-generated libraries become visible on the next refresh.

## Development

```bash
./bin/build
./bin/test
python tests/test_install_menu.py
python tests/test_bootstrap_builder.py
./build/themify open
```

Tests use temporary desktops and a fake provider, including theme guards, portable
imports, individual regeneration, SVG validation, cancellation, launcher restoration,
and loading the actual QML window. No AI account is needed for the test suite.

MIT license covers the application and bundled artwork.

| Shortcut | Action |
| --- | --- |
| Ctrl+F | Search apps |
| Space | Generate/apply confirmation, outside search |
| Arrow keys / Enter | Select an icon / open its generation confirmation |
| ? | Keyboard help, outside search |
| Q / Ctrl+Q | Quit (asks while generating) |
| Esc | Close a dialog or clear search |
