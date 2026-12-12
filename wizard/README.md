# OmarchyUtils wizard

The repository’s root entry point is `wizard.sh`: a keyboard-first Textual dashboard
in Tokyo Night. Search or filter 32 options, inspect explanations and live state,
select changes with Space, then review their parameters and effects before applying.
The layout stacks the catalog and details in narrow terminals (tested at 80×32).

```bash
cd ~/Developer/OmarchyUtils
./wizard.sh
```

Python 3.11+ is required. `uv` installs the pinned Textual dependency in an isolated
script environment; `wizard/wizard.py.lock` locks transitive dependencies.
The launcher finds the checkout from its own path, so it works from any directory.
Headless commands use system Python directly and require neither uv nor Textual.
Alternatively, install `textual==8.2.8` in a virtual environment and run
`python wizard/wizard.py`. Run as your desktop user, **without sudo**. Individual system
options ask for authentication in the terminal after confirmation. The dashboard
returns after the selected actions finish.

Use Tab/Shift+Tab to move between panels, arrows to inspect, Space to select,
Ctrl+F to search, Ctrl+Enter to review, and Q to quit when focus is outside a text
field. The review screen accepts Escape to go back. **Select UX basics** selects focus cycling, floating geometry, natural scrolling
and Neovim. **Select server basics** selects developer tools, persistent journals
and remote utilities. These buttons only select checkboxes; neither applies changes.
The list and filter separate **UX Refinements** from **Unattended Server**; network/security choices are
always explicit. Parameter fields are in the scrollable detail panel.

All wizard implementation files, setup entry points, documentation, sample
configuration, dependency lock and tests live in `wizard/`. Only `wizard.sh`
remains in the repository root as the launcher.

## Status dashboard

State is inspected from actual configuration, packages, services and, where
available, Hyprland IPC. It does not rely on a previous “success” receipt.

| State | Meaning |
| --- | --- |
| Applied | The detector’s required conditions are present. |
| Partial | Some conditions are present, or a privileged detail cannot be verified. |
| Missing | Required conditions are absent. |
| Unknown | The relevant data is unavailable or parameters must be specified. |

Each option shows the evidence and limits of its check. For example, disk unlock
is never reported fully applied from configuration alone: enrollment in a LUKS
key slot needs privileged verification. Refresh after changing parameter values
to check the requested values. Login/boot policies and Docker membership may
require a new login or reboot to take effect.

## Headless CLI for agents

Headless commands use only Python’s standard library; Textual is not imported.
Run them as the target desktop user. Commands never implicitly select every
option. JSON stdout contains only the result; backend output is sent to stderr.

```bash
./wizard.sh list --json
./wizard.sh status --json
./wizard.sh status nvim natural-scroll --json
./wizard.sh plan desktop --json
./wizard.sh plan natural-scroll developer-tools persistent-journal --json
./wizard.sh apply natural-scroll developer-tools persistent-journal --yes --json
```

`--headless` without a command defaults to read-only status. `check` behaves like
status but exits nonzero unless every selected option is applied. Exit codes are
0 for success, 1 for failed execution/check/plan validation, and 2 for invocation
or configuration errors. Interrupts exit 130. Result objects include `ok` and
read-only catalog/status/plan objects include `schema: 1`.

Inspect a different home without applying changes:

```bash
./wizard.sh --home /home/another-user status --json
```

Option IDs and typed parameters are listed in `list --json`. Supply values in a
JSON object keyed by option ID; an example is included in
`wizard/wizard-config.example.json`. Only explicitly selected options are applied.

```bash
./wizard.sh plan rounding ssh --config wizard/wizard-config.example.json --json
./wizard.sh apply rounding ssh --config wizard/wizard-config.example.json --yes --json
```

All selected inputs are validated before the first change. Execution is sequential
and stops at the first failure; earlier successful options remain applied. The
result reports each attempted option’s exit code and freshly inspected state.
Execution success means the backend completed; read `status` for verification,
especially when an option takes effect on the next boot or login.

Headless authentication uses `sudo -n` and disables graphical password helpers.
This also applies to nested package/build helpers using `sudo` from PATH. Arrange
existing sudo authorization (for example, authenticate with `sudo -v` in your own
terminal) before an agent applies privileged options. Failure to authenticate is
reported instead of waiting for a password. Headless automatic-disk-unlock requires
an `existing_keyfile` **path**, never a passphrase in JSON. In the TUI, cryptsetup
can instead request the existing passphrase directly in the terminal.

## Setup flows and ownership

The two interactive shell entry points live in `wizard/scripts/`:

```bash
./wizard/scripts/quattro-refinements.sh
sudo ./wizard/scripts/unattended-setup.sh
./wizard.sh legacy quattro
./wizard.sh legacy unattended
```

Quattro owns dock/window/input/editor preferences, session restoration, and desktop
application/menu refinements. It now offers natural scrolling for mouse and
touchpad, the optional developer bundle, and persistent journals. Explicit flags
include `--natural-scroll`, `--developer-tools`, `--persistent-journal`, and
`--dry-run`. `--no-launch` skips opening Themify after dock installation.

Unattended setup owns network/SSH access, packages, disk/login security, console
boot, server power policy and remote utilities. Its modifier-key, scrolling and
Neovim questions have been removed. Boot/login locking remains there. Both flows
use the same developer bundle and journal implementation in
`wizard/omarchy_utils/system.py` through `wizard/scripts/system-options.py`.

The developer bundle contains Python package/environment tools, base-devel,
nvtop, iotop, lm_sensors and smartmontools. Docker service/group changes are
a separate explicit choice. Journals use persistent storage, a 2GB size limit,
2GB free-space reserve, 128MB files and one-month retention. Package installation
uses existing databases; run `omarchy update` first if databases are missing.
SSH setup retains existing allow rules and listening-port directives while adding
the selected port. Static networking modifies a saved profile; inactive profiles
are not activated. An active profile may briefly lose connectivity when reapplied.

## Per-feature undo

Select installed options and choose **Undo selected**. The same review/confirmation
screen explains the removal before it runs. Agents can preview and execute it:

```bash
./wizard.sh plan rounding persistent-journal --undo --json
./wizard.sh undo rounding persistent-journal --yes --json
```

New applications record private before/after files, packages and relevant service
state per feature. Undo merges unrelated later edits, checks every file before
writing, and refuses overlapping changes. Package removal is dependency-checked
and limited to explicit packages introduced by the recorded action. Dependencies
are retained rather than automatically purged. If journal storage was created by
the action, its logs are retained in a dated `/var/log/journal.omarchyutils-archive-*`
directory when returning to the previous volatile-storage behavior. Privileged records
live under `/var/lib/omarchyutils/wizard-history/<user>/`; user records live under
`$XDG_STATE_HOME/omarchyutils/wizard-history/`. Repeated changes can be undone in
reverse order. A no-op reapply does not replace the earlier baseline.

For pre-history installations, targeted removal is offered with explicit limits:
managed desktop blocks can be disabled, while data/helpers/artwork remain. A
package bundle with no earlier baseline requires explicit removal of that bundle.
A static network profile is not guessed back to DHCP without saved settings.
Disk-unlock undo removes its boot configuration and rebuilds images, retaining
the private key and LUKS slot for recovery; the existing passphrase is required
on the next boot. Login/power/boot changes may take effect at next login/reboot.

All former root installers and utilities are in `installers/` and appear in the
UX list, including Themify, close confirmation, Zen App, Steam’s Vulkan shader
workshop, audio/Bluetooth routing repair and the legacy favourites tool. The
legacy tool is unavailable on Omarchy 4+. See [installers](../installers/README.md)
and [gaming findings/proposals](../gaming/README.md).

## Backups and recovery

User configuration backups are printed by Quattro and stored under
`$XDG_STATE_HOME/omarchyutils/floating-backups` (normally `~/.local/state/...`).
Restore one through the wizard or the moved script:

```bash
./wizard.sh restore /absolute/path/to/backup --yes --json
./wizard/scripts/quattro-refinements.sh --restore /absolute/path/to/backup
```

System file backups are private directories under
`/var/lib/omarchyutils/backups/<timestamp>/`, with original bytes, mode, ownership
and a `manifest.json`. Failed options restore their tracked files. System backups
require administrator access for manual restoration; the `restore` command above
is for Quattro user-file backups only. keyd prints its own backup/undo instructions.
The last static-network recovery command is recorded in
`/var/lib/omarchyutils/network-before.json`.

The older whole-backup `restore` command restores files only. Per-feature
**Undo selected** also restores its recorded package/service/group state. Review those
separately after a partial failure. Disk enrollment failure restores tracked boot
configuration, rebuilds the restored images, and removes a newly enrolled slot;
if that recovery cannot complete, the key is retained and its path is reported.
Existing passphrases are preserved. Automatic disk unlock puts a key in the boot
image and changes the physical-access protection of the machine.

## Development checks

```bash
python3 wizard/tests/wizard-test.py
python3 wizard/tests/history-test.py
./wizard.sh --help
# With Textual installed in a virtual environment:
.venv/bin/python wizard/tests/wizard-tui-test.py
python3 tests/floating-desktop-test.py
python3 tests/macos-refinements-test.py
python3 tests/omarchy-45-test.py
bash tests/hypr-autolock-test.sh
```

The wizard backend tests use temporary filesystem fixtures and fake command
execution. UI tests drive the real Textual app with a fake host engine. They do
not install packages or change the host’s network, services, login or boot policy.

Game Center combines the former gaming entries in one tray UI. The headless
IDs `game-mode` and `steam-shaders` remain aliases for `game-center`.
