# Setup entry points

Start with `uv run --locked wizard.py` in the repository root for the Textual
wizard, or `python3 wizard.py list --json` for the agent interface. See
[the wizard guide](../WIZARD.md) for all options, status checks and recovery.

- `quattro-refinements.sh`: interactive desktop preferences; run as your user.
- `unattended-setup.sh`: interactive network, remote access and boot settings;
  run with sudo.
- `system-options.py`: shared privileged backend for selected workstation/system
  actions. Called by the wizard and setup flows; not a separate interactive app.

The scripts find their assets relative to this checkout, so run them from any
working directory. The former root paths have been removed; update bookmarks or
commands to use `scripts/` or the root wizard.
