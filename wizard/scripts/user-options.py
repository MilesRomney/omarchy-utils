#!/usr/bin/python3
"""Undo a user-scoped feature without replacing unrelated settings."""

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from omarchy_utils.actions import disable_user, reload_user
from omarchy_utils.catalog import BY_ID
from omarchy_utils.history import History


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "feature", choices=[key for key, value in BY_ID.items() if not value.system]
    )
    p.add_argument("--config-json", default="{}")
    p.add_argument("--yes", action="store_true")
    p.add_argument("--interactive", action="store_true")
    a = p.parse_args()
    if not a.yes:
        p.error("--yes is required")
    if os.geteuid() == 0:
        p.error("Run as your desktop user")
    home = Path.home()
    state = (
        Path(os.environ.get("XDG_STATE_HOME", str(home / ".local/state")))
        / "omarchyutils"
    )
    history = History(home, state / "wizard-history", interactive=a.interactive)
    if a.feature == "game-center":
        # Its installer owns the legacy tray placements and leaves the two
        # running engines intact when the unified UI is removed.
        result = disable_user(a.feature, home, state, json.loads(a.config_json))
        history.receipt(a.feature).unlink(missing_ok=True)
    elif history.receipt(a.feature).exists():

        def reload():
            if a.feature == "bluetooth-cache":
                import subprocess

                subprocess.run(
                    ["systemctl", "--user", "restart", "wireplumber"], check=True
                )
            else:
                reload_user(a.feature)

        result = history.undo(a.feature, after_files=reload)
    else:
        result = disable_user(a.feature, home, state, json.loads(a.config_json))
    print(json.dumps({"ok": True, "result": result}))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # noqa: BLE001 — process boundary reports a structured failure
        print(json.dumps({"ok": False, "error": str(e)}), file=sys.stderr)
        sys.exit(1)
