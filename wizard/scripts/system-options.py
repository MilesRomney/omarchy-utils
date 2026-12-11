#!/usr/bin/python3
"""Privileged entry point; shared by both setup flows and the wizard."""

import argparse
import json
import os
import pwd
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from omarchy_utils.catalog import OPTIONS
from omarchy_utils.history import History
from omarchy_utils.revert_system import revert
from omarchy_utils.system import Host, apply_host


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("feature", choices=[o.id for o in OPTIONS if o.system])
    p.add_argument("--config-json", default="{}")
    p.add_argument(
        "--user",
        default=os.environ.get("SUDO_USER") or pwd.getpwuid(os.getuid()).pw_name,
    )
    p.add_argument("--yes", action="store_true")
    p.add_argument("--interactive", action="store_true")
    p.add_argument("--undo", action="store_true")
    a = p.parse_args()
    if os.geteuid() != 0:
        p.error("Use sudo or pkexec for system options")
    if not a.yes:
        p.error("--yes is required")
    host = Host()
    home = Path(pwd.getpwnam(a.user).pw_dir)
    history = History(
        home,
        Path("/var/lib/omarchyutils/wizard-history") / a.user,
        system=True,
        host=host,
        interactive=a.interactive,
    )
    config = json.loads(a.config_json)
    if a.undo:
        result = (
            history.undo(a.feature)
            if history.receipt(a.feature).exists()
            else revert(a.feature, config, a.user, host=host)
        )
    else:
        before = history.capture(a.feature, config)
        try:
            result = apply_host(
                a.feature, config, a.user, host=host, interactive=a.interactive
            )
        finally:
            history.finish(
                a.feature, config, before, history.capture(a.feature, config)
            )
    print(json.dumps({"ok": True, **result}))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # noqa: BLE001 — machine-readable process boundary
        print(json.dumps({"ok": False, "error": str(e)}), file=sys.stderr)
        sys.exit(1)
