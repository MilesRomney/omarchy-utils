#!/usr/bin/python3
"""Privileged entry point; shared by both setup flows and the wizard."""

import argparse
import json
import os
import pwd
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from omarchy_utils.system import apply_host


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("feature")
    p.add_argument("--config-json", default="{}")
    p.add_argument(
        "--user",
        default=os.environ.get("SUDO_USER") or pwd.getpwuid(os.getuid()).pw_name,
    )
    p.add_argument("--yes", action="store_true")
    p.add_argument("--interactive", action="store_true")
    a = p.parse_args()
    if os.geteuid() != 0:
        p.error("Use sudo or pkexec for system options")
    if not a.yes:
        p.error("--yes is required")
    result = apply_host(
        a.feature, json.loads(a.config_json), a.user, interactive=a.interactive
    )
    print(json.dumps({"ok": True, **result}))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # noqa: BLE001 — machine-readable process boundary
        print(json.dumps({"ok": False, "error": str(e)}), file=sys.stderr)
        sys.exit(1)
