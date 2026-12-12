"""Machine-readable entry points. Textual is imported only for the TUI."""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from .catalog import BY_ID, OPTIONS, PRESETS, GAMING_ALIASES
from .engine import REPO, Context, Engine


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    as_json = "--json" in argv
    headless = "--headless" in argv
    argv = [a for a in argv if a not in ["--json", "--headless"]]
    p = argparse.ArgumentParser(
        prog="wizard.sh",
        description="OmarchyUtils • desktop and unattended setup wizard",
        epilog="Use --json for machine-readable output. --headless defaults to read-only status. Run without a command for the Textual dashboard.",
    )
    p.add_argument(
        "--home",
        type=Path,
        help="Home directory to inspect (read-only; apply uses the current user)",
    )
    sub = p.add_subparsers(dest="command")
    sub.add_parser("list", help="Describe every option and parameter")
    for name in ["status", "check", "plan", "apply", "undo"]:
        q = sub.add_parser(name)
        q.add_argument("options", nargs="*", help="Option IDs (or a preset name)")
        q.add_argument(
            "--config",
            type=Path,
            help="JSON object mapping option IDs to their parameter values",
        )
        if name in ["apply", "undo"]:
            q.add_argument(
                "--yes",
                action="store_true",
                help="Authorize the reviewed selected changes",
            )
        if name == "plan":
            q.add_argument(
                "--undo", action="store_true", help="Preview undo instead of apply"
            )
    q = sub.add_parser("restore")
    q.add_argument("backup", type=Path)
    q.add_argument("--yes", action="store_true")
    q = sub.add_parser("legacy")
    q.add_argument("flow", choices=["quattro", "unattended"])
    a = p.parse_args(argv)
    if a.command is None and not headless and not as_json:
        try:
            from .tui import Wizard
        except ImportError as e:
            if e.name not in ["textual", "rich"]:
                raise
            print(
                "The TUI needs Textual. Install uv and run ./wizard.sh, or install textual==8.2.8 in a virtual environment.\nHeadless commands need only Python: ./wizard.sh status --json",
                file=sys.stderr,
            )
            return 2
        Wizard(Engine(Context(home=a.home))).run()
        return 0
    engine = Engine(Context(home=a.home))
    try:
        configs = json.loads(a.config.read_text()) if getattr(a, "config", None) else {}
        if not isinstance(configs, dict) or any(
            not isinstance(v, dict) for v in configs.values()
        ):
            raise ValueError("Config must map option IDs to parameter objects")
        unknown = set(configs) - set(BY_ID)
        if unknown:
            raise ValueError("Unknown config options: " + ", ".join(sorted(unknown)))
        configs = {GAMING_ALIASES.get(key, key): value for key, value in configs.items()}
        chosen = []
        for item in getattr(a, "options", []):
            chosen.extend(PRESETS.get(item, (item,)))
        chosen = list(dict.fromkeys(GAMING_ALIASES.get(item, item) for item in chosen))
        if a.command == "list":
            data = {
                "ok": True,
                "schema": 1,
                "options": [o.json() for o in OPTIONS],
                "presets": PRESETS,
            }
        elif a.command in [None, "status", "check"]:
            statuses = engine.statuses(configs)
            if chosen:
                if set(chosen) - set(BY_ID):
                    raise ValueError("Unknown option IDs")
                statuses = [s for s in statuses if s.id in chosen]
            data = {"ok": True, "schema": 1, "options": [s.json() for s in statuses]}
            if a.command == "check":
                data["ok"] = all(s.state == "applied" for s in statuses)
        elif a.command == "plan":
            data = engine.plan(chosen, configs, undo=a.undo)
        elif a.command in ["apply", "undo"]:
            if a.home and a.home.resolve() != Path.home().resolve():
                raise ValueError(
                    "--home is for inspection; apply must run as the target desktop user"
                )
            data = engine.apply(chosen, configs, yes=a.yes, undo=a.command == "undo")
        elif a.command == "restore":
            if not a.yes:
                raise ValueError("Restore requires --yes")
            command = [
                "/bin/bash",
                str(REPO / "wizard/scripts/quattro-refinements.sh"),
                "--restore",
                str(a.backup),
                "--yes",
            ]
            result = subprocess.run(
                command,
                check=False,
                text=True,
                capture_output=True,
                stdin=subprocess.DEVNULL,
            )
            if result.stdout:
                print(result.stdout, file=sys.stderr)
            if result.stderr:
                print(result.stderr, file=sys.stderr)
            data = {"ok": result.returncode == 0, "exit_code": result.returncode}
        elif a.command == "legacy":
            if not sys.stdin.isatty():
                raise ValueError(
                    "Legacy flows are interactive; use plan/apply for headless operation"
                )
            command = [
                "/bin/bash",
                str(
                    REPO
                    / "wizard/scripts"
                    / (
                        "quattro-refinements.sh"
                        if a.flow == "quattro"
                        else "unattended-setup.sh"
                    )
                ),
            ]
            if a.flow == "unattended" and os.geteuid() != 0:
                command = ["sudo", *command]
            return subprocess.run(command, check=False).returncode
        if as_json:
            print(json.dumps(data, ensure_ascii=False, indent=2))
        elif "options" in data:
            for row in data["options"]:
                print(
                    f"{row['id']:24} {row.get('state', row.get('group', '')):10} {row.get('title', '; '.join(row.get('evidence', [])))}"
                )
        else:
            print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if data["ok"] else 1
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
    except (ValueError, OSError, KeyError) as e:
        if as_json:
            print(json.dumps({"ok": False, "schema": 1, "error": str(e)}))
        else:
            print("OmarchyUtils: " + str(e), file=sys.stderr)
        return 2
