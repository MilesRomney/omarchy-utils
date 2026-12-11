#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["textual==8.2.8"]
# ///
"""Tokyo Night setup wizard. Run `uv run wizard.py`, or use --headless/--json."""

from omarchy_utils.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
