"""User installer dispatch and removal of older managed desktop customizations."""

from __future__ import annotations

import json
import os
import re
import runpy
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def refinement():
    directory = REPO / "floating-desktop"
    sys.path.insert(0, str(directory))
    import refine

    return refine


def install_command(option):
    argv = ["/bin/bash", str(REPO / "installers" / option.installer)]
    if option.id == "confirm-close":
        argv.append("--yes")
    if option.id == "bluetooth-cache":
        argv.append("--yes")
    return argv


def reload_user(feature):
    if feature in ("game-mode", "game-center"):
        subprocess.run(["omarchy-shell", "shell", "rescanPlugins"], check=True)
        return
    if feature in {"dock", "steam-shaders", "themify"}:
        subprocess.run(["omarchy", "restart", "shell"], check=True)
    if feature not in {
        "themify",
        "steam-shaders",
        "zen-app",
        "bluetooth-cache",
        "legacy-menu-favs",
    }:
        subprocess.run(["hyprctl", "reload"], check=True)
        result = subprocess.run(
            ["hyprctl", "configerrors"], check=True, capture_output=True, text=True
        )
        if result.stdout.strip() not in ["", "ok", "[]"]:
            raise RuntimeError(result.stdout.strip())


def disable_user(feature, home, state, config):
    """Fallback for pre-history installs. Only remove known managed sections."""
    home = Path(home)
    hypr = home / ".config/hypr"
    r = refinement()
    changes = []
    sections = {
        "bindings": ([""], ["TITLEBAR"]),
        "remember-geometry": (["GEOMETRY"], []),
        "macos-super-k": (["MACOS SHORTCUTS"], []),
        "dock-cycle": (["DOCK CYCLE"], []),
        "display-scale": (["DISPLAY SCALE", "DISPLAY ZOOM"], []),
        "rounding": ([], ["ROUNDING"]),
        "natural-scroll": ([], ["NATURAL SCROLL"]),
    }
    if feature in sections:
        for name, items in zip(["bindings.lua", "hyprland.lua"], sections[feature]):
            p = hypr / name
            if p.exists():
                text = p.read_text()
                for section in items:
                    text = r.managed(text, None, section)
                changes.append((p, text.encode(), 0o644))
    elif feature == "nvim":
        for name, snippet in [
            ("options.lua", r.NVIM_WHICHWRAP),
            ("keymaps.lua", r.NVIM_DOWN_KEYMAP),
        ]:
            p = home / ".config/nvim/lua/config" / name
            if p.exists():
                changes.append(
                    (p, p.read_text().replace(snippet + "\n", "").encode(), 0o644)
                )
    elif feature == "capture-session":
        p = hypr / "autostart.lua"
        if p.exists():
            changes.append((p, r.managed(p.read_text(), None).encode(), 0o644))
    elif feature == "dock":
        p = home / ".config/omarchy/shell.json"
        data = json.loads(p.read_text())
        for key in ["plugins", "disabledPlugins", "cloneSourceRestores"]:
            data[key] = [
                v
                for v in data.get(key, [])
                if v != "omarchyutils.dock"
                and not (isinstance(v, dict) and v.get("id") == "omarchyutils.dock")
            ]
        data["disabledPlugins"] = [
            v for v in data["disabledPlugins"] if v != "omarchy.dock"
        ]
        changes.append((p, (json.dumps(data, indent=2) + "\n").encode(), 0o644))
    elif feature == "btop":
        path = home / ".config/omarchy/extensions/omarchy-menu.jsonc"
        if path.exists():
            parser = runpy.run_path(str(REPO / "themify/bin/install-menu.py"))["jsonc"]
            data = json.loads(parser(path.read_text()))
            if data.get("btop", {}).get("action") in [
                "omarchy-launch-tui btop",
                "omarchy-launch-or-focus-tui btop",
            ]:
                # Locate exactly the owned flat row; keep all comments/other entries.
                text = re.sub(
                    r'(?m)^\s*"btop"\s*:\s*\{[^{}]*\},?\s*\n?', "", path.read_text()
                )
                # Removing the last row may leave a trailing comma, valid JSONC.
                changes.append((path, text.encode(), 0o644))
    elif feature == "vesktop":
        # Previous Quattro backups retain the overridden desktop files. Restore
        # their exact originals rather than inventing Discord launch commands.
        backups = sorted((Path(state) / "floating-backups").glob("*/manifest.json"))
        candidates = []
        for manifest in backups:
            data = json.loads(manifest.read_text())
            for entry in data.get("files", []):
                p = Path(entry["path"])
                if p.parent == home / ".local/share/applications" and "vesktop" in (
                    p.read_text() if p.exists() else ""
                ):
                    if entry["existed"]:
                        candidates.append(
                            (
                                p,
                                (manifest.parent / entry["backup"]).read_bytes(),
                                entry["mode"],
                            )
                        )
                    else:
                        candidates.append((p, None, entry["mode"]))
        seen = set()
        for p, content, mode in reversed(candidates):
            if p in seen:
                continue
            seen.add(p)
            if content is None:
                p.unlink(missing_ok=True)
            else:
                changes.append((p, content, mode))
        p = hypr / "bindings.lua"
        if p.exists():
            changes.append(
                (
                    p,
                    p.read_text()
                    .replace("uwsm-app -- vesktop", "uwsm-app -- discord")
                    .encode(),
                    0o644,
                )
            )
    elif feature in {"confirm-close", "zen-app", "steam-shaders", "game-mode", "game-center"}:
        script = {
            "confirm-close": "install-confirm-close-window.sh",
            "zen-app": "install-zen-app.sh",
            "steam-shaders": "install-shader-watcher.sh",
            "game-mode": "install-game-mode.sh",
            "game-center": "install-game-center.sh",
        }[feature]
        subprocess.run(
            [
                "/bin/bash",
                str(REPO / "installers" / script),
                *(["--yes"] if feature == "confirm-close" else []),
                "--uninstall",
            ],
            check=True,
        )
        return
    elif feature == "themify":
        subprocess.run(["themify", "restore", "--yes", "--json"], check=True)
        hook = home / ".config/omarchy/hooks/theme-set.d/80-themify"
        if hook.exists() and "themify" in hook.read_text():
            hook.unlink()
        subprocess.run(
            [
                "sudo",
                *(["-n"] if os.environ.get("OMARCHYUTILS_HEADLESS") else []),
                "pacman",
                "-R",
                "--noconfirm",
                "themify",
            ],
            check=True,
        )
        return
    elif feature == "legacy-menu-favs":
        for p in (home / ".local/share/applications").glob("omarchy-*.desktop"):
            if "X-OmarchyUtils-Favourite=true" in p.read_text():
                p.unlink()
        return
    elif feature == "bluetooth-cache":
        raise ValueError(
            "No saved routing-state backup exists; apply through the wizard before undoing"
        )
    else:
        raise ValueError("No desktop removal handler for " + feature)
    backup = r.apply(changes, home, state, feature == "dock", True)
    return {
        "backup": str(backup),
        "retained": "Application packages, artwork, saved window geometry and helper files are retained unless installed by a recorded wizard action.",
    }
