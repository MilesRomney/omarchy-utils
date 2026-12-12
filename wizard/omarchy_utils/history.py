"""Private per-feature before/after records and conflict-aware file restoration."""

from __future__ import annotations

import base64
import difflib
import json
import os
import pwd
import re
import stat
import subprocess
import tempfile
import time
from pathlib import Path

from .system import DEVELOPER_PACKAGES, atomic

MISSING = {"kind": "missing"}
ROOT_FILES = {
    "persistent-journal": ["/etc/systemd/journald.conf.d/persistent.conf"],
    "ssh": [
        "/etc/ssh/sshd_config",
        "/etc/ssh/sshd_config.d/00-omarchyutils.conf",
        "/etc/ufw/user.rules",
        "/etc/ufw/user6.rules",
        "/etc/ufw/ufw.conf",
    ],
    "passwordless-sudo": [],
    "headless-boot": ["/usr/local/bin/gui", "/etc/omarchyutils-previous-target"],
    "no-suspend": ["/etc/systemd/logind.conf.d/headless-server.conf"],
    "login-security": ["/etc/sddm.conf"],
    "disk-unlock": [
        "/etc/default/limine",
        "/etc/mkinitcpio.conf",
        "/etc/mkinitcpio.conf.d/omarchy_hooks.conf",
        "/etc/sddm.conf",
    ],
    "swap-alt-super": ["/etc/keyd/default.conf"],
}
SERVICES = {
    "persistent-journal": ["systemd-journald"],
    "ssh": ["sshd", "ufw"],
    "docker-access": ["docker"],
    "headless-boot": ["sddm", "getty@tty1"],
    "no-suspend": [
        "sleep.target",
        "suspend.target",
        "hibernate.target",
        "hybrid-sleep.target",
    ],
    "swap-alt-super": ["keyd"],
}


def package_candidates(feature, config):
    if feature == "packages":
        values = config.get("packages", [])
        return values.split() if isinstance(values, str) else values
    return list(
        {
            "developer-tools": DEVELOPER_PACKAGES,
            "remote-tools": ("rsync", "mosh"),
            "ssh": ("openssh", "ufw"),
            "docker-access": ("docker",),
            "swap-alt-super": ("keyd",),
            "themify": ("themify",),
            "dock": ("themify",),
            "vesktop": ("vesktop", "vesktop-bin"),
        }.get(feature, ())
    )


def read_file(path):
    path = Path(path)
    if path.is_symlink():
        return {"kind": "link", "target": os.readlink(path)}
    if not path.exists():
        return MISSING.copy()
    info = path.stat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Not a regular file: " + str(path))
    return {
        "kind": "file",
        "data": base64.b64encode(path.read_bytes()).decode(),
        "mode": stat.S_IMODE(info.st_mode),
        "uid": info.st_uid,
        "gid": info.st_gid,
    }


def _json_revert(before, after, current):
    if current == after:
        return before
    if before == after:
        return current
    if (
        isinstance(before, dict)
        and isinstance(after, dict)
        and isinstance(current, dict)
    ):
        result = dict(current)
        absent = object()
        for key in set(before) | set(after):
            b, a, c = (
                before.get(key, absent),
                after.get(key, absent),
                current.get(key, absent),
            )
            if b == a:
                continue
            if c == a:
                if b is absent:
                    result.pop(key, None)
                else:
                    result[key] = b
            elif b is absent or a is absent or c is absent:
                raise ValueError("Later edits conflict at JSON key " + key)
            else:
                result[key] = _json_revert(b, a, c)
        return result
    if all(isinstance(x, list) for x in [before, after, current]):
        result = [v for v in current if v not in after or v in before]
        for index, value in enumerate(before):
            if value not in after and value not in result:
                result.insert(min(index, len(result)), value)
        return result
    raise ValueError("Later edits conflict with the saved change")


def merge_text(before, after, current):
    pattern = re.compile(
        r"(?ms)^(?P<start>(?:--|#) >>> OMARCHYUTILS[^\n]* >>>)\n.*?^(?:--|#) <<< OMARCHYUTILS[^\n]* <<<\n?"
    )

    def blocks(text):
        return {m["start"]: m[0] for m in pattern.finditer(text)}

    b, a, c = map(blocks, [before, after, current])
    changed = False
    for key in set(b) | set(a):
        if b.get(key) == a.get(key):
            continue
        if c.get(key) != a.get(key):
            raise ValueError("A managed section was edited after installation")
        changed = True
        if key in c:
            current = current.replace(c[key], b.get(key, ""), 1)
        elif key in b:
            current = current.rstrip("\n") + "\n" + b[key]
    if changed:
        # Neutralize already restored blocks before merging any ordinary edits.
        for key in set(b) | set(a):
            if b.get(key) == a.get(key):
                continue
            if key in a:
                after = after.replace(a[key], b.get(key, ""), 1)
            elif key in b:
                after = after.rstrip("\n") + "\n" + b[key]
        if before.strip() == after.strip():
            return current
    if before == after:
        return current
    result = current
    a_lines = after.splitlines(True)
    b_lines = before.splitlines(True)
    for tag, i, j, k, l in difflib.SequenceMatcher(
        None, a_lines, b_lines, autojunk=False
    ).get_opcodes():
        if tag == "equal":
            continue
        old = "".join(a_lines[i:j])
        new = "".join(b_lines[k:l])
        if old and result.count(old) == 1:
            result = result.replace(old, new, 1)
        else:
            left = "".join(a_lines[max(0, i - 3) : i])
            right = "".join(a_lines[j : j + 3])
            anchor = left + old + right
            if not anchor or result.count(anchor) != 1:
                raise ValueError("Later edits overlap this feature")
            result = result.replace(anchor, left + new + right, 1)
    return result


def restored_file(before, after, current):
    if before == after:
        return current
    if current == after:
        return before
    absent = before["kind"] == "missing"
    if absent and after["kind"] == current["kind"] == "file":
        before = {**after, "data": ""}
    if before["kind"] == after["kind"] == current["kind"] == "file":
        b, a, c = [base64.b64decode(x["data"]) for x in [before, after, current]]
        try:
            merged = _json_revert(json.loads(b), json.loads(a), json.loads(c))
            data = (json.dumps(merged, indent=2, ensure_ascii=False) + "\n").encode()
        except (ValueError, UnicodeDecodeError):
            try:
                data = merge_text(b.decode(), a.decode(), c.decode()).encode()
                return (
                    MISSING.copy()
                    if absent and not data
                    else {**current, "data": base64.b64encode(data).decode()}
                )
            except (ValueError, UnicodeDecodeError):
                pass
            with tempfile.TemporaryDirectory(prefix="omarchyutils-merge-") as d:
                paths = [Path(d) / name for name in ["current", "after", "before"]]
                for p, data in zip(paths, [c, a, b]):
                    p.write_bytes(data)
                result = subprocess.run(
                    ["git", "merge-file", "-p", *map(str, paths)],
                    capture_output=True,
                    check=False,
                )
                if result.returncode:
                    raise ValueError(
                        "Later edits overlap this feature; resolve the file before undoing it"
                    )
                data = result.stdout
        return {
            **current,
            "data": base64.b64encode(data).decode(),
            "mode": before["mode"]
            if current["mode"] == after["mode"]
            else current["mode"],
        }
    raise ValueError("This file was changed after the feature was applied")


def write_record(path, record):
    path = Path(path)
    if record["kind"] == "missing":
        path.unlink(missing_ok=True)
        return
    if record["kind"] == "link":
        path.parent.mkdir(parents=True, exist_ok=True)
        path.unlink(missing_ok=True)
        path.symlink_to(record["target"])
        return
    atomic(path, base64.b64decode(record["data"]), record["mode"])
    if os.geteuid() == 0:
        os.chown(path, record["uid"], record["gid"])


class History:
    def __init__(self, home, state, *, system=False, host=None, interactive=False):
        self.home = Path(home)
        self.state = Path(state)
        self.system = system
        self.host = host
        self.run = host.run if host else subprocess.run
        self.interactive = interactive

    def path(self, path):
        return self.host.path(path) if self.host else Path(path)

    def receipt(self, feature):
        return self.state / (feature + ".json")

    def command(self, *argv):
        try:
            p = self.run(
                list(argv),
                text=True,
                capture_output=True,
                check=False,
                stdin=subprocess.DEVNULL,
                timeout=15,
            )
            return p.returncode, p.stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            return 127, ""

    def files(self, feature):
        home = self.home
        hypr = home / ".config/hypr"
        paths = set()
        trees = []
        if self.system:
            paths.update(self.path(p) for p in ROOT_FILES.get(feature, []))
            if feature == "passwordless-sudo":
                paths.add(
                    self.path(
                        "/etc/sudoers.d/omarchyutils-"
                        + pwd.getpwuid(home.stat().st_uid).pw_name
                    )
                )
            if feature == "authorized-key":
                paths.add(home / ".ssh/authorized_keys")
            if feature in ["login-security", "disk-unlock"]:
                paths.update(
                    hypr / name
                    for name in [
                        "hyprland.lua",
                        "hyprland.conf",
                        "autostart.lua",
                        "autostart.conf",
                    ]
                )
        else:
            # Quattro also adds shared touchpad/help blocks; track those exact diffs.
            paths.update(
                hypr / name
                for name in [
                    "hyprland.lua",
                    "bindings.lua",
                    "hyprland.conf",
                    "bindings.conf",
                ]
            )
            paths.add(home / ".config/omarchy/extensions/omarchy-menu.jsonc")
            if feature in ["dock", "steam-shaders", "game-mode", "game-center"]:
                paths.add(home / ".config/omarchy/shell.json")
            names = {
                "bindings": [
                    "omarchyutils-window-cycle.lua",
                    "omarchyutils-titlebar-fit.lua",
                ],
                "remember-geometry": ["omarchyutils-window-geometry.lua"],
                "macos-super-k": ["omarchyutils-macos-shortcuts.lua"],
                "confirm-close": ["scripts/confirm-close-window"],
            }
            paths.update(hypr / name for name in names.get(feature, []))
            if feature == "dock":
                trees.append(home / ".config/omarchy/plugins/omarchyutils.dock")
            if feature == "dock-cycle":
                paths.add(home / ".local/bin/omarchyutils-cycle-dock")
            if feature == "nvim":
                paths.update(
                    home / ".config/nvim/lua/config" / name
                    for name in ["options.lua", "keymaps.lua"]
                )
            if feature == "capture-session":
                paths.update(
                    [
                        hypr / "autostart.lua",
                        self.state.parent / "startup-apps.json",
                        home / ".local/bin/omarchyutils-restore-session",
                        home / ".local/lib/omarchyutils/floating-session.py",
                    ]
                )
            if feature == "vesktop":
                paths.update((home / ".local/share/applications").glob("*.desktop"))
            if feature == "themify":
                paths.add(home / ".config/omarchy/hooks/theme-set.d/80-themify")
            if feature in ("steam-shaders", "game-mode"):
                app = "shader-watcher" if feature == "steam-shaders" else "game-mode"
                trees.extend(
                    [
                        home / ".config/omarchy/plugins" / ("omarchyutils." + app),
                        home / ".local/share/omarchyutils" / app,
                    ]
                )
                paths.update(
                    [
                        home / ".local/bin" / app,
                        home / ".config/systemd/user" / (app + ".service"),
                    ]
                )
            if feature == "game-center":
                trees.append(home / ".config/omarchy/plugins/omarchyutils.game-center")
                paths.add(self.state.parent.parent / "game-center/migration.json")
            if feature == "zen-app":
                trees.append(home / ".local/share/zen-app/lib")
                paths.update(
                    [
                        home / ".local/bin/zen-app",
                        home
                        / ".mozilla/native-messaging-hosts/io.omarchyutils.zen_app.json",
                        home / ".local/share/applications/zen-app-create.desktop",
                    ]
                )
            if feature == "bluetooth-cache":
                trees.append(self.state.parent.parent / "wireplumber")
            if feature == "legacy-menu-favs":
                paths.update(
                    (home / ".local/share/applications").glob("omarchy-*.desktop")
                )
        for tree in trees:
            if tree.exists():
                paths.update(
                    p for p in tree.rglob("*") if p.is_file() or p.is_symlink()
                )
        return paths

    def capture(self, feature, config):
        result = {
            "files": {str(p): read_file(p) for p in self.files(feature)},
            "services": {},
        }
        rc, packages = self.command("pacman", "-Qq")
        result["packages"] = (
            sorted(
                set(packages.splitlines()) & set(package_candidates(feature, config))
            )
            if not rc
            else None
        )
        for unit in (
            SERVICES.get(feature, [])
            if self.system
            else ({"steam-shaders": ["shader-watcher.service"], "game-mode": ["game-mode.service"]}.get(feature, []))
        ):
            base = ["systemctl", *([] if self.system else ["--user"])]
            result["services"][unit] = {
                "enabled": self.command(*base, "is-enabled", unit)[1],
                "active": self.command(*base, "is-active", unit)[1],
            }
        if self.system and feature == "persistent-journal":
            result["journal_directory"] = self.path("/var/log/journal").is_dir()
        if feature == "headless-boot":
            result["target"] = self.command("systemctl", "get-default")[1]
        if feature == "docker-access":
            result["groups"] = self.command(
                "id", "-nG", pwd.getpwuid(self.home.stat().st_uid).pw_name
            )[1].split()
        if feature == "network":
            profile = (
                config.get("profile")
                or self.command(
                    "nmcli",
                    "-g",
                    "GENERAL.CON-UUID",
                    "device",
                    "show",
                    config.get("interface", ""),
                )[1]
            )
            if profile and profile != "--":
                result["network"] = {
                    "profile": profile,
                    "interface": config.get("interface", ""),
                    "values": {
                        key: self.command(
                            "nmcli", "-g", key, "connection", "show", "uuid", profile
                        )[1]
                        for key in [
                            "ipv4.method",
                            "ipv4.addresses",
                            "ipv4.gateway",
                            "ipv4.dns",
                        ]
                    },
                }
        return result

    def finish(self, feature, config, before, after):
        files = set(before["files"]) | set(after["files"])
        for path in files:
            before["files"].setdefault(path, MISSING.copy())
            after["files"].setdefault(path, MISSING.copy())
        if before == after:
            return
        self.state.mkdir(
            parents=True, exist_ok=True, mode=0o700 if not self.system else 0o711
        )
        if self.system:
            self.state.chmod(0o711)
        path = self.receipt(feature)
        records = json.loads(path.read_text()) if path.exists() else []
        records.append(
            {
                "schema": 1,
                "home": str(self.home),
                "feature": feature,
                "config": config,
                "time": time.time_ns(),
                "before": before,
                "after": after,
            }
        )
        atomic(path, (json.dumps(records, indent=2) + "\n").encode(), 0o600)

    def load(self, feature):
        records = json.loads(self.receipt(feature).read_text())
        record = records[-1]
        if record["feature"] != feature or record["home"] != str(self.home):
            raise ValueError("Undo record belongs to another feature or user")
        return records, record

    def prepare(self, feature):
        records, record = self.load(feature)
        changes = []
        for name, before in record["before"]["files"].items():
            path = Path(name)
            allowed = self.host.root if self.system and self.host else self.home
            if not path.is_absolute() or not path.parent.resolve().is_relative_to(
                allowed.resolve()
            ):
                raise ValueError("Undo path is outside its allowed root")
            after = record["after"]["files"][name]
            if before == after:
                continue
            try:
                restored = restored_file(before, after, read_file(path))
            except ValueError as error:
                raise ValueError(str(path) + ": " + str(error)) from error
            changes.append((path, restored))
        return records, record, changes

    def undo(self, feature, *, after_files=None):
        records, record, changes = self.prepare(feature)
        before, after = record["before"], record["after"]
        new_packages = (
            sorted(
                (set(after.get("packages") or []) - set(before.get("packages") or []))
                & set(package_candidates(feature, record["config"]))
            )
            if before.get("packages") is not None and after.get("packages") is not None
            else []
        )
        if "network" in before:
            net = before["network"]
            current = {
                key: self.command(
                    "nmcli", "-g", key, "connection", "show", "uuid", net["profile"]
                )[1]
                for key in net["values"]
            }
            if current not in [after["network"]["values"], before["network"]["values"]]:
                raise ValueError(
                    "Network profile changed since apply; undo would replace later settings"
                )
        if (
            before.get("target")
            and before.get("target") != after.get("target")
            and self.command("systemctl", "get-default")[1]
            not in [before["target"], after["target"]]
        ):
            raise ValueError("Default boot target changed since apply")
        if new_packages:
            rc, installed = self.command("pacman", "-Qq")
            if rc:
                raise ValueError("Cannot check installed packages before removal")
            new_packages = sorted(set(new_packages) & set(installed.splitlines()))
        if new_packages:
            self.checked("pacman", "-R", "--print", *new_packages)
        # Validate every file and the package dependency transaction before changing anything.
        saved = [(p, read_file(p)) for p, _ in changes]
        journal_archive = None
        try:
            if (
                self.system
                and feature == "persistent-journal"
                and not before.get("journal_directory", True)
                and after.get("journal_directory")
            ):
                directory = self.path("/var/log/journal")
                if directory.is_dir():
                    if directory.is_mount():
                        raise ValueError(
                            "Journal directory became a mount point; refusing to move it"
                        )
                    journal_archive = directory.with_name(
                        "journal.omarchyutils-archive-" + str(time.time_ns())
                    )
                    directory.rename(journal_archive)
            if not self.system and feature == "game-mode":
                # Stop before restoring/removing the helper: ExecStopPost needs
                # the installed executable to release every resource limit.
                self.checked("systemctl", "--user", "stop", "game-mode.service")
            if not self.system and feature in ("steam-shaders", "game-mode"):
                for unit, original in before.get("services", {}).items():
                    final = after["services"].get(unit, {})
                    if original.get("enabled") not in [
                        "enabled",
                        "enabled-runtime",
                    ] and final.get("enabled") in ["enabled", "enabled-runtime"]:
                        self.checked(
                            "systemctl",
                            "--user",
                            "disable",
                            *(["--now"] if original.get("active") != "active" else []),
                            unit,
                        )
            for path, data in changes:
                write_record(path, data)
            if feature == "ssh":
                self.checked("sshd", "-t")
            self.restore_runtime(feature, before, after, record["config"])
            if after_files:
                after_files()
            if new_packages:
                self.checked("pacman", "-R", "--noconfirm", *new_packages)
        except BaseException:
            if (
                journal_archive
                and journal_archive.exists()
                and not self.path("/var/log/journal").exists()
            ):
                journal_archive.rename(self.path("/var/log/journal"))
            for path, data in saved:
                write_record(path, data)
            try:
                self.restore_runtime(feature, after, before, record["config"])
            except (OSError, subprocess.SubprocessError, ValueError):
                pass
            if feature == "disk-unlock":
                self.rebuild_boot()
            raise
        records.pop()
        if records:
            atomic(
                self.receipt(feature),
                (json.dumps(records, indent=2) + "\n").encode(),
                0o600,
            )
        else:
            self.receipt(feature).unlink()
        return {
            "restored_files": len(changes),
            "removed_packages": new_packages,
            "journal_archive": str(journal_archive) if journal_archive else None,
        }

    def checked(self, *argv):
        command = list(argv)
        if not self.system and command[0] == "pacman":
            command = ["sudo", *([] if self.interactive else ["-n"]), *command]
        return self.run(command, check=True)

    def rebuild_boot(self):
        import shutil

        self.checked(
            "limine-mkinitcpio" if shutil.which("limine-mkinitcpio") else "mkinitcpio",
            *(() if shutil.which("limine-mkinitcpio") else ("-P",)),
        )
        if shutil.which("limine-update"):
            self.checked("limine-update")

    def restore_runtime(self, feature, before, after, config):
        base = ["systemctl", *([] if self.system else ["--user"])]
        if not self.system and feature in ("steam-shaders", "game-mode"):
            self.checked(*base, "daemon-reload")
        for unit, original in before.get("services", {}).items():
            final = after.get("services", {}).get(unit, {})
            if original.get("enabled") != final.get("enabled"):
                if final.get("enabled") == "masked":
                    self.checked(*base, "unmask", unit)
                if original.get("enabled") == "masked":
                    self.checked(*base, "mask", unit)
                elif original.get("enabled") in ["enabled", "enabled-runtime"]:
                    self.checked(*base, "enable", unit)
                elif final.get("enabled") in ["enabled", "enabled-runtime"] and (
                    self.system or (self.home / ".config/systemd/user" / unit).exists()
                ):
                    self.checked(*base, "disable", unit)
            if original.get("active") == "active":
                self.checked(*base, "restart", unit)
            elif (
                final.get("active") == "active"
                and self.command(*base, "is-active", unit)[1] == "active"
            ):
                self.checked(*base, "stop", unit)
        if before.get("target") and before.get("target") != after.get("target"):
            self.checked("systemctl", "set-default", before["target"])
        if feature == "docker-access":
            user = pwd.getpwuid(self.home.stat().st_uid).pw_name
            current = "docker" in self.command("id", "-nG", user)[1].split()
            if "docker" in before.get("groups", []) and not current:
                self.checked("usermod", "-aG", "docker", user)
            elif "docker" not in before.get("groups", []) and current:
                self.checked("gpasswd", "-d", user, "docker")
        if "network" in before:
            net = before["network"]
            current = {
                key: self.command(
                    "nmcli", "-g", key, "connection", "show", "uuid", net["profile"]
                )[1]
                for key in net["values"]
            }
            if current not in [after["network"]["values"], before["network"]["values"]]:
                raise ValueError(
                    "Network profile changed since apply; refusing to replace later settings"
                )
            self.checked(
                "nmcli",
                "connection",
                "modify",
                "uuid",
                net["profile"],
                *[v for pair in net["values"].items() for v in pair],
            )
            active = self.command(
                "nmcli", "-g", "GENERAL.CON-UUID", "device", "show", net["interface"]
            )[1]
            if active == net["profile"]:
                self.checked("nmcli", "device", "reapply", net["interface"])
        if feature == "disk-unlock":
            self.rebuild_boot()
        if feature == "ssh" and "Status: active" in self.command("ufw", "status")[1]:
            self.checked("ufw", "reload")
