#!/usr/bin/env python3
"""Install Game Center's unified tray UI while preserving its two engines."""
from __future__ import annotations

import argparse
import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

PLUGIN_ID = "omarchyutils.game-center"
LEGACY_IDS = {"omarchyutils.game-mode", "omarchyutils.shader-watcher"}
SECTIONS = ("left", "centerBegin", "center", "centerEnd", "right", "tray")


class InstallError(RuntimeError):
    pass


def entry_id(row):
    return row if isinstance(row, str) else row.get("id", "") if isinstance(row, dict) else ""


class Installer:
    def __init__(self, source: Path, home: Path | None = None, *, no_start=False,
                 dry_run=False, repository: Path | None = None):
        self.source = Path(source).resolve()
        self.repository = Path(repository).resolve() if repository else self.source.parents[1]
        self.home = (home or Path.home()).expanduser().resolve()
        self._home_override = home is not None
        self.config = self.home / ".config" if home else Path(os.environ.get("XDG_CONFIG_HOME", self.home / ".config"))
        self.state = self.home / ".local/state" if home else Path(os.environ.get("XDG_STATE_HOME", self.home / ".local/state"))
        self.shell = self.config / "omarchy/shell.json"
        self.plugin = self.config / "omarchy/plugins" / PLUGIN_ID
        self.migration = self.state / "game-center/migration.json"
        self.no_start, self.dry_run = no_start, dry_run
        self.backup = None
        self.changed = []
        self.backends = []

    def read_shell(self):
        if not self.shell.exists():
            return {"version": 1}
        try:
            data = json.loads(self.shell.read_text())
        except (OSError, ValueError) as error:
            raise InstallError(f"Cannot read {self.shell}: {error}; no settings were changed.") from error
        if not isinstance(data, dict):
            raise InstallError("Omarchy shell settings must contain a JSON object.")
        bar = data.get("bar", {})
        if not isinstance(bar, dict) or not isinstance(bar.get("layout", {}), dict):
            raise InstallError("bar.layout must be an object.")
        for section, rows in bar.get("layout", {}).items():
            if section in SECTIONS and not isinstance(rows, list):
                raise InstallError(f"bar.layout.{section} must be an array.")
        for key in ("plugins", "disabledPlugins"):
            if key in data and not isinstance(data[key], list):
                raise InstallError(f"{key} must be an array.")
        return data

    def read_migration(self):
        if not self.migration.exists():
            return None
        try:
            value = json.loads(self.migration.read_text())
        except (OSError, ValueError) as error:
            raise InstallError("The Game Center migration record is unreadable; it was preserved.") from error
        if not isinstance(value, dict) or value.get("version") != 1:
            raise InstallError("Unsupported Game Center migration record; it was preserved.")
        for key in ("placements", "registrations"):
            rows = value.get(key)
            if not isinstance(rows, list) or len(rows) > 512:
                raise InstallError("Invalid Game Center migration record; it was preserved.")
            for row in rows:
                if not isinstance(row, dict) or entry_id(row.get("row")) not in LEGACY_IDS:
                    raise InstallError("Invalid legacy entry in Game Center migration record.")
                if isinstance(row.get("index"), bool) or not isinstance(row.get("index"), int) or row["index"] < 0:
                    raise InstallError("Invalid legacy placement in Game Center migration record.")
                if key == "placements" and row.get("section") not in SECTIONS:
                    raise InstallError("Invalid legacy section in Game Center migration record.")
        return value

    def initial_migration(self, data):
        placements = []
        layout = data.get("bar", {}).get("layout", {})
        for section in SECTIONS:
            for index, row in enumerate(layout.get(section, [])):
                if entry_id(row) in LEGACY_IDS:
                    placements.append({"section": section, "index": index, "row": copy.deepcopy(row)})
        registrations = [{"index": index, "row": copy.deepcopy(row)}
                         for index, row in enumerate(data.get("plugins", [])) if entry_id(row) in LEGACY_IDS]
        created = []
        if "bar" not in data:
            created.append("bar")
        if "layout" not in data.get("bar", {}):
            created.append("layout")
        if "tray" not in layout:
            created.append("tray")
        return {"version": 1, "placements": placements, "registrations": registrations, "created": created}

    def shell_bytes(self, data):
        if self.shell.exists():
            original = self.shell.read_bytes()
            if json.loads(original) == data:
                return original
        return (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode()

    def merged_shell(self, data):
        data = copy.deepcopy(data)
        layout = data.setdefault("bar", {}).setdefault("layout", {})
        seen_center = False
        for section in SECTIONS:
            if section not in layout:
                continue
            rows = []
            for row in layout[section]:
                identifier = entry_id(row)
                if identifier in LEGACY_IDS:
                    continue
                if identifier == PLUGIN_ID:
                    if seen_center:
                        continue
                    seen_center = True
                rows.append(row)
            layout[section] = rows
        if not seen_center:
            layout.setdefault("tray", []).append({"id": PLUGIN_ID})
        if "plugins" in data:
            data["plugins"] = [row for row in data["plugins"] if entry_id(row) not in LEGACY_IDS]
        if "disabledPlugins" in data:
            data["disabledPlugins"] = [row for row in data["disabledPlugins"] if row != PLUGIN_ID]
        return data

    def restored_shell(self, data, migration):
        data = copy.deepcopy(data)
        layout = data.get("bar", {}).get("layout", {})
        for section in SECTIONS:
            if section in layout:
                layout[section] = [row for row in layout[section] if entry_id(row) != PLUGIN_ID]
        if "plugins" in data:
            data["plugins"] = [row for row in data["plugins"] if entry_id(row) != PLUGIN_ID]
        if "disabledPlugins" in data:
            data["disabledPlugins"] = [row for row in data["disabledPlugins"] if row != PLUGIN_ID]
        if migration:
            # A legacy engine deliberately uninstalled while Game Center was
            # present must not be brought back as a broken tray entry.
            def available(identifier):
                legacy = self.config / "omarchy/plugins" / identifier / "manifest.json"
                return legacy.is_file()
            if migration["placements"]:
                layout = data.setdefault("bar", {}).setdefault("layout", {})
                saved_ids = {entry_id(row["row"]) for row in migration["placements"]}
                for section in SECTIONS:
                    if section in layout:
                        layout[section] = [row for row in layout[section] if entry_id(row) not in saved_ids]
            for section in SECTIONS:
                saved = sorted((row for row in migration["placements"] if row["section"] == section),
                               key=lambda row: row["index"])
                if not saved:
                    continue
                rows = layout.setdefault(section, [])
                saved_ids = {entry_id(row["row"]) for row in saved}
                rows[:] = [row for row in rows if entry_id(row) not in saved_ids]
                for item in saved:
                    if available(entry_id(item["row"])):
                        rows.insert(min(item["index"], len(rows)), copy.deepcopy(item["row"]))
            registrations = data.setdefault("plugins", []) if migration["registrations"] else data.get("plugins", [])
            saved_ids = {entry_id(row["row"]) for row in migration["registrations"]}
            registrations[:] = [row for row in registrations if entry_id(row) not in saved_ids]
            for item in sorted(migration["registrations"], key=lambda row: row["index"]):
                if available(entry_id(item["row"])):
                    registrations.insert(min(item["index"], len(registrations)), copy.deepcopy(item["row"]))
            created = migration.get("created", [])
            if "tray" in created and layout.get("tray") == []:
                layout.pop("tray")
            bar = data.get("bar", {})
            if "layout" in created and bar.get("layout") == {}:
                bar.pop("layout")
            if "bar" in created and data.get("bar") == {}:
                data.pop("bar")
        return data

    def validate_targets(self):
        targets = [self.shell, self.plugin, self.migration]
        for path in (self.source / "plugin").rglob("*"):
            if path.is_symlink():
                raise InstallError(f"Refusing symlinked plugin source: {path}")
            targets.append(self.plugin / path.relative_to(self.source / "plugin"))
        for target in targets:
            for ancestor in [target, *target.parents]:
                if ancestor == self.home or ancestor == ancestor.parent:
                    break
                if ancestor.is_symlink():
                    raise InstallError(f"Refusing installation through symlink: {ancestor}")

    def load_backends(self):
        paths = [self.repository / "gaming/game-mode", self.repository / "shader-watcher"]
        backends = []
        for index, path in enumerate(paths):
            spec = importlib.util.spec_from_file_location(f"game_center_backend_install_{index}", path / "install.py")
            if spec is None or spec.loader is None:
                raise InstallError(f"Cannot load backend installer: {path}")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            try:
                backend = module.Installer(path, self.home if self.home_override else None,
                    no_start=self.no_start, dry_run=self.dry_run, backend_only=True)
            except TypeError as error:
                raise InstallError("The backend installers need Game Center integration before installation.") from error
            backends.append(backend)
        return backends

    @property
    def home_override(self):
        return getattr(self, "_home_override", False)

    def preflight(self):
        self.validate_targets()
        data = self.read_shell()
        self.read_migration()
        manifest = self.source / "plugin/manifest.json"
        if not manifest.is_file() or json.loads(manifest.read_text()).get("id") != PLUGIN_ID:
            raise InstallError("The source does not contain the Game Center plugin.")
        self.backends = self.load_backends()
        # Both backends must pass before either can stop a service or copy files.
        for backend in self.backends:
            backend.preflight()
        return data

    def save_backup(self, target):
        if not target.exists() and not target.is_symlink():
            return
        if self.backup is None:
            self.backup = self.state / "game-center/install-backups" / str(time.time_ns())
            self.backup.mkdir(parents=True, mode=0o700)
        try:
            relative = target.relative_to(self.home)
        except ValueError:
            relative = Path("external") / str(target).lstrip("/")
        destination = self.backup / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        if target.is_dir() and not target.is_symlink():
            shutil.copytree(target, destination, symlinks=True)
        else:
            shutil.copy2(target, destination, follow_symlinks=False)

    def write(self, target, content, mode=0o644):
        if target.is_symlink():
            raise InstallError(f"Refusing to replace symlink: {target}")
        if target.is_file() and target.read_bytes() == content and target.stat().st_mode & 0o777 == mode:
            return
        self.changed.append(str(target))
        if self.dry_run:
            return
        self.save_backup(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, mode)
            os.replace(temporary, target)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def reload_shell(self):
        if self.no_start or self.dry_run:
            return
        command = shutil.which("omarchy-shell")
        if command:
            result = subprocess.run([command, "shell", "rescanPlugins"], capture_output=True, text=True, timeout=15)
            if result.returncode:
                print("Game Center is saved; Omarchy will discover it at next login.", file=sys.stderr)

    def install(self):
        data = self.preflight()
        migration = self.read_migration() or self.initial_migration(data)
        merged = self.merged_shell(data)
        # The engines own all existing limits and preferences. Unchanged engine
        # installers only ensure enabled/active state; they never restart.
        for backend in self.backends:
            backend.install()
            self.changed.extend(backend.changed)
        if not self.migration.exists():
            self.write(self.migration, (json.dumps(migration, ensure_ascii=False, indent=2) + "\n").encode(), 0o600)
        for path in sorted((self.source / "plugin").rglob("*")):
            if path.is_file():
                self.write(self.plugin / path.relative_to(self.source / "plugin"), path.read_bytes())
        mode = self.shell.stat().st_mode & 0o777 if self.shell.exists() else 0o644
        self.write(self.shell, self.shell_bytes(merged), mode)
        self.reload_shell()

    def uninstall(self):
        self.validate_targets()
        data = self.read_shell()
        migration = self.read_migration()
        merged = self.restored_shell(data, migration)
        if self.shell.exists():
            self.write(self.shell, self.shell_bytes(merged), self.shell.stat().st_mode & 0o777)
        for target in (self.plugin, self.migration):
            if not target.exists() and not target.is_symlink():
                continue
            self.changed.append(str(target))
            if self.dry_run:
                continue
            self.save_backup(target)
            if target.is_dir() and not target.is_symlink():
                shutil.rmtree(target)
            else:
                target.unlink()
        self.reload_shell()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uninstall", action="store_true", help="remove only Game Center's UI; leave both engines running")
    parser.add_argument("--dry-run", action="store_true", help="show changes without changing files or services")
    parser.add_argument("--no-start", action="store_true", help="stage files without systemd or shell IPC actions")
    parser.add_argument("--home", type=Path, help="isolated home for staging (requires --no-start)")
    args = parser.parse_args(argv)
    if args.home and not args.no_start:
        parser.error("--home requires --no-start to protect the active desktop")
    if os.geteuid() == 0 and not args.home:
        parser.error("run as the desktop user, without sudo")
    installer = Installer(Path(__file__).parent, args.home, no_start=args.no_start, dry_run=args.dry_run)
    installer._home_override = args.home is not None
    try:
        installer.uninstall() if args.uninstall else installer.install()
    except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"Game Center: {error}", file=sys.stderr)
        return 1
    for path in installer.changed:
        print(f"{'Would change' if args.dry_run else 'Changed'}: {path}")
    if installer.backup:
        print(f"Backups: {installer.backup}")
    if not args.dry_run:
        print("Game Center UI removed; both engines and preferences were preserved." if args.uninstall else
              "Game Center installed. Optimizer and Shader Workshop now share one tray icon.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
