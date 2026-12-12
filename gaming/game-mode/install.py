#!/usr/bin/env python3
"""Install the user-owned Game Mode applet without changing packaged Omarchy."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

PLUGIN_ID = "omarchyutils.game-mode"
SERVICE = "game-mode.service"


class InstallError(RuntimeError):
    pass


class Installer:
    def __init__(self, source: Path, home: Path | None = None, *, no_start: bool = False,
                 dry_run: bool = False, backend_only: bool | None = None):
        self.source = source.resolve()
        self.home = (home or Path.home()).expanduser().resolve()
        # An explicit home is a complete isolated installation root, also used by tests.
        self.config = self.home / ".config" if home else Path(os.environ.get("XDG_CONFIG_HOME", self.home / ".config"))
        self.data = self.home / ".local/share" if home else Path(os.environ.get("XDG_DATA_HOME", self.home / ".local/share"))
        self.state = self.home / ".local/state" if home else Path(os.environ.get("XDG_STATE_HOME", self.home / ".local/state"))
        self.library = self.data / "omarchyutils/game-mode"
        self.launcher = self.home / ".local/bin/game-mode"
        self.service = self.config / "systemd/user" / SERVICE
        self.plugin = self.config / "omarchy/plugins" / PLUGIN_ID
        self.shell = self.config / "omarchy/shell.json"
        self.no_start = no_start
        self.dry_run = dry_run
        self.backup: Path | None = None
        self.changed: list[str] = []
        center = self.config / "omarchy/plugins/omarchyutils.game-center/manifest.json"
        self.backend_only = center.is_file() if backend_only is None else backend_only

    def read_shell(self) -> dict:
        if not self.shell.exists():
            return {"version": 1}
        try:
            data = json.loads(self.shell.read_text())
        except (OSError, ValueError) as exc:
            raise InstallError(f"Cannot read {self.shell}: {exc}; no settings were changed.") from exc
        if not isinstance(data, dict):
            raise InstallError(f"{self.shell} must contain a JSON object; no settings were changed.")
        bar = data.get("bar", {})
        if not isinstance(bar, dict) or not isinstance(bar.get("layout", {}), dict):
            raise InstallError("bar.layout must be an object; no settings were changed.")
        layout = bar.get("layout", {})
        if not isinstance(layout.get("tray", []), list):
            raise InstallError("bar.layout.tray must be an array; no settings were changed.")
        return data

    def shell_data(self, install: bool) -> bytes:
        data = self.read_shell()
        def is_own(row):
            return row == PLUGIN_ID or (isinstance(row, dict) and row.get("id") == PLUGIN_ID)
        if install:
            layout = data.setdefault("bar", {}).setdefault("layout", {})
            # Respect a widget moved to another section; the user owns its location.
            already_present = any(is_own(row) for rows in layout.values()
                                  if isinstance(rows, list) for row in rows)
            if not already_present:
                layout.setdefault("tray", []).append({"id": PLUGIN_ID})
            # A previous explicit disable must not make an apparently installed applet vanish.
            if isinstance(data.get("disabledPlugins"), list):
                data["disabledPlugins"] = [x for x in data["disabledPlugins"] if x != PLUGIN_ID]
        else:
            bar = data.get("bar", {})
            for section, rows in bar.get("layout", {}).items():
                if isinstance(rows, list):
                    rows[:] = [x for x in rows if not is_own(x)]
            if isinstance(data.get("plugins"), list):
                data["plugins"] = [x for x in data["plugins"] if not is_own(x)]
            if isinstance(data.get("disabledPlugins"), list):
                data["disabledPlugins"] = [x for x in data["disabledPlugins"] if x != PLUGIN_ID]
        # Keep a byte-identical file on a repeat install rather than churning its formatting.
        if self.shell.exists():
            original = self.shell.read_bytes()
            if json.loads(original) == data:
                return original
        return (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode()

    def save_backup(self, target: Path) -> None:
        if not target.exists() and not target.is_symlink():
            return
        if self.backup is None:
            self.backup = self.state / "game-mode/install-backups" / str(time.time_ns())
            self.backup.mkdir(parents=True, mode=0o700)
        # Use home-relative locations when possible, including different XDG roots safely.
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

    def write(self, target: Path, content: bytes, mode: int = 0o644) -> None:
        if target.is_symlink():
            raise InstallError(f"Refusing to replace symlink: {target}")
        if target.exists() and target.read_bytes() == content and (target.stat().st_mode & 0o777) == mode:
            return
        self.changed.append(str(target))
        if self.dry_run:
            return
        self.save_backup(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, mode)
            os.replace(temporary, target)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    @staticmethod
    def systemd_arg(value: Path) -> str:
        return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%") + '"'

    def service_content(self) -> bytes:
        template = (self.source / "systemd" / SERVICE).read_text()
        return template.replace("@EXECUTABLE@", self.systemd_arg(self.launcher)).encode()

    def launcher_content(self) -> bytes:
        # The fixed interpreter avoids a mismatched Python environment from a shell PATH.
        program = self.library / "game_mode.py"
        return ("#!/usr/bin/python3\nimport os\nimport sys\nos.execv('/usr/bin/python3', "
                f"['/usr/bin/python3', {str(program)!r}] + sys.argv[1:])\n").encode()

    def run(self, arguments: list[str]) -> None:
        if self.no_start or self.dry_run:
            return
        # A stop includes ExecStopPost and restoration of every saved workload.
        result = subprocess.run(arguments, text=True, capture_output=True, timeout=90)
        if result.returncode:
            raise InstallError(f"{' '.join(arguments)} failed: {result.stderr.strip() or result.stdout.strip()}")

    def reload_shell(self) -> None:
        if self.no_start or self.dry_run:
            return
        # Omarchy watches its user plugin directory. IPC makes discovery immediate without
        # restarting the long-lived shell or changing the user's current windows.
        command = shutil.which("omarchy-shell")
        if command:
            result = subprocess.run([command, "shell", "rescanPlugins"], capture_output=True,
                                    text=True, timeout=15)
            if result.returncode:
                print("Plugin saved; Omarchy IPC reload was unavailable. It will load at next login.", file=sys.stderr)

    def validate_targets(self, *, include_ui: bool | None = None) -> None:
        if include_ui is None:
            include_ui = not self.backend_only
        targets = [self.library, self.library / "game_mode.py", self.launcher, self.service]
        if include_ui:
            targets.extend([self.plugin, self.shell])
            for source in (self.source / "plugin").rglob("*"):
                if source.is_symlink():
                    raise InstallError(f"Refusing symlinked plugin source: {source}")
                targets.append(self.plugin / source.relative_to(self.source / "plugin"))
        for target in targets:
            for ancestor in [target, *target.parents]:
                if ancestor == self.home or ancestor == ancestor.parent:
                    break
                if ancestor.is_symlink():
                    raise InstallError(f"Refusing installation through symlink: {ancestor}")

    def backend_files(self):
        return [
            (self.library / "game_mode.py", (self.source / "game_mode.py").read_bytes(), 0o644),
            (self.launcher, self.launcher_content(), 0o755),
            (self.service, self.service_content(), 0o644),
        ]

    def backend_changed(self) -> bool:
        return any(not path.is_file() or path.read_bytes() != data
                   or path.stat().st_mode & 0o777 != mode
                   for path, data, mode in self.backend_files())

    def ensure_service(self, changed: bool) -> None:
        if self.no_start or self.dry_run:
            return
        if changed:
            self.run(["systemctl", "--user", "daemon-reload"])
        enabled = subprocess.run(["systemctl", "--user", "is-enabled", "--quiet", SERVICE],
                                 capture_output=True, timeout=15)
        if enabled.returncode:
            self.run(["systemctl", "--user", "enable", SERVICE])
        if changed:
            self.run(["systemctl", "--user", "restart", SERVICE])
        else:
            active = subprocess.run(["systemctl", "--user", "is-active", "--quiet", SERVICE],
                                    capture_output=True, timeout=15)
            if active.returncode:
                self.run(["systemctl", "--user", "start", SERVICE])

    def preflight(self) -> None:
        needed = [self.source / "game_mode.py", self.source / "systemd" / SERVICE]
        if not self.backend_only:
            needed.append(self.source / "plugin/manifest.json")
        for path in needed:
            if not path.is_file():
                raise InstallError(f"Missing applet source: {path}")
        if not self.backend_only:
            manifest = json.loads(needed[-1].read_text())
            if manifest.get("id") != PLUGIN_ID:
                raise InstallError("The plugin manifest does not identify this applet.")
            self.read_shell()
        self.validate_targets()
        if not self.no_start and not self.dry_run:
            for executable in ("systemctl", "quickshell"):
                if not shutil.which(executable):
                    raise InstallError(f"Missing {executable}; install prerequisites before continuing.")
            check = subprocess.run(["/usr/bin/python3", "-c", "import dbus"], capture_output=True, timeout=10)
            if check.returncode:
                raise InstallError("Missing python-dbus; install it with omarchy pkg add python-dbus.")

    def recover_existing(self, *, uninstall: bool = False) -> None:
        """Restore with the installed version before replacing its recovery code."""
        if self.no_start or self.dry_run:
            return
        if self.service.exists() or self.launcher.exists():
            result = subprocess.run(["systemctl", "--user", "show", "--property=LoadState",
                                     "--value", SERVICE], capture_output=True, text=True,
                                    timeout=15)
            if result.returncode == 0 and result.stdout.strip() not in ("", "not-found"):
                # ExecStopPost runs first. The explicit recovery below also handles
                # an inactive unit with a journal left by an interrupted installation.
                self.run(["systemctl", "--user", "stop", SERVICE])
        if self.launcher.exists():
            self.run([str(self.launcher), "recover", "--json"])
        elif (self.library / "game_mode.py").exists():
            self.run(["/usr/bin/python3", str(self.library / "game_mode.py"), "recover", "--json"])
        elif (self.state / "game-mode/journal.json").exists():
            raise InstallError("A recovery journal exists but the installed recovery program is missing. "
                               "Restore the previous installation before continuing.")
        if uninstall and self.service.exists():
            self.run(["systemctl", "--user", "disable", SERVICE])

    def install(self) -> None:
        self.preflight()
        shell = None if self.backend_only else self.shell_data(True)
        changed = self.backend_changed()
        if changed:
            self.recover_existing()
        for path, content, mode in self.backend_files():
            self.write(path, content, mode)
        if not self.backend_only:
            for path in sorted((self.source / "plugin").rglob("*")):
                if path.is_file() and not path.is_symlink():
                    self.write(self.plugin / path.relative_to(self.source / "plugin"), path.read_bytes())
            mode = (self.shell.stat().st_mode & 0o777) if self.shell.exists() else 0o644
            self.write(self.shell, shell, mode)
        self.ensure_service(changed)
        if not self.backend_only:
            self.reload_shell()

    def uninstall(self) -> None:
        self.validate_targets(include_ui=True)
        shell = self.shell_data(False)  # Validate first: malformed settings must stay untouched.
        # Restore resource limits before removing the code that can recover them.
        # No application or build unit is stopped by removal.
        self.recover_existing(uninstall=True)
        mode = (self.shell.stat().st_mode & 0o777) if self.shell.exists() else 0o644
        if self.shell.exists():
            self.write(self.shell, shell, mode)
        for target in (self.plugin, self.library, self.launcher, self.service):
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
        self.run(["systemctl", "--user", "daemon-reload"])
        self.reload_shell()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uninstall", action="store_true", help="remove only this applet; keep throttle preferences and backups")
    parser.add_argument("--dry-run", action="store_true", help="show affected paths without changing files or services")
    parser.add_argument("--backend-only", action="store_true", help="install or update the service without a separate tray icon")
    parser.add_argument("--no-start", action="store_true", help="install files only; skip systemd and Omarchy IPC")
    parser.add_argument("--home", type=Path, help="isolated home for testing or staging (requires --no-start)")
    args = parser.parse_args(argv)
    if args.home and not args.no_start:
        parser.error("--home requires --no-start to protect the active desktop")
    if os.geteuid() == 0 and not args.home:
        parser.error("run as the desktop user, without sudo")
    installer = Installer(Path(__file__).parent, args.home, no_start=args.no_start, dry_run=args.dry_run,
                          backend_only=True if args.backend_only else None)
    try:
        if args.uninstall:
            installer.uninstall()
        else:
            installer.install()
    except (InstallError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"Game mode: {exc}", file=sys.stderr)
        return 1
    verb = "Would change" if args.dry_run else "Changed"
    for path in installer.changed:
        print(f"{verb}: {path}")
    if installer.backup:
        print(f"Backups: {installer.backup}")
    if not args.dry_run and installer.backend_only and not args.uninstall:
        print("Backend checked; Game Center owns the tray controls.")
    elif not args.dry_run:
        print("Game mode removed. Preferences were preserved." if args.uninstall
              else "Game mode installed in the Omarchy tray. Automatic mode activates while a Steam game is running.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
