#!/usr/bin/env python3
"""Backend fixtures; no services, packages, networking or boot state are changed."""

import contextlib
import io
import json
import os
import pwd
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "wizard"))
from omarchy_utils import system
from omarchy_utils.catalog import BY_ID, OPTIONS
from omarchy_utils.cli import main
from omarchy_utils.engine import Context, Engine, Status, run_headless

USER = pwd.getpwuid(os.getuid()).pw_name


class BackendTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.calls = []

    def fake_run(self, argv, **kwargs):
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    def host(self, run=None):
        return system.Host(self.root, run or self.fake_run)

    def test_file_backup_restores_bytes_modes_and_owner(self):
        h = self.host()
        p = h.path("/etc/example")
        p.parent.mkdir()
        p.write_text("personal\n")
        p.chmod(0o640)
        h.write("/etc/example", "changed\n")
        h.write("/etc/example", "changed again\n")
        h.write("/etc/new", "new\n")
        self.assertEqual(len(h.files), 2)
        self.assertEqual(h.backup.stat().st_mode & 0o777, 0o700)
        self.assertEqual((h.backup / "0").stat().st_mode & 0o777, 0o600)
        h.rollback()
        self.assertEqual(p.read_text(), "personal\n")
        self.assertEqual(p.stat().st_mode & 0o777, 0o640)
        self.assertFalse(h.path("/etc/new").exists())

    def test_journal_uses_shared_bounded_config_and_flushes(self):
        h = self.host()
        system.apply_host("persistent-journal", {}, USER, host=h)
        self.assertEqual(
            h.path("/etc/systemd/journald.conf.d/persistent.conf").read_text(),
            system.JOURNAL_CONFIG,
        )
        self.assertIn(["journalctl", "--flush"], self.calls)
        self.assertTrue(h.path("/var/log/journal").is_dir())
        self.assertIsNone(
            system.apply_host("persistent-journal", {}, USER, host=self.host())[
                "backup"
            ]
        )

    def test_journal_failure_restores_original_file(self):
        def fail(argv, **kw):
            if argv[:2] == ["systemctl", "restart"]:
                raise subprocess.CalledProcessError(1, argv)
            return self.fake_run(argv, **kw)

        h = self.host(fail)
        p = h.path("/etc/systemd/journald.conf.d/persistent.conf")
        p.parent.mkdir(parents=True)
        p.write_text("personal\n")
        with self.assertRaises(subprocess.CalledProcessError):
            system.apply_host("persistent-journal", {}, USER, host=h)
        self.assertEqual(p.read_text(), "personal\n")

    def test_package_guard_never_syncs_and_docker_is_separate(self):
        db = self.root / "pacman"
        (db / "sync").mkdir(parents=True)

        def run(argv, **kw):
            self.calls.append(argv)
            text = (
                str(db)
                if argv == ["pacman-conf", "DBPath"]
                else "core\nextra"
                if argv == ["pacman-conf", "--repo-list"]
                else ""
            )
            return subprocess.CompletedProcess(argv, 0, stdout=text)

        h = self.host(run)
        with self.assertRaises(ValueError):
            h.packages(system.DEVELOPER_PACKAGES)
        self.assertFalse(any(c[0] == "pacman" for c in self.calls))
        for repo in ["core", "extra"]:
            (db / "sync" / (repo + ".db")).write_bytes(b"fixture")
        system.apply_host("developer-tools", {}, USER, host=h)
        self.assertEqual(
            self.calls[-1],
            ["pacman", "-S", "--needed", "--noconfirm", *system.DEVELOPER_PACKAGES],
        )
        self.assertNotIn("docker", system.DEVELOPER_PACKAGES)

    def test_network_inactive_profile_remains_inactive(self):
        def run(argv, **kw):
            self.calls.append(argv)
            value = (
                "other"
                if argv[:3] == ["nmcli", "-g", "GENERAL.CON-UUID"]
                else "selected"
                if argv[:3] == ["nmcli", "-g", "connection.uuid"]
                else "auto"
                if argv[:3] == ["nmcli", "-g", "ipv4.method"]
                else ""
            )
            return subprocess.CompletedProcess(argv, 0, stdout=value)

        config = {
            "interface": "wlan0",
            "address": "192.0.2.4/24",
            "gateway": "192.0.2.1",
            "profile": "selected",
        }
        system.apply_host("network", config, USER, host=self.host(run))
        self.assertTrue(
            any(c[:3] == ["nmcli", "connection", "modify"] for c in self.calls)
        )
        self.assertFalse(
            any(
                c[:3] in [["nmcli", "device", "reapply"], ["nmcli", "connection", "up"]]
                for c in self.calls
            )
        )

    def test_ssh_invalid_config_restores_existing_main(self):
        def run(argv, **kw):
            if argv == ["sshd", "-t"]:
                raise subprocess.CalledProcessError(1, argv)
            return self.fake_run(argv, **kw)

        h = self.host(run)
        p = h.path("/etc/ssh/sshd_config")
        p.parent.mkdir(parents=True)
        p.write_text("Port 2222\n# custom\n")
        with (
            patch.object(h, "packages"),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            system.apply_host("ssh", {"port": 2223}, USER, host=h)
        self.assertEqual(p.read_text(), "Port 2222\n# custom\n")
        self.assertFalse(h.path("/etc/ssh/sshd_config.d/00-omarchyutils.conf").exists())
        self.assertFalse(any(c[0] == "ufw" for c in self.calls))

    def test_public_key_preserves_other_keys_and_is_idempotent(self):
        account = SimpleNamespace(
            pw_dir="/home/fixture", pw_uid=os.getuid(), pw_gid=os.getgid()
        )
        h = self.host()
        p = h.path("/home/fixture/.ssh/authorized_keys")
        p.parent.mkdir(parents=True)
        p.write_text("ssh-ed25519 AAAA old\n")
        with patch.object(system.pwd, "getpwnam", return_value=account):
            for _ in range(2):
                system.apply_host(
                    "authorized-key",
                    {"public_key": "ssh-ed25519 BBBB new"},
                    USER,
                    host=self.host(),
                )
        self.assertEqual(p.read_text(), "ssh-ed25519 AAAA old\nssh-ed25519 BBBB new\n")
        self.assertEqual(p.stat().st_mode & 0o777, 0o600)
        self.assertEqual(p.parent.stat().st_mode & 0o777, 0o700)

    def test_login_policy_backups_cover_user_autostart(self):
        account = SimpleNamespace(pw_dir="/home/fixture")
        h = self.host()
        p = h.path("/home/fixture/.config/hypr/autostart.lua")
        p.parent.mkdir(parents=True)
        p.write_text("-- original\n")

        def fail(argv, **kw):
            p.write_text("-- changed\n")
            raise subprocess.CalledProcessError(1, argv)

        h.run = fail
        with (
            patch.object(system.pwd, "getpwnam", return_value=account),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            system.apply_host("login-security", {"mode": "lock"}, USER, host=h)
        self.assertEqual(p.read_text(), "-- original\n")
        self.assertFalse(h.path("/etc/sddm.conf").exists())

    def test_disk_rebuild_failure_restores_boot_and_removes_new_slot_after_recovery(
        self,
    ):
        h = self.host()
        device = h.path("/dev/fixture")
        device.parent.mkdir()
        device.touch()
        mk = h.path("/etc/mkinitcpio.conf")
        mk.parent.mkdir()
        mk.write_text("FILES=(/etc/custom)\n")
        limine = h.path("/etc/default/limine")
        limine.parent.mkdir()
        limine.write_text('KERNEL_CMDLINE[default]="quiet"\n')
        builds = 0
        real_stat = Path.stat

        def stat(path, *a, **kw):
            result = real_stat(path, *a, **kw)
            if path == h.path("/root/newkey.bin"):
                values = list(result)
                values[4] = 0
                return os.stat_result(values)
            return result

        def run(argv, check=False, **kw):
            nonlocal builds
            self.calls.append(argv)
            if argv[0] == "mkinitcpio":
                builds += 1
                if builds == 1:
                    raise subprocess.CalledProcessError(1, argv)
            code = 1 if argv[:2] == ["cryptsetup", "open"] else 0
            return subprocess.CompletedProcess(argv, code, stdout="")

        h.run = run
        with (
            patch.object(Path, "stat", new=stat),
            patch.object(system.stat, "S_ISBLK", return_value=True),
            patch.object(system.shutil, "which", return_value=None),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            system.apply_host(
                "disk-unlock",
                {
                    "device": "/dev/fixture",
                    "keyfile": "/root/newkey.bin",
                    "existing_keyfile": "/root/existing",
                },
                USER,
                host=h,
            )
        self.assertEqual(builds, 2)
        self.assertEqual(mk.read_text(), "FILES=(/etc/custom)\n")
        self.assertEqual(limine.read_text(), 'KERNEL_CMDLINE[default]="quiet"\n')
        self.assertIn(
            ["cryptsetup", "luksRemoveKey", "/dev/fixture", "/root/newkey.bin"],
            self.calls,
        )
        self.assertFalse(h.path("/root/newkey.bin").exists())

    def test_sensitive_inputs_fail_before_commands(self):
        cases = [
            (
                "network",
                {
                    "interface": "eth0;evil",
                    "address": "192.0.2.4/24",
                    "gateway": "192.0.2.1",
                },
            ),
            ("ssh", {"port": 65536}),
            ("packages", {"packages": "good --root=/tmp"}),
            ("authorized-key", {"public_key": "PRIVATE KEY"}),
            ("disk-unlock", {"device": "/dev/x", "keyfile": "/root/key"}),
        ]
        for feature, config in cases:
            with self.subTest(feature=feature), self.assertRaises(ValueError):
                system.apply_host(feature, config, USER, host=self.host())
        self.assertEqual(self.calls, [])


class EngineTests(unittest.TestCase):
    def test_every_option_has_a_plan_with_parameterized_inputs(self):
        configs = {
            "network": {
                "interface": "eth0",
                "address": "192.0.2.4/24",
                "gateway": "192.0.2.1",
            },
            "packages": {"packages": "jq ripgrep"},
            "authorized-key": {"public_key": "ssh-ed25519 AAAA fixture"},
            "disk-unlock": {
                "device": "/dev/fixture",
                "existing_keyfile": "/root/existing",
            },
        }
        engine = Engine()
        with (
            patch.object(
                engine,
                "status",
                side_effect=lambda id, *a: Status(id, "unknown", ["fixture"]),
            ),
            patch("os.geteuid", return_value=1000),
        ):
            plan = engine.plan(
                [id for id in BY_ID if id != "legacy-menu-favs"], configs
            )
        self.assertTrue(plan["ok"], plan["errors"])
        self.assertEqual(len(plan["steps"]), len(OPTIONS) - 1)
        for step in plan["steps"]:
            if not BY_ID[step["id"]].installer:
                self.assertIn("--yes", step["command"])
            if BY_ID[step["id"]].system:
                self.assertEqual(step["command"][:2], ["sudo", "-n"])
            elif not BY_ID[step["id"]].installer:
                self.assertIn("--no-launch", step["command"])

    def test_validation_is_all_or_nothing_and_execution_stops_after_failure(self):
        engine = Engine()
        calls = []
        with patch.object(
            engine, "status", side_effect=lambda id, *a: Status(id, "missing", [])
        ):
            bad = engine.apply(
                ["nvim", "ssh"],
                {"ssh": {"port": -1}},
                yes=True,
                execute=lambda a: calls.append(a),
            )
            self.assertFalse(bad["ok"])
            self.assertEqual(calls, [])

            def execute(argv):
                calls.append(argv)
                return subprocess.CompletedProcess(argv, 1)

            result = engine.apply(["nvim", "natural-scroll"], yes=True, execute=execute)
            self.assertFalse(result["ok"])
            self.assertEqual(len(calls), 1)
        with self.assertRaises(ValueError):
            engine.apply(["nvim"])

    def test_status_uses_effective_state_not_receipts(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            journal = home / "var/log/journal"
            journal.mkdir(parents=True)

            def run(argv, **kw):
                text = (
                    system.JOURNAL_CONFIG
                    if argv[:2] == ["systemd-analyze", "cat-config"]
                    else json.dumps({"int": 1})
                    if argv[0] == "hyprctl"
                    else ""
                )
                return subprocess.CompletedProcess(argv, 0, stdout=text, stderr="")

            e = Engine(Context(home=home, root=home, run=run))
            self.assertEqual(e.status("persistent-journal").state, "applied")
            self.assertEqual(e.status("natural-scroll").state, "applied")
            self.assertEqual(e.status("nvim").state, "missing")
            self.assertEqual(e.status("packages").state, "unknown")

    def test_cli_json_needs_no_textual_and_invalid_apply_does_not_run(self):
        p = subprocess.run(
            [sys.executable, "-S", str(ROOT / "wizard/wizard.py"), "list", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(len(json.loads(p.stdout)["options"]), len(OPTIONS))
        out = io.StringIO()
        with contextlib.redirect_stdout(out), patch("subprocess.run") as run:
            code = main(["apply", "nvim", "--json"])
        self.assertEqual(code, 2)
        self.assertFalse(json.loads(out.getvalue())["ok"])
        run.assert_not_called()

    def test_headless_nested_sudo_cannot_request_a_password(self):
        def run(argv, **kw):
            wrapper = Path(kw["env"]["PATH"].split(os.pathsep)[0]) / "sudo"
            self.assertEqual(
                wrapper.read_text(), '#!/bin/sh\nexec /usr/bin/sudo -n "$@"\n'
            )
            self.assertEqual(kw["env"]["OMARCHYUTILS_HEADLESS"], "1")
            self.assertEqual(kw["stdin"], subprocess.DEVNULL)
            return subprocess.CompletedProcess(argv, 0, stdout="")

        with patch("subprocess.run", side_effect=run):
            run_headless(["fixture-command"])

    def test_natural_scroll_only_has_one_managed_block_and_preserves_settings(self):
        sys.path.insert(0, str(ROOT / "floating-desktop"))
        import refine

        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            hypr = home / ".config/hypr"
            hypr.mkdir(parents=True)
            (hypr / "hyprland.lua").write_text(
                '-- personal bootstrap\nrequire("hypr.bindings")\n'
            )
            state = home / ".local/state/omarchyutils"
            for _ in range(2):
                changes = refine.build_changes(
                    home, state, False, False, natural_scroll=True
                )
                for path, data, mode in changes:
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(data)
            text = (hypr / "hyprland.lua").read_text()
            self.assertTrue(text.startswith("-- personal bootstrap\n"))
            self.assertEqual(
                text.count("-- >>> OMARCHYUTILS FLOATING DESKTOP NATURAL SCROLL >>>"), 1
            )
            self.assertIn(
                "natural_scroll = true, touchpad = { natural_scroll = true }", text
            )
            subprocess.run(["luac", "-p", str(hypr / "hyprland.lua")], check=True)

    def test_binding_detector_checks_live_entries_and_titlebar_helper(self):
        sys.path.insert(0, str(ROOT / "floating-desktop"))
        import refine

        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            hypr = home / ".config/hypr"
            hypr.mkdir(parents=True)
            (hypr / "hyprland.lua").write_text('require("hypr.bindings")\n')
            for path, data, _ in refine.build_changes(
                home, home / ".local/state/omarchyutils", False, True
            ):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            engine = Engine(Context(home=home))
            self.assertEqual(engine.status("bindings").state, "applied")
            (hypr / "omarchyutils-titlebar-fit.lua").write_text("-- outdated")
            self.assertEqual(engine.status("bindings").state, "partial")
            (hypr / "bindings.lua").write_text(
                '-- local floating_cycle = require("hypr.omarchyutils-window-cycle")\n'
            )
            self.assertNotEqual(engine.status("bindings").state, "applied")

    def test_unattended_has_no_desktop_prompts_and_both_use_shared_backend(self):
        source = (ROOT / "wizard/scripts/unattended-setup.sh").read_text()
        for title in [
            "Reverse mouse",
            "swap the ALT",
            "arrow-key line",
            "Neovim configuration",
        ]:
            self.assertNotIn('read -p "' + title, source)
        self.assertNotIn("hypr_enable_natural_scroll", source)
        self.assertIn(
            '"$REPO_ROOT/wizard/scripts/system-options.py" developer-tools --yes',
            source,
        )
        self.assertIn(
            '"$REPO_ROOT/wizard/scripts/system-options.py" persistent-journal --yes',
            source,
        )


class LauncherTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.bin = self.directory / "bin"
        self.bin.mkdir()
        for name, target in [
            ("bash", "/bin/bash"),
            ("dirname", "/usr/bin/dirname"),
            ("python3", sys.executable),
        ]:
            (self.bin / name).symlink_to(target)
        self.env = {**os.environ, "PATH": str(self.bin)}

    def invoke(self, *args):
        return subprocess.run(
            [str(ROOT / "wizard.sh"), *args],
            cwd=self.directory,
            env=self.env,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_headless_works_outside_checkout_without_uv_or_textual(self):
        for args in [
            ("list", "--json"),
            ("--json", "list"),
            ("--help",),
            ("--home", str(self.directory), "list", "--json"),
        ]:
            with self.subTest(args=args):
                result = self.invoke(*args)
                self.assertEqual(result.returncode, 0, result.stderr)
                if "--json" in args:
                    self.assertEqual(
                        len(json.loads(result.stdout)["options"]), len(OPTIONS)
                    )

    def test_interactive_uses_locked_uv_entry_and_preserves_arguments_and_exit_code(
        self,
    ):
        uv = self.bin / "uv"
        uv.write_text(
            "#!"
            + sys.executable
            + "\nimport json,sys\nprint(json.dumps(sys.argv[1:]))\nsys.exit(19)\n"
        )
        uv.chmod(0o755)
        for args in [
            (),
            ("--home", str(self.directory / "home with spaces")),
            ("--home=" + str(self.directory),),
        ]:
            with self.subTest(args=args):
                result = self.invoke(*args)
                self.assertEqual(result.returncode, 19, result.stderr)
                self.assertEqual(
                    json.loads(result.stdout),
                    ["run", "--locked", str(ROOT / "wizard/wizard.py"), *args],
                )

    def test_invalid_cli_propagates_exit_and_relocated_plan_targets_exist(self):
        result = self.invoke("unknown-command")
        self.assertEqual(result.returncode, 2)
        result = self.invoke("plan", "natural-scroll", "persistent-journal", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        plan = json.loads(result.stdout)
        self.assertTrue(plan["ok"])
        self.assertIn(
            str(ROOT / "wizard/scripts/quattro-refinements.sh"),
            plan["steps"][0]["command"],
        )
        self.assertIn(
            str(ROOT / "wizard/scripts/system-options.py"), plan["steps"][1]["command"]
        )


if __name__ == "__main__":
    unittest.main()
