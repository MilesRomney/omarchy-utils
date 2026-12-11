#!/usr/bin/env python3
"""Revert tests use a temporary home/root and never execute host commands."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from omarchy_utils.catalog import BY_ID, OPTIONS
from omarchy_utils.history import History
from omarchy_utils.system import Host

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "floating-desktop"))
import refine


class RevertTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name) / "home"
        self.home.mkdir()
        self.calls = []
        self.packages = "preinstalled\n"
        self.history = History(
            self.home, self.home / ".local/state/omarchyutils/wizard-history"
        )
        self.history.run = self.run_command

    def run_command(self, argv, **kwargs):
        self.calls.append(argv)
        text = self.packages if argv == ["pacman", "-Qq"] else ""
        return subprocess.CompletedProcess(argv, 0, stdout=text, stderr="")

    def apply(self, feature, config, fn):
        before = self.history.capture(feature, config)
        fn()
        self.history.finish(
            feature, config, before, self.history.capture(feature, config)
        )

    def test_revert_one_managed_block_preserves_another_feature_and_personal_edits(
        self,
    ):
        hypr = self.home / ".config/hypr"
        hypr.mkdir(parents=True)
        file = hypr / "hyprland.lua"
        file.write_text("-- personal\n")
        self.apply(
            "rounding",
            {"pixels": 5},
            lambda: file.write_text(
                refine.managed(
                    file.read_text(), "hl.config({decoration={rounding=5}})", "ROUNDING"
                )
            ),
        )
        file.write_text(
            refine.managed(file.read_text(), "-- other feature", "GEOMETRY")
            + "-- later personal edit\n"
        )
        self.history.undo("rounding")
        self.assertNotIn("ROUNDING", file.read_text())
        self.assertIn("GEOMETRY", file.read_text())
        self.assertIn("-- later personal edit", file.read_text())

    def test_created_file_keeps_later_unrelated_feature(self):
        file = self.home / ".config/hypr/hyprland.lua"
        file.parent.mkdir(parents=True)
        self.apply(
            "rounding",
            {},
            lambda: file.write_text(refine.managed("", "radius=5", "ROUNDING")),
        )
        file.write_text(refine.managed(file.read_text(), "other=true", "OTHER"))
        self.history.undo("rounding")
        self.assertIn("other=true", file.read_text())
        self.assertNotIn("radius=5", file.read_text())

    def test_json_undo_preserves_other_plugins_and_disabled_entries(self):
        file = self.home / ".config/omarchy/shell.json"
        file.parent.mkdir(parents=True)
        before = {"plugins": [], "disabledPlugins": []}
        after = {"plugins": [{"id": "our-dock"}], "disabledPlugins": ["stock-dock"]}
        file.write_text(json.dumps(before))
        self.apply("dock", {}, lambda: file.write_text(json.dumps(after)))
        file.write_text(
            json.dumps(
                {
                    "plugins": [{"id": "our-dock"}, {"id": "shader"}],
                    "disabledPlugins": ["stock-dock", "another"],
                }
            )
        )
        self.history.undo("dock")
        actual = json.loads(file.read_text())
        self.assertEqual(
            actual, {"plugins": [{"id": "shader"}], "disabledPlugins": ["another"]}
        )

    def test_overlapping_edits_abort_before_any_file_is_changed(self):
        hypr = self.home / ".config/hypr"
        hypr.mkdir(parents=True)
        a = hypr / "hyprland.lua"
        b = hypr / "bindings.lua"
        a.write_text("a=1\n")
        b.write_text("b=1\n")

        def change():
            a.write_text("a=2\n")
            b.write_text("b=2\n")

        self.apply("bindings", {}, change)
        b.write_text("b=3\n")
        with self.assertRaises(ValueError):
            self.history.undo("bindings")
        self.assertEqual(a.read_text(), "a=2\n")
        self.assertEqual(b.read_text(), "b=3\n")

    def test_only_new_packages_are_removed_after_dependency_preflight(self):
        self.packages = "python-pipx\n"
        self.apply(
            "developer-tools",
            {},
            lambda: setattr(
                self, "packages", "python-pipx\npython-pip\nunrelated-tool\n"
            ),
        )
        self.history.undo("developer-tools")
        removals = [c for c in self.calls if "pacman" in c and "-R" in c]
        self.assertEqual(len(removals), 2)
        self.assertTrue(
            all(
                c[-1] == "python-pip"
                and "python-pipx" not in c
                and "unrelated-tool" not in c
                for c in removals
            )
        )
        self.assertIn("--print", removals[0])
        self.assertIn("--noconfirm", removals[1])

    def test_receipts_are_private_and_noop_does_not_overwrite_baseline(self):
        file = self.home / ".config/hypr/hyprland.lua"
        file.parent.mkdir(parents=True)
        file.write_text("old\n")
        self.apply("rounding", {}, lambda: file.write_text("new\n"))
        receipt = self.history.receipt("rounding")
        saved = receipt.read_bytes()
        self.apply("rounding", {}, lambda: None)
        self.assertEqual(receipt.read_bytes(), saved)
        self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
        self.history.undo("rounding")
        self.assertEqual(file.read_text(), "old\n")
        self.assertFalse(receipt.exists())

    def test_historical_features_have_explicit_undo_handlers_and_htop_is_absent(self):
        self.assertNotIn("htop", BY_ID)
        from omarchy_utils.system import DEVELOPER_PACKAGES

        self.assertNotIn("htop", DEVELOPER_PACKAGES)
        self.assertTrue(
            all(o.section in ["UX Refinements", "Unattended Server"] for o in OPTIONS)
        )
        for name in [
            "themify",
            "confirm-close",
            "steam-shaders",
            "zen-app",
            "bluetooth-cache",
            "legacy-menu-favs",
        ]:
            self.assertTrue((ROOT / "installers" / BY_ID[name].installer).is_file())

    def test_new_user_unit_is_disabled_before_its_file_is_removed(self):
        file = self.home / ".config/systemd/user/shader-watcher.service"
        file.parent.mkdir(parents=True)
        state = {"enabled": "not-found", "active": "inactive"}

        def run(argv, **kw):
            self.calls.append(argv)
            if argv[:4] == ["systemctl", "--user", "disable", "--now"]:
                self.assertTrue(file.exists())
                state.update(enabled="disabled", active="inactive")
            text = (
                state["enabled"]
                if "is-enabled" in argv
                else state["active"]
                if "is-active" in argv
                else ""
            )
            return subprocess.CompletedProcess(argv, 0, stdout=text, stderr="")

        self.history.run = run
        before = self.history.capture("steam-shaders", {})
        file.write_text("[Service]\nExecStart=example\n")
        state.update(enabled="enabled", active="active")
        self.history.finish(
            "steam-shaders", {}, before, self.history.capture("steam-shaders", {})
        )
        self.history.undo("steam-shaders")
        self.assertFalse(file.exists())
        self.assertEqual(state["active"], "inactive")

    def test_failed_reload_restores_files_and_keeps_undo_record(self):
        file = self.home / ".config/hypr/hyprland.lua"
        file.parent.mkdir(parents=True)
        file.write_text("before\n")
        self.apply("rounding", {}, lambda: file.write_text("after\n"))

        def fail():
            raise RuntimeError("Reload failed")

        with self.assertRaises(RuntimeError):
            self.history.undo("rounding", after_files=fail)
        self.assertEqual(file.read_text(), "after\n")
        self.assertTrue(self.history.receipt("rounding").exists())

    def test_new_journal_directory_is_archived_instead_of_leaving_auto_persistence_enabled(
        self,
    ):
        root = Path(self.temp.name) / "root"
        host = Host(root, self.run_command)
        history = History(
            self.home,
            root / "var/lib/omarchyutils/wizard-history/fixture",
            system=True,
            host=host,
        )
        before = history.capture("persistent-journal", {})
        directory = host.path("/var/log/journal")
        directory.mkdir(parents=True)
        (directory / "saved.log").write_text("preserve logs")
        history.finish(
            "persistent-journal", {}, before, history.capture("persistent-journal", {})
        )
        result = history.undo("persistent-journal")
        self.assertFalse(directory.exists())
        self.assertEqual(
            (Path(result["journal_archive"]) / "saved.log").read_text(), "preserve logs"
        )

    def test_older_disk_unlock_removes_key_from_boot_images_but_keeps_recovery_key(
        self,
    ):
        import pwd

        from omarchy_utils.revert_system import revert

        root = Path(self.temp.name) / "root"
        host = Host(root, self.run_command)
        boot = host.path("/etc/default/limine")
        boot.parent.mkdir(parents=True)
        boot.write_text(
            'KERNEL_CMDLINE[default]="quiet cryptkey=rootfs:/root/key.bin cryptdevice=x"\n'
        )
        mk = host.path("/etc/mkinitcpio.conf")
        mk.write_text('FILES=(/etc/vconsole.conf "/root/key.bin")\n')
        key = host.path("/root/key.bin")
        key.parent.mkdir()
        key.write_bytes(b"recovery material")
        revert(
            "disk-unlock",
            {},
            pwd.getpwuid(__import__("os").getuid()).pw_name,
            host=host,
        )
        self.assertNotIn("cryptkey=", boot.read_text())
        self.assertNotIn("/root/key.bin", mk.read_text())
        self.assertIn("/etc/vconsole.conf", mk.read_text())
        self.assertTrue(key.exists())

    def test_unknown_original_docker_state_does_not_stop_running_containers(self):
        import os
        import pwd

        from omarchy_utils.revert_system import revert

        def run(argv, **kw):
            self.calls.append(argv)
            return subprocess.CompletedProcess(
                argv,
                0,
                stdout="docker wheel" if argv[:2] == ["id", "-nG"] else "",
                stderr="",
            )

        revert(
            "docker-access",
            {},
            pwd.getpwuid(os.getuid()).pw_name,
            host=Host(Path(self.temp.name) / "root", run),
        )
        self.assertTrue(any(c[0] == "gpasswd" for c in self.calls))
        self.assertFalse(any(c[0] == "systemctl" for c in self.calls))

    def test_root_file_undo_restores_mode_ownership_and_journal_runtime(self):
        root = Path(self.temp.name) / "root"
        host = Host(root, self.run_command)
        history = History(
            self.home,
            root / "var/lib/omarchyutils/wizard-history/fixture",
            system=True,
            host=host,
        )
        file = host.path("/etc/systemd/journald.conf.d/persistent.conf")
        file.parent.mkdir(parents=True)
        file.write_text("old\n")
        file.chmod(0o640)
        before = history.capture("persistent-journal", {})
        file.write_text("new\n")
        history.finish(
            "persistent-journal", {}, before, history.capture("persistent-journal", {})
        )
        history.undo("persistent-journal")
        self.assertEqual(file.read_text(), "old\n")
        self.assertEqual(file.stat().st_mode & 0o777, 0o640)


if __name__ == "__main__":
    unittest.main()
