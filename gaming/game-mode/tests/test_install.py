"""Exercise installer boundaries against isolated homes, never a desktop session."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

MODULE_PATH = Path(__file__).resolve().parents[1] / "install.py"
spec = importlib.util.spec_from_file_location("game_mode_install", MODULE_PATH)
installer_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer_module)
Installer = installer_module.Installer
InstallError = installer_module.InstallError
PLUGIN_ID = installer_module.PLUGIN_ID


class InstallTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        self.home = root / "home with space"
        self.home.mkdir()
        self.source = root / "source"
        (self.source / "plugin/i18n").mkdir(parents=True)
        (self.source / "systemd").mkdir()
        (self.source / "game_mode.py").write_text("print('fixture')\n")
        (self.source / "plugin/manifest.json").write_text(json.dumps({"id": PLUGIN_ID}))
        (self.source / "plugin/Main.qml").write_text("import QtQuick\nItem {}\n")
        (self.source / "plugin/i18n/en.json").write_text("{}\n")
        (self.source / "systemd/game-mode.service").write_text("[Service]\nExecStart=@EXECUTABLE@ daemon\n")
        self.shell = self.home / ".config/omarchy/shell.json"
        self.shell.parent.mkdir(parents=True)
        self.original = {"version": 1, "bar": {"position": "bottom", "layout": {
            "right": [{"id": "omarchy.audio"}], "tray": [{"id": "user.other", "custom": 42}]}},
            "plugins": [{"id": "omarchyutils.dock"}], "idle": {"lock": 300}}
        self.shell.write_text(json.dumps(self.original))

    def installer(self, **kwargs):
        return Installer(self.source, self.home, no_start=True, **kwargs)

    def test_install_preserves_all_unrelated_configuration_and_copies_sources(self):
        installer = self.installer()
        installer.install()
        actual = json.loads(self.shell.read_text())
        expected = copy.deepcopy(self.original)
        expected["bar"]["layout"]["tray"].append({"id": PLUGIN_ID})
        self.assertEqual(actual, expected)
        self.assertEqual((installer.library / "game_mode.py").read_text(), "print('fixture')\n")
        self.assertFalse(installer.launcher.is_symlink())
        self.assertTrue(installer.launcher.stat().st_mode & 0o111)
        self.assertIn('"' + str(installer.launcher) + '" daemon', installer.service.read_text())
        self.assertTrue((installer.plugin / "i18n/en.json").exists())
        self.assertEqual(json.loads((installer.backup / ".config/omarchy/shell.json").read_text()), self.original)

    def test_repeated_install_is_a_no_op_and_preserves_formatting(self):
        self.installer().install()
        before = self.shell.read_bytes()
        previous_mtime = self.shell.stat().st_mtime_ns
        installer = self.installer()
        installer.install()
        self.assertEqual(installer.changed, [])
        self.assertEqual(self.shell.read_bytes(), before)
        self.assertEqual(self.shell.stat().st_mtime_ns, previous_mtime)

    def test_uninstall_removes_only_own_rows_and_files_and_preserves_preferences(self):
        self.installer().install()
        settings = self.home / ".config/game-mode/settings.json"
        settings.parent.mkdir()
        settings.write_text('{"mode": "auto", "budget_percent": 400}\n')
        installer = self.installer()
        installer.uninstall()
        self.assertEqual(json.loads(self.shell.read_text()), self.original)
        for path in (installer.library, installer.plugin, installer.launcher, installer.service):
            self.assertFalse(path.exists())
        self.assertTrue(settings.exists())
        installer.uninstall()
        self.assertEqual(json.loads(self.shell.read_text()), self.original)

    def test_invalid_shell_is_rejected_before_writing_any_install_files(self):
        for content in ("not json", "[]", '{"bar":{"layout":{"tray":{}}}}', '{"bar":[]}'):
            with self.subTest(content=content):
                self.shell.write_text(content)
                installer = self.installer()
                with self.assertRaises(InstallError):
                    installer.install()
                self.assertEqual(self.shell.read_text(), content)
                self.assertFalse(installer.library.exists())
                self.assertFalse(installer.launcher.exists())

    def test_dry_run_leaves_files_unchanged(self):
        previous = self.shell.read_bytes()
        installer = self.installer(dry_run=True)
        installer.install()
        self.assertGreater(len(installer.changed), 3)
        self.assertFalse(installer.library.exists())
        self.assertFalse(installer.launcher.exists())
        self.assertEqual(self.shell.read_bytes(), previous)
        self.assertIsNone(installer.backup)

    def test_symlinked_install_destination_is_rejected(self):
        outside = self.home.parent / "other-location"
        outside.mkdir()
        plugin = self.home / ".config/omarchy/plugins"
        plugin.symlink_to(outside, target_is_directory=True)
        installer = self.installer()
        with self.assertRaises(InstallError):
            installer.install()
        self.assertEqual(list(outside.iterdir()), [])
        self.assertFalse(installer.library.exists())

    def test_uninstall_rejects_malformed_configuration_without_removing_app(self):
        self.installer().install()
        self.shell.write_text("{broken")
        installer = self.installer()
        with self.assertRaises(InstallError):
            installer.uninstall()
        self.assertTrue(installer.library.exists())
        self.assertTrue(installer.plugin.exists())

    def test_widget_moved_to_other_section_retains_location_and_string_form(self):
        data = copy.deepcopy(self.original)
        data["bar"]["layout"]["right"].append(PLUGIN_ID)
        self.shell.write_text(json.dumps(data))
        self.installer().install()
        self.assertEqual(json.loads(self.shell.read_text()), data)
        self.installer().uninstall()
        self.assertEqual(json.loads(self.shell.read_text()), self.original)

    def test_existing_string_widget_does_not_get_duplicate(self):
        data = copy.deepcopy(self.original)
        data["bar"]["layout"]["tray"].append(PLUGIN_ID)
        self.shell.write_text(json.dumps(data))
        self.installer().install()
        self.assertEqual(json.loads(self.shell.read_text()), data)

    def test_nested_plugin_symlink_fails_before_backend_is_copied(self):
        installer = self.installer()
        (installer.plugin / "i18n").mkdir(parents=True)
        outside = self.home.parent / "outside.json"
        outside.write_text("do not overwrite")
        (installer.plugin / "i18n/en.json").symlink_to(outside)
        with self.assertRaises(InstallError):
            installer.install()
        self.assertFalse(installer.library.exists())
        self.assertEqual(outside.read_text(), "do not overwrite")

    def test_disabled_plugin_is_reenabled_without_changing_others(self):
        data = copy.deepcopy(self.original)
        data["disabledPlugins"] = [PLUGIN_ID, "omarchy.dock"]
        self.shell.write_text(json.dumps(data))
        self.installer().install()
        self.assertEqual(json.loads(self.shell.read_text())["disabledPlugins"], ["omarchy.dock"])

    def test_service_runs_independent_recovery_after_daemon_exit(self):
        unit = (MODULE_PATH.parent / "systemd/game-mode.service").read_text()
        self.assertIn("ExecStopPost=@EXECUTABLE@ recover --json", unit)
        self.assertIn("Restart=on-failure", unit)
        self.assertIn("PartOf=graphical-session.target", unit)

    def test_update_recovers_installed_version_before_replacing_backend(self):
        self.installer().install()
        (self.source / "game_mode.py").write_text("# Updated engine fixture\n")
        installer = self.installer()
        events = []
        write = installer.write
        def record_write(*args, **kwargs):
            events.append("write")
            write(*args, **kwargs)
        installer.recover_existing = lambda **kwargs: events.append("recover")
        installer.write = record_write
        installer.install()
        self.assertEqual(events[0], "recover")
        self.assertIn("write", events)

    def test_unchanged_update_keeps_the_engine_running(self):
        self.installer().install()
        installer = self.installer()
        installer.recover_existing = mock.Mock()
        installer.install()
        installer.recover_existing.assert_not_called()

    def test_uninstall_recovery_failure_preserves_installed_files(self):
        self.installer().install()
        installer = self.installer()
        before = self.shell.read_bytes()
        def fail(**kwargs):
            raise InstallError("Resource recovery failed")
        installer.recover_existing = fail
        with self.assertRaisesRegex(InstallError, "Resource recovery failed"):
            installer.uninstall()
        self.assertTrue(installer.library.exists())
        self.assertTrue(installer.launcher.exists())
        self.assertTrue(installer.service.exists())
        self.assertEqual(self.shell.read_bytes(), before)

    def test_recovery_stops_service_then_uses_installed_helper(self):
        self.installer().install()
        installer = Installer(self.source, self.home, no_start=False)
        calls = []
        installer.run = lambda arguments: calls.append(arguments)
        response = mock.Mock(returncode=0, stdout="loaded\n")
        with mock.patch.object(installer_module.subprocess, "run", return_value=response):
            installer.recover_existing(uninstall=True)
        self.assertEqual(calls, [
            ["systemctl", "--user", "stop", "game-mode.service"],
            [str(installer.launcher), "recover", "--json"],
            ["systemctl", "--user", "disable", "game-mode.service"],
        ])

    def test_recovery_journal_without_helper_prevents_install(self):
        installer = Installer(self.source, self.home, no_start=False)
        journal = installer.state / "game-mode/journal.json"
        journal.parent.mkdir(parents=True)
        journal.write_text('{"entries": [{"unit": "background.scope"}]}')
        with self.assertRaisesRegex(InstallError, "recovery program is missing"):
            installer.recover_existing()
        self.assertFalse(installer.library.exists())


if __name__ == "__main__":
    unittest.main()
