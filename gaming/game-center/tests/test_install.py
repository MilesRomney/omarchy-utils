"""Migration and engine lifecycle checks run only against temporary homes."""
import copy
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("game_center_install", ROOT / "install.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
Installer, InstallError = module.Installer, module.InstallError
CENTER = module.PLUGIN_ID
GAME, SHADER = "omarchyutils.game-mode", "omarchyutils.shader-watcher"


class InstallTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.home = self.root / "home with spaces"
        self.home.mkdir()
        self.repo = self.root / "repository"
        self.source = self.repo / "gaming/game-center"
        (self.source / "plugin/i18n").mkdir(parents=True)
        (self.source / "plugin/manifest.json").write_text(json.dumps({"id": CENTER}))
        (self.source / "plugin/Widget.qml").write_text("import QtQuick\nItem {}\n")
        (self.source / "plugin/i18n/en.json").write_text("{}\n")
        self.backend_sources = []
        for subdir, staged, name, program, identifier in [
            ("gaming/game-mode", "game-mode-install.py", "game-mode", "game_mode.py", GAME),
            ("shader-watcher", "shader-install.py", "shader-watcher", "shader_watcher.py", SHADER),
        ]:
            path = self.repo / subdir
            (path / "systemd").mkdir(parents=True)
            (path / "plugin").mkdir()
            canonical = ROOT.parents[1] / subdir / "install.py"
            installer_source = canonical if canonical.is_file() else ROOT / "integration" / staged
            shutil.copy2(installer_source, path / "install.py")
            (path / program).write_text("# Engine fixture\n")
            (path / "systemd" / (name + ".service")).write_text("[Service]\nExecStart=@EXECUTABLE@ daemon\n")
            (path / "plugin/manifest.json").write_text(json.dumps({"id": identifier}))
            (path / "plugin/Widget.qml").write_text("import QtQuick\nItem {}\n")
            self.backend_sources.append(path)
        self.shell = self.home / ".config/omarchy/shell.json"
        self.shell.parent.mkdir(parents=True)
        self.original = {"version": 1, "idle": {"lock": 300}, "bar": {"position": "bottom", "layout": {
            "left": [{"id": "omarchy.menu"}],
            "right": [GAME, {"id": "omarchy.audio"}],
            "tray": [{"id": "other.plugin"}, {"id": SHADER, "showDetail": True}]}},
            "plugins": [{"id": "omarchyutils.dock"}, {"id": GAME, "custom": "keep"}],
            "disabledPlugins": [SHADER, "omarchy.dock"]}
        self.shell.write_text(json.dumps(self.original))
        # Real migrations leave the legacy plugin files available for rollback.
        for identifier in (GAME, SHADER):
            path = self.home / ".config/omarchy/plugins" / identifier
            path.mkdir(parents=True)
            (path / "manifest.json").write_text(json.dumps({"id": identifier}))

    def installer(self, **kwargs):
        return Installer(self.source, self.home, no_start=True, **kwargs)

    def ids(self):
        data = json.loads(self.shell.read_text())
        return [module.entry_id(row) for rows in data.get("bar", {}).get("layout", {}).values() for row in rows]

    def test_migration_replaces_legacy_controls_and_preserves_unrelated_configuration(self):
        installer = self.installer()
        installer.install()
        actual = json.loads(self.shell.read_text())
        expected = copy.deepcopy(self.original)
        expected["bar"]["layout"]["right"] = [{"id": "omarchy.audio"}]
        expected["bar"]["layout"]["tray"] = [{"id": "other.plugin"}, {"id": CENTER}]
        expected["plugins"] = [{"id": "omarchyutils.dock"}]
        self.assertEqual(actual, expected)
        self.assertTrue((installer.plugin / "Widget.qml").exists())
        record = json.loads(installer.migration.read_text())
        self.assertIn({"section": "right", "index": 0, "row": GAME}, record["placements"])
        self.assertIn({"section": "tray", "index": 1, "row": {"id": SHADER, "showDetail": True}}, record["placements"])
        for name, program in (("game-mode", "game_mode.py"), ("shader-watcher", "shader_watcher.py")):
            self.assertTrue((self.home / ".local/share/omarchyutils" / name / program).exists())

    def test_repeat_install_is_byte_identical_and_keeps_original_migration_record(self):
        self.installer().install()
        before = self.shell.read_bytes()
        record = self.installer().migration.read_bytes()
        installer = self.installer()
        installer.install()
        self.assertEqual(installer.changed, [])
        self.assertEqual(self.shell.read_bytes(), before)
        self.assertEqual(installer.migration.read_bytes(), record)

    def test_uninstall_restores_exact_legacy_rows_and_never_removes_engines(self):
        self.installer().install()
        installer = self.installer()
        installer.uninstall()
        self.assertEqual(json.loads(self.shell.read_text()), self.original)
        self.assertFalse(installer.plugin.exists())
        self.assertFalse(installer.migration.exists())
        for name in ("game-mode", "shader-watcher"):
            self.assertTrue((self.home / ".local/bin" / name).exists())
            self.assertTrue((self.home / ".config/systemd/user" / (name + ".service")).exists())
        installer.uninstall()
        self.assertEqual(json.loads(self.shell.read_text()), self.original)

    def test_ui_only_uninstall_does_not_invoke_a_backend_installer(self):
        self.installer().install()
        installer = self.installer()
        installer.load_backends = mock.Mock(side_effect=AssertionError("UI uninstall must not load backends"))
        installer.uninstall()
        installer.load_backends.assert_not_called()

    def test_moved_center_keeps_location_settings_and_only_one_entry(self):
        data = copy.deepcopy(self.original)
        data["bar"]["layout"]["centerEnd"] = [{"id": CENTER, "custom": 7}]
        data["bar"]["layout"]["tray"].append(CENTER)
        self.shell.write_text(json.dumps(data))
        self.installer().install()
        actual = json.loads(self.shell.read_text())
        self.assertEqual(actual["bar"]["layout"]["centerEnd"], [{"id": CENTER, "custom": 7}])
        self.assertEqual(self.ids().count(CENTER), 1)

    def test_legacy_rows_are_removed_from_every_section_and_restored_with_string_or_dict_form(self):
        data = copy.deepcopy(self.original)
        for section in module.SECTIONS:
            data["bar"]["layout"].setdefault(section, []).extend([GAME, {"id": SHADER, "section": section}])
        self.shell.write_text(json.dumps(data))
        self.installer().install()
        self.assertNotIn(GAME, self.ids())
        self.assertNotIn(SHADER, self.ids())
        self.installer().uninstall()
        self.assertEqual(json.loads(self.shell.read_text()), data)

    def test_no_legacy_icons_are_invented_and_empty_created_settings_are_removed(self):
        self.shell.write_text('{}')
        self.installer().install()
        self.installer().uninstall()
        self.assertEqual(json.loads(self.shell.read_text()), {})

    def test_uninstall_preserves_unrelated_changes_made_after_migration(self):
        self.installer().install()
        data = json.loads(self.shell.read_text())
        data["idle"]["lock"] = 900
        data["customPluginSettings"] = {"preserve": True}
        self.shell.write_text(json.dumps(data))
        self.installer().uninstall()
        data = json.loads(self.shell.read_text())
        self.assertEqual(data["idle"]["lock"], 900)
        self.assertEqual(data["customPluginSettings"], {"preserve": True})

    def test_backend_only_legacy_updates_keep_single_center_entry(self):
        self.installer().install()
        previous = self.shell.read_bytes()
        backends = self.installer().load_backends()
        for backend in backends:
            # Explicit central calls use True. Standalone updated legacy calls
            # detect the existing center and choose backend-only automatically.
            standalone = type(backend)(backend.source, self.home, no_start=True)
            self.assertTrue(standalone.backend_only)
            standalone.install()
        self.assertEqual(self.shell.read_bytes(), previous)
        self.assertEqual(self.ids().count(CENTER), 1)

    def test_unchanged_backend_avoids_stop_recover_and_restart(self):
        self.installer().install()
        for backend in self.installer().load_backends():
            backend.no_start = False
            backend.preflight = lambda: None
            calls = []
            backend.run = lambda arguments: calls.append(arguments)
            if hasattr(backend, "recover_existing"):
                backend.recover_existing = mock.Mock(side_effect=AssertionError("must not recover an unchanged engine"))
            with mock.patch.object(sys_module(backend), "run", return_value=mock.Mock(returncode=0)):
                backend.install()
            self.assertEqual(calls, [])

    def test_inactive_unchanged_backend_starts_without_restart(self):
        self.installer().install()
        for backend in self.installer().load_backends():
            backend.no_start = False
            backend.preflight = lambda: None
            calls = []
            backend.run = lambda arguments: calls.append(arguments)
            def result(arguments, **kwargs):
                return mock.Mock(returncode=1 if "is-active" in arguments else 0)
            with mock.patch.object(sys_module(backend), "run", side_effect=result):
                backend.install()
            self.assertEqual(calls, [["systemctl", "--user", "start", backend.service.name]])

    def test_changed_game_backend_recovers_before_replacement(self):
        self.installer().install()
        backend = self.installer().load_backends()[0]
        (backend.source / "game_mode.py").write_text("# Updated fixture\n")
        backend.no_start = False
        backend.preflight = lambda: None
        events = []
        backend.recover_existing = lambda: events.append("recover")
        write = backend.write
        def record_write(*args, **kwargs):
            events.append("write")
            write(*args, **kwargs)
        backend.write = record_write
        backend.run = lambda arguments: events.append(arguments)
        with mock.patch.object(sys_module(backend), "run", return_value=mock.Mock(returncode=0)):
            backend.install()
        self.assertEqual(events[0], "recover")
        self.assertIn(["systemctl", "--user", "restart", "game-mode.service"], events)

    def test_dry_run_does_not_write_files_or_change_services(self):
        original = self.shell.read_bytes()
        installer = self.installer(dry_run=True)
        installer.install()
        self.assertGreater(len(installer.changed), 5)
        self.assertFalse(installer.migration.exists())
        self.assertFalse(installer.plugin.exists())
        self.assertEqual(self.shell.read_bytes(), original)

    def test_invalid_shell_rejected_before_any_backend_installation(self):
        for raw in ('{broken', '[]', '{"bar":{"layout":{"right":{}}}}', '{"plugins":{}}'):
            self.shell.write_text(raw)
            with self.assertRaises(InstallError):
                self.installer().install()
            self.assertEqual(self.shell.read_text(), raw)
            self.assertFalse((self.home / ".local/bin/game-mode").exists())

    def test_invalid_migration_record_is_preserved_before_mutation(self):
        installer = self.installer()
        installer.migration.parent.mkdir(parents=True)
        installer.migration.write_text('{"version":999}')
        original = self.shell.read_bytes()
        with self.assertRaises(InstallError):
            installer.install()
        self.assertEqual(self.shell.read_bytes(), original)
        self.assertEqual(installer.migration.read_text(), '{"version":999}')

    def test_nested_center_symlink_is_rejected_before_any_backend_write(self):
        installer = self.installer()
        (installer.plugin / "i18n").mkdir(parents=True)
        outside = self.root / "outside.json"
        outside.write_text("untouched")
        (installer.plugin / "i18n/en.json").symlink_to(outside)
        with self.assertRaises(InstallError):
            installer.install()
        self.assertEqual(outside.read_text(), "untouched")
        self.assertFalse((self.home / ".local/bin/game-mode").exists())

    def test_missing_second_backend_does_not_partially_install_first(self):
        (self.backend_sources[1] / "shader_watcher.py").unlink()
        with self.assertRaises(RuntimeError):
            self.installer().install()
        self.assertFalse((self.home / ".local/bin/game-mode").exists())

    def test_uninstalled_legacy_engine_does_not_regain_broken_tray_entry(self):
        self.installer().install()
        shutil.rmtree(self.home / ".config/omarchy/plugins" / GAME)
        self.installer().uninstall()
        self.assertNotIn(GAME, self.ids())
        self.assertIn(SHADER, self.ids())

    def test_uninstall_restores_rows_if_user_removed_the_layout_object(self):
        self.installer().install()
        data = json.loads(self.shell.read_text())
        data.pop("bar")
        self.shell.write_text(json.dumps(data))
        self.installer().uninstall()
        actual = json.loads(self.shell.read_text())
        self.assertEqual(actual["bar"]["layout"]["right"], [GAME])
        self.assertEqual(actual["bar"]["layout"]["tray"], [{"id": SHADER, "showDetail": True}])
        self.assertEqual(actual["idle"], self.original["idle"])

    def test_legacy_entry_manually_added_elsewhere_is_not_duplicated_on_restore(self):
        self.installer().install()
        data = json.loads(self.shell.read_text())
        data["bar"]["layout"]["left"].append({"id": SHADER, "new": True})
        self.shell.write_text(json.dumps(data))
        self.installer().uninstall()
        self.assertEqual(self.ids().count(SHADER), 1)
        self.assertEqual(json.loads(self.shell.read_text()), self.original)


def sys_module(backend):
    # All installer modules share Python's subprocess module; patch only calls
    # within an isolated test and restore immediately afterward.
    return backend.ensure_service.__globals__["subprocess"]


if __name__ == "__main__":
    unittest.main()
