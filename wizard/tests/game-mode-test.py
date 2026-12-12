#!/usr/bin/env python3
"""Game-mode wizard integration; all host commands use local fixtures."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from omarchy_utils.actions import install_command, reload_user
from omarchy_utils.catalog import BY_ID
from omarchy_utils.engine import Context, Engine
from omarchy_utils.history import History


class GameModeWizardTests(unittest.TestCase):
    def test_catalog_dispatches_the_repository_installer(self):
        option = BY_ID['game-mode']
        self.assertEqual(option.installer, 'install-game-mode.sh')
        command = install_command(option)
        self.assertEqual(Path(command[1]).parts[-2:], ('installers', 'install-game-mode.sh'))
        self.assertFalse(option.system)

    def test_reload_uses_live_plugin_discovery(self):
        with patch('omarchy_utils.actions.subprocess.run') as run:
            reload_user('game-mode')
        run.assert_called_once_with(['omarchy-shell', 'shell', 'rescanPlugins'], check=True)

    def test_status_requires_installed_plugin_unit_and_active_service(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            unit = home / '.config/systemd/user/game-mode.service'
            widget = home / '.config/omarchy/plugins/omarchyutils.game-mode/Widget.qml'
            unit.parent.mkdir(parents=True)
            widget.parent.mkdir(parents=True)
            unit.write_text('[Service]\n')
            widget.write_text('Item {}\n')
            def run(argv, **_):
                return subprocess.CompletedProcess(argv, 0, stdout='active\n', stderr='')
            self.assertEqual(Engine(Context(home=home, run=run)).status('game-mode').state, 'applied')
            widget.unlink()
            self.assertEqual(Engine(Context(home=home, run=run)).status('game-mode').state, 'partial')

    def test_undo_stops_and_recovers_before_removing_code_and_preserves_preferences(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            history = History(home, home / '.local/state/omarchyutils/wizard-history')
            unit = home / '.config/systemd/user/game-mode.service'
            program = home / '.local/share/omarchyutils/game-mode/game_mode.py'
            shell = home / '.config/omarchy/shell.json'
            settings = home / '.config/game-mode/settings.json'
            state = {'enabled': 'not-found', 'active': 'inactive'}
            stopped = []
            def run(argv, **_):
                if argv[:3] == ['systemctl', '--user', 'stop'] and argv[-1] == 'game-mode.service':
                    self.assertTrue(program.exists())
                    stopped.append(True)
                    state['active'] = 'inactive'
                if 'disable' in argv:
                    state['enabled'] = 'disabled'
                text = state['enabled'] if 'is-enabled' in argv else state['active'] if 'is-active' in argv else ''
                return subprocess.CompletedProcess(argv, 0, stdout=text, stderr='')
            history.run = run
            shell.parent.mkdir(parents=True)
            shell.write_text(json.dumps({'bar': {'layout': {'tray': [{'id': 'other'}]}}}))
            before = history.capture('game-mode', {})
            for path in (unit, program, settings): path.parent.mkdir(parents=True, exist_ok=True)
            unit.write_text('[Service]\nExecStopPost=game-mode recover\n')
            program.write_text('# recovery helper\n')
            settings.write_text('{"mode":"auto","budget_percent":400}\n')
            shell.write_text(json.dumps({'bar': {'layout': {'tray': [{'id': 'other'}, {'id': 'omarchyutils.game-mode'}]}}}))
            state.update(enabled='enabled', active='active')
            history.finish('game-mode', {}, before, history.capture('game-mode', {}))
            history.undo('game-mode')
            self.assertTrue(stopped)
            self.assertFalse(program.exists())
            self.assertFalse(unit.exists())
            self.assertTrue(settings.exists())
            self.assertEqual(json.loads(shell.read_text())['bar']['layout']['tray'], [{'id': 'other'}])


if __name__ == '__main__':
    unittest.main()
