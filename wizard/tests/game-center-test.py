#!/usr/bin/env python3
"""Unified gaming catalog and removal behavior, without host mutations."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from omarchy_utils import actions
from omarchy_utils.catalog import OPTIONS, BY_ID
from omarchy_utils.cli import main
from omarchy_utils.engine import Context, Engine


class GameCenterWizardTests(unittest.TestCase):
    def test_one_visible_gaming_entry_and_compatible_legacy_ids(self):
        ids = {option.id for option in OPTIONS}
        self.assertIn('game-center', ids)
        self.assertNotIn('game-mode', ids)
        self.assertNotIn('steam-shaders', ids)
        self.assertIn('game-mode', BY_ID)
        self.assertIn('steam-shaders', BY_ID)
        self.assertEqual(BY_ID['game-center'].installer, 'install-game-center.sh')

    def test_status_requires_unified_plugin_and_both_engines(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            widget = home / '.config/omarchy/plugins/omarchyutils.game-center/Widget.qml'
            widget.parent.mkdir(parents=True)
            widget.write_text('Item {}\n')
            for name in ('game-mode.service', 'shader-watcher.service'):
                path = home / '.config/systemd/user' / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('[Service]\n')
            def run(argv, **_): return subprocess.CompletedProcess(argv, 0, stdout='active\n', stderr='')
            self.assertEqual(Engine(Context(home=home, run=run)).status('game-center').state, 'applied')
            (home / '.config/systemd/user/shader-watcher.service').unlink()
            self.assertEqual(Engine(Context(home=home, run=run)).status('game-center').state, 'partial')

    def test_old_cli_gaming_ids_resolve_to_single_canonical_status(self):
        with tempfile.TemporaryDirectory() as directory, patch('omarchy_utils.engine.Context.command', return_value=(0, 'inactive', '')):
            stream = io.StringIO()
            with contextlib.redirect_stdout(stream):
                code = main(['--home', directory, 'status', 'game-mode', 'steam-shaders', '--json'])
            self.assertEqual(code, 0)
            self.assertEqual([r['id'] for r in json.loads(stream.getvalue())['options']], ['game-center'])

    def test_unified_ui_undo_delegates_to_migration_owner(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            receipt = home / '.local/state/omarchyutils/wizard-history/game-center.json'
            receipt.parent.mkdir(parents=True)
            receipt.write_text('[]\n')
            script = Path(__file__).resolve().parents[1] / 'scripts/user-options.py'
            with patch.object(Path, 'home', return_value=home), patch('os.geteuid', return_value=1000), \
                 patch.object(sys, 'argv', [str(script), 'game-center', '--yes']), \
                 patch.dict('os.environ', {'XDG_STATE_HOME': str(home / '.local/state')}), \
                 patch.object(actions, 'disable_user', return_value=None) as disable, \
                 contextlib.redirect_stdout(io.StringIO()):
                runpy.run_path(str(script), run_name='__main__')
            self.assertEqual(disable.call_args.args[0], 'game-center')
            self.assertFalse(receipt.exists())


if __name__ == '__main__': unittest.main()
