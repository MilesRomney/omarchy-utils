import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('menu', Path(__file__).parents[1] / 'bin/install-menu.py')
menu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(menu)

class MenuTests(unittest.TestCase):
    def test_comments_urls_trailing_commas_and_idempotence(self):
        original = '''{ // Keep this comment
          "other": {"action":"open https://site/a//b", "label":"comma,}",},
          "themify": ''' + json.dumps(menu.ENTRY) + ''',
          /* and this */
        }'''
        updated = menu.updated(original)
        parsed = json.loads(menu.jsonc(updated))
        self.assertEqual(parsed['other']['label'], 'comma,}')
        self.assertNotIn('themify', parsed)
        self.assertIn('// Keep this comment', updated)
        self.assertEqual(menu.updated(updated), updated)
    def test_preserves_custom_entry(self):
        old = '{"themify":{"label":"old"}, "keep":{"n":2}}'
        changed = menu.updated(old)
        self.assertEqual(changed, old)
    def test_empty_object_and_backup(self):
        self.assertEqual(menu.updated('{}'), '{}')
        entry = json.dumps({'themify': menu.ENTRY, 'keep': {}})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'menu.jsonc'
            path.write_text(entry)
            menu.install(path)
            backups = list(path.parent.glob('*.bak-themify-*'))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_text(), entry)
            self.assertEqual(json.loads(path.read_text()), {'keep': {}})
            menu.install(path)
            self.assertEqual(len(list(path.parent.glob('*.bak-themify-*'))), 1)

if __name__ == '__main__': unittest.main()
