"""Real Themify CLI + isolated custom theme + fake agy, with no AI or host writes."""
import base64
import importlib.util
from unittest.mock import patch
import json
import os
from pathlib import Path
import subprocess
import stat
import time
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class BootstrapBuilderTests(unittest.TestCase):
    def test_same_output_builds_are_serialized_across_processes(self):
        spec=importlib.util.spec_from_file_location('builder_lock',ROOT/'bin/generate-bootstrap.py')
        builder=importlib.util.module_from_spec(spec);spec.loader.exec_module(builder)
        with tempfile.TemporaryDirectory() as temporary:
            base=Path(temporary)
            code='import importlib.util,sys; from pathlib import Path; s=importlib.util.spec_from_file_location("b",sys.argv[1]); b=importlib.util.module_from_spec(s); s.loader.exec_module(b); print("waiting",flush=True); '+ '\nwith b.output_lock(Path(sys.argv[2])): print("acquired",flush=True)'
            with patch.dict(os.environ,{'XDG_STATE_HOME':str(base/'state')}):
                with builder.output_lock(base/'output'):
                    process=subprocess.Popen(['/usr/bin/python3','-c',code,str(ROOT/'bin/generate-bootstrap.py'),str(base/'output')],stdout=subprocess.PIPE,text=True)
                    self.assertEqual(process.stdout.readline().strip(),'waiting')
                    time.sleep(0.05)
                    self.assertIsNone(process.poll())
                output,_=process.communicate(timeout=5)
                self.assertEqual(process.returncode,0)
                self.assertIn('acquired',output)

    def test_mise_provider_is_resolved_before_worker_config_isolation(self):
        spec=importlib.util.spec_from_file_location('builder',ROOT/'bin/generate-bootstrap.py')
        builder=importlib.util.module_from_spec(spec);spec.loader.exec_module(builder)
        with tempfile.TemporaryDirectory() as temporary:
            base=Path(temporary)
            shim=base/'mise/shims/agy';shim.parent.mkdir(parents=True);shim.write_text('shim');shim.chmod(0o755)
            native=base/'real-agy';native.write_text('#!/bin/sh\nexit 0\n');native.chmod(0o755)
            tools=base/'bin';tools.mkdir();mise=tools/'mise';mise.write_text('#!/bin/sh\nprintf "%s\\n" "'+str(native)+'"\n');mise.chmod(0o755)
            with patch.dict(os.environ,{'PATH':str(tools)+':/usr/bin:/bin'}):
                self.assertEqual(builder.resolved_provider(str(shim)),str(native))

    def test_custom_theme_workers_and_portable_publication(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            theme = 'themify-fixture-custom'
            config = base / 'config'
            palette = config / 'omarchy/themes' / theme / 'colors.toml'
            palette.parent.mkdir(parents=True)
            palette.write_text('accent = "#89b4fa"\nbackground = "#1e1e2e"\n')
            apps = base / 'data/applications'
            apps.mkdir(parents=True)
            icon = base / 'original.png'
            # Original reference only; the fake provider returns a valid SVG.
            icon.write_bytes(base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+j5b0AAAAASUVORK5CYII='))
            (apps / 'Fixture App.desktop').write_text('[Desktop Entry]\nType=Application\nName=Fixture App\nExec=true\nIcon=' + str(icon) + '\n')
            fake = base / 'agy'
            fake.write_text('''#!/usr/bin/python3
import json,re,sys
prompt=sys.argv[sys.argv.index('--print')+1]
ids=re.findall(r'^\\d+\\. id: (.*?) \\| name:',prompt,re.M)
svg='<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256"><rect x="16" y="16" width="224" height="224" rx="52" fill="#89b4fa"/></svg>'
print(json.dumps({'status':'SUCCESS','structured_output':{'icons':[{'id':i,'svg':svg} for i in ids]}}))
''')
            fake.chmod(0o755)
            env = {**os.environ, 'XDG_CONFIG_HOME':str(config), 'XDG_DATA_HOME':str(base/'data'),
                   'XDG_STATE_HOME':str(base/'state'), 'XDG_DATA_DIRS':str(base/'empty-system'),
                   'THEMIFY_AGY':str(fake), 'THEMIFY_THEME_DIR':str(base/'no-current-theme'),
                   'THEMIFY_BOOTSTRAP_DIR':str(base/'no-bundles')}
            output = base / 'published' / theme
            command = [str(ROOT/'bin/generate-bootstrap.py'),theme,'--yes','--jobs','1',
                       '--work-dir',str(base/'workers'),'--output',str(output)]
            result = subprocess.run(command,env=env,capture_output=True,text=True,timeout=45)
            self.assertEqual(result.returncode,0,result.stdout + result.stderr)
            manifest = json.loads((output/'theme.json').read_text())
            self.assertEqual([a['id'] for a in manifest['icons']],['Fixture App'])
            self.assertNotIn(str(base),(output/'theme.json').read_text())
            self.assertTrue((output/'icons/Fixture App.svg').is_file())
            self.assertTrue(output.stat().st_mode & stat.S_IXOTH)
            self.assertTrue((output/'icons').stat().st_mode & stat.S_IXOTH)
            for asset in output.rglob('*'):
                if asset.is_file():
                    self.assertTrue(asset.stat().st_mode & stat.S_IROTH, str(asset))
            status = subprocess.run([str(ROOT/'build/themify'),'status','--theme',theme,'--json'],
                                    env=env,capture_output=True,text=True,check=True)
            self.assertEqual(json.loads(status.stdout)['cached'],1)
            self.assertFalse((base/'state/themify/active.json').exists())
            self.assertEqual(len(list(apps.glob('*.desktop'))),1)
            bad = subprocess.run(command[:-1]+[str(base/'wrong-basename')],env=env,capture_output=True,text=True)
            self.assertNotEqual(bad.returncode,0)
            self.assertIn('basename must match',bad.stderr)

    def test_explicit_current_theme_with_apply_stops_after_a_desktop_switch(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            theme = 'themify-cli-fixture'
            config = base / 'config'
            colors = 'accent = "#89b4fa"\nbackground = "#1e1e2e"\n'
            palette = config / 'omarchy/themes' / theme / 'colors.toml'
            palette.parent.mkdir(parents=True)
            palette.write_text(colors)
            current = base / 'current'
            (current / 'theme').mkdir(parents=True)
            (current / 'theme.name').write_text(theme)
            (current / 'theme/colors.toml').write_text(colors)
            apps = base / 'data/applications'
            apps.mkdir(parents=True)
            for number in range(7):
                (apps / f'app{number}.desktop').write_text(f'[Desktop Entry]\nType=Application\nName=App {number}\nExec=true\nIcon=fixture\n')
            fake = base / 'agy'
            fake.write_text('''#!/usr/bin/python3
import json,os,re,sys
from pathlib import Path
root=Path(__file__).parent
counter=root/'calls'
n=int(counter.read_text())+1 if counter.exists() else 1
counter.write_text(str(n))
if n==1:
 current=Path(os.environ['THEMIFY_THEME_DIR'])
 (current/'theme.name').write_text('other-fixture')
 (current/'theme/colors.toml').write_text('accent = "#ffffff"\\n')
prompt=sys.argv[sys.argv.index('--print')+1]
ids=re.findall(r'^\\d+\\. id: (.*?) \\| name:',prompt,re.M)
svg='<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256"><rect width="256" height="256" fill="#89b4fa"/></svg>'
print(json.dumps({'status':'SUCCESS','structured_output':{'icons':[{'id':i,'svg':svg} for i in ids]}}))
''')
            fake.chmod(0o755)
            env={**os.environ,'XDG_CONFIG_HOME':str(config),'XDG_DATA_HOME':str(base/'data'),
                 'XDG_STATE_HOME':str(base/'state'),'XDG_DATA_DIRS':str(base/'empty-system'),
                 'THEMIFY_AGY':str(fake),'THEMIFY_THEME_DIR':str(current),'THEMIFY_BOOTSTRAP_DIR':str(base/'no-bundles')}
            result=subprocess.run([str(ROOT/'build/themify'),'generate','--yes','--theme',theme,
                                   '--provider','agy','--apply','--json'],env=env,capture_output=True,text=True,timeout=20)
            self.assertNotEqual(result.returncode,0)
            body=json.loads(result.stdout)
            self.assertEqual(body['outcome'],'theme-changed',result.stdout+result.stderr)
            self.assertEqual(body['generated'],6)
            self.assertEqual((base/'calls').read_text(),'1')
            self.assertFalse((base/'state/themify/active.json').exists())


if __name__ == '__main__': unittest.main()
