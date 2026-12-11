#!/usr/bin/python3
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]


class ConfirmCloseTests(unittest.TestCase):
    def fixture(self,base,lua=True):
        home=base/'home';hypr=home/'.config/hypr';hypr.mkdir(parents=True)
        if lua:
            (hypr/'hyprland.lua').write_text('dofile("bootstrap.lua")\nrequire("default.hypr.omarchy")\nrequire("hypr.bindings")\n')
            (hypr/'bindings.lua').write_text('-- personal bindings\n')
        else:
            (hypr/'hyprland.conf').write_text('source = bindings.conf\n')
            (hypr/'bindings.conf').write_text('# personal bindings\n')
        tools=base/'bin';tools.mkdir();fake=tools/'hyprctl'
        fake.write_text('''#!/bin/bash
printf '%s\\n' "$*" >> "$CALLS"
if [[ "$1" == configerrors ]]; then printf '%s' "${FIXTURE_ERRORS:-}"; fi
''');fake.chmod(0o755)
        env={**os.environ,'HOME':str(home),'PATH':str(tools)+':/usr/bin:/bin','CALLS':str(base/'calls')}
        return home,hypr,env

    def run_installer(self,env,uninstall=False):
        return subprocess.run(['/bin/bash',str(ROOT/'installers/install-confirm-close-window.sh'),*(['--uninstall'] if uninstall else [])],env=env,input='y',text=True,capture_output=True,timeout=15)

    def test_lua_install_updates_loaded_module_and_never_creates_legacy_config(self):
        with tempfile.TemporaryDirectory() as temporary:
            base=Path(temporary);home,hypr,env=self.fixture(base)
            main=(hypr/'hyprland.lua').read_bytes()
            result=self.run_installer(env)
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)
            self.assertEqual((hypr/'hyprland.lua').read_bytes(),main)
            self.assertFalse((hypr/'hyprland.conf').exists())
            text=(hypr/'bindings.lua').read_text()
            self.assertIn('o.rebind',text);self.assertIn('o.window',text)
            subprocess.run(['luac','-p',str(hypr/'bindings.lua')],check=True)
            self.assertEqual(self.run_installer(env).returncode,0)
            self.assertEqual((hypr/'bindings.lua').read_text().count('-- BEGIN omarchy-utils confirm-close-window'),1)
            removed=self.run_installer(env,True)
            self.assertEqual(removed.returncode,0,removed.stderr)
            self.assertNotIn('confirm-close-window',(hypr/'bindings.lua').read_text())
            self.assertFalse((hypr/'scripts/confirm-close-window').exists())

    def test_legacy_install_and_custom_lua_are_kept_in_their_own_formats(self):
        with tempfile.TemporaryDirectory() as temporary:
            base=Path(temporary);_,hypr,env=self.fixture(base,False)
            result=self.run_installer(env)
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)
            self.assertFalse((hypr/'hyprland.lua').exists())
            self.assertIn('windowrule = float on',(hypr/'hyprland.conf').read_text())
            self.assertIn('bindd = SUPER, W',(hypr/'bindings.conf').read_text())
        with tempfile.TemporaryDirectory() as temporary:
            base=Path(temporary);_,hypr,env=self.fixture(base)
            (hypr/'hyprland.lua').write_text('-- Custom Lua\n')
            result=self.run_installer(env)
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)
            self.assertIn('hl.window_rule',(hypr/'hyprland.lua').read_text())
            self.assertEqual((hypr/'bindings.lua').read_text(),'-- personal bindings\n')

    def test_failed_reload_restores_originals_and_removes_new_helper(self):
        with tempfile.TemporaryDirectory() as temporary:
            base=Path(temporary);_,hypr,env=self.fixture(base)
            original=(hypr/'bindings.lua').read_bytes()
            env['FIXTURE_ERRORS']='fixture error'
            result=self.run_installer(env)
            self.assertNotEqual(result.returncode,0)
            self.assertEqual((hypr/'bindings.lua').read_bytes(),original)
            self.assertFalse((hypr/'scripts/confirm-close-window').exists())
            self.assertIn('restored',result.stderr)

    def test_benign_configerrors_responses_do_not_rollback(self):
        for response in ['ok\n', '[]\n']:
            with self.subTest(response=response), tempfile.TemporaryDirectory() as temporary:
                _,hypr,env=self.fixture(Path(temporary))
                env['FIXTURE_ERRORS']=response
                result=self.run_installer(env)
                self.assertEqual(result.returncode,0,result.stdout+result.stderr)
                self.assertTrue((hypr/'scripts/confirm-close-window').exists())

    def test_stale_window_identity_is_never_closed_and_modern_dispatch_is_used(self):
        source=(ROOT/'installers/install-confirm-close-window.sh').read_text()
        embedded=source.split("<< 'PY'\n",1)[1].split('\nPY\n',1)[0]
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'helper.py';path.write_text(embedded)
            spec=importlib.util.spec_from_file_location('close_helper',path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
            from unittest.mock import Mock
            dialog=Mock()
            for key in [module.Gdk.KEY_Return, module.Gdk.KEY_KP_Enter]:
                self.assertFalse(module.ConfirmClose._on_key(dialog,None,key,0,0))
            dialog.quit.assert_not_called()
            target={'address':'0x123','stableId':8,'pid':100,'class':'fixture'}
            with patch.object(module,'hyprctl',return_value=json.dumps([{**target,'stableId':9}])),patch.object(module.subprocess,'run') as run:
                module.close_window(target);run.assert_not_called()
            def command(argv,**kwargs):
                return subprocess.CompletedProcess(argv,0,stdout='ok')
            with patch.object(module,'hyprctl',return_value=json.dumps([target])),patch.object(module.subprocess,'run',side_effect=command) as run:
                module.close_window(target)
                self.assertEqual(run.call_args_list[-1].args[0][:2],['hyprctl','eval'])
                self.assertIn('window.close',run.call_args_list[-1].args[0][2])
                self.assertIn('0x123',run.call_args_list[-1].args[0][2])
                self.assertIn('w.stable_id == 8',run.call_args_list[-1].args[0][2])

if __name__=='__main__':unittest.main()
