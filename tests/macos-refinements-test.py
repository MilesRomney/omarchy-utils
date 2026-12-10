#!/usr/bin/python3
import importlib.util
import contextlib
import io
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'floating-desktop'))
import macos_keys
import refine


class MacRefinementsTests(unittest.TestCase):
    def test_interactive_dry_run_wires_both_mac_prompts_without_writes(self):
        with tempfile.TemporaryDirectory() as d:
            home=Path(d);hypr=home/'.config/hypr';hypr.mkdir(parents=True)
            (hypr/'hyprland.lua').write_text('require("hypr.bindings")\n')
            (hypr/'bindings.lua').write_text('-- personal bindings\n')
            answers=['n','n','','','n','n','n','n','n','n','n','n','n']
            output=io.StringIO()
            with patch.object(refine.Path,'home',return_value=home), patch.object(refine.os,'geteuid',return_value=1000), \
                 patch.object(refine.sys,'argv',['quattro-refinements.sh','--dry-run']), \
                 patch.object(refine.subprocess,'run',return_value=subprocess.CompletedProcess([],0,stdout='4.5.0-3\n')) as run, \
                 patch('builtins.input',side_effect=answers) as ask, contextlib.redirect_stdout(output):
                refine.main()
            self.assertEqual(ask.call_args_list[2].args[0],refine.SWAP_KEYS_QUESTION+' [Y/n]: ')
            self.assertEqual(ask.call_args_list[3].args[0],refine.SUPER_K_QUESTION+' [n/Y]: ')
            self.assertIn('Swap left/right ALT and SUPER system-wide',output.getvalue())
            self.assertIn('SUPER+K: send CTRL+K to the application',output.getvalue())
            self.assertEqual(run.call_count,1) # Version probe only; no installation or reload.
            self.assertFalse((hypr/'omarchyutils-macos-shortcuts.lua').exists())

    def test_requested_prompt_text_and_defaults(self):
        with patch('builtins.input',return_value='') as prompt:
            self.assertTrue(refine.ask(refine.SWAP_KEYS_QUESTION,True))
            self.assertEqual(prompt.call_args.args[0],
                'For MacOS converts, swap the ALT and SUPER keys, to maintain keyboard familiarity? [Y/n]: ')
            self.assertTrue(refine.ask(refine.SUPER_K_QUESTION,True,' [n/Y]: '))
            self.assertEqual(prompt.call_args.args[0],
                'For MacOS converts, re-map SUPER+K to alias CTRL+K to maintain keyboard familiarity? '
                '(Keybindings Help will be re-mapped to ALT+SUPER+K, and Tmux Keybindings Help will be re-mapped to CTRL+ALT+SUPER+K.) [n/Y]: ')
        with patch('builtins.input',return_value='n'):
            self.assertFalse(refine.ask(refine.SUPER_K_QUESTION,True,' [n/Y]: '))

    def test_legacy_swap_matches_unattended_setup_and_is_recognized_without_rewriting(self):
        text=(ROOT/'unattended-setup.sh').read_text().split("tee /etc/keyd/default.conf > /dev/null << 'EOF'\n",1)[1].split('\nEOF',1)[0]+'\n'
        for key,value in macos_keys.LEGACY_SWAPS.items():self.assertIn(key+' = '+value,text)
        self.assertEqual(macos_keys.swapped_config(text,preserve_legacy=True),text)
        self.assertIn('leftmeta = layer(alt)',macos_keys.swapped_config(text))

    def test_new_and_existing_configs_keep_other_keys_ids_and_layers(self):
        text='[ids]\n*\n\n[main]\n# Keep this comment\ncapslock = esc\nleftmeta = a\n\n[control]\nx = macro(hello)\n'
        result=macos_keys.swapped_config(text)
        self.assertIn('# Keep this comment\ncapslock = esc',result)
        self.assertIn('[control]\nx = macro(hello)',result)
        self.assertIn('leftmeta = layer(alt)',result)
        self.assertEqual(macos_keys.swapped_config(result),result)
        if shutil.which('keyd'):
            with tempfile.TemporaryDirectory() as d:
                for name,content in [('new',macos_keys.swapped_config('')),('existing',result)]:
                    p=Path(d)/(name+'.conf');p.write_text(content)
                    subprocess.run(['keyd','check',str(p)],check=True,capture_output=True)

    def test_ambiguous_config_is_not_rewritten(self):
        for text in ['[main]\na = b\n','[ids]\n*\n[main]\n[main]\n',
                     '[ids]\n*\n[main]\nleftmeta=a\nleftmeta=b\n']:
            with self.subTest(text=text),self.assertRaises(ValueError):macos_keys.swapped_config(text)

    def test_running_legacy_swap_needs_no_elevation_or_restart(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'default.conf'
            p.write_text('[ids]\n*\n[main]\n'+''.join(k+' = '+v+'\n' for k,v in macos_keys.LEGACY_SWAPS.items()))
            before=p.read_bytes();calls=[]
            def run(argv,**kwargs):calls.append(argv);return subprocess.CompletedProcess(argv,0)
            with patch.object(refine.shutil,'which',return_value='/usr/bin/keyd'):
                refine.install_modifier_swap(run=run,config=p)
            self.assertEqual(p.read_bytes(),before)
            self.assertEqual(calls,[['systemctl','is-active','--quiet','keyd'],['systemctl','is-enabled','--quiet','keyd']])

    def test_install_and_failed_restart_restore_existing_config(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'default.conf';p.write_text('[ids]\n*\n[main]\ncapslock = esc\n');p.chmod(0o640)
            before=p.read_bytes();calls=[]
            def run(argv,check=False,**kwargs):
                calls.append(argv)
                if argv[:2]==['systemctl','restart'] and calls.count(argv)==1:
                    raise subprocess.CalledProcessError(1,argv)
                return subprocess.CompletedProcess(argv,0)
            with self.assertRaises(subprocess.CalledProcessError):macos_keys.install(p,run)
            self.assertEqual(p.read_bytes(),before)
            self.assertEqual(p.stat().st_mode&0o777,0o640)
            self.assertEqual(calls.count(['systemctl','restart','keyd']),2)
            self.assertEqual(len(list(Path(d).glob('*.omarchyutils-backup-*'))),1)

    def test_successful_new_install_validates_before_activation(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'default.conf';calls=[]
            def run(argv,check=False,**kwargs):
                calls.append(argv)
                code=1 if argv[:2] in [['systemctl','is-active'],['systemctl','is-enabled']] and not check else 0
                if argv[:2]==['keyd','check'] and shutil.which('keyd'):
                    subprocess.run(argv,check=True,capture_output=True)
                return subprocess.CompletedProcess(argv,code)
            macos_keys.install(p,run)
            self.assertEqual(p.read_text(),macos_keys.swapped_config(''))
            check_index=next(i for i,c in enumerate(calls) if c[:2]==['keyd','check'])
            self.assertLess(check_index,calls.index(['systemctl','restart','keyd']))

    def test_lua_install_is_idempotent_and_restorable(self):
        with tempfile.TemporaryDirectory() as d:
            home=Path(d);hypr=home/'.config/hypr';hypr.mkdir(parents=True)
            (hypr/'hyprland.lua').write_text('require("hypr.bindings")\n')
            (hypr/'bindings.lua').write_text('-- My custom bindings\n')
            originals={p:p.read_bytes() for p in hypr.iterdir()}
            state=home/'.local/state/omarchyutils'
            def run(argv,**kwargs):return subprocess.CompletedProcess(argv,0,stdout='')
            changes=refine.build_changes(home,state,False,False,macos_super_k=True)
            backup=refine.apply(changes,home,state,False,True,run)
            self.assertEqual((hypr/'bindings.lua').read_text().count('require("hypr.omarchyutils-macos-shortcuts").install()'),1)
            for p,content,_ in refine.build_changes(home,state,False,False,macos_super_k=True):self.assertEqual(p.read_bytes(),content)
            refine.restore_backup(backup,home)
            self.assertFalse((hypr/'omarchyutils-macos-shortcuts.lua').exists())
            for p,content in originals.items():self.assertEqual(p.read_bytes(),content)

if __name__=='__main__':unittest.main()
