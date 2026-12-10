#!/usr/bin/python3
import importlib.util
import json
import os
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'floating-desktop'))
import session
import refine


def window(klass,workspace,address='0x1'):
    return {'class':klass,'workspace':{'name':workspace},'address':address,'mapped':True}


def entry(identifier,klass='',command='app'):
    return {'id':identifier,'name':identifier,'class':klass,'exec':command,'file':'/fixture/'+identifier+'.desktop'}


class DesktopRefinementsTests(unittest.TestCase):
    def test_capture_prefers_identity_to_shared_executable_and_maps_games(self):
        entries=[entry('steam',command='steam %U'),entry('Overwatch 2',command='steam steam://rungameid/2357570'),
                 entry('chief','chief'),entry('other-chief','chief')]
        snapshot,skipped=session.capture([window('steam','9'),window('steam_app_2357570','9'),window('chief','3')],entries)
        self.assertFalse(skipped)
        self.assertEqual([a['desktopId'] for a in snapshot['applications']],['steam','Overwatch 2','chief'])

    def test_capture_keeps_special_and_same_app_across_workspaces(self):
        windows=[window('browser','1'),window('browser','2','0x2'),window('browser','2','0x3'),window('chat','special:scratchpad','0x4')]
        snapshot,skipped=session.capture(windows,[entry('browser'),entry('chat')])
        self.assertFalse(skipped)
        self.assertEqual([a['workspace'] for a in snapshot['applications']],['1','2','special:scratchpad'])
        self.assertNotIn('title',json.dumps(snapshot))

    def test_unknown_and_ambiguous_apps_are_reported(self):
        snapshot,skipped=session.capture([window('unknown','1'),window('shared','2')],[entry('a','shared'),entry('b','shared')])
        self.assertEqual(snapshot['applications'],[])
        self.assertEqual(len(skipped),2)

    def test_hidden_override_masks_packaged_launcher(self):
        with tempfile.TemporaryDirectory() as temporary:
            base=Path(temporary)
            for name in ['user','system']:(base/name/'applications').mkdir(parents=True)
            (base/'user/applications/browser.desktop').write_text('[Desktop Entry]\nHidden=true\n')
            (base/'system/applications/browser.desktop').write_text('[Desktop Entry]\nType=Application\nName=Browser\nExec=browser\n')
            self.assertEqual(session.desktop_entries([base/'user',base/'system']),[])

    def test_assignment_does_not_move_an_already_correct_window_away(self):
        apps=[{'class':'browser','workspace':'1'},{'class':'browser','workspace':'2'}]
        assigned=session.assign(apps,[window('browser','2','0x2'),window('browser','1','0x1')])
        self.assertEqual(assigned[0]['address'],'0x1')
        self.assertEqual(assigned[1]['address'],'0x2')

    def test_lua_placement_quotes_workspace_as_data(self):
        expression=session.move_expression('0x1','special:a"b')
        self.assertIn('workspace = "special:a\\"b"',expression)
        self.assertIn('follow = false',expression)
        with self.assertRaises(ValueError):session.move_expression('0x1); evil()','1')

    def test_restore_reuses_existing_windows_and_verifies_the_move(self):
        snapshot={'format':1,'applications':[{'class':'chat','workspace':'special:scratchpad','desktopId':'chat','name':'Chat'}]}
        replies=iter([[window('chat','1')],[window('chat','1')],[window('chat','special:scratchpad')]])
        launches,moves=[],[]
        session.restore(snapshot,timeout=3,read_clients=lambda:next(replies),spawn=lambda *a,**kw:launches.append(a),
                        move=lambda argv,**kw:moves.append(argv),sleep=lambda _:None)
        self.assertFalse(launches)
        self.assertEqual(moves[0][:2],['hyprctl','eval'])
        self.assertEqual(len(moves),1)

    def test_second_workspace_for_same_app_requests_a_new_window(self):
        apps=[{'class':'browser','workspace':n,'desktopId':'browser'} for n in ['1','2']]
        replies=iter([[window('browser','1')],[window('browser','1'),window('browser','2','0x2')]])
        launches=[]
        session.restore({'format':1,'applications':apps},timeout=3,read_clients=lambda:next(replies),
                        spawn=lambda argv,**kw:launches.append(argv),sleep=lambda _:None)
        self.assertEqual(len(launches),1)
        self.assertIn('--new-window',launches[0])
        self.assertEqual(launches[0][:3],['uwsm-app','--','/usr/bin/python3'])

    def test_expired_startup_deadline_reports_pending_apps(self):
        app={'class':'browser','workspace':'1','desktopId':'browser'}
        with patch.object(session.time,'monotonic',side_effect=[0,2]):
            with self.assertRaisesRegex(RuntimeError,'Startup restore timed out: browser'):
                session.restore({'format':1,'applications':[app]},timeout=1,
                                read_clients=lambda:[window('browser','1')])

    def test_manifest_validation_rejects_bad_ids(self):
        with self.assertRaises(ValueError):session.valid_snapshot({'format':1,'applications':[{'class':'x','workspace':'1','desktopId':'../bad'}]})

    def test_dock_replacement_preserves_other_plugins_and_user_settings(self):
        config={'dock':{'pinned':['browser']},'plugins':[{'id':'old.dock'},{'id':'custom.widget','x':2}],
                'disabledPlugins':['omarchy.dock','other'],'cloneSourceRestores':['old.dock']}
        manifests=[{'id':'old.dock','omarchy':{'clonedFrom':'omarchy.dock'}}]
        result=refine.plugin_config(config,manifests)
        self.assertEqual(result['dock'],config['dock'])
        self.assertIn({'id':'custom.widget','x':2},result['plugins'])
        self.assertNotIn({'id':'old.dock'},result['plugins'])
        self.assertEqual(result['cloneSourceRestores'],[refine.PLUGIN])
        self.assertEqual(result,refine.plugin_config(result,manifests))

    def fixture(self,base):
        hypr=base/'.config/hypr';hypr.mkdir(parents=True)
        (hypr/'hyprland.lua').write_text('require("hypr.bindings")\nrequire("hypr.autostart")\n')
        (hypr/'bindings.lua').write_text('-- Personal bindings\no.bind("SUPER + X", "Example", "example")\n')
        (hypr/'autostart.lua').write_text('-- Other app\no.exec_on_start("my-app")\no.exec_on_start(os.getenv("HOME") .. "/.local/bin/omarchy-restore-startup-apps")\n')
        return hypr

    def test_nvim_copy_preserves_files_is_idempotent_and_runs_in_neovim(self):
        source=(ROOT/'unattended-setup.sh').read_text()
        self.assertIn(refine.NVIM_WHICHWRAP,source)
        self.assertIn(refine.NVIM_DOWN_KEYMAP,source)
        for existing in [False,True]:
            with self.subTest(existing=existing),tempfile.TemporaryDirectory() as temporary:
                home=Path(temporary);directory=home/'.config/nvim/lua/config'
                options,keymaps=directory/'options.lua',directory/'keymaps.lua'
                original={}
                if existing:
                    directory.mkdir(parents=True)
                    options.write_text('vim.opt.number = true\n-- Keep my options')
                    keymaps.write_text('vim.keymap.set("n", "<F2>", "<Nop>")\n-- Keep my keymaps')
                    original={p:p.read_bytes() for p in [options,keymaps]}
                def run(argv,**kwargs):return subprocess.CompletedProcess(argv,0,stdout='')
                backup=refine.apply(refine.nvim_changes(home),home,home/'.local/state/omarchyutils',False,True,run)
                for p,content in original.items():self.assertTrue(p.read_bytes().startswith(content+b'\n'))
                self.assertEqual(refine.nvim_changes(home),[])
                if shutil.which('nvim'):
                    script=home/'check.lua'
                    script.write_text('dofile('+json.dumps(str(options))+')\n'
                        'dofile('+json.dumps(str(keymaps))+')\n'
                        'for _, key in ipairs({"<", ">", "[", "]"}) do assert(vim.o.whichwrap:find(key,1,true)) end\n'
                        'vim.api.nvim_buf_set_lines(0,0,-1,false,{"first", "final"})\n'
                        'local down=vim.fn.maparg("<Down>","n",false,true)\n'
                        'assert(down.expr==1)\n'
                        'vim.api.nvim_win_set_cursor(0,{1,0});assert(down.callback()=="j")\n'
                        'vim.api.nvim_win_set_cursor(0,{2,0});assert(down.callback()=="$")\n'
                        'print("NVIM_ARROW_KEYS_OK")\n')
                    result=subprocess.run(['nvim','--headless','-u','NONE','-i','NONE','-c',
                        'lua dofile('+json.dumps(str(script))+')','-c','qa!'],capture_output=True,text=True,timeout=15)
                    self.assertEqual(result.returncode,0,result.stdout+result.stderr)
                    self.assertIn('NVIM_ARROW_KEYS_OK',result.stdout+result.stderr)
                refine.restore_backup(backup,home)
                for p in [options,keymaps]:
                    if existing:self.assertEqual(p.read_bytes(),original[p])
                    else:self.assertFalse(p.exists())

    def test_apply_is_idempotent_and_restore_is_byte_exact(self):
        with tempfile.TemporaryDirectory() as temporary:
            base=Path(temporary);hypr=self.fixture(base);state=base/'.local/state/omarchyutils'
            original={p:p.read_bytes() for p in hypr.iterdir()}
            snapshot={'format':1,'applications':[{'class':'browser','workspace':'1','desktopId':'browser'}]}
            commands=[]
            def run(argv,**kw):
                commands.append(argv)
                return subprocess.CompletedProcess(argv,0,stdout='')
            changes=refine.build_changes(base,state,True,True,snapshot)
            backup=refine.apply(changes,base,state,True,True,run)
            autostart=(hypr/'autostart.lua').read_text()
            self.assertIn('my-app',autostart)
            self.assertNotIn('/omarchy-restore-startup-apps',autostart)
            self.assertIn('omarchyutils-restore-session',autostart)
            subprocess.run(['luac','-p',str(hypr/'autostart.lua')],check=True)
            first=(hypr/'bindings.lua').read_bytes()
            second=refine.apply(refine.build_changes(base,state,True,True,snapshot),base,state,True,True,run)
            self.assertEqual((hypr/'bindings.lua').read_bytes(),first)
            self.assertTrue((second/'manifest.json').exists())
            self.assertEqual((state/'startup-apps.json').stat().st_mode & 0o777,0o600)
            self.assertTrue((base/'.local/bin/omarchyutils-restore-session').stat().st_mode & 0o100)
            self.assertIn(['hyprctl','configerrors'],commands)
            refine.restore_backup(backup,base)
            for path,content in original.items():self.assertEqual(path.read_bytes(),content)
            self.assertFalse((state/'startup-apps.json').exists())
            self.assertFalse((base/'.config/omarchy/shell.json').exists())

    def test_failed_reload_rolls_back_all_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            base=Path(temporary);hypr=self.fixture(base);state=base/'.local/state/omarchyutils'
            original=(hypr/'bindings.lua').read_bytes()
            def run(argv,**kw):
                return subprocess.CompletedProcess(argv,0,stdout='bad fixture setting' if argv[1]=='configerrors' else '')
            with self.assertRaises(RuntimeError):refine.apply(refine.build_changes(base,state,False,True),base,state,False,True,run)
            self.assertEqual((hypr/'bindings.lua').read_bytes(),original)
            self.assertFalse((hypr/'omarchyutils-window-cycle.lua').exists())

    def test_window_scale_help_is_independent_of_display_scale_and_rounding(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            hypr = self.fixture(base)
            state = base/'.local/state/omarchyutils'
            for display_scale, rounding in [(False, None), (True, 5)]:
                changes = {
                    path: content.decode()
                    for path, content, _ in refine.build_changes(
                        base, state, False, False, display_scale=display_scale, rounding=rounding
                    )
                }
                bindings = changes[hypr/'bindings.lua']
                self.assertEqual(bindings.count('non_consuming = true'), 2)
                self.assertIn('Increase window content scale', bindings)
                self.assertIn('Decrease window content scale', bindings)
                self.assertEqual('omarchy hyprland monitor scaling up' in bindings, display_scale)
                main = changes[hypr/'hyprland.lua']
                self.assertEqual('rounding = 5' in main, rounding == 5)
                self.assertIn('tap_to_click = true, tap_button_map = "lrm"', main)
                self.assertIn('if hl.get_config("input.natural_scroll") then', main)

    def test_htop_and_btop_menu_changes_share_one_preserved_jsonc_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            self.fixture(home)
            menu = home/'.config/omarchy/extensions/omarchy-menu.jsonc'
            menu.parent.mkdir(parents=True)
            menu.write_text('''{
  // Preserve my menu entry
  "btop": {"label": "BTOP", "action": "omarchy-launch-tui btop"},
}
''')
            def changes():
                return [content for path, content, _ in refine.build_changes(
                    home, home/'.local/state', False, False, btop=True, htop=True) if path == menu]
            content, = changes()
            self.assertIn(b'// Preserve my menu entry', content)
            self.assertIn(b'"label": "Btop"', content)
            self.assertIn(b'"label": "Htop"', content)
            self.assertIn(b'"action": "omarchy-launch-tui htop"', content)
            menu.write_bytes(content)
            self.assertEqual(changes(), [])

    def test_vesktop_keeps_launcher_ids_and_rewires_direct_discord_bindings(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            hypr = self.fixture(home)
            data = home/'.local/share'
            system = home/'system'
            apps = data/'applications'
            apps.mkdir(parents=True)
            (system/'applications').mkdir(parents=True)
            discord = apps/'Discord.desktop'
            discord.write_text('[Desktop Entry]\nType=Application\nName=Discord\nExec=discord\nIcon=discord\n'
                               '\n[Desktop Action example]\nExec=example\n')
            (system/'applications/vesktop.desktop').write_text(
                '[Desktop Entry]\nType=Application\nName=Vesktop\nExec=vesktop %U\nIcon=vesktop\n')
            (hypr/'bindings.lua').write_text(
                'o.bind("SUPER + D", "Discord", "discord")\n'
                'o.bind("SUPER + E", "Discord", o.launch_webapp("https://discord.com/channels/@me"))\n'
                'o.bind("SUPER + X", "discord", "example")\n')
            with patch.dict('os.environ', {'XDG_DATA_HOME': str(data), 'XDG_DATA_DIRS': str(system)}):
                launchers = {path: content.decode() for path, content, _ in refine.vesktop_launchers(home)}
            self.assertIn('Icon=discord', launchers[apps/'vesktop.desktop'])
            self.assertIn('NoDisplay=true', launchers[apps/'vesktop.desktop'])
            self.assertNotIn('NoDisplay=true', launchers[discord])
            self.assertIn('Exec=vesktop %U', launchers[discord])
            self.assertIn('[Desktop Action example]\nExec=example', launchers[discord])
            changes = dict((path, content.decode()) for path, content, _ in refine.build_changes(
                home, home/'.local/state', False, False, vesktop=True))
            self.assertEqual(changes[hypr/'bindings.lua'].count('uwsm-app -- vesktop'), 2)
            self.assertIn('o.bind("SUPER + X", "discord", "example")', changes[hypr/'bindings.lua'])

    def test_interrupted_reload_also_restores_config(self):
        with tempfile.TemporaryDirectory() as temporary:
            base=Path(temporary);hypr=self.fixture(base);state=base/'.local/state/omarchyutils'
            original=(hypr/'bindings.lua').read_bytes()
            def run(argv,**kw): raise KeyboardInterrupt()
            with self.assertRaises(KeyboardInterrupt):refine.apply(refine.build_changes(base,state,False,True),base,state,False,True,run)
            self.assertEqual((hypr/'bindings.lua').read_bytes(),original)

    def test_geometry_option_installs_loaded_helper_idempotently_and_rolls_back(self):
        with tempfile.TemporaryDirectory() as temporary:
            home=Path(temporary);hypr=self.fixture(home);state=home/'.local/state/omarchyutils'
            originals={p:p.read_bytes() for p in hypr.iterdir()}
            def run(argv,**kwargs):return subprocess.CompletedProcess(argv,0,stdout='')
            changes=refine.build_changes(home,state,False,False,remember_geometry=True)
            helper=hypr/'omarchyutils-window-geometry.lua'
            self.assertIn(helper,[p for p,_,_ in changes])
            backup=refine.apply(changes,home,state,False,True,run)
            require='require("hypr.omarchyutils-window-geometry").install()'
            self.assertEqual((hypr/'bindings.lua').read_text().count(require),1)
            self.assertNotIn(require,(hypr/'hyprland.lua').read_text())
            for path,content,_ in refine.build_changes(home,state,False,False,remember_geometry=True):
                self.assertEqual(path.read_bytes(),content)
            refine.restore_backup(backup,home)
            self.assertFalse(helper.exists())
            for path,content in originals.items():self.assertEqual(path.read_bytes(),content)

    def test_custom_entrypoint_is_preserved_when_not_loading_modules(self):
        with tempfile.TemporaryDirectory() as temporary:
            base=Path(temporary);hypr=self.fixture(base)
            path=hypr/'hyprland.lua';path.write_text('-- Custom layout\n')
            with self.assertRaises(ValueError):refine.build_changes(base,base/'.local/state',False,True)
            self.assertEqual(path.read_text(),'-- Custom layout\n')

if __name__=='__main__':unittest.main()
