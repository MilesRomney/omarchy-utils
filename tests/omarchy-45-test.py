#!/usr/bin/python3
"""Exercise setup helpers in temporary files; never run system setup on the host."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
SOURCE=(ROOT/'unattended-setup.sh').read_text()
AUTOLOCK=SOURCE[SOURCE.index('# >>> HYPR AUTOLOCK LIB >>>'):SOURCE.index('# <<< HYPR AUTOLOCK LIB <<<')]


def function(name):
    found=re.search(r'^'+re.escape(name)+r'\(\) \{.*?^\}',SOURCE,re.M|re.S)
    if not found:raise AssertionError(name)
    return found.group(0)+'\n'


def execute(script,args=(),env=None):
    return subprocess.run(['/bin/bash','-eu','-c',script,'fixture',*map(str,args)],env=env,text=True,capture_output=True)


class Omarchy45Tests(unittest.TestCase):
    def test_initramfs_files_append_preserves_existing_arrays_and_is_idempotent(self):
        for original in ['FILES+=(/etc/vconsole.conf)\n','FILES=(/etc/example)\n','HOOKS=(base encrypt filesystems)\n']:
            with self.subTest(original=original),tempfile.TemporaryDirectory() as temporary:
                path=Path(temporary)/'hooks.conf';path.write_text(original)
                helper=function('setup_add_initramfs_file')
                result=execute(helper+'setup_add_initramfs_file "$1" /root/cryptkey.bin\nsetup_add_initramfs_file "$1" /root/cryptkey.bin\nsource "$1"\nprintf "%s\\n" "${FILES[@]}"\n',[path])
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertEqual(result.stdout.splitlines().count('/root/cryptkey.bin'),1)
                if 'vconsole' in original:self.assertIn('/etc/vconsole.conf',result.stdout)
                if 'example' in original:self.assertIn('/etc/example',result.stdout)
                self.assertTrue(path.read_text().startswith(original))

    def test_limine_cmdline_edit_preserves_other_appends_and_spacing(self):
        command=next(line.strip() for line in SOURCE.splitlines() if "sed -i -E '0,/KERNEL_CMDLINE" in line)
        fallback=next(line.strip() for line in SOURCE.splitlines() if 'echo "KERNEL_CMDLINE[default]+=' in line)
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'limine'
            path.write_text('KERNEL_CMDLINE[default]="quiet cryptdevice=UUID=fixture:root rw"\nKERNEL_CMDLINE[default]+=" quiet splash"\n')
            result=execute('LIMINE_CONFIG="$1"; KEYFILE=/root/cryptkey.bin\n'+command,[path])
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn('cryptkey=rootfs:/root/cryptkey.bin cryptdevice=UUID=fixture:root',path.read_text())
            self.assertTrue(path.read_text().endswith('KERNEL_CMDLINE[default]+=" quiet splash"\n'))
            path.write_text('KERNEL_CMDLINE[default]="quiet splash"\n')
            result=execute('LIMINE_CONFIG="$1"; KEYFILE=/root/cryptkey.bin\n'+fallback+'\ndeclare -A KERNEL_CMDLINE\nsource "$1"\nprintf "%s" "${KERNEL_CMDLINE[default]}"',[path])
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(result.stdout,'quiet splash cryptkey=rootfs:/root/cryptkey.bin')

    def test_incomplete_initramfs_marker_leaves_original_untouched(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'hooks.conf';content='FILES+=(/etc/vconsole.conf)\n# >>> OMARCHYUTILS UNLOCK FILE >>>\n';path.write_text(content)
            result=execute(function('setup_add_initramfs_file')+'setup_add_initramfs_file "$1" /root/key\n',[path])
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(path.read_text(),content)

    def natural(self,base,main,legacy=False):
        home=base/'home';hypr=home/'.config/hypr';hypr.mkdir(parents=True)
        target=hypr/('hyprland.conf' if legacy else 'hyprland.lua');target.write_text(main)
        markers='\n'.join(line for line in SOURCE.splitlines() if re.match(r'^HYPR_NATURAL_SCROLL_\w+=',line))+'\n'
        script=AUTOLOCK+'\n'+markers+function('hypr_filter_marked_block')+function('hypr_enable_natural_scroll')
        result=execute(script+'hypr_enable_natural_scroll "$1" "$(id -un)"\nhypr_enable_natural_scroll "$1" "$(id -un)"\n',[home])
        self.assertEqual(result.returncode,0,result.stderr)
        return hypr,target

    def test_natural_scroll_uses_loaded_lua_module_with_comments_and_quotes(self):
        for quote in ['"',"'"]:
            with self.subTest(quote=quote),tempfile.TemporaryDirectory() as temporary:
                main=f'require({quote}hypr.input{quote}) -- my input\n'
                hypr,target=self.natural(Path(temporary),main)
                self.assertEqual(target.read_text(),main)
                text=(hypr/'input.lua').read_text()
                self.assertIn('natural_scroll = true, touchpad = { natural_scroll = true }',text)
                self.assertEqual(text.count('-- Reverse mouse scroll wheel direction'),1)
                subprocess.run(['luac','-p',str(hypr/'input.lua')],check=True)

    def test_custom_lua_receives_the_override_without_an_unloaded_module(self):
        with tempfile.TemporaryDirectory() as temporary:
            hypr,target=self.natural(Path(temporary),'-- Custom bootstrap\n')
            self.assertFalse((hypr/'input.lua').exists())
            self.assertIn('natural_scroll = true',target.read_text())

    def test_legacy_conf_stays_legacy(self):
        with tempfile.TemporaryDirectory() as temporary:
            hypr,target=self.natural(Path(temporary),'source = base.conf\n',True)
            self.assertFalse((hypr/'input.lua').exists())
            self.assertIn('input {\n  natural_scroll = true\n  touchpad {\n    natural_scroll = true\n  }\n}',target.read_text())

    def test_autostart_trailing_comment_preserves_entrypoint(self):
        with tempfile.TemporaryDirectory() as temporary:
            home=Path(temporary);hypr=home/'.config/hypr';hypr.mkdir(parents=True)
            main='dofile("bootstrap.lua")\nrequire("default.hypr.omarchy")\nrequire("hypr.autostart") -- my startup\n'
            (hypr/'hyprland.lua').write_text(main)
            result=execute(AUTOLOCK+'\nHYPR_LOCK_CMD_OVERRIDE=fixture-lock\nhypr_add_autolock "$1" "$(id -un)"\n',[home])
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual((hypr/'hyprland.lua').read_text(),main)
            self.assertIn('o.exec_on_start',(hypr/'autostart.lua').read_text())

    def test_root_path_can_resolve_packaged_lock_helper(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);(root/'bin').mkdir();path=root/'bin/omarchy-system-lock';path.write_text('#!/bin/sh\nexit 0\n');path.chmod(0o755)
            result=execute(AUTOLOCK+'\nOMARCHY_PATH="$1"\nPATH="$1/no-commands"\nhypr_resolve_lock_command\n',[root])
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(result.stdout.strip(),str(path))

    def test_wifi_rejects_duplicate_names_and_non_wifi_profiles(self):
        helper=function('setup_wifi_profile_uuid')
        duplicate='nmcli() { printf "first\\nsecond\\n"; }\n'
        result=execute(duplicate+helper+'setup_wifi_profile_uuid "duplicate"')
        self.assertNotEqual(result.returncode,0)
        self.assertIn('UUID',result.stderr)
        good='nmcli() { if [[ "$2" == connection.uuid ]]; then echo good-uuid; else echo 802.11-wireless; fi; }\n'
        result=execute(good+helper+'setup_wifi_profile_uuid "wifi"')
        self.assertNotEqual(result.returncode,0) # NetworkManager uses 802-11-wireless, not dotted spelling.
        result=execute(good.replace('802.11-wireless','802-11-wireless')+helper+'setup_wifi_profile_uuid "wifi"')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(result.stdout.strip(),'good-uuid')

    def test_inactive_wifi_profile_is_modified_without_switching_live_network(self):
        mock='''systemctl() { return 0; }
nmcli() {
 printf '%s\\n' "$*" >> "$CALLS"
 if [[ "$1" == -g ]]; then echo active-uuid
 elif [[ "$1" == -t ]]; then echo 'wlan0:wifi'
 fi
}
'''
        with tempfile.TemporaryDirectory() as temporary:
            log=Path(temporary)/'calls'
            result=execute(mock+function('configure_static_ip')+'configure_static_ip wlan0 10.0.0.5 10.0.0.1 inactive-uuid\n',env={**os.environ,'CALLS':str(log)})
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn('connection modify uuid inactive-uuid',log.read_text())
            self.assertNotIn('connection up',log.read_text())

    def test_package_guard_never_syncs_databases(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);(root/'sync').mkdir();(root/'sync/core.db').write_text('fixture')
            mock='''pacman-conf() { if [[ "$1" == DBPath ]]; then echo "$DB"; else echo core; fi; }
pacman() { printf '%s\\n' "$*" >> "$CALLS"; }
'''
            env={**os.environ,'DB':str(root),'CALLS':str(root/'calls')}
            result=execute(mock+function('setup_install_packages')+'setup_install_packages openssh ufw\n',env=env)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual((root/'calls').read_text().strip(),'-S --needed --noconfirm openssh ufw')
            (root/'sync/core.db').unlink();(root/'calls').unlink()
            result=execute(mock+function('setup_install_packages')+'setup_install_packages openssh\n',env=env)
            self.assertNotEqual(result.returncode,0)
            self.assertFalse((root/'calls').exists())

    def test_omarchy45_legacy_menu_guard_changes_nothing(self):
        with tempfile.TemporaryDirectory() as temporary:
            result=subprocess.run(['/bin/bash',str(ROOT/'elephantize-omarchy-menu-favs.sh')],env={**os.environ,'HOME':temporary},text=True,capture_output=True)
            self.assertEqual(result.returncode,1)
            self.assertIn('Nothing was changed',result.stdout)
            self.assertEqual(list(Path(temporary).iterdir()),[])

    def test_wireplumber_stop_precedes_clear_and_respects_xdg_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);state=root/'state/wireplumber';state.mkdir(parents=True);(state/'old').write_text('old')
            tools=root/'bin';tools.mkdir()
            (tools/'systemctl').write_text('''#!/bin/bash
printf '%s\\n' "$*" >> "$CALLS"
if [[ "$2" == stop ]]; then echo flushed > "$XDG_STATE_HOME/wireplumber/shutdown-state"; fi
if [[ "$2" == start && -d "$XDG_STATE_HOME/wireplumber" ]]; then exit 9; fi
''');(tools/'systemctl').chmod(0o755)
            env={**os.environ,'HOME':str(root),'XDG_STATE_HOME':str(root/'state'),'PATH':str(tools)+':/usr/bin:/bin','CALLS':str(root/'calls')}
            result=subprocess.run(['/bin/bash',str(ROOT/'clear-bluetooth-cache.sh')],env=env,input='yy',text=True,capture_output=True)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertFalse(state.exists())
            calls=(root/'calls').read_text();self.assertLess(calls.index('stop'),calls.index('start'))

if __name__=='__main__':unittest.main()
