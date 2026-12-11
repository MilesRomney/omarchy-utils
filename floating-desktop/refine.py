#!/usr/bin/python3
"""Install the OmarchyUtils floating dock, focus bindings and optional login snapshot."""
import argparse
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"wizard"))
from omarchy_utils.system import install_developer_tools

from session import capture, clients, desktop_entries, desktop_info_type, valid_snapshot
from macos_keys import swapped_config

ASSETS = Path(__file__).resolve().parent
PLUGIN = 'omarchyutils.dock'
BEGIN = '-- >>> OMARCHYUTILS FLOATING DESKTOP >>>'
END = '-- <<< OMARCHYUTILS FLOATING DESKTOP <<<'
SWAP_KEYS_QUESTION = 'For MacOS converts, swap the ALT and SUPER keys, to maintain keyboard familiarity?'
SUPER_K_QUESTION = ('For MacOS converts, re-map SUPER+K to alias CTRL+K to maintain keyboard familiarity? '
                    '(Keybindings Help will be re-mapped to ALT+SUPER+K, and Tmux Keybindings Help will be re-mapped to CTRL+ALT+SUPER+K.)')
NVIM_WHICHWRAP = 'vim.opt.whichwrap:append("<,>,[,]")'
NVIM_DOWN_KEYMAP = '''vim.keymap.set("n", "<Down>", function()
  if vim.fn.line(".") == vim.fn.line("$") then
    return "$"
  end

  return "j"
end, { expr = true, desc = "Move down or to end of final line" })'''


def atomic(path, content, mode=0o644):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix='.omarchyutils-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as output:
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def managed(text, block, section=''):
    begin = f'{BEGIN[:-4]} {section} >>>' if section else BEGIN
    end = f'{END[:-4]} {section} <<<' if section else END
    pattern = re.compile(r'^' + re.escape(begin) + r'\n.*?^' + re.escape(end) + r'(?:\n|$)', re.M | re.S)
    if text.count(begin) != text.count(end):
        raise ValueError('An existing OmarchyUtils block is incomplete; repair it before continuing')
    if block is None:
        return pattern.sub('', text)
    replacement = begin + '\n' + block.rstrip() + '\n' + end + '\n'
    if pattern.search(text):
        return pattern.sub(lambda _: replacement, text)
    return text.rstrip('\n') + '\n\n' + replacement


def plugin_config(config, manifests):
    config = json.loads(json.dumps(config))
    plugins = config.get('plugins', [])
    disabled = config.get('disabledPlugins', [])
    restores = config.get('cloneSourceRestores', [])
    if not all(isinstance(value, list) for value in [plugins, disabled, restores]):
        raise ValueError('Unsupported Omarchy shell plugin configuration')
    clones = {m['id'] for m in manifests if m.get('omarchy', {}).get('clonedFrom') == 'omarchy.dock'}
    clones.add(PLUGIN)
    source_was_enabled = 'omarchy.dock' not in disabled or bool(clones & set(restores))
    config['plugins'] = [p for p in plugins if p.get('id') not in clones and p.get('id') != 'omarchy.dock'] + [{'id': PLUGIN}]
    config['disabledPlugins'] = [p for p in disabled if p != PLUGIN]
    if 'omarchy.dock' not in config['disabledPlugins']:
        config['disabledPlugins'].append('omarchy.dock')
    config['cloneSourceRestores'] = [p for p in restores if p not in clones]
    if source_was_enabled:
        config['cloneSourceRestores'].append(PLUGIN)
    return config


class Transaction:
    def __init__(self, home, state):
        self.home = Path(home).resolve()
        self.directory = Path(state)/'floating-backups'/str(time.time_ns())
        self.directory.mkdir(parents=True, mode=0o700)
        self.entries = []
        self.save()

    def write(self, path, content, mode=0o644):
        path = Path(path).resolve()
        if not path.is_relative_to(self.home):
            raise ValueError('Configuration target is outside your home: ' + str(path))
        previous = path.read_bytes() if path.exists() else None
        if previous == content:
            return
        old_mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else mode
        entry = {'path':str(path), 'existed':previous is not None, 'mode':old_mode,
                 'backup':str(len(self.entries))}
        if previous is not None:
            atomic(self.directory/entry['backup'], previous, 0o600)
        self.entries.append(entry)
        self.save()
        atomic(path, content, mode if mode & 0o111 else old_mode)

    def save(self):
        atomic(self.directory/'manifest.json', json.dumps({'home':str(self.home),'files':self.entries},indent=2).encode(), 0o600)

    def rollback(self):
        restore_backup(self.directory, self.home)


def restore_backup(directory, home):
    directory, home = Path(directory).resolve(), Path(home).resolve()
    record = json.loads((directory/'manifest.json').read_text())
    if record['home'] != str(home):
        raise ValueError('This backup belongs to a different home directory')
    for entry in reversed(record['files']):
        path = Path(entry['path'])
        if not path.is_absolute() or not path.resolve().is_relative_to(home):
            raise ValueError('Invalid path in backup')
        if entry['existed']:
            atomic(path, (directory/entry['backup']).read_bytes(), entry['mode'])
        else:
            path.unlink(missing_ok=True)


def load_manifests(directory):
    manifests = []
    for path in directory.glob('*/manifest.json'):
        manifests.append(json.loads(path.read_text()))
    return manifests


def nvim_changes(home):
    directory = Path(home)/'.config/nvim/lua/config'
    changes = []
    for name, header, marker, snippet in [
        ('options.lua', '-- Options are automatically loaded before lazy.nvim startup\n-- Add any additional options here\n',
         NVIM_WHICHWRAP, NVIM_WHICHWRAP),
        ('keymaps.lua', '-- Keymaps are automatically loaded on the VeryLazy event\n-- Add any additional keymaps here\n',
         'Move down or to end of final line', NVIM_DOWN_KEYMAP),
    ]:
        path = directory/name
        text = path.read_text() if path.exists() else header
        if marker not in text:
            separator = '' if not text or text.endswith('\n') else '\n'
            changes.append((path,(text+separator+snippet+'\n').encode(),0o644))
    return changes


def build_changes(home, state, dock, bindings, snapshot=None, *, display_scale=False, dock_cycle=False,
                  rounding=None, vesktop=False, btop=False, htop=False, remember_geometry=False, macos_super_k=False, nvim=False, natural_scroll=False):
    home, state = Path(home), Path(state)
    config = home/'.config'
    hypr = config/'hypr'
    main = (hypr/'hyprland.lua').read_text()
    if not re.search(r'(?m)^\s*require\s*\(?\s*["\']hypr\.bindings["\']',main):
        raise ValueError('hyprland.lua must load hypr.bindings; the entrypoint is left untouched')
    if snapshot is not None and not re.search(r'(?m)^\s*require\s*\(?\s*["\']hypr\.autostart["\']',main):
        raise ValueError('hyprland.lua must load hypr.autostart; the entrypoint is left untouched')
    changes = []
    if nvim:
        changes.extend(nvim_changes(home))
    if btop or htop:
        target = config/'omarchy/extensions/omarchy-menu.jsonc'
        text = target.read_text() if target.exists() else '{}\n'
        jsonc = runpy.run_path(str(ASSETS.parent/'themify/bin/install-menu.py'))['jsonc']
        clean = jsonc(text)
        menu = json.loads(clean)
        if not isinstance(menu, dict):
            raise ValueError('Omarchy menu extensions must be an object')
        original = text
        if btop and isinstance(menu.get('btop'), dict) and menu['btop'].get('label') == 'BTOP':
            old_label = re.search(r'"btop"\s*:\s*\{[^{}]*?"label"\s*:\s*("BTOP")', clean)
            if old_label:
                start, end = old_label.span(1)
                text = text[:start] + '"Btop"' + text[end:]
        for program, enabled, label, description in (
            ('btop', btop, 'Btop', 'System monitor'),
            ('htop', htop, 'Htop', 'Process monitor'),
        ):
            if not enabled or program in menu or any(isinstance(row, dict) and row.get('action') in {
                f'omarchy-launch-tui {program}', f'omarchy-launch-or-focus-tui {program}'
            } for row in menu.values()):
                continue
            row = {'icon': '󰄧', 'label': label, 'description': description,
                   'action': f'omarchy-launch-tui {program}'}
            start = clean.index('{') + 1
            separator = ',' if menu else ''
            text = text[:start] + f'\n  "{program}": ' + json.dumps(row, ensure_ascii=False) + separator + '\n' + text[start:]
            menu[program] = row
        if text != original:
            changes.append((target,text.encode(),0o644))
    if dock:
        plugin_root = config/'omarchy/plugins'
        for source in sorted((ASSETS/'dock').iterdir()):
            if source.is_file():
                changes.append((plugin_root/PLUGIN/source.name, source.read_bytes(), 0o644))
        shell_file = config/'omarchy/shell.json'
        shell = json.loads(shell_file.read_text()) if shell_file.exists() else {}
        shell = plugin_config(shell, load_manifests(plugin_root))
        changes.append((shell_file, (json.dumps(shell,indent=2,ensure_ascii=False)+'\n').encode(),0o644))
    target = hypr/'bindings.lua'
    text = target.read_text() if target.exists() else ''
    if bindings:
        changes.append((hypr/'omarchyutils-window-cycle.lua',(ASSETS/'window-cycle.lua').read_bytes(),0o644))
        changes.append((hypr/'omarchyutils-titlebar-fit.lua',(ASSETS/'titlebar-fit.lua').read_bytes(),0o644))
        block = '''local floating_cycle = require("hypr.omarchyutils-window-cycle")
require("hypr.omarchyutils-titlebar-fit").prepare_buttons()
-- Replaces SUPER+TAB (next workspace) and SUPER+grave (Quake console).
o.rebind("SUPER + TAB", "Cycle windows on current workspace", function() floating_cycle.next(false) end)
o.rebind("SUPER + grave", "Cycle same-app windows across workspaces", function() floating_cycle.next(true) end)'''
        text = managed(text,block)
        main = managed(main,'require("hypr.omarchyutils-titlebar-fit").install()', 'TITLEBAR')
    if remember_geometry:
        changes.append((hypr/'omarchyutils-window-geometry.lua',(ASSETS/'window-geometry.lua').read_bytes(),0o644))
        geometry_file = state/'floating-geometry/state.tsv'
        if not geometry_file.exists():
            changes.append((geometry_file,b'omarchyutils-floating-geometry-v1\n',0o600))
        # Bindings load before the saved workspace modes. Install here so mode
        # changes are intercepted before Omarchy's default cascade is applied.
        text = managed(text,'require("hypr.omarchyutils-window-geometry").install()', 'GEOMETRY')
    if natural_scroll:
        main = managed(main,'hl.config({ input = { natural_scroll = true, touchpad = { natural_scroll = true } } })','NATURAL SCROLL')
    if rounding is not None:
        main = managed(main,f'hl.config({{ decoration = {{ rounding = {rounding} }} }})', 'ROUNDING')
    main = managed(main,'''local touchpad = { tap_to_click = true, tap_button_map = "lrm" }
if hl.get_config("input.natural_scroll") then
  touchpad.natural_scroll = true
end
hl.config({ input = { touchpad = touchpad } })''', 'TOUCHPAD')
    changes.append((hypr/'hyprland.lua',main.encode(),0o644))
    # Upgrade the previous installer-managed magnification bindings.
    without_magnifier = managed(text,None,'DISPLAY ZOOM')
    if display_scale or without_magnifier != text:
        text = managed(without_magnifier,'''o.bind("ALT + CTRL + SHIFT + code:20", "Decrease display scale", "omarchy hyprland monitor scaling down")
o.bind("ALT + CTRL + SHIFT + code:21", "Increase display scale", "omarchy hyprland monitor scaling up")''', 'DISPLAY SCALE')
    if dock_cycle:
        launcher = home/'.local/bin/omarchyutils-cycle-dock'
        changes.append((launcher,(ASSETS/'cycle-dock.sh').read_bytes(),0o755))
        text = managed(text,'''o.bind("CTRL + SHIFT + D", "Cycle dock visibility", [["$HOME/.local/bin/omarchyutils-cycle-dock"]])''', 'DOCK CYCLE')
    if vesktop:
        # Keep existing chords and match direct launch commands only.
        binding = r"""(?m)^(\s*o\.(?:re)?bind\(\s*["'][^"'\n]*["']\s*,\s*["'][^"'\n]*["']\s*,\s*)"""
        text = re.sub(
            binding + r'''(["'])(?:(?:uwsm-app -- )?(?:discord|webcord)|omarchy-launch-webapp https://discord\.com/channels/@me/?)\2(?=\s*[,\)])''',
            r'\1\2uwsm-app -- vesktop\2', text)
        text = re.sub(
            binding + r'''o\.launch_webapp\((["'])https://discord\.com/channels/@me/?\2\)''',
            r'\1"uwsm-app -- vesktop"', text)
    # The application handles the chord. These entries advertise it in SUPER+K
    # while allowing the original key event through to the application.
    text = managed(text,None,'WINDOW ZOOM HELP')
    text = managed(text,'''o.bind("CTRL + SHIFT + code:20", "Decrease window content scale", function() end, { non_consuming = true })
o.bind("CTRL + SHIFT + code:21", "Increase window content scale", function() end, { non_consuming = true })''', 'WINDOW SCALE HELP')
    if macos_super_k:
        changes.append((hypr/'omarchyutils-macos-shortcuts.lua',(ASSETS/'macos-shortcuts.lua').read_bytes(),0o644))
        text = managed(text,'require("hypr.omarchyutils-macos-shortcuts").install()', 'MACOS SHORTCUTS')
    changes.append((target,text.encode(),0o644))
    if snapshot is not None:
        valid_snapshot(snapshot)
        changes.append((state/'startup-apps.json',(json.dumps(snapshot,indent=2,ensure_ascii=False)+'\n').encode(),0o600))
        module = home/'.local/lib/omarchyutils/floating-session.py'
        changes.append((module,(ASSETS/'session.py').read_bytes(),0o644))
        launcher = home/'.local/bin/omarchyutils-restore-session'
        launcher_text = '''#!/bin/bash
set -eu
exec /usr/bin/python3 "$HOME/.local/lib/omarchyutils/floating-session.py" restore --snapshot "${XDG_STATE_HOME:-$HOME/.local/state}/omarchyutils/startup-apps.json" "$@"
'''
        changes.append((launcher,launcher_text.encode(),0o755))
        target = hypr/'autostart.lua'
        text = target.read_text() if target.exists() else ''
        # The earlier helper is a known app/workspace snapshot, not a general
        # autostart command. Keep its script and backup the file before replacing
        # only that invocation, so two snapshot restorers never compete.
        text = '\n'.join(line for line in text.split('\n')
                         if not (re.match(r'^\s*o\.exec_on_start\(',line) and '/omarchy-restore-startup-apps' in line))
        block = 'o.exec_on_start(\'"\' .. os.getenv("HOME") .. \'/.local/bin/omarchyutils-restore-session"\')'
        changes.append((target,managed(text,block).encode(),0o644))
    return changes


def vesktop_launchers(home):
    data = Path(os.environ.get('XDG_DATA_HOME', home/'.local/share'))
    roots = [data, *map(Path, os.environ.get('XDG_DATA_DIRS', '/usr/local/share:/usr/share').split(':'))]
    entries = desktop_entries(roots)
    identifiers = {'discord', 'com.discordapp.discord', 'webcord', 'io.github.spacingbat3.webcord',
                   'vesktop', 'dev.vencord.vesktop'}
    family = [entry for entry in entries if entry['id'].casefold() in identifiers]
    discord = [entry for entry in family if entry['id'].casefold() in {'discord', 'com.discordapp.discord'}]
    vesktop = [entry for entry in family if entry['id'].casefold() in {'vesktop', 'dev.vencord.vesktop'}]
    if not vesktop:
        raise ValueError('Vesktop was installed but its desktop launcher could not be found')

    def desktop_parts(entry):
        content = Path(entry['file']).read_text()
        group = re.search(r'(?m)^\[Desktop Entry\][ \t]*$', content)
        next_group = content.find('\n[', group.end())
        return (content, '') if next_group == -1 else (content[:next_group], content[next_group:])

    icon = ''
    for entry in discord:
        header, _ = desktop_parts(entry)
        match = re.search(r'(?m)^Icon=(.+)$', header)
        if match and (not match[1].startswith('/') or Path(match[1]).is_file()):
            icon = match[1]
            break

    changes = []
    if not icon:
        fallback = data/'icons/omarchyutils-discord.png'
        art = ASSETS.parent/'themify/bootstraps/tokyo-night/icons/discord.png'
        changes.append((fallback,art.read_bytes(),0o644))
        icon = str(fallback)
    discord_fields = {'Exec': 'vesktop %U', 'TryExec': 'vesktop', 'DBusActivatable': 'false',
                      'StartupWMClass': vesktop[0]['class'] or 'vesktop'}
    for entry in family:
        header, extra = desktop_parts(entry)
        fields = {'Icon': icon, 'NoDisplay': 'true'} if entry in vesktop else discord_fields
        for key, value in fields.items():
            pattern = rf'(?m)^{key}[ \t]*=.*$'
            if re.search(pattern, header):
                header = re.sub(pattern, lambda _: f'{key}={value}', header)
            else:
                header = header.rstrip('\n') + f'\n{key}={value}'
        target = data/'applications'/f"{entry['id']}.desktop"
        changes.append((target,(header + extra).rstrip('\n').encode() + b'\n',0o644))
    if not discord:
        target = data/'applications/Discord.desktop'
        if not target.exists():
            fields = {'Type': 'Application', 'Name': 'Discord', 'Icon': icon, 'Terminal': 'false', **discord_fields}
            content = '[Desktop Entry]\n' + ''.join(f'{key}={value}\n' for key, value in fields.items())
            changes.append((target,content.encode(),0o644))
    return changes


def reload_config(dock, lua, run=subprocess.run):
    if lua:
        run(['hyprctl','reload'],check=True,capture_output=True,text=True,timeout=15)
        errors = run(['hyprctl','configerrors'],check=True,capture_output=True,text=True,timeout=15).stdout.strip()
        if errors and errors not in ['ok','[]']:
            raise RuntimeError('Hyprland rejected the configuration: ' + errors)
    if dock:
        # A rescan can keep the previous dock QML components cached.
        run(['omarchy','restart','shell'],check=True,capture_output=True,text=True,timeout=90)


def apply(changes, home, state, dock, lua, run=subprocess.run):
    transaction = Transaction(home,state)
    try:
        for path, content, mode in changes:
            if path == Path(state)/'floating-geometry/state.tsv':
                path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
                path.parent.chmod(0o700)
            transaction.write(path,content,mode)
        if lua:
            for path, _, _ in changes:
                if path.suffix == '.lua':
                    run(['luac','-p',str(path)],check=True,capture_output=True,text=True,timeout=5)
        reload_config(dock,lua,run)
    except BaseException:
        transaction.rollback()
        # Re-read the restored files if the attempted reload rejected a change.
        try:
            reload_config(dock,lua,run)
        except Exception:
            pass
        raise
    return transaction.directory


def install_modifier_swap(run=subprocess.run, config=Path('/etc/keyd/default.conf')):
    if shutil.which('keyd') and config.exists():
        text = config.read_text()
        if (swapped_config(text,preserve_legacy=True) == text
                and run(['systemctl','is-active','--quiet','keyd'],check=False).returncode == 0
                and run(['systemctl','is-enabled','--quiet','keyd'],check=False).returncode == 0):
            print('ALT and SUPER are already swapped; keyd is enabled and running.')
            return
    if not shutil.which('keyd'):
        run(['omarchy','pkg','add','keyd'],check=True)
    elevation = 'sudo' if sys.stdin.isatty() or os.environ.get('OMARCHYUTILS_HEADLESS') else 'pkexec'
    run([elevation,*(['-n'] if os.environ.get('OMARCHYUTILS_HEADLESS') else []),'/usr/bin/python3',str(ASSETS/'macos_keys.py')],check=True)


def ask(question, default=False, suffix=None):
    answer = input(question + (suffix or (' [Y/n]: ' if default else ' [y/N]: '))).strip().lower()
    return default if not answer else answer in ['y','yes']


def ask_rounding():
    while True:
        answer = input('Apply window corner rounding? [5px, n to skip]: ').strip().lower()
        if answer in ('n', 'no'):
            return None
        if answer in ('', 'y', 'yes'):
            return 5
        if re.fullmatch(r'[0-9]{1,3}(?:px)?', answer):
            return int(answer.removesuffix('px'))
        print('Enter a pixel radius, press Enter for 5px, or enter n to skip.')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dock',action='store_true')
    parser.add_argument('--bindings',action='store_true')
    parser.add_argument('--remember-geometry',action='store_true',help='Remember floating window positions and sizes across toggles, layout changes and app reopening')
    parser.add_argument('--swap-alt-super',action='store_true',help='Swap left/right ALT and SUPER through keyd, as in the original unattended-setup')
    parser.add_argument('--macos-super-k',action='store_true',help='Send Ctrl+K with SUPER+K and move keybinding help shortcuts')
    parser.add_argument('--natural-scroll',action='store_true',help='Enable natural scrolling for mouse and touchpad')
    parser.add_argument('--developer-tools',action='store_true',help='Install Python/build/system monitoring tools; no Docker changes')
    parser.add_argument('--persistent-journal',action='store_true',help='Keep bounded persistent system logs across reboots')
    parser.add_argument('--no-launch',action='store_true',help='Do not open Themify after installing the dock')
    parser.add_argument('--nvim',action='store_true',help='Configure Neovim arrow-key line wrapping, as in the original unattended-setup')
    parser.add_argument('--display-scale','--display-zoom',action='store_true',help='Install display scaling shortcuts')
    parser.add_argument('--dock-cycle',action='store_true',help='Install the dock visibility shortcut')
    parser.add_argument('--vesktop',action='store_true',help='Install Vesktop and redirect Discord shortcuts')
    parser.add_argument('--btop',action='store_true',help='Add a Btop shortcut to the Omarchy menu')
    parser.add_argument('--htop',action='store_true',help='Install Htop if needed and add its Omarchy menu shortcut')
    parser.add_argument('--rounding',type=int,metavar='PX',help='Set the window corner radius in pixels')
    parser.add_argument('--capture-session',action='store_true')
    parser.add_argument('--yes',action='store_true',help='Confirm the explicitly selected refinements')
    parser.add_argument('--dry-run',action='store_true',help='Preview without writing or reloading')
    parser.add_argument('--restore',type=Path,help='Restore a backup made by this script')
    args=parser.parse_args()
    if args.rounding is not None and args.rounding < 0:
        parser.error('--rounding must be nonnegative')
    if os.geteuid()==0:
        parser.error('Run as your desktop user, without sudo')
    home=Path.home()
    state=Path(os.environ.get('XDG_STATE_HOME',str(home/'.local/state')))/'omarchyutils'
    if args.restore:
        if not args.restore.resolve().is_relative_to((state/'floating-backups').resolve()):
            parser.error('Choose a backup inside ' + str(state/'floating-backups'))
        if args.dry_run:
            print('Would restore '+str(args.restore));return
        if args.yes or ask('Restore the backed-up files?'):
            restore_backup(args.restore,home)
            reload_config(True,True)
            print('Restored '+str(args.restore))
        return
    version=subprocess.run(['omarchy','version'],check=True,capture_output=True,text=True).stdout.strip()
    match=re.match(r'^(\d+)\.(\d+)',version)
    if not match or tuple(map(int,match.groups())) < (4,5):
        parser.error('This script requires the Omarchy 4.5 Lua/shell desktop')
    explicit=args.dock or args.bindings or args.capture_session or args.display_scale or args.dock_cycle or args.vesktop or args.btop or args.htop or args.rounding is not None or args.remember_geometry or args.swap_alt_super or args.macos_super_k or args.nvim or args.natural_scroll or args.developer_tools or args.persistent_journal
    dock=args.dock if explicit else (True if args.yes else ask(
        'Apply dock styling, show running apps with indicators, and install Themify for theme-specific app icons?',True))
    bindings=args.bindings if explicit else (True if args.yes else ask('Apply SUPER+TAB and SUPER+grave focus bindings and fix title-bar double-click in Floating mode?',True))
    swap_keys=args.swap_alt_super if explicit else (True if args.yes else ask(SWAP_KEYS_QUESTION,True))
    macos_super_k=args.macos_super_k if explicit else (True if args.yes else ask(SUPER_K_QUESTION,True,' [n/Y]: '))
    remember_geometry=args.remember_geometry if explicit else (True if args.yes else ask('Remember floating window positions and sizes across tiled/floating toggles, workspace-mode changes, and app reopening?',True))
    display_scale=args.display_scale if explicit else (True if args.yes else ask('Bind ALT+CTRL+SHIFT+[-/+] to decrease/increase display scale?',True))
    dock_cycle=args.dock_cycle if explicit else (True if args.yes else ask('Bind CTRL+SHIFT+D to cycling between hidden dock, visible dock, and auto-hidden dock?',True))
    vesktop=args.vesktop if explicit else (True if args.yes else ask('Install Vesktop (superior) Discord client via AUR, apply the Discord icon to it, and re-wire Discord shortcuts to it?',True))
    btop=args.btop if explicit else (True if args.yes else ask('Add a menu shortcut for Btop?',True))
    htop=args.htop if explicit else (True if args.yes else ask('Add a menu shortcut for Htop and install it if needed?',True))
    rounding=args.rounding if explicit else (5 if args.yes else ask_rounding())
    natural_scroll=args.natural_scroll if explicit else (True if args.yes else ask('Enable natural scrolling for the mouse wheel and touchpad?',True))
    developer_tools=args.developer_tools if explicit else (False if args.yes else ask('Install developer tools (Python environments, build tools and system/GPU monitoring)?'))
    persistent_journal=args.persistent_journal if explicit else (True if args.yes else ask('Keep bounded system logs across reboots (2GB, one month)?',True))
    nvim=args.nvim if explicit else (True if args.yes else ask('Would you like to configure Neovim arrow-key line wrapping?',True))
    session=args.capture_session if explicit or args.yes else ask('Reopen your current apps on their current workspaces after future logins?')
    snapshot=None
    if session:
        snapshot,skipped=capture(clients(),desktop_entries())
        print('\nLogin snapshot (one app per workspace; includes special workspaces):')
        for app in snapshot['applications']:
            print('  '+app['workspace']+'  '+app['name']+'  ['+app['desktopId']+']')
        if skipped:
            print('\nThese windows need a launcher mapping:')
            for window in skipped:
                print('  '+window['workspace']+'  '+window['class']+': '+window['reason'])
            print('No partial login snapshot will be installed. Add/fix their desktop launchers and capture again.')
            return 1
        if not snapshot['applications']:
            raise ValueError('No launchable applications were found')
        if desktop_info_type() is None:
            raise ValueError('Install python-gobject to restore desktop launchers')
        print('This restores apps and workspace placement, not documents, browser tabs, or terminal commands.')
        print('It replaces the older omarchy-restore-startup-apps entry if present; other autostarts stay in place.')
    changes=build_changes(home,state,dock,bindings,snapshot,display_scale=display_scale,dock_cycle=dock_cycle,
                          rounding=rounding,vesktop=vesktop,btop=btop,htop=htop,remember_geometry=remember_geometry,macos_super_k=macos_super_k,nvim=nvim,natural_scroll=natural_scroll)
    before={path:path.read_bytes() if path.exists() else None for path,_,_ in changes}
    print('\nFloating desktop refinements for Omarchy '+version)
    if dock:
        print('  Dock: 95% background, no border, double-radius top corners, square bottom corners, and flush bottom placement')
        print('  Dock: show running apps across regular workspaces with an accent dot')
        print('  Themify: install and open after the refinements finish')
    if bindings:
        print('  SUPER+TAB: current-workspace windows; SUPER+grave: same-app windows across workspaces')
        print('  Double-click a floating title bar to fit the usable monitor area or restore the previous size')
        print('  Floating title-bar buttons use heavier symbols when an active monitor is below 1.6× scale')
    if display_scale:
        print('  ALT+CTRL+SHIFT+[-/+]: decrease/increase focused monitor scale')
    if remember_geometry:
        print('  Remember floating position/size across individual toggles, workspace-mode changes and app reopening')
    if swap_keys:
        print('  Swap left/right ALT and SUPER system-wide through keyd (preserves other keyd settings)')
    if macos_super_k:
        print('  SUPER+K: send CTRL+K to the application')
        print('  ALT+SUPER+K: Keybindings Help; CTRL+ALT+SUPER+K: Tmux Keybindings Help')
    if dock_cycle:
        print('  CTRL+SHIFT+D: cycle hidden, visible, and auto-hidden dock')
    if vesktop:
        print('  Vesktop: install via AUR, apply Discord artwork, and redirect Discord launchers and direct Hyprland shortcuts')
    if btop:
        print('  Btop: add a shortcut to the Omarchy menu')
    if htop:
        print('  Htop: install if needed and add a shortcut to the Omarchy menu')
    if natural_scroll:print('  Natural scrolling: enabled for both mouse and touchpad')
    if developer_tools:print('  Developer tools: Python environments, build tools and monitoring; no Docker service/group changes')
    if persistent_journal:print('  Persistent logs: 2GB maximum, one-month retention')
    if nvim:
        print('  Neovim: left/right arrows wrap across lines; Down moves to the end of the final line')
    bindings_file = home/'.config/hypr/bindings.lua'
    prior_bindings = bindings_file.read_text() if bindings_file.exists() else ''
    help_key = 'ALT+SUPER+K' if macos_super_k or 'OMARCHYUTILS FLOATING DESKTOP MACOS SHORTCUTS' in prior_bindings else 'SUPER+K'
    print('  '+help_key+': show the CTRL+SHIFT+[-/+] window content scale shortcuts')
    print('  Touchpad: two-finger tap for right-click and natural scrolling when enabled for the mouse')
    if rounding is not None:
        print(f'  Window corner rounding: {rounding}px')
    print('  Files: '+str(len(changes))+'; originals are backed up before changes')
    if args.dry_run:
        for path,_,_ in changes:print('  '+str(path))
        print('Dry run: nothing changed.');return
    if not changes or not (args.yes or ask('Apply these refinements and reload the affected desktop components?')):
        print('No changes made.');return
    required=['hyprctl','luac'] + (['omarchy-shell'] if dock_cycle else []) + (['uwsm-app'] if dock or session else [])
    missing=[tool for tool in required if not shutil.which(tool)]
    if missing:
        raise ValueError('Missing required tools: '+', '.join(missing))
    if any((path.read_bytes() if path.exists() else None)!=content for path,content in before.items()):
        raise ValueError('Configuration changed while the preview was open. Run again to preserve those edits.')
    if vesktop:
        if not shutil.which('vesktop'):
            subprocess.run(['omarchy','pkg','aur','add','vesktop-bin'],check=True)
        changes.extend(vesktop_launchers(home))
    if htop and not shutil.which('htop'):
        subprocess.run(['omarchy','pkg','add','htop'],check=True)
    backup=apply(changes,home,state,dock,True)
    try:
        if swap_keys:install_modifier_swap()
        if developer_tools:install_developer_tools()
        if persistent_journal:
            elevation='sudo' if sys.stdin.isatty() or os.environ.get('OMARCHYUTILS_HEADLESS') else 'pkexec'
            subprocess.run([elevation,*(['-n'] if os.environ.get('OMARCHYUTILS_HEADLESS') else []),'/usr/bin/python3',str(ASSETS.parent/'wizard/scripts/system-options.py'),'persistent-journal','--yes'],check=True)
    except BaseException:
        restore_backup(backup,home)
        reload_config(dock,True)
        raise
    print('Applied. Backup: '+str(backup))
    print('Undo: '+str(ASSETS.parent/'wizard/scripts/quattro-refinements.sh')+' --restore '+str(backup))
    if dock:
        subprocess.run([str(ASSETS.parent/'install-themify.sh')],check=True)
        if not args.no_launch:subprocess.Popen(['uwsm-app','--','themify','open'],stdin=subprocess.DEVNULL,start_new_session=True)
    return 0


if __name__=='__main__':
    try:
        sys.exit(main() or 0)
    except (KeyboardInterrupt, EOFError):
        sys.exit('Cancelled.')
    except (OSError,ValueError,RuntimeError,ImportError,subprocess.SubprocessError) as error:
        sys.exit('Floating desktop refinements: '+str(error))
