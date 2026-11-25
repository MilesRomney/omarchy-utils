#!/usr/bin/python3
"""Install the OmarchyUtils floating dock, focus bindings and optional login snapshot."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

from session import capture, clients, desktop_entries, desktop_info_type, valid_snapshot

ASSETS = Path(__file__).resolve().parent
PLUGIN = 'omarchyutils.dock'
BEGIN = '-- >>> OMARCHYUTILS FLOATING DESKTOP >>>'
END = '-- <<< OMARCHYUTILS FLOATING DESKTOP <<<'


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


def managed(text, block):
    pattern = re.compile(r'^' + re.escape(BEGIN) + r'\n.*?^' + re.escape(END) + r'(?:\n|$)', re.M | re.S)
    if text.count(BEGIN) != text.count(END):
        raise ValueError('An existing OmarchyUtils block is incomplete; repair it before continuing')
    text = pattern.sub('', text)
    return text.rstrip('\n') + '\n\n' + BEGIN + '\n' + block.rstrip() + '\n' + END + '\n'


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


def build_changes(home, state, dock, bindings, snapshot=None):
    home, state = Path(home), Path(state)
    config = home/'.config'
    hypr = config/'hypr'
    main = (hypr/'hyprland.lua').read_text()
    if bindings and not re.search(r'(?m)^\s*require\s*\(?\s*["\']hypr\.bindings["\']',main):
        raise ValueError('hyprland.lua must load hypr.bindings; the entrypoint is left untouched')
    if snapshot is not None and not re.search(r'(?m)^\s*require\s*\(?\s*["\']hypr\.autostart["\']',main):
        raise ValueError('hyprland.lua must load hypr.autostart; the entrypoint is left untouched')
    changes = []
    if dock:
        plugin_root = config/'omarchy/plugins'
        for source in sorted((ASSETS/'dock').iterdir()):
            if source.is_file():
                changes.append((plugin_root/PLUGIN/source.name, source.read_bytes(), 0o644))
        shell_file = config/'omarchy/shell.json'
        shell = json.loads(shell_file.read_text()) if shell_file.exists() else {}
        shell = plugin_config(shell, load_manifests(plugin_root))
        changes.append((shell_file, (json.dumps(shell,indent=2,ensure_ascii=False)+'\n').encode(),0o644))
    if bindings:
        changes.append((hypr/'omarchyutils-window-cycle.lua',(ASSETS/'window-cycle.lua').read_bytes(),0o644))
        target = hypr/'bindings.lua'
        text = target.read_text() if target.exists() else ''
        block = '''local floating_cycle = require("hypr.omarchyutils-window-cycle")
-- Replaces SUPER+TAB (next workspace) and SUPER+grave (Quake console).
o.rebind("SUPER + TAB", "Cycle windows on current workspace", function() floating_cycle.next(false) end)
o.rebind("SUPER + grave", "Cycle same-app windows across workspaces", function() floating_cycle.next(true) end)'''
        changes.append((target,managed(text,block).encode(),0o644))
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


def reload_config(dock, lua, run=subprocess.run):
    if lua:
        run(['hyprctl','reload'],check=True,capture_output=True,text=True,timeout=15)
        errors = run(['hyprctl','configerrors'],check=True,capture_output=True,text=True,timeout=15).stdout.strip()
        if errors and errors not in ['ok','[]']:
            raise RuntimeError('Hyprland rejected the configuration: ' + errors)
    if dock:
        run(['omarchy-shell','shell','rescanPlugins'],check=True,capture_output=True,text=True,timeout=15)


def apply(changes, home, state, dock, lua, run=subprocess.run):
    transaction = Transaction(home,state)
    try:
        for path, content, mode in changes:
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


def ask(question, default=False):
    answer = input(question + (' [Y/n]: ' if default else ' [y/N]: ')).strip().lower()
    return default if not answer else answer in ['y','yes']


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dock',action='store_true')
    parser.add_argument('--bindings',action='store_true')
    parser.add_argument('--capture-session',action='store_true')
    parser.add_argument('--yes',action='store_true',help='Confirm the explicitly selected refinements')
    parser.add_argument('--dry-run',action='store_true',help='Preview without writing or reloading')
    parser.add_argument('--restore',type=Path,help='Restore a backup made by this script')
    args=parser.parse_args()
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
    explicit=args.dock or args.bindings or args.capture_session
    dock=args.dock if explicit else (True if args.yes else ask('Apply the floating dock styling?',True))
    bindings=args.bindings if explicit else (True if args.yes else ask('Apply SUPER+TAB and SUPER+grave focus bindings?',True))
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
    changes=build_changes(home,state,dock,bindings,snapshot)
    before={path:path.read_bytes() if path.exists() else None for path,_,_ in changes}
    print('\nFloating desktop refinements for Omarchy '+version)
    if dock:
        print('  Dock: theme background at 50%, 10px outer padding, window border/radius, accent icons and Themify artwork')
    if bindings:
        print('  SUPER+TAB: current-workspace windows; SUPER+grave: same-app windows across workspaces')
    print('  Files: '+str(len(changes))+'; originals are backed up before changes')
    if args.dry_run:
        for path,_,_ in changes:print('  '+str(path))
        print('Dry run: nothing changed.');return
    if not changes or not (args.yes or ask('Apply these refinements and reload the affected desktop components?')):
        print('No changes made.');return
    required=(['hyprctl','luac'] if bindings or session else []) + (['omarchy-shell'] if dock else []) + (['uwsm-app'] if session else [])
    missing=[tool for tool in required if not shutil.which(tool)]
    if missing:
        raise ValueError('Missing required tools: '+', '.join(missing))
    if any((path.read_bytes() if path.exists() else None)!=content for path,content in before.items()):
        raise ValueError('Configuration changed while the preview was open. Run again to preserve those edits.')
    backup=apply(changes,home,state,dock,bindings or session)
    print('Applied. Backup: '+str(backup))
    print('Undo: '+str(ASSETS.parent/'floating-desktop-refinements.sh')+' --restore '+str(backup))
    return 0


if __name__=='__main__':
    try:
        sys.exit(main() or 0)
    except (KeyboardInterrupt, EOFError):
        sys.exit('Cancelled.')
    except (OSError,ValueError,RuntimeError,ImportError,subprocess.SubprocessError) as error:
        sys.exit('Floating desktop refinements: '+str(error))
