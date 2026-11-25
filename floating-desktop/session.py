#!/usr/bin/python3
"""Capture launchable applications and restore their workspace placement at login."""
import argparse
import configparser
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time


def clients():
    result = subprocess.run(['hyprctl', '-j', 'clients'], capture_output=True, text=True, timeout=5, check=True)
    value = json.loads(result.stdout)
    if not isinstance(value, list):
        raise ValueError('Hyprland returned an invalid window list')
    return value


def desktop_entries(data_roots=None):
    roots = data_roots or [Path(os.environ.get('XDG_DATA_HOME', str(Path.home()/'.local/share'))),
                           *map(Path, os.environ.get('XDG_DATA_DIRS', '/usr/local/share:/usr/share').split(':'))]
    found = {}
    for root in roots:
        directory = root/'applications'
        if not directory.is_dir():
            continue
        for path in sorted(directory.rglob('*.desktop')):
            identifier = str(path.relative_to(directory))[:-8].replace('/', '-')
            if identifier in found:
                continue
            parser = configparser.ConfigParser(interpolation=None, strict=False)
            parser.optionxform = str
            try:
                parser.read(path, encoding='utf-8')
                group = parser['Desktop Entry']
            except (OSError, UnicodeError, configparser.Error, KeyError):
                continue
            # Reserve masked IDs so a lower-precedence packaged launcher cannot
            # resurrect an application the user has explicitly hidden.
            found[identifier] = None
            if group.get('Hidden', '').lower() == 'true' or group.get('Type') != 'Application':
                continue
            found[identifier] = {'id': identifier, 'name': group.get('Name', identifier), 'file': str(path),
                                 'class': group.get('StartupWMClass', ''), 'exec': group.get('Exec', '')}
    return [value for value in found.values() if value]


def aliases(entry):
    # Exec is used only as an identity hint, never evaluated to capture a shell
    # command, terminal job, document, browser tab, or process environment.
    import shlex
    result = {entry['id'].lower(), entry['class'].lower()}
    try:
        words = shlex.split(entry['exec'])
        while words and (words[0] == 'env' or '=' in words[0]):
            words.pop(0)
        if words:
            result.add(Path(words[0]).name.lower())
    except ValueError:
        pass
    for game in re.findall(r'steam://(?:rungameid|run)/(\d+)', entry['exec']):
        result.add('steam_app_' + game)
    return result - {''}


def capture(windows, entries):
    applications, skipped, seen = [], [], set()
    for window in windows:
        klass = str(window.get('class') or '')
        workspace = str(window.get('workspace', {}).get('name') or '')
        if not window.get('mapped', True) or window.get('hidden') or not klass or not workspace:
            continue
        if any(ord(c) < 32 for c in klass + workspace):
            skipped.append({'class': klass, 'workspace': workspace, 'reason': 'Unsupported control characters'})
            continue
        key = (klass, workspace)
        if key in seen:
            continue
        seen.add(key)
        ranked = []
        identity = {klass.lower(), str(window.get('initialClass') or '').lower()} - {''}
        for entry in entries:
            score = 0
            if entry['class'].lower() in identity:
                score += 100
            if entry['id'].lower() in identity:
                score += 90
            if identity & aliases(entry):
                score += 40
            if score:
                ranked.append((score, entry))
        best = max((score for score, _ in ranked), default=0)
        candidates = [entry for score, entry in ranked if score == best]
        if len(candidates) != 1:
            skipped.append({'class': klass, 'workspace': workspace,
                            'reason': 'No unique desktop launcher', 'candidates': candidates})
            continue
        entry = candidates[0]
        applications.append({'class': klass, 'workspace': workspace, 'desktopId': entry['id'], 'name': entry['name']})
    return {'format': 1, 'applications': applications}, skipped


def valid_snapshot(snapshot):
    if snapshot.get('format') != 1 or not isinstance(snapshot.get('applications'), list):
        raise ValueError('Unsupported startup snapshot')
    if len(snapshot['applications']) > 512:
        raise ValueError('Startup snapshot has too many applications')
    for app in snapshot['applications']:
        for key in ['class', 'workspace', 'desktopId']:
            value = app.get(key)
            if not isinstance(value, str) or not value or len(value) > 1024 or any(ord(c) < 32 for c in value):
                raise ValueError('Invalid startup snapshot field: ' + key)
        if '/' in app['desktopId'] or '\\' in app['desktopId'] or app['desktopId'] in ('.', '..'):
            raise ValueError('Invalid desktop launcher ID')
    return snapshot['applications']


def assign(applications, windows):
    """Match each class/workspace pair once, preferring already correct windows."""
    available = [w for w in windows if w.get('mapped', True) and not w.get('hidden')]
    used, assigned = set(), {}
    for exact in [True, False]:
        for index, app in enumerate(applications):
            if index in assigned:
                continue
            for window in available:
                address = str(window.get('address', ''))
                if address in used or not re.fullmatch(r'0x[0-9a-fA-F]+', address):
                    continue
                if window.get('class') != app['class']:
                    continue
                if exact and window.get('workspace', {}).get('name') != app['workspace']:
                    continue
                assigned[index] = window
                used.add(address)
                break
    return assigned


def move_expression(address, workspace):
    if not re.fullmatch(r'0x[0-9a-fA-F]+', address) or any(ord(c) < 32 for c in workspace):
        raise ValueError('Invalid window placement')
    quote = lambda value: json.dumps(value, ensure_ascii=False)
    return 'hl.dispatch(hl.dsp.window.move({ workspace = ' + quote(workspace) + ', follow = false, window = ' + quote('address:' + address) + ' }))'


def desktop_info_type():
    import gi
    try:
        gi.require_version('GioUnix', '2.0')
        from gi.repository import GioUnix
        return GioUnix.DesktopAppInfo
    except (ImportError, ValueError):
        from gi.repository import Gio
        return Gio.DesktopAppInfo


def launch_desktop(identifier, extra_window):
    info = desktop_info_type().new(identifier + '.desktop')
    if info is None:
        raise ValueError('Desktop launcher no longer exists: ' + identifier)
    if extra_window:
        action = next((a for a in info.list_actions() if a.lower().replace('_', '-') in ['new-window', 'newwindow', 'new-blank-window']), None)
        if action:
            info.launch_action(action, None)
            return
    if not info.launch([], None):
        raise RuntimeError('Could not launch ' + identifier)


def restore(snapshot, timeout=90, read_clients=clients, spawn=subprocess.Popen, move=subprocess.run, sleep=time.sleep):
    applications = valid_snapshot(snapshot)
    if not applications:
        return
    deadline = time.monotonic() + timeout
    while True:
        try:
            windows = read_clients()
            break
        except (OSError, ValueError, subprocess.SubprocessError):
            if time.monotonic() >= deadline:
                raise RuntimeError('Hyprland IPC did not become available')
            sleep(0.25)
    assigned = assign(applications, windows)
    started_classes = {w.get('class') for w in windows}
    this_file = str(Path(__file__).resolve())
    for index, app in enumerate(applications):
        if index in assigned:
            continue
        argv = ['uwsm-app', '--', '/usr/bin/python3', this_file, 'launch', '--desktop-id', app['desktopId']]
        if app['class'] in started_classes:
            argv.append('--new-window')
        spawn(argv, stdout=subprocess.DEVNULL, stderr=None, start_new_session=True)
        started_classes.add(app['class'])
    pending = list(applications)
    while time.monotonic() < deadline:
        windows = read_clients()
        assigned = assign(applications, windows)
        pending = []
        for index, app in enumerate(applications):
            window = assigned.get(index)
            if not window:
                pending.append(app)
                continue
            if window.get('workspace', {}).get('name') != app['workspace']:
                pending.append(app)
                move(['hyprctl', 'eval', move_expression(window['address'], app['workspace'])],
                     check=True, capture_output=True, text=True, timeout=5)
        if not pending:
            return
        sleep(0.5)
    missing = ', '.join(f"{app.get('name',app['class'])} → {app['workspace']}" for app in pending)
    raise RuntimeError('Startup restore timed out: ' + missing)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    restore_parser = sub.add_parser('restore')
    restore_parser.add_argument('--snapshot', type=Path, required=True)
    restore_parser.add_argument('--check', action='store_true')
    launch_parser = sub.add_parser('launch')
    launch_parser.add_argument('--desktop-id', required=True)
    launch_parser.add_argument('--new-window', action='store_true')
    args = parser.parse_args()
    if args.command == 'launch':
        launch_desktop(args.desktop_id, args.new_window)
    else:
        snapshot = json.loads(args.snapshot.read_text())
        valid_snapshot(snapshot)
        if args.check:
            print(json.dumps(snapshot, ensure_ascii=False, indent=2))
        else:
            restore(snapshot)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError, ImportError, subprocess.SubprocessError) as error:
        sys.exit('Startup app restore: ' + str(error))
