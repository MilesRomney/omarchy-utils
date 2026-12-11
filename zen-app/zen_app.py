#!/usr/bin/env python3
"""Profile-sharing Zen app launchers and their restricted native messaging host."""
import argparse
import configparser
import hashlib
import html
import ipaddress
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

ADDON_ID = 'zen-app@omarchyutils.local'
HOST_NAME = 'io.omarchyutils.zen_app'
ROOT = Path(__file__).resolve().parent


def data_dir():
    return Path(os.environ.get('XDG_DATA_HOME', Path.home() / '.local/share')) / 'zen-app'


def runtime_dir():
    base = Path(os.environ.get('XDG_RUNTIME_DIR',
                Path(os.environ.get('XDG_STATE_HOME', Path.home() / '.local/state'))))
    path = base / 'zen-app'
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink() or path.stat().st_uid != os.getuid():
        raise ValueError('Unsafe Zen App runtime directory')
    path.chmod(0o700)
    return path


def atomic_write(path, text, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix='.zen-app-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as out:
            out.write(text)
            out.flush()
            os.fsync(out.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def profiles():
    """Discover registered native Zen profiles, respecting both Linux layouts."""
    config = Path(os.environ.get('XDG_CONFIG_HOME', Path.home() / '.config'))
    roots = [config / 'zen', Path.home() / '.zen']
    found = {}
    for root in roots:
        ini = configparser.ConfigParser(interpolation=None)
        ini.read(root / 'profiles.ini')
        for section in ini.sections():
            if not section.startswith('Profile') or not ini.has_option(section, 'Path'):
                continue
            path = Path(ini[section]['Path']).expanduser()
            if ini[section].get('IsRelative', '1') == '1':
                path = root / path
            path = path.resolve()
            if path.is_dir():
                found.setdefault(str(path), {'name': ini[section].get('Name', section),
                                             'path': str(path)})
    return list(found.values())


def choose_profile(selector=None):
    available = profiles()
    if selector and selector != 'ask':
        matches = [p for p in available if selector in (p['name'], p['path'])]
        if len(matches) != 1:
            raise ValueError('Profile missing or ambiguous; run zen-app profiles')
        return matches[0]
    if not available:
        raise ValueError('No native Zen profiles found. Start Zen once first. Flatpak is not supported.')
    if len(available) == 1:
        return available[0]
    labels = [f"{p['name']} — {p['path']}" for p in available]
    if shutil.which('zenity') and (os.environ.get('WAYLAND_DISPLAY') or os.environ.get('DISPLAY')):
        result = subprocess.run(['zenity', '--list', '--title=Choose a Zen profile',
                                 '--column=Profile', '--width=780', '--height=360', *labels],
                                text=True, capture_output=True)
        if result.returncode:
            raise KeyboardInterrupt
        selected = result.stdout.strip()
    elif sys.stdin.isatty() and shutil.which('gum'):
        result = subprocess.run(['gum', 'choose', '--header=Choose a Zen profile', '--', *labels],
                                text=True, stdout=subprocess.PIPE)
        if result.returncode:
            raise KeyboardInterrupt
        selected = result.stdout.strip()
    elif sys.stdin.isatty():
        for i, label in enumerate(labels, 1):
            print(f'{i}: {label}')
        selected = labels[int(input('Profile number: ')) - 1]
    else:
        raise ValueError('Multiple profiles: install zenity for the picker, or use --profile NAME')
    if selected not in labels:
        raise ValueError('Invalid profile selection')
    return available[labels.index(selected)]


def web_url(value):
    if not isinstance(value, str) or len(value) > 16384 or '\\' in value or any(c.isspace() or ord(c) < 32 for c in value):
        raise ValueError('Invalid URL')
    parsed = urlsplit(value)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError('Use an http:// or https:// URL without embedded credentials')
    parsed.port  # Validate the port before writing a launcher.
    return value


def origin(value):
    parsed = urlsplit(web_url(value))
    host = parsed.hostname.encode('idna').decode().lower()
    if ':' in host:
        host = '[' + host + ']'
    port = parsed.port
    suffix = f':{port}' if port and port != {'http': 80, 'https': 443}[parsed.scheme] else ''
    return f'{parsed.scheme}://{host}{suffix}'


def launch_origins(value):
    """Keep the start hostname and its www counterpart in the same app."""
    initial = origin(value)
    parsed = urlsplit(initial)
    host = parsed.hostname
    try:
        ipaddress.ip_address(host)
        return [initial]
    except ValueError:
        pass
    if '.' not in host or host.endswith('.localhost'):
        return [initial]
    counterpart = host[4:] if host.startswith('www.') else 'www.' + host
    if '.' not in counterpart:
        return [initial]
    suffix = f':{parsed.port}' if parsed.port is not None else ''
    return [initial, f'{parsed.scheme}://{counterpart}{suffix}']


def app_path(app_id):
    if not isinstance(app_id, str) or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,79}', app_id):
        raise ValueError('Invalid app ID')
    return data_dir() / 'apps' / (app_id + '.json')


def read_app(app_id):
    app = json.loads(app_path(app_id).read_text())
    if app.get('id') != app_id or not isinstance(app.get('name'), str):
        raise ValueError('Invalid app definition')
    web_url(app['url'])
    if not isinstance(app.get('origins'), list) or not app['origins']:
        raise ValueError('Missing app origins')
    app['origins'] = [origin(item) for item in app['origins']]
    if origin(app['url']) not in app['origins']:
        raise ValueError('App URL must belong to its allowed origins')
    # Apply to existing app definitions too, without rewriting user files.
    app['origins'] = list(dict.fromkeys(app['origins'] + launch_origins(app['url'])))
    if app.get('external_browser') not in ('zen', 'system'):
        raise ValueError('Invalid external browser')
    return app


def desktop_string(value):
    return str(value).replace('\\', '\\\\').replace('\n', '\\n').replace('\r', '\\r').replace('\t', '\\t')


def desktop_arg(value):
    # Desktop Entry Exec has its own quoting rules; it is not a shell command.
    quoted = str(value).replace('%', '%%')
    quoted = re.sub(r'([\\"`$])', r'\\\1', quoted)
    return '"' + desktop_string(quoted) + '"'


def desktop_dir():
    return data_dir().parent / 'applications'


def refresh_desktop():
    if shutil.which('update-desktop-database'):
        subprocess.run(['update-desktop-database', str(desktop_dir())],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def create_app(args):
    name = args.name or input('App name: ').strip()
    url = args.url or input('App URL: ').strip()
    if not name or len(name) > 120 or any(ord(c) < 32 for c in name):
        raise ValueError('Use an app name of 1–120 characters without control characters')
    if not urlsplit(url).scheme:
        url = 'https://' + url
    web_url(url)
    slug = re.sub('[^a-z0-9]+', '-', name.lower()).strip('-')[:55] or 'app'
    app_id = slug + '-' + hashlib.sha256((name + '\0' + url).encode()).hexdigest()[:8]
    path = app_path(app_id)
    if path.exists():
        raise ValueError(f'App already exists: {app_id}; remove it first to replace it')
    # By default choose at launch, so newly added/removed profiles are reflected.
    profile = choose_profile(args.profile)['path'] if args.profile else 'ask'
    icon = args.icon or 'zen-browser'
    if any(ord(c) < 32 for c in icon):
        raise ValueError('Invalid icon')
    if '/' in icon:
        icon_path = Path(icon).expanduser().resolve()
        if not icon_path.is_file() or icon_path.suffix.lower() not in ('.png', '.svg', '.ico', '.webp', '.jpg', '.jpeg'):
            raise ValueError('Icon must be an existing image file or an icon theme name')
        destination = data_dir() / 'icons' / (app_id + icon_path.suffix.lower())
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(icon_path, destination)
        icon = str(destination)
    app = {'id': app_id, 'name': name, 'url': url, 'profile': profile,
           'origins': list(dict.fromkeys(launch_origins(url) + [origin(v) for v in args.allow_origin])),
           'external_browser': args.external_browser, 'icon': icon}
    atomic_write(path, json.dumps(app, indent=2) + '\n')
    command = str(ROOT / 'zen-app')
    desktop = ('[Desktop Entry]\nType=Application\nVersion=1.0\n'
               f'Name={desktop_string(name)} (Zen App)\n'
               f'Comment={desktop_string(url)}\n'
               f'Exec={desktop_arg(command)} launch {app_id}\n'
               f'Icon={desktop_string(icon)}\nTerminal=false\nCategories=Network;\n'
               'StartupNotify=true\nX-OmarchyUtils-ZenApp=true\n')
    atomic_write(desktop_dir() / ('zen-app-' + app_id + '.desktop'), desktop, 0o644)
    refresh_desktop()
    print(f'Created {name} (Zen App)\nApp ID: {app_id}\nRun: zen-app launch {app_id}')


def zen_binary():
    for name in ('zen-browser', 'zen', 'zen-bin'):
        if executable := shutil.which(name):
            return executable
    raise ValueError('Native Zen Browser is required; install zen-browser-bin first')


def token_path(token, suffix='json'):
    if not isinstance(token, str) or not re.fullmatch('[a-f0-9]{64}', token):
        raise ValueError('Invalid launch token')
    return runtime_dir() / (token + '.' + suffix)


def pending_request(token):
    path = token_path(token)
    if path.is_symlink() or path.stat().st_uid != os.getuid():
        raise ValueError('Invalid launch request ownership')
    request = json.loads(path.read_text())
    if not 0 <= time.time() - request['created'] < 180:
        raise ValueError('Launch request expired')
    return request


def native_request(message):
    if not isinstance(message, dict):
        raise ValueError('Expected a JSON object')
    operation = message.get('op')
    if operation == 'ping':
        return {'ok': True, 'version': 1}
    if operation == 'claim':
        token = message.get('token')
        request = pending_request(token)
        # O_EXCL makes even simultaneous replay attempts fail.
        fd = os.open(token_path(token, 'claimed'), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        if request['app_id'] is None:
            return {'ok': True, 'setup': True}
        return {'ok': True, 'app': read_app(request['app_id'])}
    if operation == 'complete':
        token = message.get('token')
        pending_request(token)
        if not token_path(token, 'claimed').exists():
            raise ValueError('Launch request was not claimed')
        result = {'ok': message.get('ok') is True,
                  'error': str(message.get('error', ''))[:1000]}
        atomic_write(token_path(token, 'result'), json.dumps(result))
        return {'ok': True}
    if operation == 'external':
        app = read_app(message.get('app_id'))
        url = web_url(message.get('url'))
        if app['external_browser'] == 'zen':
            return {'ok': True, 'target': 'zen'}
        # xdg-open can send URLs back to the last active app popup in Zen.
        # Select a normal window explicitly when the default browser is Zen.
        resolved = ''
        if shutil.which('omarchy-cmd-default-browser'):
            result = subprocess.run(['omarchy-cmd-default-browser'], capture_output=True,
                                    text=True, timeout=5)
            resolved = result.stdout.strip()
        if not resolved and shutil.which('xdg-mime'):
            result = subprocess.run(['xdg-mime', 'query', 'default', 'x-scheme-handler/https'],
                                    capture_output=True, text=True, timeout=5)
            resolved = result.stdout.strip()
        if re.search(r'(^|[._-])zen([._-]|$)', resolved.lower()):
            return {'ok': True, 'target': 'zen'}
        if not shutil.which('xdg-open'):
            raise ValueError('xdg-open is missing')
        subprocess.Popen(['xdg-open', url], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
        return {'ok': True, 'target': 'system'}
    raise ValueError('Unknown native operation')


def native_main():
    """One framed message per invocation; never send logs on stdout."""
    def read_exact(count):
        data = b''
        while len(data) < count:
            chunk = sys.stdin.buffer.read(count - len(data))
            if not chunk:
                raise ValueError('Truncated native message')
            data += chunk
        return data
    try:
        size = struct.unpack('=I', read_exact(4))[0]
        if size > 65536:
            raise ValueError('Native message too large')
        response = native_request(json.loads(read_exact(size)))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        response = {'ok': False, 'error': str(error)}
    encoded = json.dumps(response).encode()
    sys.stdout.buffer.write(struct.pack('=I', len(encoded)) + encoded)
    sys.stdout.buffer.flush()


def launch(app_id=None, selector=None, timeout=90):
    app = read_app(app_id) if app_id else None
    profile = choose_profile(selector or (app['profile'] if app else None))
    executable = zen_binary()
    token = secrets.token_hex(32)
    atomic_write(token_path(token), json.dumps({'created': time.time(), 'app_id': app_id}))
    xpi = ROOT / 'zen-app.xpi'
    if xpi.is_file() and not (ROOT / 'unsigned-build').exists():
        instructions = f'''<p>Install the signed helper in this Zen profile:</p>
<ol><li>Open <code>about:addons</code>, choose the gear menu, then
<strong>Install Add-on From File</strong>.</li><li>Select
<code>{html.escape(str(xpi))}</code> (or <a href="/{token}/zen-app.xpi">download it here</a>).</li>
<li>Approve its permissions, then reload this page or launch the app again.</li></ol>'''
    else:
        instructions = f'''<p><strong>This is an unsigned development build.</strong>
Normal add-on installation will reject it with “has not been verified”.
Use the temporary loader to try it without changing signature settings:</p>
<ol><li>Open <code>about:debugging#/runtime/this-firefox</code> in this profile.</li>
<li>Choose <strong>Load Temporary Add-on</strong>.</li>
<li>Select <code>{html.escape(str(ROOT / 'extension' / 'manifest.json'))}</code>.</li>
<li>Reload this setup page, or launch the app again.</li></ol>
<p>The temporary helper lasts until Zen exits. For persistent installation, use a
Mozilla-signed build. See the utility README for signing and local unsigned installation.
Zen App does not change signature verification settings.</p>'''
    title = 'Zen App setup' if app is None else 'Opening ' + app['name']
    page = f'''<!doctype html><meta charset="utf-8"><title>{html.escape(title)}</title>
<style>body{{font:18px system-ui;max-width:740px;margin:8vh auto;padding:24px;line-height:1.6;
color-scheme:light dark}}code{{font-size:.9em}}a{{color:#8ab4ff}}</style>
<h1>{html.escape(title)}</h1><p id="status">Connecting to the Zen App helper…</p>
{instructions}
<p>Your selected profile: <strong>{html.escape(profile['name'])}</strong>.</p>'''

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            # Reject DNS rebinding and unrelated paths. Only a random loopback port is exposed.
            if self.headers.get('Host') != f'127.0.0.1:{self.server.server_port}':
                self.send_error(403)
                return
            if self.path == f'/zen-app/{token}':
                body, mime = page.encode(), 'text/html; charset=utf-8'
            elif self.path == f'/{token}/zen-app.xpi' and xpi.is_file():
                body, mime = xpi.read_bytes(), 'application/octet-stream'
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header('Content-Type', mime)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.end_headers()
            self.wfile.write(body)

    try:
        with HTTPServer(('127.0.0.1', 0), Handler) as server:
            server.timeout = 0.2
            url = f'http://127.0.0.1:{server.server_port}/zen-app/{token}'
            browser_process = subprocess.Popen([executable, '--profile', profile['path'], '--new-tab', url],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=None if os.environ.get('ZEN_APP_DEBUG') else subprocess.DEVNULL,
                             start_new_session=True)
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                server.handle_request()
                result_path = token_path(token, 'result')
                if result_path.exists():
                    result = json.loads(result_path.read_text())
                    if not result['ok']:
                        raise ValueError('Zen helper: ' + result['error'])
                    print('Helper connected.' if app is None else f"Opened {app['name']} in {profile['name']}")
                    return
                if browser_process.poll() not in (None, 0):
                    raise ValueError(f"Zen could not open profile {profile['name']}. Run with ZEN_APP_DEBUG=1 for browser diagnostics.")
            raise ValueError('Zen App helper did not respond. Install it in the selected profile using zen-app setup, then launch again.')
    finally:
        for suffix in ('json', 'claimed', 'result'):
            token_path(token, suffix).unlink(missing_ok=True)


def doctor():
    print('Zen:', zen_binary())
    print('Profiles:', len(profiles()))
    for profile in profiles():
        print(f"  {profile['name']}: {profile['path']}")
    path = Path.home() / '.mozilla/native-messaging-hosts' / (HOST_NAME + '.json')
    print('Native host:', 'installed' if path.is_file() else 'MISSING (run installer)')
    print('Extension package:', 'present' if (ROOT / 'zen-app.xpi').is_file() else 'MISSING')
    print('Run zen-app setup to check the extension connection in a selected profile.')


def main():
    if sys.argv[1:] == ['native']:
        native_main()
        return
    parser = argparse.ArgumentParser(prog='zen-app', description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    create = sub.add_parser('create', help='Create a launcher (interactive without arguments)')
    create.add_argument('name', nargs='?')
    create.add_argument('url', nargs='?')
    create.add_argument('--icon', help='Icon theme name or local image; defaults to Zen')
    create.add_argument('--profile', help='Pin a registered profile by name or absolute path')
    create.add_argument('--allow-origin', action='append', default=[], help='Additional exact origin to keep in the app (repeatable)')
    create.add_argument('--external-browser', choices=['system', 'zen'], default='system')
    run = sub.add_parser('launch')
    run.add_argument('id')
    run.add_argument('--profile')
    run.add_argument('--timeout', type=int, default=90)
    setup = sub.add_parser('setup', help='Open helper setup/check in an existing profile')
    setup.add_argument('--profile')
    setup.add_argument('--timeout', type=int, default=180)
    sub.add_parser('profiles')
    sub.add_parser('list')
    sub.add_parser('doctor')
    remove = sub.add_parser('remove')
    remove.add_argument('id')
    args = parser.parse_args()
    try:
        if args.command == 'create':
            create_app(args)
        elif args.command in ('launch', 'setup'):
            launch(getattr(args, 'id', None), args.profile, args.timeout)
        elif args.command == 'profiles':
            print(json.dumps(profiles(), indent=2))
        elif args.command == 'list':
            for path in sorted((data_dir() / 'apps').glob('*.json')):
                app = read_app(path.stem)
                print(f"{app['id']}\t{app['name']}\t{app['url']}")
        elif args.command == 'remove':
            app = read_app(args.id)
            app_path(args.id).unlink()
            (desktop_dir() / ('zen-app-' + args.id + '.desktop')).unlink(missing_ok=True)
            for path in (data_dir() / 'icons').glob(args.id + '.*'):
                path.unlink()
            refresh_desktop()
            print(f"Removed {app['name']}; its Zen profile was preserved.")
        elif args.command == 'doctor':
            doctor()
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, ValueError, KeyError, IndexError, configparser.Error, subprocess.SubprocessError) as error:
        print('Zen App: ' + str(error), file=sys.stderr)
        if not sys.stderr.isatty() and shutil.which('notify-send'):
            subprocess.run(['notify-send', '--app-name=Zen App', '--', 'Zen App', str(error)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        sys.exit(1)


if __name__ == '__main__':
    main()
