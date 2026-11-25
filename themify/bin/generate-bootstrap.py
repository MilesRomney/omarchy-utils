#!/usr/bin/python3
"""Build one portable theme library with the installed agy CLI via Themify.

Workers have separate desktop fixtures, state, data and job directories. Only
validated exports are merged, and publication never changes desktop launchers.
"""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import threading


def run(binary, args, env=None):
    completed = subprocess.run([str(binary), *args], env=env, text=True, capture_output=True)
    if completed.returncode:
        raise RuntimeError(completed.stderr[-2000:] or completed.stdout[-2000:])
    return json.loads(completed.stdout)


def resolved_provider(executable):
    provider = Path(executable)
    # A mise shim consults its trust/config state again after XDG isolation.
    # Resolve it in the user's host environment before creating workers.
    if provider.parent.name == 'shims' and provider.parent.parent.name == 'mise':
        mise = shutil.which('mise')
        if not mise:
            raise RuntimeError('Cannot resolve the agy mise shim: mise is unavailable')
        result = subprocess.run([mise, 'which', 'agy'], text=True, capture_output=True)
        if result.returncode:
            raise RuntimeError('Cannot resolve agy before worker isolation: ' + result.stderr.strip())
        provider = Path(result.stdout.strip())
    if not provider.is_file() or not os.access(provider, os.X_OK):
        raise RuntimeError('The resolved agy executable is unavailable: ' + str(provider))
    return str(provider.resolve())


def entry_text(app):
    def value(key):
        return str(app.get(key, '')).replace('\r', ' ').replace('\n', ' ')
    return '[Desktop Entry]\nType=Application\nExec=true\nName=' + value('name') + '\nIcon=' + value('iconFile') + '\n'


@contextmanager
def output_lock(output):
    state = Path(os.environ.get('XDG_STATE_HOME', str(Path.home()/'.local/state')))
    locks = state/'themify/bootstrap-locks'
    locks.mkdir(parents=True, exist_ok=True)
    name = hashlib.sha256(str(output).encode()).hexdigest() + '.lock'
    with (locks/name).open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('theme', help='One Omarchy theme slug; the desktop is not switched')
    parser.add_argument('--yes', action='store_true', help='Confirm account usage and cache/bootstrap writes')
    parser.add_argument('--jobs', type=int, choices=range(1, 5), default=3)
    parser.add_argument('--work-dir', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not args.yes:
        parser.error('--yes is required: generation uses your Antigravity account')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', args.theme):
        parser.error('Invalid theme slug')
    root = Path(__file__).resolve().parents[1]
    binary = root / 'build/themify'
    if not binary.is_file():
        raise RuntimeError('Run bin/build first')
    output = (args.output or root / 'bootstraps' / args.theme).resolve()
    if output.name != args.theme:
        raise RuntimeError("The --output directory basename must match the theme slug")
    with output_lock(output):
        build(args, root, binary, output)


def build(args, root, binary, output):
    if output.exists():
        raise RuntimeError(f'Output already exists: {output}. Choose a new --output directory.')
    work = (args.work_dir or root / 'work' / ('bootstrap-' + args.theme)).resolve()
    work.mkdir(parents=True, exist_ok=True)
    status = run(binary, ['status', '--theme', args.theme, '--provider', 'agy', '--json'])
    if not status.get('cacheKey'):
        raise RuntimeError('Unknown theme')
    if status['provider']['error']:
        raise RuntimeError(status['provider']['error'])
    provider = resolved_provider(status['provider']['executable'])
    found = run(binary, ['inventory', '--theme', args.theme, '--json'])['apps']
    if not found:
        raise RuntimeError('No desktop applications found')
    # Capture the already validated library, including drawings for absent apps.
    seed = work / 'seed' / args.theme
    run(binary, ['bootstrap', 'export', '--yes', '--theme', args.theme, '--directory', str(seed), '--json'])
    seed_record = json.loads((seed / 'theme.json').read_text())
    known = {icon['id'] for icon in seed_record['icons']}
    pending = [app for app in found if app['id'] not in known]
    print(f'{args.theme}: {len(known)} ready, {len(pending)} to draw with agy', flush=True)
    groups = [pending[i::args.jobs] for i in range(args.jobs)]
    processes = []
    process_lock = threading.Lock()
    stopping = threading.Event()

    def worker(number, apps):
        if not apps:
            return None
        base = work / f'worker-{number}'
        desktops = base / 'system/applications'
        desktops.mkdir(parents=True, exist_ok=True)
        # A resumed run can have a different partition after new apps arrive.
        for old in desktops.glob('*.desktop'):
            old.unlink()
        for app in apps:
            identifier = app['id']
            if '/' in identifier or '\\' in identifier or identifier in ('.', '..'):
                raise RuntimeError('Unsafe desktop ID')
            (desktops / (identifier + '.desktop')).write_text(entry_text(app))
        current = base / 'current'
        (current / 'theme').mkdir(parents=True, exist_ok=True)
        (current / 'theme.name').write_text(args.theme + '\n')
        (current / 'theme/colors.toml').write_text(seed_record['colors'])
        # Resolve custom themes before isolating the worker's config. Its
        # frozen palette and wallpaper do not depend on desktop theme switches.
        wallpaper = status.get('wallpaper')
        background = current / 'background'
        background.unlink(missing_ok=True)
        if wallpaper and Path(wallpaper).is_file():
            background.symlink_to(wallpaper)
        env = os.environ.copy()
        env.update(XDG_DATA_HOME=str(base / 'data'), XDG_STATE_HOME=str(base / 'state'),
                   XDG_CONFIG_HOME=str(base / 'config'), XDG_DATA_DIRS=str(base / 'system'),
                   THEMIFY_THEME_DIR=str(current), THEMIFY_BOOTSTRAP_DIR=str(base / 'no-bundles'),
                   THEMIFY_AGY=provider)
        with (base / 'result.json').open('w') as out, (base / 'progress.log').open('w') as log:
            with process_lock:
                if stopping.is_set():
                    raise RuntimeError('Bootstrap generation was cancelled')
                process = subprocess.Popen([str(binary), 'generate', '--yes', '--provider', 'agy', '--theme', args.theme, '--json'],
                                           env=env, stdout=out, stderr=log, start_new_session=True)
                processes.append(process)
            code = process.wait()
        if code:
            raise RuntimeError(f'Worker {number} failed; see {base / "progress.log"}')
        result = json.loads((base / 'result.json').read_text())
        if not result.get('ok') or result.get('missing'):
            raise RuntimeError(f'Worker {number} returned an incomplete library')
        exported = base / 'export' / args.theme
        run(binary, ['bootstrap', 'export', '--yes', '--theme', args.theme, '--directory', str(exported), '--json'], env)
        print(f'Worker {number}: {len(apps)} icons ready', flush=True)
        return exported

    sources = [seed]
    pool = ThreadPoolExecutor(max_workers=args.jobs)
    try:
        futures = [pool.submit(worker, index + 1, apps) for index, apps in enumerate(groups)]
        for future in as_completed(futures):
            source = future.result()
            if source:
                sources.append(source)
    finally:
        try:
            with process_lock:
                stopping.set()
                for process in processes:
                    if process.poll() is None:
                        try:
                            os.killpg(process.pid, signal.SIGTERM)
                        except ProcessLookupError:
                            pass  # The worker exited after poll().
        finally:
            pool.shutdown(wait=True, cancel_futures=True)
    after = run(binary, ['status', '--theme', args.theme, '--json'])
    if after['cacheKey'] != status['cacheKey']:
        raise RuntimeError('Theme palette changed; generated artwork is kept in the work directory')
    # Build in a sibling and publish atomically. No absolute host paths or local
    # fingerprint values are included in the portable manifest.
    output.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix='.themify-bootstrap-', dir=output.parent))
    try:
        (stage / 'icons').mkdir()
        icons = {}
        originals = {app['id']: app for app in found}
        for source in sources:
            record = json.loads((source / 'theme.json').read_text())
            if record['colors'] != seed_record['colors'] or record['styleVersion'] != seed_record['styleVersion']:
                raise RuntimeError('Theme palette changed during generation; libraries were kept in work/')
            for icon in record['icons']:
                identifier = icon['id']
                if identifier in icons:
                    continue
                icons[identifier] = icon
                if identifier in originals:
                    icons[identifier] = {'id': identifier, 'name': originals[identifier]['name'],
                                         'originalIcon': Path(originals[identifier]['icon']).name}
                for suffix in ('.svg', '.png'):
                    shutil.copy2(source / 'icons' / (identifier + suffix), stage / 'icons' / (identifier + suffix))
        if not {app['id'] for app in found} <= icons.keys():
            raise RuntimeError('The merged library is incomplete')
        manifest = {**seed_record, 'icons': sorted(icons.values(), key=lambda icon: icon['id'].lower()),
                    'generator': 'Antigravity CLI (agy)'}
        (stage / 'theme.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n')
        # mkdtemp is private by default; published artwork is a shared library.
        stage.chmod(0o755)
        (stage / 'icons').chmod(0o755)
        for asset in stage.rglob('*'):
            if asset.is_file():
                asset.chmod(0o644)
        if output.exists():
            raise RuntimeError('Output appeared during generation; refusing to replace it')
        stage.rename(output)
    finally:
        if stage.exists():
            shutil.rmtree(stage)
    env = {**os.environ, 'THEMIFY_BOOTSTRAP_DIR': str(output.parent)}
    run(binary, ['bootstrap', 'import', '--yes', '--theme', args.theme, '--json'], env)
    print(f'{len(icons)} icons published to {output}; desktop icons unchanged.', flush=True)


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, OSError, ValueError) as error:
        raise SystemExit(str(error))
