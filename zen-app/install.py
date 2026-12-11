#!/usr/bin/env python3
"""User-scoped installation. Existing browser profiles are never edited."""
import argparse
import json
import os
from pathlib import Path
import shutil
import sys
import zipfile

from zen_app import ADDON_ID, HOST_NAME, atomic_write, data_dir, desktop_arg, desktop_dir, refresh_desktop

SOURCE = Path(__file__).resolve().parent


def build_xpi(output):
    with zipfile.ZipFile(output, 'w', zipfile.ZIP_DEFLATED) as archive:
        for path in sorted((SOURCE / 'extension').glob('*')):
            if path.is_file():
                archive.write(path, path.name)


def manager_desktop(binary):
    return ('[Desktop Entry]\nType=Application\nVersion=1.0\n'
            'Name=Create Zen App\nComment=Create a Zen app using an existing browser profile\n'
            f'Exec={desktop_arg(binary)} create\n'
            'Icon=zen-browser\nTerminal=true\nCategories=Network;\n'
            'X-OmarchyUtils-ZenApp=true\n')


def install(signed_xpi=None):
    target = data_dir() / 'lib'
    bin_dir = Path.home() / '.local/bin'
    link = bin_dir / 'zen-app'
    # Never replace an unrelated command, even when it happens to be a symlink.
    if link.exists() or link.is_symlink():
        if not link.is_symlink() or link.resolve() != (target / 'zen-app').resolve():
            raise ValueError(f'{link} already exists and is not managed by Zen App')
    native_path = Path.home() / '.mozilla/native-messaging-hosts' / (HOST_NAME + '.json')
    native = {'name': HOST_NAME, 'description': 'Omarchy Utils Zen App helper',
              'path': str(target / 'zen-app-native'), 'type': 'stdio', 'allowed_extensions': [ADDON_ID]}
    if native_path.exists():
        previous = json.loads(native_path.read_text())
        if previous.get('path') != native['path'] or previous.get('allowed_extensions') != [ADDON_ID]:
            raise ValueError(f'Refusing to overwrite another native host at {native_path}')
    manager_path = desktop_dir() / 'zen-app-create.desktop'
    if manager_path.exists() and 'X-OmarchyUtils-ZenApp=true' not in manager_path.read_text():
        raise ValueError(f'Refusing to overwrite another launcher at {manager_path}')
    if signed_xpi:
        with zipfile.ZipFile(signed_xpi) as archive:
            manifest = json.loads(archive.read('manifest.json'))
            addon_id = manifest.get('browser_specific_settings', {}).get('gecko', {}).get('id')
            if addon_id != ADDON_ID:
                raise ValueError('Signed XPI has the wrong add-on ID')
            if not any(name.upper() == 'META-INF/MOZILLA.RSA' for name in archive.namelist()):
                raise ValueError('XPI does not contain a Mozilla signature (Zen verifies it at installation)')
    target.mkdir(parents=True, exist_ok=True)
    bin_dir.mkdir(parents=True, exist_ok=True)
    for name in ('zen_app.py', 'zen-app', 'zen-app-native'):
        shutil.copy2(SOURCE / name, target / name)
    for name in ('zen-app', 'zen-app-native'):
        (target / name).chmod(0o755)
    # Keep an unpacked copy available for temporary development installation.
    shutil.copytree(SOURCE / 'extension', target / 'extension', dirs_exist_ok=True)
    if signed_xpi:
        if signed_xpi.resolve() != (target / 'zen-app.xpi').resolve():
            shutil.copyfile(signed_xpi, target / 'zen-app.xpi')
    elif not (target / 'zen-app.xpi').exists() or (target / 'unsigned-build').exists():
        build_xpi(target / 'zen-app.xpi')
    # A subsequent ordinary reinstall must not replace an installed signed XPI.
    if signed_xpi:
        (target / 'unsigned-build').unlink(missing_ok=True)
    elif not (target / 'unsigned-build').exists():
        with zipfile.ZipFile(target / 'zen-app.xpi') as archive:
            if not any(name.upper() == 'META-INF/MOZILLA.RSA' for name in archive.namelist()):
                atomic_write(target / 'unsigned-build', 'Unsigned local development build\n')
    if not link.is_symlink():
        link.symlink_to(target / 'zen-app')
    atomic_write(native_path, json.dumps(native, indent=2) + '\n')
    atomic_write(manager_path, manager_desktop(target / 'zen-app'), 0o644)
    refresh_desktop()
    print(f'Installed Zen App to {target}')
    print('Open “Create Zen App” from the app launcher, or run zen-app create.')
    print('Install the helper once in each profile you use: zen-app setup')
    print(f'Extension: {target / "zen-app.xpi"}')
    if (target / 'unsigned-build').exists():
        print('Bundled XPI is unsigned: use temporary loading for a trial, or see zen-app/README.md for persistent setup.')
    print('Browser profiles, preferences and existing Web Apps were not modified.')


def uninstall():
    target = data_dir() / 'lib'
    link = Path.home() / '.local/bin/zen-app'
    if link.is_symlink() and link.resolve() == (target / 'zen-app').resolve():
        link.unlink()
    native_path = Path.home() / '.mozilla/native-messaging-hosts' / (HOST_NAME + '.json')
    if native_path.is_file():
        native = json.loads(native_path.read_text())
        if native.get('path') == str(target / 'zen-app-native'):
            native_path.unlink()
    for path in desktop_dir().glob('zen-app-*.desktop'):
        if 'X-OmarchyUtils-ZenApp=true' in path.read_text():
            path.unlink()
    if target.is_dir():
        shutil.rmtree(target)
    refresh_desktop()
    print('Uninstalled Zen App. App definitions/icons were retained for reinstallation.')
    print('Remove “Zen App — Omarchy Utils” from about:addons in each profile.')
    print('If you manually disabled signature verification, restore xpinstall.signatures.required=true.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--uninstall', action='store_true')
    parser.add_argument('--signed-xpi', type=Path, help='Use a Mozilla-signed build with the bundled extension ID')
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error('Run as your desktop user, without sudo')
    try:
        if args.uninstall:
            uninstall()
        else:
            install(args.signed_xpi)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as error:
        sys.exit('Zen App installation failed: ' + str(error))


if __name__ == '__main__':
    main()
