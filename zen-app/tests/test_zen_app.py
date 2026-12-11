"""Run with python -m unittest discover -s zen-app/tests."""
import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import zen_app as app
import install


class ZenAppTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.home = Path(self.temporary.name)
        self.env = patch.dict(os.environ, {'HOME': str(self.home),
            'XDG_DATA_HOME': str(self.home / 'data space'),
            'XDG_CONFIG_HOME': str(self.home / 'config'),
            'XDG_STATE_HOME': str(self.home / 'state'),
            'XDG_RUNTIME_DIR': str(self.home / 'runtime')})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.temporary.cleanup()

    def register(self, root, name='Default (release)', path='profile', relative=True):
        profile = root / path if relative else Path(path)
        profile.mkdir(parents=True, exist_ok=True)
        root.mkdir(parents=True, exist_ok=True)
        (root / 'profiles.ini').write_text(
            '[General]\nVersion=2\n[Profile0]\nName=' + name + '\nPath=' + path +
            '\nIsRelative=' + str(int(relative)) + '\n')
        return profile

    def create(self, **kwargs):
        values = dict(name='Test $`% " App', url='https://example.com/app', icon=None,
                      profile=None, allow_origin=[], external_browser='zen')
        values.update(kwargs)
        with contextlib.redirect_stdout(io.StringIO()), patch.object(app, 'refresh_desktop'):
            app.create_app(argparse.Namespace(**values))
        return next((app.data_dir() / 'apps').glob('*.json')).stem

    def ticket(self, app_id=None, age=0):
        token = 'a' * 64
        app.atomic_write(app.token_path(token), json.dumps({'created': time.time() - age, 'app_id': app_id}))
        return token

    def test_profiles_old_and_xdg_layout_deduplicate_and_skip_missing(self):
        old = self.register(self.home / '.zen')
        self.register(self.home / 'config/zen', path=str(old), relative=False)
        self.assertEqual(len(app.profiles()), 1)
        self.assertEqual(app.choose_profile()['path'], str(old))
        old.rmdir()
        self.assertEqual(app.profiles(), [])

    def test_existing_profile_names_spaces_and_percent_are_preserved(self):
        profile = self.register(self.home / '.zen', name='Work % (release)')
        self.assertEqual(app.choose_profile('Work % (release)')['path'], str(profile))
        with self.assertRaises(ValueError):
            app.choose_profile('missing')

    def test_multiple_profiles_prompt_and_cancel_never_falls_back(self):
        self.register(self.home / '.zen', name='One')
        self.register(self.home / 'config/zen', name='Two')
        with patch.object(app.shutil, 'which', return_value='/bin/zenity'), \
             patch.dict(os.environ, {'WAYLAND_DISPLAY': 'test'}), \
             patch.object(app.subprocess, 'run', return_value=subprocess.CompletedProcess([], 1, '', '')):
            with self.assertRaises(KeyboardInterrupt):
                app.choose_profile()

    def test_multiple_profiles_picker_uses_selected_profile(self):
        self.register(self.home / '.zen', name='One')
        second = self.register(self.home / 'config/zen', name='Two')
        selected = f'Two — {second}\n'
        with patch.object(app.shutil, 'which', return_value='/bin/zenity'), \
             patch.dict(os.environ, {'WAYLAND_DISPLAY': 'test'}), \
             patch.object(app.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, selected, '')):
            self.assertEqual(app.choose_profile()['path'], str(second))

    def test_launcher_safe_quoting_and_profiles_are_not_edited(self):
        profile = self.register(self.home / '.zen')
        prefs = profile / 'prefs.js'
        prefs.write_text('// untouched\n')
        app_id = self.create()
        config = app.read_app(app_id)
        self.assertEqual(config['profile'], 'ask')
        desktop = (app.desktop_dir() / ('zen-app-' + app_id + '.desktop')).read_text()
        self.assertIn('Terminal=false', desktop)
        self.assertIn('X-OmarchyUtils-ZenApp=true', desktop)
        self.assertEqual(prefs.read_text(), '// untouched\n')
        self.assertEqual(app.desktop_arg('/tmp/a $`"%\\b'), '"/tmp/a \\\\$\\\\`\\\\"%%\\\\\\\\b"')

    def test_explicit_profile_and_exact_origin_allowlist(self):
        profile = self.register(self.home / '.zen')
        app_id = self.create(profile=str(profile), allow_origin=['https://login.example.com/path'])
        config = app.read_app(app_id)
        self.assertEqual(config['profile'], str(profile))
        self.assertEqual(config['origins'], ['https://example.com', 'https://www.example.com', 'https://login.example.com'])

    def test_existing_apps_accept_www_redirect_without_trusting_other_subdomains(self):
        app_id = self.create(url='https://netflix.com')
        path = app.app_path(app_id)
        legacy = json.loads(path.read_text())
        legacy['origins'] = ['https://netflix.com']
        path.write_text(json.dumps(legacy))
        self.assertEqual(app.read_app(app_id)['origins'], ['https://netflix.com', 'https://www.netflix.com'])
        # Reading normalizes old apps without overwriting their definitions.
        self.assertEqual(json.loads(path.read_text())['origins'], ['https://netflix.com'])

    def test_www_alias_preserves_scheme_port_and_excludes_local_addresses(self):
        for url, expected in [
            ('https://www.example.com:8443/page', ['https://www.example.com:8443', 'https://example.com:8443']),
            ('http://example.com/', ['http://example.com', 'http://www.example.com']),
            ('http://127.0.0.1:8000/', ['http://127.0.0.1:8000']),
            ('http://[::1]:8000/', ['http://[::1]:8000']),
            ('http://localhost:8000/', ['http://localhost:8000']),
            ('http://app.localhost:8000/', ['http://app.localhost:8000']),
        ]:
            with self.subTest(url=url):
                self.assertEqual(app.launch_origins(url), expected)

    def test_url_validation_rejects_shell_protocols_credentials_and_controls(self):
        for url in ['file:///etc/passwd', 'javascript:alert(1)', 'https://u:p@example.com',
                    'https://example.com\nExec=bad', 'https://example.com:invalid']:
            with self.subTest(url=url), self.assertRaises(ValueError):
                app.web_url(url)
        self.assertEqual(app.origin('https://EXAMPLE.com:443/path'), 'https://example.com')
        self.assertEqual(app.origin('http://[::1]:80/test'), 'http://[::1]')

    def test_claim_is_one_use_and_expired_requests_fail(self):
        app_id = self.create()
        token = self.ticket(app_id)
        response = app.native_request({'op': 'claim', 'token': token})
        self.assertEqual(response['app']['id'], app_id)
        with self.assertRaises(FileExistsError):
            app.native_request({'op': 'claim', 'token': token})
        app.native_request({'op': 'complete', 'token': token, 'ok': True})
        self.assertTrue(json.loads(app.token_path(token, 'result').read_text())['ok'])
        self.ticket(app_id, age=200)
        with self.assertRaises(ValueError):
            app.native_request({'op': 'claim', 'token': token})

    def test_path_traversal_and_arbitrary_native_operations_fail(self):
        for token in ['../anything', 'a' * 63, None]:
            with self.assertRaises(ValueError):
                app.token_path(token)
        for app_id in ['../prefs', 'bad/id', '-test', None]:
            with self.assertRaises(ValueError):
                app.app_path(app_id)
        with self.assertRaises(ValueError):
            app.native_request({'op': 'run', 'command': 'anything'})

    def test_external_native_host_does_not_execute_arbitrary_urls(self):
        app_id = self.create()
        with patch.object(app.subprocess, 'Popen') as popen:
            self.assertEqual(app.native_request({'op': 'external', 'app_id': app_id,
                                               'url': 'https://outside.example'})['target'], 'zen')
            with self.assertRaises(ValueError):
                app.native_request({'op': 'external', 'app_id': app_id, 'url': 'file:///secret'})
            popen.assert_not_called()

    def test_system_external_routing_uses_argv_and_resolves_zen(self):
        app_id = self.create(external_browser='system')
        url = 'https://outside.example/$(not-a-command)'
        with patch.object(app.shutil, 'which', return_value='/bin/stub'), \
             patch.object(app.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, 'firefox.desktop\n', '')), \
             patch.object(app.subprocess, 'Popen') as popen:
            self.assertEqual(app.native_request({'op': 'external', 'app_id': app_id, 'url': url})['target'], 'system')
            self.assertEqual(popen.call_args.args[0], ['xdg-open', url])
        with patch.object(app.shutil, 'which', return_value='/bin/stub'), \
             patch.object(app.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, 'zen.desktop\n', '')), \
             patch.object(app.subprocess, 'Popen') as popen:
            self.assertEqual(app.native_request({'op': 'external', 'app_id': app_id, 'url': url})['target'], 'zen')
            popen.assert_not_called()

    def test_native_host_framing_and_size_limit(self):
        command = [sys.executable, str(Path(app.__file__)), 'native']
        for body in [json.dumps({'op': 'ping'}).encode(), b'{bad']:
            result = subprocess.run(command, input=struct.pack('=I', len(body)) + body,
                                    capture_output=True, check=True)
            size = struct.unpack('=I', result.stdout[:4])[0]
            self.assertEqual(size, len(result.stdout[4:]))
            response = json.loads(result.stdout[4:])
            self.assertEqual(response['ok'], body.startswith(b'{"op"'))
        result = subprocess.run(command, input=struct.pack('=I', 999999), capture_output=True, check=True)
        self.assertFalse(json.loads(result.stdout[4:])['ok'])

    def test_install_reinstall_uninstall_preserve_profiles_and_definitions(self):
        profile = self.register(self.home / '.zen')
        (profile / 'user.js').write_text('// never modify\n')
        app_id = self.create()
        with contextlib.redirect_stdout(io.StringIO()), patch.object(install, 'refresh_desktop'):
            install.install()
            install.install()
            self.assertTrue((app.data_dir() / 'lib/zen-app.xpi').exists())
            manifest = json.loads((self.home / '.mozilla/native-messaging-hosts' / (app.HOST_NAME + '.json')).read_text())
            self.assertEqual(manifest['allowed_extensions'], [app.ADDON_ID])
            install.uninstall()
        self.assertTrue(app.app_path(app_id).exists())
        self.assertFalse((self.home / '.local/bin/zen-app').exists())
        self.assertEqual((profile / 'user.js').read_text(), '// never modify\n')

    def test_installer_will_not_replace_another_binary(self):
        binary = self.home / '.local/bin/zen-app'
        binary.parent.mkdir(parents=True)
        binary.write_text('unrelated')
        with self.assertRaises(ValueError):
            install.install()
        self.assertEqual(binary.read_text(), 'unrelated')

    def test_reinstall_preserves_supplied_signed_xpi(self):
        signed = self.home / 'signed.xpi'
        with zipfile.ZipFile(signed, 'w') as archive:
            archive.writestr('manifest.json', json.dumps({'browser_specific_settings': {'gecko': {'id': app.ADDON_ID}}}))
            # This fixture tests preservation, not cryptographic verification.
            # Browser installation is responsible for verifying the signature.
            archive.writestr('META-INF/mozilla.rsa', b'test-signature-placeholder')
        with contextlib.redirect_stdout(io.StringIO()), patch.object(install, 'refresh_desktop'):
            install.install(signed)
            install.install()
        self.assertEqual((app.data_dir() / 'lib/zen-app.xpi').read_bytes(), signed.read_bytes())
        self.assertFalse((app.data_dir() / 'lib/unsigned-build').exists())

    @unittest.skipUnless(app.shutil.which('desktop-file-validate'), 'desktop-file-validate is not installed')
    def test_generated_desktop_files_follow_freedesktop_format(self):
        self.create()
        with contextlib.redirect_stdout(io.StringIO()), patch.object(install, 'refresh_desktop'):
            install.install()
        for desktop in app.desktop_dir().glob('zen-app-*.desktop'):
            result = subprocess.run(['desktop-file-validate', str(desktop)], text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
