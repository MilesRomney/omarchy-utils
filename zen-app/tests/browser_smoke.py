#!/usr/bin/env python3
"""Real Zen smoke test in a disposable HOME/profile; never uses personal profiles.

Requires Selenium and geckodriver. Set ZEN_APP_GECKODRIVER to its executable path.
"""
import argparse
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.firefox.options import Options
from selenium.webdriver.firefox.service import Service
from selenium.webdriver.support.ui import WebDriverWait

SOURCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE))


def run():
    binary = shutil.which('zen-browser') or shutil.which('zen')
    geckodriver = os.environ.get('ZEN_APP_GECKODRIVER') or shutil.which('geckodriver')
    if not binary or not geckodriver:
        sys.exit('Install native Zen and geckodriver; set ZEN_APP_GECKODRIVER if needed.')
    original_env = os.environ.copy()
    with tempfile.TemporaryDirectory(prefix='zen-app-browser-') as directory:
        home = Path(directory)
        os.environ.update(HOME=str(home), XDG_CONFIG_HOME=str(home / 'config'),
                          XDG_DATA_HOME=str(home / 'data'), XDG_STATE_HOME=str(home / 'state'),
                          XDG_RUNTIME_DIR=str(home / 'runtime'), MOZ_REMOTE_ALLOW_SYSTEM_ACCESS='1',
                          ZEN_APP_DEBUG='1', GDK_BACKEND='x11', MOZ_ENABLE_WAYLAND='0', GTK_USE_PORTAL='0')
        os.environ.pop('MOZ_HEADLESS', None)
        os.environ.pop('WAYLAND_DISPLAY', None)
        # Avoid user Python/version-manager shims when HOME is deliberately changed.
        os.environ['PATH'] = '/usr/bin:/bin'
        (home / 'runtime').mkdir(mode=0o700)
        profile = home / '.zen/test-profile'
        profile.mkdir(parents=True)
        (home / '.zen/profiles.ini').write_text('[Profile0]\nName=Smoke Test\nIsRelative=1\nPath=test-profile\n')
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            marionette_port = probe.getsockname()[1]
        (profile / 'user.js').write_text(
            f'user_pref("marionette.port", {marionette_port});\n'
            'user_pref("zen.welcome-screen.seen", true);\n'
            'user_pref("browser.shell.checkDefaultBrowser", false);\n'
            'user_pref("network.dns.localDomains", "zen-app.test,www.zen-app.test");\n'
            'user_pref("browser.startup.page", 0);\n')
        import install
        import zen_app
        with contextlib.redirect_stdout(io.StringIO()):
            install.install()

        class Site(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path == '/start':
                    self.send_response(302)
                    self.send_header('Location', f'http://www.zen-app.test:{self.server.server_port}/app')
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return
                # Different ports are distinct origins, without external network requests.
                body = (f'<title>Zen App test {self.path}</title><h1>{self.path}</h1>'
                        '<a id="internal" href="/inside">Internal</a> '
                        f'<a id="external" href="http://127.0.0.1:{outside.server_port}/external">External</a> '
                        f'<a id="newtab" target="_blank" href="http://127.0.0.1:{outside.server_port}/newtab">New tab</a> '
                        f'<button id="script" onclick="location.href=\'http://127.0.0.1:{outside.server_port}/script\'">Script</button> '
                        f'<button id="popup" onclick="window.open(\'http://127.0.0.1:{outside.server_port}/popup\',\'\',\'popup=yes\')">Popup</button>').encode()
                self.send_response(200)
                self.send_header('Content-Type', 'text/html; charset=utf-8')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        outside = ThreadingHTTPServer(('127.0.0.1', 0), Site)
        inside = ThreadingHTTPServer(('127.0.0.1', 0), Site)
        for server in (inside, outside):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f'http://www.zen-app.test:{inside.server_port}'
        start = f'http://zen-app.test:{inside.server_port}/start'
        with contextlib.redirect_stdout(io.StringIO()):
            zen_app.create_app(argparse.Namespace(name='Smoke Test', url=start, icon=None,
                profile=None, allow_origin=[], external_browser='zen'))
        app_id = next((zen_app.data_dir() / 'apps').glob('*.json')).stem
        # Headless Firefox disables the desktop remoting path under test. Use a
        # private virtual display so we can test real launches without touching
        # the user's display or personal browser session.
        xvfb = subprocess.Popen(['Xvfb', '-displayfd', '1', '-screen', '0', '1280x900x24',
                                 '-nolisten', 'tcp'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        display = xvfb.stdout.readline().decode().strip()
        if not display:
            raise RuntimeError('Xvfb did not start')
        os.environ['DISPLAY'] = ':' + display
        log = (home / 'zen.log').open('w')
        browser = subprocess.Popen([binary, '--profile', str(profile), '--marionette', 'about:blank'],
                                   stdout=log, stderr=log)
        driver = None
        launch_process = None
        try:
            deadline = time.monotonic() + 30
            while True:
                try:
                    with socket.create_connection(('127.0.0.1', marionette_port), timeout=1):
                        break
                except OSError:
                    if browser.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError('Test Zen did not start:\n' + (home / 'zen.log').read_text()[-5000:])
                    time.sleep(.2)
            options = Options()
            # Arch's zen-browser command can be a shell launcher; geckodriver
            # requires the actual ELF, even when connecting to an existing process.
            options.binary_location = '/opt/zen-browser-bin/zen-bin' if Path('/opt/zen-browser-bin/zen-bin').exists() else binary
            service = Service(executable_path=geckodriver, service_args=[
                '--connect-existing', '--marionette-port', str(marionette_port)],
                log_output=str(home / 'geckodriver.log'))
            driver = webdriver.Firefox(options=options, service=service)
            driver.install_web_extension(path=str(zen_app.data_dir() / 'lib/zen-app.xpi'), permanent=False)
            driver.get(base + '/main')
            main_window = driver.current_window_handle
            driver.add_cookie({'name': 'shared_profile', 'value': 'yes'})
            launch_process = subprocess.Popen([str(home / '.local/bin/zen-app'), 'launch', app_id, '--timeout', '25'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            wait = WebDriverWait(driver, 30)

            def find_app(d):
                for handle in d.window_handles:
                    d.switch_to.window(handle)
                    if d.current_url == base + '/app':
                        return handle
                return False

            app_window = wait.until(find_app)
            stdout, stderr = launch_process.communicate(timeout=10)
            assert launch_process.returncode == 0, stderr
            assert driver.get_cookie('shared_profile')['value'] == 'yes', 'Profile cookies were not shared'
            print('PASS: initial bare-domain to www redirect stays in the app', flush=True)
            print('PASS: CLI targets the running profile; app shares its cookies', flush=True)
            driver.set_context('chrome')
            ui = driver.execute_script('''return {toolbar:window.toolbar.visible,
                sidebar:!!document.getElementById("sidebar-main")?.checkVisibility(),
                toolbox:document.getElementById("navigator-toolbox")?.getBoundingClientRect().toJSON(),
                title:document.title};''')
            assert ui['toolbar'] is False, ui
            print('PASS: standalone popup window; UI:', json.dumps(ui), flush=True)
            if screenshot := os.environ.get('ZEN_APP_TEST_SCREENSHOT'):
                driver.save_screenshot(screenshot)
            driver.set_context('content')
            driver.find_element(By.ID, 'internal').click()
            wait.until(lambda d: d.current_url == base + '/inside')
            print('PASS: internal navigation stays inside the app', flush=True)
            for link_id, destination in [('external', '/external'), ('newtab', '/newtab'),
                                         ('script', '/script'), ('popup', '/popup')]:
                driver.switch_to.window(app_window)
                driver.find_element(By.ID, link_id).click()
                def find_destination(d):
                    for handle in d.window_handles:
                        if handle == app_window:
                            continue
                        d.switch_to.window(handle)
                        if d.current_url.endswith(destination):
                            return handle
                    return False
                wait.until(find_destination)
                driver.set_context('chrome')
                assert driver.execute_script('return window.toolbar.visible'), 'External link opened in a popup'
                driver.set_context('content')
                driver.switch_to.window(app_window)
                assert driver.current_url == base + '/inside', driver.current_url
                print(f'PASS: {link_id} routed to regular Zen; app stayed open', flush=True)
            # Ordinary browser navigation must continue to work without app routing.
            driver.switch_to.window(main_window)
            driver.get(base + '/ordinary')
            assert driver.current_url.endswith('/ordinary')
            print('PASS: ordinary browsing unaffected', flush=True)
            for handle in driver.window_handles:
                if handle != app_window:
                    driver.switch_to.window(handle)
                    driver.close()
            driver.switch_to.window(app_window)
            driver.find_element(By.ID, 'external').click()
            def find_external(d):
                for handle in d.window_handles:
                    if handle != app_window:
                        d.switch_to.window(handle)
                        if d.current_url.endswith('/external'):
                            return handle
                return False
            wait.until(find_external)
            driver.set_context('chrome')
            assert driver.execute_script('return window.toolbar.visible')
            driver.set_context('content')
            driver.switch_to.window(app_window)
            assert driver.current_url == base + '/inside'
            print('PASS: creates regular browsing window when only the app remains', flush=True)
        except BaseException:
            print((home / 'zen.log').read_text()[-3500:], file=sys.stderr)
            if launch_process and launch_process.poll() is not None:
                print('Launcher output:', launch_process.communicate(), file=sys.stderr)
            if driver:
                try:
                    driver.set_context('content')
                    print('Open windows:', [(h, driver.switch_to.window(h), driver.current_url)
                                             for h in driver.window_handles], file=sys.stderr)
                except Exception:
                    pass
            raise
        finally:
            if launch_process and launch_process.poll() is None:
                launch_process.terminate()
                launch_process.wait(timeout=5)
            if driver:
                driver.quit()
            if browser.poll() is None:
                browser.terminate()
                browser.wait(timeout=10)
            for server in (inside, outside):
                server.shutdown()
                server.server_close()
            xvfb.terminate()
            xvfb.wait(timeout=5)
            log.close()
            os.environ.clear()
            os.environ.update(original_env)


if __name__ == '__main__':
    if not os.environ.get('ZEN_APP_TEST_BUS'):
        # Browser remoting must be isolated from the real desktop session too.
        environment = dict(os.environ, ZEN_APP_TEST_BUS='1')
        with tempfile.TemporaryDirectory(prefix='zen-app-dbus-') as directory:
            config = Path(directory) / 'session.conf'
            config.write_text('''<busconfig><type>session</type><listen>unix:tmpdir=/tmp</listen>
<policy context="default"><allow send_destination="*"/><allow receive_sender="*"/>
<allow own="*"/></policy></busconfig>''')
            sys.exit(subprocess.call(['dbus-run-session', '--config-file=' + str(config),
                                      '--', sys.executable, __file__], env=environment))
    run()
