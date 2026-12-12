#!/usr/bin/env python3
"""Reversible CPU budgets for background applications while games run.

This controller never stops, freezes or migrates a workload. Steam/game units and
session infrastructure remain outside its runtime unit limits. Docker updates are
limited to recognizable local CI/build containers and have a persistent recovery
journal because Docker stores resource settings beyond the controller's lifetime.
"""
from __future__ import annotations

import argparse
import dataclasses
import fcntl
import http.client
import json
import math
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote

VERSION = 1
UINT64_MAX = (1 << 64) - 1
DEFAULT_BUDGET = 400
UNIT_FIELDS = ('CPUQuotaPerSecUSec', 'CPUWeight')
DOCKER_FIELDS = ('NanoCpus', 'CpuPeriod', 'CpuQuota', 'CpuShares')
APPID = re.compile(r'^[1-9][0-9]{0,11}$')
CONTAINER_ID = re.compile(r'^[0-9a-f]{64}$')
CI_NAME = re.compile(r'^(?:runner-.+-(?:build|docker-[0-9]+)|buildx_buildkit_.+)$')
ESSENTIAL = re.compile(
    r'steam|steamwebhelper|proton|wine|wineserver|pressure-vessel|reaper|'
    r'hyprland|quickshell|omarchy|wayland-wm|wayland-session|xdg-desktop|'
    r'xdg-document|xdg-permission|portal|pipewire|wireplumber|pulseaudio|'
    r'\bdbus|fcitx|ibus|input|keyring|1password|onepassword|polkit|'
    r'wayvnc|tigervnc|rustdesk|sunshine|sshd|ssh-agent|network|bluetooth|'
    r'udiskie|udisks|gvfs|'
    r'bluebubbles.*tunnel|\btunnel|vesktop|discord|mumble|teams|slack|'
    r'gamemoded|game-mode|game_mode|game-headroom', re.I)
INDEXER = re.compile(r'^(?:localsearch|tracker|baloo)(?:[-.@]|$)', re.I)


def read_text(path: Path, limit: int = 1048576) -> str:
    with path.open('rb') as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f'File is too large: {path.name}')
    return raw.decode('utf-8', 'replace')


def atomic_json(path: Path, value):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix='.new-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(value, stream, ensure_ascii=False, allow_nan=False, separators=(',', ':'))
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def config_path():
    return Path(os.environ.get('XDG_CONFIG_HOME', str(Path.home() / '.config'))) / 'game-mode/settings.json'


def journal_path():
    return Path(os.environ.get('XDG_STATE_HOME', str(Path.home() / '.local/state'))) / 'game-mode/journal.json'


def runtime_dir():
    base = Path(os.environ.get('XDG_RUNTIME_DIR', f'/run/user/{os.getuid()}'))
    if not base.is_absolute() or not base.is_dir() or base.stat().st_uid != os.getuid():
        raise RuntimeError('An owned XDG_RUNTIME_DIR is required')
    path = base / 'game-mode'
    path.mkdir(mode=0o700, exist_ok=True)
    if path.is_symlink() or path.stat().st_uid != os.getuid():
        raise RuntimeError('Unsafe game-mode runtime directory')
    return path


def settings():
    try:
        result = json.loads(read_text(config_path(), 16384))
    except FileNotFoundError:
        result = {}
    mode = result.get('mode', 'auto')
    budget = result.get('budget_percent', DEFAULT_BUDGET)
    if mode not in ('auto', 'on', 'off'):
        raise ValueError('Mode must be auto, on or off')
    if isinstance(budget, bool) or not isinstance(budget, int) or not 100 <= budget <= 2000:
        raise ValueError('Background CPU budget must be an integer from 100 to 2000')
    return {'mode': mode, 'budget_percent': budget}


def write_settings(**changes):
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (path.parent / 'settings.lock').open('a+') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        value = settings()
        value.update(changes)
        if value['mode'] not in ('on', 'off', 'auto'):
            raise ValueError('Invalid mode')
        budget = value['budget_percent']
        if isinstance(budget, bool) or not isinstance(budget, int) or not 100 <= budget <= 2000:
            raise ValueError('Background CPU budget must be an integer from 100 to 2000')
        atomic_json(path, value)
        return value


def cgroup_unit(group: str) -> str:
    for part in reversed(group.split('/')):
        if part.endswith(('.scope', '.service')):
            return part
    return ''


@dataclasses.dataclass
class Process:
    pid: int
    parent: int
    start: int
    comm: str
    exe: str
    group: str
    appid: str = ''


class Processes:
    def __init__(self, root=Path('/proc'), uid=None):
        self.root = Path(root)
        self.uid = os.getuid() if uid is None else uid

    def inspect(self, pid, read_environment=False):
        try:
            path = self.root / str(pid)
            if path.stat().st_uid != self.uid:
                return None
            raw = read_text(path / 'stat', 16384)
            end = raw.rindex(')')
            fields = raw[end + 2:].split()
            comm = raw[raw.index('(') + 1:end]
            exe = os.readlink(path / 'exe')
            groups = read_text(path / 'cgroup', 16384).splitlines()
            group = next((line[3:] for line in groups if line.startswith('0::')), '')
            appid = ''
            if read_environment or re.search(r'steam|wine|proton|\.exe$', comm + ' ' + exe, re.I):
                with (path / 'environ').open('rb') as stream:
                    for entry in stream.read(131072).split(b'\0'):
                        if entry.startswith(b'SteamAppId='):
                            candidate = entry[11:].decode('ascii', 'ignore')
                            if APPID.fullmatch(candidate):
                                appid = candidate
            return Process(pid, int(fields[1]), int(fields[19]), comm, exe, group, appid)
        except (OSError, ValueError, IndexError):
            return None

    def scan(self):
        return {int(path.name): process for path in self.root.iterdir()
                if path.name.isdecimal() and (process := self.inspect(int(path.name))) is not None}


class Games:
    def __init__(self, processes, feral=None):
        self.processes = processes
        self.feral = feral
        self.names = {}
        for root in (Path.home() / '.local/share/Steam', Path.home() / '.steam/steam'):
            for path in list((root / 'steamapps').glob('appmanifest_*.acf'))[:4096]:
                try:
                    match = re.search(r'"name"\s*"([^"\r\n]{1,512})"', read_text(path, 262144))
                    if match:
                        self.names[path.stem.removeprefix('appmanifest_')] = match[1]
                except (OSError, ValueError):
                    pass

    def detect(self, windows=None, feral_pids=None):
        if windows is None:
            try:
                result = subprocess.run(['hyprctl', '-j', 'clients'], capture_output=True, text=True,
                                        timeout=2, check=False)
                windows = json.loads(result.stdout) if result.returncode == 0 and len(result.stdout) <= 1048576 else []
            except (OSError, ValueError, subprocess.TimeoutExpired):
                windows = []
        found = {}
        if isinstance(windows, list):
            for window in windows[:512]:
                if not isinstance(window, dict):
                    continue
                match = re.fullmatch(r'steam_app_([1-9][0-9]{0,11})', str(window.get('class', '')))
                pid = window.get('pid')
                if not match or isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
                    continue
                proc = self.processes.inspect(pid, True)
                again = self.processes.inspect(pid, True)
                if not proc or not again or proc.start != again.start or proc.appid != match[1]:
                    continue
                found[pid] = dict(appid=proc.appid, name=self.names.get(proc.appid, f'Steam App {proc.appid}'),
                                  pid=pid, starttime=proc.start, unit=cgroup_unit(proc.group), source='steam')
        if feral_pids is None:
            try:
                if self.feral is None:
                    import dbus
                    bus = dbus.SessionBus()
                    if not bus.name_has_owner('com.feralinteractive.GameMode'):
                        feral_pids = []
                    else:
                        self.feral = dbus.Interface(bus.get_object('com.feralinteractive.GameMode',
                            '/com/feralinteractive/GameMode'), 'com.feralinteractive.GameMode')
                if feral_pids is None:
                    feral_pids = [int(row[0]) for row in self.feral.ListGames(timeout=2)]
            except Exception:
                feral_pids = []
        for pid in list(feral_pids or [])[:128]:
            if pid in found:
                continue
            proc = self.processes.inspect(pid, True)
            again = self.processes.inspect(pid, True)
            if proc and again and proc.start == again.start:
                found[pid] = dict(appid=proc.appid or '0', name=self.names.get(proc.appid, proc.comm),
                                  pid=pid, starttime=proc.start, unit=cgroup_unit(proc.group), source='gamemode')
        return list(found.values())


class ProtectedUnits(set):
    def __init__(self, names=(), groups=()):
        super().__init__(names)
        self.groups = set(groups)


def protected_units(processes, games):
    protected = ProtectedUnits(game['unit'] for game in games if game.get('unit'))
    game_pids = {game['pid'] for game in games}
    # Required helpers may be in other units. Protect recognized Steam/Wine
    # processes and descendants of actual game processes before selecting units.
    descendants = set(game_pids)
    for _ in range(32):
        additions = {p.pid for p in processes.values() if p.parent in descendants}
        if additions <= descendants:
            break
        descendants.update(additions)
    for process in processes.values():
        if process.pid in descendants or process.appid or ESSENTIAL.search(process.comm + ' ' + process.exe):
            unit = cgroup_unit(process.group)
            if unit:
                protected.add(unit)
            if process.group:
                protected.groups.add(process.group)
    return protected


def eligible_unit(unit, protected):
    name = unit['id']
    group = unit.get('cgroup', '')
    normalized = (name + ' ' + unit.get('label', '')).replace('app-Hyprland-', '')
    if name in protected or ESSENTIAL.search(normalized):
        return False
    if any(group == item or item.startswith(group.rstrip('/') + '/')
           or group.startswith(item.rstrip('/') + '/') for item in getattr(protected, 'groups', ()) if group):
        return False
    if '/session.slice/' in group or name.endswith('.slice') or name == 'init.scope':
        return False
    if name.endswith('.scope') and (name.startswith('app-') or name.startswith('kitty-')):
        return True
    return name.endswith('.service') and bool(INDEXER.match(name))


class Systemd:
    def __init__(self, bus=None):
        import dbus
        self.dbus = dbus
        self.bus = bus or dbus.SessionBus()
        self.manager = dbus.Interface(self.bus.get_object('org.freedesktop.systemd1',
            '/org/freedesktop/systemd1'), 'org.freedesktop.systemd1.Manager')

    def info(self, name):
        path = self.manager.GetUnit(name, timeout=3)
        props = self.dbus.Interface(self.bus.get_object('org.freedesktop.systemd1', path),
                                    'org.freedesktop.DBus.Properties')
        interface = 'org.freedesktop.systemd1.Scope' if name.endswith('.scope') else 'org.freedesktop.systemd1.Service'
        state = str(props.Get('org.freedesktop.systemd1.Unit', 'ActiveState', timeout=3))
        invocation = bytes(props.Get('org.freedesktop.systemd1.Unit', 'InvocationID', timeout=3)).hex()
        return dict(id=name, kind='unit', label=str(props.Get('org.freedesktop.systemd1.Unit', 'Description', timeout=3)),
                    identity=invocation, active=state == 'active',
                    cgroup=str(props.Get(interface, 'ControlGroup', timeout=3)),
                    values={field: int(props.Get(interface, field, timeout=3)) for field in UNIT_FIELDS})

    def discover(self):
        result = []
        for row in self.manager.ListUnits(timeout=4):
            name = str(row[0])
            if str(row[3]) != 'active' or not (name.endswith('.scope') or INDEXER.match(name)):
                continue
            if not (name.startswith(('app-', 'kitty-')) or INDEXER.match(name)):
                continue
            try:
                result.append(self.info(name))
            except Exception:
                # Units can finish between listing and inspection.
                continue
        return result

    def current(self, entry):
        try:
            info = self.info(entry['id'])
        except self.dbus.DBusException as error:
            if error.get_dbus_name() in ('org.freedesktop.systemd1.NoSuchUnit', 'org.freedesktop.DBus.Error.UnknownObject'):
                return None
            raise
        if info['identity'] != entry['identity']:
            return None
        return info['values']

    def apply(self, entry, values):
        self.manager.SetUnitProperties(entry['id'], True,
            [(field, self.dbus.UInt64(int(value))) for field, value in values.items()], timeout=4)

    def cpu_usage(self, entry):
        group = entry.get('cgroup', '')
        if not group.startswith('/user.slice/') or '..' in group.split('/'):
            return None
        return usage_at(Path('/sys/fs/cgroup') / group.lstrip('/'))

    def verify(self, entry, expected):
        current = self.current(entry)
        if current is None or any(current[key] != value for key, value in expected.items()):
            return False
        group = Path('/sys/fs/cgroup') / entry['cgroup'].lstrip('/')
        quota, period = read_text(group / 'cpu.max', 128).split()
        expected_quota = expected['CPUQuotaPerSecUSec']
        if expected_quota == UINT64_MAX:
            return quota == 'max'
        return quota != 'max' and math.isclose(int(quota) / int(period), expected_quota / 1000000, rel_tol=.02, abs_tol=.0001)


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__('localhost', timeout=4)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class Docker:
    def __init__(self, socket_path=None):
        host = os.environ.get('DOCKER_HOST', '')
        if socket_path is None:
            if host and not host.startswith('unix://'):
                raise RuntimeError('Remote Docker endpoints are excluded from local game mode')
            socket_path = host.removeprefix('unix://') if host else '/var/run/docker.sock'
        self.socket = str(socket_path)

    def request(self, method, path, body=None):
        connection = UnixConnection(self.socket)
        payload = json.dumps(body).encode() if body is not None else None
        try:
            connection.request(method, path, body=payload, headers={'Content-Type': 'application/json'})
            response = connection.getresponse()
            raw = response.read(2 * 1024 * 1024 + 1)
            if len(raw) > 2 * 1024 * 1024:
                raise RuntimeError('Docker response exceeded the local data bound')
            if response.status == 404:
                return None
            if response.status >= 300:
                raise RuntimeError(f'Docker API {response.status}: {raw.decode("utf-8", "replace")[:250]}')
            return json.loads(raw) if raw.strip() else {}
        finally:
            connection.close()

    def narrow_info(self, identifier):
        if not CONTAINER_ID.fullmatch(identifier):
            raise ValueError('Invalid container ID')
        # A Go template ensures no container environment or unrelated settings
        # enter this controller, including error output and persisted state.
        template = ('{"Id":{{json .Id}},"Name":{{json .Name}},"Image":{{json .Config.Image}},'
            '"Labels":{{json .Config.Labels}},"Running":{{json .State.Running}},'
            '"NanoCpus":{{json .HostConfig.NanoCpus}},"CpuPeriod":{{json .HostConfig.CpuPeriod}},'
            '"CpuQuota":{{json .HostConfig.CpuQuota}},"CpuShares":{{json .HostConfig.CpuShares}}}')
        result = subprocess.run(['docker', '-H', 'unix://' + self.socket, 'inspect', '--format', template, identifier],
                                capture_output=True, text=True, timeout=4, check=False)
        if result.returncode:
            if 'No such' in result.stderr:
                return None
            raise RuntimeError('Could not inspect the selected local Docker workload')
        if len(result.stdout) > 131072:
            raise RuntimeError('Docker workload metadata exceeded its bound')
        value = json.loads(result.stdout)
        if not isinstance(value, dict) or value.get('Id') != identifier:
            raise ValueError('Invalid Docker workload metadata')
        return value

    def discover(self):
        if not Path(self.socket).exists():
            return []
        # /containers/json contains names/image/labels and runtime summary, not
        # the container's environment or secret configuration.
        rows = self.request('GET', '/containers/json') or []
        result = []
        for row in rows[:512]:
            identifier = row.get('Id', '')
            names = row.get('Names', [])
            if not CONTAINER_ID.fullmatch(identifier) or not any(CI_NAME.fullmatch(str(n).lstrip('/')) for n in names):
                continue
            value = self.narrow_info(identifier)
            if value and value.get('Running') and CI_NAME.fullmatch(str(value.get('Name', '')).lstrip('/')):
                result.append(dict(id=identifier, identity=identifier, kind='container',
                    label=str(value['Name']).lstrip('/'), values={f: int(value.get(f, 0)) for f in DOCKER_FIELDS}))
        return result

    def current(self, entry):
        value = self.narrow_info(entry['id'])
        if value is None:
            return None
        return {field: int(value.get(field, 0)) for field in DOCKER_FIELDS}

    def apply(self, entry, values):
        current = self.current(entry)
        if current is None:
            raise RuntimeError('The Docker workload disappeared before its limit could be changed')
        changes = {field: value for field, value in values.items() if current[field] != value}
        if not changes:
            return
        response = self.request('POST', '/containers/' + quote(entry['id'], safe='') + '/update', changes)
        if response is None:
            raise RuntimeError('The Docker workload disappeared before its limit could be changed')
        warnings = response.get('Warnings') or []
        if warnings:
            raise RuntimeError('Docker resource update warning: ' + '; '.join(str(x) for x in warnings)[:500])

    def cpu_usage(self, entry):
        return usage_at(Path('/sys/fs/cgroup/system.slice') / ('docker-' + entry['id'] + '.scope'))

    def verify(self, entry, expected):
        current = self.current(entry)
        return current is not None and all(current[field] == value for field, value in expected.items())


def usage_at(group):
    try:
        values = dict(line.split() for line in read_text(group / 'cpu.stat', 4096).splitlines())
        return int(values['usage_usec'])
    except (OSError, ValueError, KeyError):
        return None


def effective_limit(kind, values):
    if kind == 'unit':
        quota = values['CPUQuotaPerSecUSec']
        return math.inf if quota == UINT64_MAX else quota / 10000
    if values['NanoCpus'] > 0:
        return values['NanoCpus'] / 10000000
    if values['CpuQuota'] > 0:
        return values['CpuQuota'] / (values['CpuPeriod'] or 100000) * 100
    return math.inf


def equivalent_original(kind, field, current, original):
    if current == original:
        return True
    # Docker ignores an update value of zero. Restoring an originally default
    # CFS quota therefore uses -1, the equivalent unlimited kernel setting.
    return kind == 'container' and field == 'CpuQuota' and original == 0 and current == -1


def limited_values(entry, percent):
    original = entry['original']
    ceiling = min(percent, effective_limit(entry['kind'], original))
    if entry['kind'] == 'unit':
        quota = min(original['CPUQuotaPerSecUSec'], max(1, int(ceiling * 10000)))
        return {'CPUQuotaPerSecUSec': quota, 'CPUWeight': min(original['CPUWeight'], 1)}
    target = dict(original)
    # Keep the existing Docker representation. Switching between NanoCPUs and
    # CFS quota is rejected for some existing configurations, and zero-valued
    # update fields do not reset prior settings in the Docker API.
    if original['NanoCpus'] > 0:
        target['NanoCpus'] = min(original['NanoCpus'], max(1, int(ceiling * 10000000)))
    elif effective_limit('container', original) > percent:
        target['CpuQuota'] = max(1000, int((original['CpuPeriod'] or 100000) * ceiling / 100))
    return target


class Ledger:
    def __init__(self, path=None):
        self.path = Path(path) if path else journal_path()
        self.entries = {}
        try:
            data = json.loads(read_text(self.path, 2097152))
        except FileNotFoundError:
            return
        if not isinstance(data, dict) or data.get('version') != VERSION or not isinstance(data.get('entries'), dict):
            raise RuntimeError('Unsupported recovery journal; it was preserved unchanged')
        for key, entry in data['entries'].items():
            if not isinstance(entry, dict) or entry.get('kind') not in ('unit', 'container'):
                raise RuntimeError('Invalid recovery journal; it was preserved unchanged')
            if key != entry.get('kind') + ':' + entry.get('id', ''):
                raise RuntimeError('Invalid recovery identity; journal preserved unchanged')
            fields = UNIT_FIELDS if entry['kind'] == 'unit' else DOCKER_FIELDS
            if set(entry.get('original', {})) != set(fields) or not entry.get('identity'):
                raise RuntimeError('Incomplete recovery journal; preserved unchanged')
            if set(entry.get('applied', {})) != set(fields):
                raise RuntimeError('Incomplete applied settings; journal preserved unchanged')
            for values in (entry['original'], entry['applied']):
                if any(isinstance(x, bool) or not isinstance(x, int) for x in values.values()):
                    raise RuntimeError('Invalid recovery settings; journal preserved unchanged')
            self.entries[key] = entry

    def save(self):
        if self.entries:
            atomic_json(self.path, dict(version=VERSION, entries=self.entries, updated_at=time.time()))
        else:
            try:
                self.path.unlink()
            except FileNotFoundError:
                pass

    def key(self, resource):
        return resource['kind'] + ':' + resource['id']

    def recover(self, managers, keys=None):
        errors = []
        for key in list(self.entries) if keys is None else list(keys):
            if key not in self.entries:
                continue
            entry = self.entries[key]
            try:
                manager = managers[entry['kind']]
                current = manager.current(entry)
                if current is None:
                    del self.entries[key]
                    self.save()
                    continue
                changes = {}
                conflicts = []
                for field, original in entry['original'].items():
                    if equivalent_original(entry['kind'], field, current[field], original):
                        continue
                    if current[field] == entry['applied'][field]:
                        changes[field] = (-1 if entry['kind'] == 'container' and field == 'CpuQuota' and original == 0 else original)
                    else:
                        conflicts.append(field)
                if changes:
                    # Container CPU parameters form one interdependent tuple:
                    # preserve an external actor's resource change as a whole.
                    if entry['kind'] == 'container' and conflicts:
                        raise RuntimeError('Resource settings changed outside game mode; leaving them untouched')
                    manager.apply(entry, changes)
                    current = manager.current(entry)
                if conflicts:
                    raise RuntimeError('Resource settings changed outside game mode: ' + ', '.join(conflicts))
                if current is not None and any(not equivalent_original(entry['kind'], f, current[f], v) for f, v in entry['original'].items()):
                    raise RuntimeError('Restored settings could not be verified')
                del self.entries[key]
                self.save()
            except Exception as error:
                errors.append(f"Restore {entry['label']}: {error}")
        return errors


class RecoveryError(RuntimeError):
    pass


class Controller:
    def __init__(self, managers, ledger):
        self.managers, self.ledger = managers, ledger
        self.last_usage = {}

    def apply(self, resources, budget):
        errors, rows = [], []
        selected = {self.ledger.key(r): r for r in resources}
        # Restore newly protected/disappeared workloads before updating any
        # other unit's budget. This is important when a game appears in a
        # previously background terminal/application scope.
        errors.extend(self.ledger.recover(self.managers, set(self.ledger.entries) - set(selected)))
        if errors:
            raise RecoveryError('; '.join(errors))
        if not selected:
            return rows, errors
        share = budget / len(selected)
        if share < 1:
            recovery_errors = self.ledger.recover(self.managers)
            raise RecoveryError('The background budget is too low for this many workloads; increase it to at least '
                                + str(len(selected)) + '%' + ('; ' + '; '.join(recovery_errors) if recovery_errors else ''))
        now = time.monotonic()
        for key, resource in selected.items():
            manager = self.managers[resource['kind']]
            try:
                current = manager.current(resource)
                if current is None:
                    continue
                entry = self.ledger.entries.get(key)
                if entry and entry['identity'] != resource['identity']:
                    # The old process invocation ended. Its settings must not
                    # be restored onto a replacement that happens to reuse a name.
                    del self.ledger.entries[key]
                    self.ledger.save()
                    entry = None
                if entry is None:
                    entry = {**resource, 'original': dict(current), 'applied': dict(current)}
                elif any(not equivalent_original(entry['kind'], field, current[field], entry['original'][field])
                         and current[field] != entry['applied'][field] for field in current):
                    raise RuntimeError('Resource settings changed outside game mode; preserving the external change')
                target = limited_values(entry, share)
                if key in self.ledger.entries and target != entry['applied']:
                    # Restore the previous transaction before changing its
                    # target. Otherwise a crash before the second write would
                    # leave a value that matches neither original nor applied.
                    restore_errors = self.ledger.recover(self.managers, [key])
                    if restore_errors:
                        raise RuntimeError('; '.join(restore_errors))
                    current = manager.current(resource)
                    if current is None:
                        continue
                    entry = {**resource, 'original': dict(current), 'applied': dict(current)}
                    target = limited_values(entry, share)
                # A write-ahead ledger makes a crash during a multi-property
                # transaction recoverable, including partial application.
                if key not in self.ledger.entries or self.ledger.entries[key]['applied'] != target:
                    entry['applied'] = target
                    self.ledger.entries[key] = entry
                    self.ledger.save()
                if current != target:
                    manager.apply(entry, target)
                if not manager.verify(entry, target):
                    raise RuntimeError('The requested CPU limit could not be verified')
                usage = manager.cpu_usage(entry)
                previous = self.last_usage.get(key)
                cpu = 0.0
                if usage is not None and previous and now > previous[1]:
                    cpu = max(0, usage - previous[0]) / (now - previous[1]) / 10000
                if usage is not None:
                    self.last_usage[key] = (usage, now)
                rows.append(dict(id=entry['id'], label=entry['label'], kind=entry['kind'],
                                 cpu_percent=round(cpu, 1), limit_percent=round(effective_limit(entry['kind'], target), 2)))
            except Exception as error:
                errors.append(f"Limit {resource['label']}: {error}")
        self.last_usage = {k: v for k, v in self.last_usage.items() if k in selected}
        return rows, errors


def displayed_games(games):
    """Several GameMode registrations can belong to one Steam game."""
    found = {}
    for game in games:
        appid = game['appid']
        key = appid if appid != '0' else (game['name'], game.get('unit', ''))
        found.setdefault(key, {'appid': appid, 'name': game['name']})
    return list(found.values())


class Daemon:
    def __init__(self):
        self.runtime = runtime_dir()
        self.stopping = False
        self.processes = Processes()
        self.games = Games(self.processes)
        self.managers = {'unit': Systemd(), 'container': Docker()}
        self.ledger = Ledger()
        self.controller = Controller(self.managers, self.ledger)

    def stop(self, *_):
        self.stopping = True

    def discover(self):
        games = self.games.detect()
        processes = self.processes.scan()
        protected = protected_units(processes, games)
        units = self.managers['unit'].discover()
        eligible = [unit for unit in units if eligible_unit(unit, protected)]
        for unit in eligible:
            members = ' '.join((process.comm + ' ' + process.exe).lower() for process in processes.values()
                if process.group == unit['cgroup'] or process.group.startswith(unit['cgroup'].rstrip('/') + '/'))
            for marker, label in (('chieffoundry', 'Chief Foundry'), ('/usr/lib/chatgpt/', 'Codex'),
                    ('codex', 'Codex / agent work'), ('zen-bin', 'Zen Browser'), ('chromium', 'Chromium'),
                    ('obsidian', 'Obsidian'), ('claude', 'Claude'), ('localsearch', 'Search indexer')):
                if marker in members:
                    unit['label'] = label
                    break
            else:
                if unit['id'].startswith('kitty-') or 'terminal' in unit['id']:
                    unit['label'] = 'Terminal / shell work'
        errors = []
        try:
            containers = [item for item in self.managers['container'].discover()
                if not any('/docker-' + item['id'] + '.scope' in group
                           for group in getattr(protected, 'groups', ()))]
        except Exception as error:
            containers = []
            errors.append(f'Local CI container discovery: {error}')
        return games, eligible + containers, len(units) - len(eligible), errors

    def run(self):
        with (self.runtime / 'daemon.lock').open('a+') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError('Game mode is already running')
            signal.signal(signal.SIGTERM, self.stop)
            signal.signal(signal.SIGINT, self.stop)
            initial_errors = self.ledger.recover(self.managers)
            if initial_errors:
                raise RuntimeError('; '.join(initial_errors))
            state = {}
            try:
                while not self.stopping:
                    began = time.monotonic()
                    errors = []
                    try:
                        config = settings()
                    except Exception as error:
                        config = {'mode': 'off', 'budget_percent': DEFAULT_BUDGET}
                        errors.append(f'Settings: {error}')
                    try:
                        games, resources, protected_count, discovery_errors = self.discover()
                        errors.extend(discovery_errors)
                        active = config['mode'] == 'on' or config['mode'] == 'auto' and bool(games)
                        if active:
                            workloads, control_errors = self.controller.apply(resources, config['budget_percent'])
                        else:
                            control_errors = self.ledger.recover(self.managers)
                            workloads = []
                        errors.extend(control_errors)
                    except Exception as error:
                        active, games, workloads, protected_count = False, [], [], 0
                        errors.append(f'Discovery: {error}')
                        errors.extend(self.ledger.recover(self.managers))
                    state = dict(version=VERSION, running=True, updated_at=time.time(), mode=config['mode'],
                        active=active, budget_percent=config['budget_percent'],
                        games=displayed_games(games), workloads=workloads,
                        protected_count=protected_count, errors=errors[:12],
                        summary=(f'{len(workloads)} background workloads share {config["budget_percent"]}% CPU'
                                 if active else 'Watching for games' if config['mode'] == 'auto' else 'Game mode is off'))
                    atomic_json(self.runtime / 'status.json', state)
                    delay = max(0, 2 - (time.monotonic() - began))
                    for _ in range(math.ceil(delay / .2)):
                        if self.stopping:
                            break
                        time.sleep(min(.2, delay))
            finally:
                errors = self.ledger.recover(self.managers)
                state.update(version=VERSION, running=False, active=False, updated_at=time.time(),
                             mode=state.get('mode', 'off'), budget_percent=state.get('budget_percent', DEFAULT_BUDGET),
                             games=[], workloads=[], protected_count=0, errors=errors,
                             summary='Stopped; original resource settings restored' if not errors else 'Recovery needs attention')
                atomic_json(self.runtime / 'status.json', state)


def recover():
    with (runtime_dir() / 'daemon.lock').open('a+') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('Stop game-mode.service before recovery; the active daemon owns its journal')
        ledger = Ledger()
        if not ledger.entries:
            ledger.save()
            return []
        managers = {'unit': Systemd(), 'container': Docker()}
        return ledger.recover(managers)


def status():
    try:
        value = json.loads(read_text(runtime_dir() / 'status.json'))
        if not isinstance(value, dict) or value.get('version') != VERSION:
            raise ValueError('Unsupported status format')
        if time.time() - float(value.get('updated_at', 0)) > 15:
            value.update(running=False, active=False, errors=['Game mode is not responding; recovery may be needed'])
        return value
    except FileNotFoundError:
        value = settings()
        return dict(version=VERSION, running=False, active=False, updated_at=0, games=[], workloads=[],
                    protected_count=0, errors=[], summary='Game-mode service is not running', **value)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('daemon', 'on', 'off', 'auto', 'status', 'preview', 'set-budget', 'recover'))
    parser.add_argument('value', nargs='?', type=int)
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)
    try:
        if args.command == 'daemon':
            Daemon().run()
            return 0
        if args.command in ('on', 'off', 'auto'):
            result = {'ok': True, **write_settings(mode=args.command)}
        elif args.command == 'set-budget':
            if args.value is None:
                raise ValueError('set-budget requires a number from 100 to 2000')
            result = {'ok': True, **write_settings(budget_percent=args.value)}
        elif args.command == 'recover':
            errors = recover()
            result = dict(ok=not errors, errors=errors)
        elif args.command == 'preview':
            daemon = Daemon()
            games, resources, protected_count, errors = daemon.discover()
            config = settings()
            share = config['budget_percent'] / len(resources) if resources else 0
            result = dict(ok=not errors, games=games, protected_count=protected_count, errors=errors,
                workloads=[dict(id=r['id'], label=r['label'], kind=r['kind'], limit_percent=round(min(share,
                    effective_limit(r['kind'], r['values'])), 2)) for r in resources], **config)
        else:
            result = status()
        print(json.dumps(result, ensure_ascii=False, allow_nan=False))
        return 0 if result.get('ok', True) else 1
    except Exception as error:
        if args.command == 'daemon':
            try:
                atomic_json(runtime_dir() / 'status.json', dict(version=VERSION, running=False,
                    active=False, updated_at=time.time(), mode='off', budget_percent=DEFAULT_BUDGET,
                    games=[], workloads=[], protected_count=0, errors=[str(error)],
                    summary='Game mode could not start; recovery needs attention'))
            except Exception:
                pass
        if args.json:
            print(json.dumps(dict(ok=False, error=str(error))))
        else:
            print(f'game-mode: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
