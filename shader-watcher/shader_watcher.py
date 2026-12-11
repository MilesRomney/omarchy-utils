#!/usr/bin/env python3
"""Observe Steam shader jobs and bound only verified Fossilize replay workers.

Steam remains responsible for queueing, replay and cache compatibility. This
helper neither launches games nor invokes replay itself. No network is used.
"""
from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import fcntl
import json
import math
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
from typing import Any

VERSION = 1
SLICE = "shaderwatcher.slice"
UINT64_MAX = (1 << 64) - 1
DEFAULT_LIMIT = 100
MIN_LIMIT, MAX_LIMIT = 25, 400
MAX_LOG_READ = 2 * 1024 * 1024
APPID = re.compile(r"^[1-9][0-9]{0,11}$")
CACHE_APP = re.compile(r"(?:^|/)steamapps/shadercache/([1-9][0-9]{0,11})(?:/|$)")


def bounded_read(path: Path, limit: int = 1024 * 1024) -> str:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"File exceeds {limit} bytes: {path}")
    return data.decode("utf-8", "replace")


def atomic_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, name = tempfile.mkstemp(prefix=".new-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        try:
            os.unlink(name)
        except FileNotFoundError:
            pass


def runtime_directory() -> Path:
    value = os.environ.get("XDG_RUNTIME_DIR")
    base = Path(value) if value else Path(tempfile.gettempdir()) / f"shader-watcher-runtime-{os.getuid()}"
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not base.is_absolute() or base.stat().st_uid != os.getuid():
        raise RuntimeError("The runtime directory must be absolute and owned by the current user")
    result = base / "shader-watcher"
    result.mkdir(mode=0o700, exist_ok=True)
    if result.is_symlink() or result.stat().st_uid != os.getuid():
        raise RuntimeError("Unsafe shader-watcher runtime directory")
    return result


def config_directory() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config"))) / "shader-watcher"


def validate_limit(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not MIN_LIMIT <= value <= MAX_LIMIT:
        raise ValueError(f"CPU budget must be an integer from {MIN_LIMIT} to {MAX_LIMIT}")
    return value


def read_limit(path: Path) -> int:
    try:
        return validate_limit(json.loads(bounded_read(path, 16384))["limit_percent"])
    except FileNotFoundError:
        return DEFAULT_LIMIT


def _quoted_pairs(text: str):
    pattern = r'"([^"\\]*(?:\\.[^"\\]*)*)"\s*"([^"\\]*(?:\\.[^"\\]*)*)"'
    for key, value in re.findall(pattern, text):
        def unescape(s):
            return re.sub(r'\\([\\"])', r'\1', s)
        yield unescape(key), unescape(value)


class SteamCatalog:
    def __init__(self, roots: list[Path] | None = None):
        if roots is None:
            candidates = [Path.home() / ".local/share/Steam", Path.home() / ".steam/steam",
                          Path.home() / ".var/app/com.valvesoftware.Steam/.local/share/Steam"]
            override = os.environ.get("SHADER_WATCHER_STEAM_ROOT")
            roots = [Path(override)] if override else candidates
        self.roots: list[Path] = []
        self.libraries: list[Path] = []
        self.names: dict[str, str] = {}
        self._roots = roots
        self.refresh()

    def refresh(self):
        self.roots = list(dict.fromkeys(root.resolve() for root in self._roots if root.is_dir()))
        libraries = list(self.roots)
        for root in self.roots:
            for name in ("steamapps/libraryfolders.vdf", "config/libraryfolders.vdf"):
                try:
                    for key, value in _quoted_pairs(bounded_read(root / name)):
                        if key == "path" and Path(value).is_absolute() and Path(value).is_dir():
                            libraries.append(Path(value).resolve())
                except (OSError, ValueError):
                    continue
        self.libraries = list(dict.fromkeys(libraries))[:128]
        names = {}
        for library in self.libraries:
            for path in list((library / "steamapps").glob("appmanifest_*.acf"))[:4096]:
                appid = path.stem.removeprefix("appmanifest_")
                if not APPID.fullmatch(appid):
                    continue
                try:
                    pairs = dict(_quoted_pairs(bounded_read(path, 262144)))
                    name = pairs.get("name", "")[:512]
                    name = "".join(c for c in name if ord(c) >= 32)
                    if name:
                        names[appid] = name
                except (OSError, ValueError):
                    continue
        self.names = names

    def name(self, appid: str) -> str:
        return self.names.get(appid, f"Steam App {appid}")

    def logs(self) -> list[Path]:
        return [root / "logs/shader_log.txt" for root in self.roots]


class LogTail:
    """Bounded incremental tail; rotation and incomplete writes do not lose lines."""
    def __init__(self, path: Path):
        self.path = path
        self.identity = None
        self.offset = 0
        self.pending = b""

    def read_lines(self) -> list[str]:
        try:
            with self.path.open("rb") as stream:
                info = os.fstat(stream.fileno())
                identity = (info.st_dev, info.st_ino)
                reset = identity != self.identity or info.st_size < self.offset
                if reset:
                    self.identity, self.offset, self.pending = identity, max(0, info.st_size - MAX_LOG_READ), b""
                    stream.seek(self.offset)
                    if self.offset:
                        stream.readline()
                        self.offset = stream.tell()
                else:
                    stream.seek(self.offset)
                data = stream.read(MAX_LOG_READ)
                self.offset = stream.tell()
        except FileNotFoundError:
            return []
        pieces = (self.pending + data).split(b"\n")
        self.pending = pieces.pop()
        if len(self.pending) > 65536:
            self.pending = b""
        return [line.decode("utf-8", "replace").rstrip("\r") for line in pieces if len(line) <= 65536]


class JobTracker:
    def __init__(self, catalog: SteamCatalog):
        self.catalog = catalog
        self.jobs: dict[str, dict] = {}

    def _job(self, appid: str, now: float) -> dict:
        if appid not in self.jobs:
            self.jobs[appid] = dict(appid=appid, name=self.catalog.name(appid), state="compiling",
                                    percent=None, completed=0, total=0, workers=0,
                                    updated_at=now, _failed=False, _success=False)
        return self.jobs[appid]

    def parse(self, line: str, now: float | None = None):
        # Most Steam log lines describe cache fragments, not job state. Avoid
        # timestamp parsing and regular-expression work for those noisy lines.
        if not any(token in line for token in ("Starting processing job", "Starting replay of FOZ", "Still replaying", "Destroyed compile job", "wait() returned exit code", "Shader Swarm download job")):
            return
        stamp = re.match(r"^\[([0-9-]{10} [0-9:]{8})\]", line)
        if now is None:
            try:
                now = dt.datetime.strptime(stamp[1], "%Y-%m-%d %H:%M:%S").timestamp() if stamp else time.time()
            except ValueError:
                now = time.time()
        start = re.search(r"Starting processing job for app ([0-9]+)!", line)
        replay = re.search(r"Starting replay of FOZ databases for AppID ([0-9]+)\b", line)
        progress = re.search(r"Still replaying ([0-9]+) \(([0-9]+)%,\s*([0-9]+)/([0-9]+)\)", line)
        ended = re.search(r"Destroyed compile job ([0-9]+)\.", line)
        exit_match = re.search(r"\[\s*App ID ([0-9]+)\s*\].*wait\(\) returned exit code (-?[0-9]+)", line)
        download = re.search(r"\[AppID ([0-9]+)\].*Starting Shader Swarm download job", line)
        downloaded = re.search(r"\[AppID ([0-9]+)\].*Finished Shader Swarm download job:\s*(.+)$", line)
        match = start or replay or progress or ended or exit_match or download or downloaded
        if not match or not APPID.fullmatch(match[1]):
            return
        appid = match[1]
        job = self._job(appid, now)
        job["updated_at"] = now
        if start:
            job.update(state="compiling", percent=None, completed=0, total=0, _failed=False, _success=False)
        elif progress:
            job.update(state="compiling", percent=min(100, int(progress[2])),
                       completed=int(progress[3]), total=int(progress[4]))
            if job["percent"] == 100:
                job["_success"] = True
        elif replay:
            job["state"] = "compiling"
        elif exit_match:
            if int(exit_match[2]) != 0:
                job["_failed"] = True
                job["state"] = "interrupted"
            else:
                job["_success"] = True
        elif ended:
            job["state"] = "interrupted" if job["_failed"] else "complete" if job["_success"] else "stopped"
            if job["state"] == "complete":
                job["percent"] = 100
        elif download or downloaded:
            # Shader downloads are not evidence of a queued compilation. Steam
            # may only be downloading video or cache data already usable as-is.
            # A running replay remains authoritative over a parallel download.
            if not job["workers"]:
                state = "downloading" if download else (
                    "available" if downloaded[2].strip().rstrip(".") == "No Error" else "download-stopped")
                job.update(state=state, percent=None, completed=0, total=0,
                           _failed=False, _success=False)

    def reconcile(self, workers: list["Worker"], now: float):
        counts: dict[str, int] = {}
        for worker in workers:
            counts[worker.appid] = counts.get(worker.appid, 0) + 1
        for appid, count in counts.items():
            job = self._job(appid, now)
            job["state"], job["workers"] = "compiling", count
            job["name"] = self.catalog.name(appid)
        for appid, job in self.jobs.items():
            job["workers"] = counts.get(appid, 0)
            if not job["workers"] and job["state"] == "compiling" and now - job["updated_at"] > 15:
                job["state"] = "interrupted" if job["_failed"] else "stopped"
            if not job["workers"] and job["state"] == "downloading" and now - job["updated_at"] > 600:
                job["state"] = "download-stopped"
        # Live workers take priority over recent history. Historical log lines
        # cannot keep inactive downloads or compilation jobs visible forever.
        self.jobs = dict(sorted(self.jobs.items(),
                                key=lambda p: (not bool(p[1]["workers"]), -p[1]["updated_at"]))[:64])

    def snapshot(self, now: float) -> list[dict]:
        active = lambda item: item["workers"] or item["state"] in ("compiling", "downloading")
        jobs = [j for j in self.jobs.values() if j["workers"] or now - j["updated_at"] < 1800]
        jobs.sort(key=lambda j: (not active(j), -j["updated_at"]))
        return [{k: v for k, v in job.items() if not k.startswith("_")} for job in jobs[:32]]


@dataclasses.dataclass(frozen=True)
class Worker:
    pid: int
    starttime: int
    appid: str
    parent: int
    ticks: int
    cgroup: str


class Processes:
    def __init__(self, catalog: SteamCatalog, root: Path = Path("/proc"), uid: int | None = None):
        self.catalog, self.root = catalog, root
        self.uid = os.getuid() if uid is None else uid

    def _info(self, pid: int):
        path = self.root / str(pid)
        if path.stat().st_uid != self.uid:
            return None
        raw = bounded_read(path / "stat", 16384)
        # comm is parenthesized and can itself contain parentheses or spaces.
        data = raw[raw.rfind(")") + 2:].split()
        return path, data, Path(os.readlink(path / "exe"))

    def _steam_ancestor(self, parent: int) -> bool:
        seen = set()
        for _ in range(32):
            if parent <= 1 or parent in seen:
                return False
            seen.add(parent)
            result = self._info(parent)
            if not result:
                return False
            path, data, exe = result
            if exe.name in ("steam", "steam.sh") and any(exe.is_relative_to(root) for root in self.catalog.roots):
                return True
            parent = int(data[1])
        return False

    def inspect(self, pid: int) -> Worker | None:
        try:
            info = self._info(pid)
            if info is None:
                return None
            path, data, exe = info
            if exe.name != "fossilize_replay" or not any(exe.is_relative_to(root) for root in self.catalog.roots):
                return None
            with (path / "cmdline").open("rb") as stream:
                command = stream.read(131073)
            if len(command) > 131072:
                return None
            args = command.split(b"\0")
            appids = set()
            for arg in args[1:]:
                text = arg.decode("utf-8", "replace")
                match = CACHE_APP.search(text)
                if match and Path(text).is_absolute() and any(Path(text).is_relative_to(lib) for lib in self.catalog.libraries):
                    appids.add(match[1])
            if len(appids) != 1 or not self._steam_ancestor(int(data[1])):
                return None
            cgroup = ""
            for line in bounded_read(path / "cgroup", 16384).splitlines():
                if line.startswith("0::"):
                    cgroup = line[3:]
            return Worker(pid, int(data[19]), appids.pop(), int(data[1]), int(data[11]) + int(data[12]), cgroup)
        except (OSError, ValueError, IndexError):
            return None

    def scan(self) -> list[Worker]:
        result = []
        for path in self.root.iterdir():
            if path.name.isdecimal():
                worker = self.inspect(int(path.name))
                if worker:
                    result.append(worker)
        return result

    def unchanged(self, worker: Worker) -> bool:
        current = self.inspect(worker.pid)
        return current is not None and current.starttime == worker.starttime and current.appid == worker.appid


class GameCompilers:
    """Read-only DXVK activity detector. Never passes a game to the controller."""
    def __init__(self,catalog,root=Path('/proc'),uid=None):
        self.catalog,self.root=catalog,Path(root)
        self.uid=os.getuid() if uid is None else uid
        self.previous={};self.last_time=None;self.windows=[];self.last_windows=-100.0
    def scan(self,now=None,windows=None):
        now=time.monotonic() if now is None else now
        if windows is None:
            if now-self.last_windows>3:
                self.last_windows=now
                try:
                    result=subprocess.run(['hyprctl','-j','clients'],capture_output=True,text=True,check=False,timeout=2)
                    self.windows=json.loads(result.stdout) if result.returncode==0 and len(result.stdout)<1048576 else []
                except (OSError,ValueError,subprocess.TimeoutExpired):self.windows=[]
            windows=self.windows
        if not isinstance(windows,list):windows=[]
        current={};rows=[];seen=set();elapsed=now-self.last_time if self.last_time is not None else 0
        for window in windows[:512]:
            if not isinstance(window,dict):continue
            match=re.fullmatch(r'steam_app_([1-9][0-9]{0,11})',str(window.get('class','')))
            pid=window.get('pid')
            if not match or not isinstance(pid,int) or pid<=0 or pid in seen:continue
            seen.add(pid);appid=match[1];path=self.root/str(pid)
            try:
                if path.stat().st_uid!=self.uid:continue
                # Trust both the compositor's Steam class and the process's app ID.
                with (path/'environ').open('rb') as stream:environment=stream.read(131072).split(b'\0')
                if ('SteamAppId='+appid).encode() not in environment:continue
                original=(path/'stat').read_text();parts=original[original.rindex(')')+2:].split();start=int(parts[19])
                count=0;active=0;cpu=0.0;sampled=False
                for thread in list((path/'task').iterdir())[:2048]:
                    try:
                        text=(thread/'stat').read_text();end=text.rindex(')');name=text[text.index('(')+1:end]
                        if not name.startswith('dxvk-shader-'):continue
                        values=text[end+2:].split();identity=(pid,start,int(thread.name),int(values[19]));ticks=int(values[11])+int(values[12])
                        current[identity]=ticks;count+=1
                        if identity in self.previous and elapsed>0:
                            sampled=True;percent=max(0,ticks-self.previous[identity])/os.sysconf('SC_CLK_TCK')/elapsed*100
                            cpu+=percent
                            if percent>=1:active+=1
                    except (OSError,ValueError,IndexError):continue
                latest=(path/'stat').read_text();fields=latest[latest.rindex(')')+2:].split()
                if int(fields[19])!=start:continue
                rows.append(dict(appid=appid,pid=pid,name=self.catalog.name(appid),renderer='DXVK' if count else 'unknown',state='compiling' if active else 'sampling' if count and not sampled else 'no-activity',compiler_threads=count,active_threads=active,cpu_percent=round(cpu,1),percent=None,throttled=False))
            except (OSError,ValueError,IndexError):continue
        self.previous=current;self.last_time=now
        return rows[:16]


class SystemdController:
    """Use PIDFD scopes to avoid attaching a reused process identifier."""
    def __init__(self, manager=None, bus=None):
        import dbus
        self.dbus = dbus
        self.bus = bus or dbus.SessionBus()
        self.manager = manager or dbus.Interface(self.bus.get_object(
            "org.freedesktop.systemd1", "/org/freedesktop/systemd1"), "org.freedesktop.systemd1.Manager")
        self.limit = None
        self.cgroup = ""
        self.known: set[tuple[int, int]] = set()
        self.io_done: set[tuple[int, int]] = set()
        self.last_usage = None
        self.last_usage_at = None

    def _props(self, name):
        unit = self.manager.GetUnit(name, timeout=2.0)
        return self.dbus.Interface(self.bus.get_object("org.freedesktop.systemd1", unit), "org.freedesktop.DBus.Properties")

    def _wait_active(self, name, timeout=2.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            props = self._props(name)
            state = str(props.Get("org.freedesktop.systemd1.Unit", "ActiveState", timeout=2.0))
            if state == "active":
                interface = "org.freedesktop.systemd1.Scope" if name.endswith(".scope") else "org.freedesktop.systemd1.Slice"
                return str(props.Get(interface, "ControlGroup", timeout=2.0))
            if state == "failed":
                raise RuntimeError(f"systemd could not activate {name}: {state}")
            time.sleep(.02)
        raise RuntimeError(f"Timed out activating {name}")

    def ensure_slice(self, limit: int):
        if self.limit==limit and self.cgroup:
            try:
                if self.verify():return
            except OSError:pass
        dbus = self.dbus
        properties = [("CPUAccounting", dbus.Boolean(True)), ("CPUWeight", dbus.UInt64(1)),
                      ("CPUQuotaPerSecUSec", dbus.UInt64(validate_limit(limit) * 10000))]
        try:
            self._props(SLICE)
        except dbus.DBusException as error:
            if error.get_dbus_name() not in ("org.freedesktop.systemd1.NoSuchUnit", "org.freedesktop.DBus.Error.UnknownObject"):
                raise
            self.manager.StartTransientUnit(SLICE, "fail", properties + [
                ("Description", dbus.String("Steam shader background CPU budget"))],
                dbus.Array([], signature="(sa(sv))"), timeout=2.0)
        else:
            self.manager.SetUnitProperties(SLICE, True, properties, timeout=2.0)
            self.manager.StartUnit(SLICE, "replace", timeout=2.0)
        self.cgroup = self._wait_active(SLICE)
        self.limit = limit

    def attach(self, worker: Worker, proc: Processes):
        identity = (worker.pid, worker.starttime)
        if not proc.unchanged(worker):
            return False
        if self.cgroup and worker.cgroup.startswith(self.cgroup.rstrip("/") + "/"):
            self.known.add(identity)
            return True
        if not hasattr(os, "pidfd_open"):
            raise RuntimeError("This Linux/Python build lacks pidfd_open; safe attachment is unavailable")
        fd = os.pidfd_open(worker.pid)
        try:
            if not proc.unchanged(worker):
                return False
            dbus = self.dbus
            name = f"shader-watcher-{worker.pid}-{worker.starttime}.scope"
            self.manager.StartTransientUnit(name, "fail", [
                ("Slice", dbus.String(SLICE)),
                ("Description", dbus.String("Steam shader replay worker")),
                ("PIDFDs", dbus.Array([dbus.types.UnixFd(fd)], signature="h")),
            ], dbus.Array([], signature="(sa(sv))"), timeout=2.0)
            group = self._wait_active(name)
            if not self.cgroup or not group.startswith(self.cgroup.rstrip("/") + "/"):
                raise RuntimeError("Worker scope was not placed under the shader CPU budget")
            self.known.add(identity)
            return True
        finally:
            os.close(fd)

    def idle_io(self, worker: Worker, proc: Processes):
        identity = (worker.pid, worker.starttime)
        if identity in self.io_done or not proc.unchanged(worker):
            return
        # Steam already starts workers at nice 19. Raising nice is reversible
        # only with privilege, so preserve its scheduling rather than changing it.
        subprocess.run(["ionice", "-c", "3", "-p", str(worker.pid)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=2)
        self.io_done.add(identity)

    def verify(self) -> bool:
        if not self.cgroup or self.limit is None:
            return False
        path = Path("/sys/fs/cgroup") / self.cgroup.lstrip("/") / "cpu.max"
        values = bounded_read(path, 256).split()
        if len(values) != 2 or values[0] == "max":
            return False
        return math.isclose(int(values[0]) / int(values[1]), self.limit / 100, rel_tol=.011)

    def cpu_percent(self, now: float) -> float:
        path = Path("/sys/fs/cgroup") / self.cgroup.lstrip("/") / "cpu.stat"
        stats = dict(line.split() for line in bounded_read(path, 4096).splitlines())
        usage = int(stats["usage_usec"])
        value = 0.0
        if self.last_usage is not None and now > self.last_usage_at:
            value = max(0, usage - self.last_usage) / (now - self.last_usage_at) / 10000
        self.last_usage, self.last_usage_at = usage, now
        return round(value, 1)

    def release(self):
        self.manager.SetUnitProperties(SLICE, True, [
            ("CPUQuotaPerSecUSec", self.dbus.UInt64(UINT64_MAX)),
            ("CPUWeight", self.dbus.UInt64(100))], timeout=2.0)
        self.limit = None


class CpuMeter:
    def __init__(self):
        self.last_time = None
        self.ticks: dict[tuple[int, int], int] = {}

    def sample(self, workers: list[Worker], now: float) -> float:
        current = {(w.pid, w.starttime): w.ticks for w in workers}
        value = 0.0
        if self.last_time is not None and now > self.last_time:
            delta = sum(max(0, ticks - self.ticks[identity]) for identity, ticks in current.items() if identity in self.ticks)
            value = 100 * delta / os.sysconf("SC_CLK_TCK") / (now - self.last_time)
        self.last_time, self.ticks = now, current
        return round(value, 1)


def blank_state(running=False, errors=None):
    return dict(version=VERSION, running=running, updated_at=time.time(), limit_percent=DEFAULT_LIMIT,
                cpu_percent=0.0, worker_count=0, games=[], game_compilation=[], errors=errors or [], enforced=False)


class Daemon:
    def __init__(self):
        self.runtime = runtime_directory()
        self.settings_path = config_directory() / "settings.json"
        self.status_path = self.runtime / "status.json"
        self.catalog = SteamCatalog()
        self.proc = Processes(self.catalog)
        self.game_compilers = GameCompilers(self.catalog)
        self.tracker = JobTracker(self.catalog)
        self.tails = {p: LogTail(p) for p in self.catalog.logs()}
        self.meter = CpuMeter()
        self.controller = None
        self.stopping = False
        self.last_catalog_refresh = 0.0

    def request_stop(self, *_):
        self.stopping = True

    def run(self):
        lock = (self.runtime / "daemon.lock").open("a+")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Shader Watcher is already running")
        signal.signal(signal.SIGTERM, self.request_stop)
        signal.signal(signal.SIGINT, self.request_stop)
        state = blank_state(True)
        try:
            while not self.stopping:
                began = time.monotonic()
                errors = []
                now = time.time()
                if began - self.last_catalog_refresh > 30:
                    self.catalog.refresh()
                    self.last_catalog_refresh = began
                    for path in self.catalog.logs():
                        self.tails.setdefault(path, LogTail(path))
                try:
                    limit = read_limit(self.settings_path)
                except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
                    limit = state["limit_percent"]
                    errors.append(f"Settings: {error}")
                for tail in self.tails.values():
                    try:
                        for line in tail.read_lines():
                            self.tracker.parse(line)
                    except OSError as error:
                        errors.append(f"Steam log: {error}")
                workers = self.proc.scan()
                in_game = self.game_compilers.scan(began)
                self.tracker.reconcile(workers, now)
                enforced = False
                measured_cpu = self.meter.sample(workers, began)
                # An empty worker set needs no D-Bus transaction. Repeatedly
                # starting an idle slice can stall the heartbeat on a busy bus.
                # Never include the game's own DXVK compiler threads here.
                if workers:
                    try:
                        if self.controller is None:
                            self.controller = SystemdController()
                        self.controller.ensure_slice(limit)
                        identities = {(worker.pid, worker.starttime) for worker in workers}
                        self.controller.known.intersection_update(identities)
                        self.controller.io_done.intersection_update(identities)
                        attached = True
                        for worker in workers:
                            try:
                                attached = self.controller.attach(worker, self.proc) and attached
                                self.controller.idle_io(worker, self.proc)
                            except ProcessLookupError:
                                continue
                            except Exception as error:
                                attached = False
                                errors.append(f"Worker {worker.pid}: {error}")
                        enforced = self.controller.verify() and attached
                        measured_cpu = self.controller.cpu_percent(began)
                        if not enforced:
                            errors.append("The requested CPU budget could not be verified in cgroup v2")
                    except Exception as error:
                        errors.append(f"CPU control: {error}")
                        self.controller = None
                state = dict(version=VERSION, running=True, updated_at=time.time(),
                             limit_percent=limit, cpu_percent=measured_cpu,
                             worker_count=len(workers), games=self.tracker.snapshot(now), game_compilation=in_game,
                             errors=errors[:8], enforced=enforced)
                atomic_json(self.status_path, state)
                # Even a failed/slow poll must yield instead of immediately retrying.
                remaining = max(.1, 1.0 - (time.monotonic() - began))
                time.sleep(remaining)
        finally:
            errors = []
            try:
                controller = self.controller or SystemdController()
                controller.release()
            except Exception as error:
                errors.append(f"Could not release the shader CPU budget: {error}")
            state.update(running=False, updated_at=time.time(), enforced=False, errors=errors)
            atomic_json(self.status_path, state)
            lock.close()


def status() -> dict:
    try:
        state = json.loads(bounded_read(runtime_directory() / "status.json", 262144))
        if not isinstance(state, dict) or state.get("version") != VERSION:
            raise ValueError("Unsupported status format")
        if time.time() - float(state.get("updated_at", 0)) > 8:
            state.update(running=False, enforced=False, errors=["The shader watcher is not responding"])
        return state
    except FileNotFoundError:
        return blank_state(errors=["The shader watcher service is not running"])


def check() -> dict:
    errors = []
    try:
        import dbus
        bus = dbus.SessionBus()
        props = dbus.Interface(bus.get_object("org.freedesktop.systemd1", "/org/freedesktop/systemd1"),
                               "org.freedesktop.DBus.Properties")
        version = str(props.Get("org.freedesktop.systemd1.Manager", "Version"))
        match = re.search(r"[0-9]+", version)
        if not match or int(match[0]) < 255:
            errors.append("systemd 255 or newer is needed for safe PIDFD scopes")
    except Exception as error:
        version = "unavailable"
        errors.append(f"User systemd connection: {error}")
    import shutil
    if not shutil.which("ionice"):
        errors.append("ionice is missing (install util-linux)")
    if not hasattr(os, "pidfd_open"):
        errors.append("pidfd_open is unavailable in this Python build")
    catalog = SteamCatalog()
    if not catalog.roots:
        errors.append("Steam installation was not found")
    return dict(ok=not errors, version=VERSION, systemd=version,
                steam_roots=[str(p) for p in catalog.roots], errors=errors)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("daemon", "status", "set-limit", "check"))
    parser.add_argument("value", nargs="?", type=int)
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON")
    args = parser.parse_args(argv)
    try:
        if args.command == "daemon":
            Daemon().run()
            return 0
        if args.command == "set-limit":
            if args.value is None:
                raise ValueError("set-limit requires a CPU budget from 25 to 400")
            limit = validate_limit(args.value)
            atomic_json(config_directory() / "settings.json", dict(version=VERSION, limit_percent=limit))
            result = dict(ok=True, limit_percent=limit)
        elif args.command == "check":
            result = check()
        else:
            result = status()
        print(json.dumps(result, ensure_ascii=False, allow_nan=False))
        return 0 if result.get("ok", True) else 1
    except Exception as error:
        if args.json:
            print(json.dumps(dict(ok=False, error=str(error))))
        else:
            print(f"shader-watcher: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
