"""Regression coverage for process targeting and truthful progress states."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

MODULE = Path(__file__).resolve().parents[1] / "shader_watcher.py"
spec = importlib.util.spec_from_file_location("shader_watcher", MODULE)
sw = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = sw
spec.loader.exec_module(sw)


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.steam = self.root / "Steam"
        (self.steam / "steamapps").mkdir(parents=True)
        (self.steam / "steamapps/appmanifest_123.acf").write_text('"AppState" { "appid" "123" "name" "<img src=evil> & Game" }')
        self.catalog = sw.SteamCatalog([self.steam])

    def fake_proc(self, pid, exe, parent=1, start=222, uid=None, args=None, cgroup="/app.slice/steam.scope"):
        path = self.root / "proc" / str(pid)
        path.mkdir(parents=True, exist_ok=True)
        # stat fields 3..52: ppid at 4, utime14, stime15, starttime22.
        fields = ["0"] * 50
        fields[0] = "S"
        fields[1] = str(parent)
        fields[11] = "7"
        fields[12] = "3"
        fields[19] = str(start)
        (path / "stat").write_text(f"{pid} (name with ) spaces) " + " ".join(fields))
        exe_path = Path(exe)
        exe_path.parent.mkdir(parents=True, exist_ok=True)
        exe_path.touch(exist_ok=True)
        (path / "exe").symlink_to(exe_path)
        if args is None:
            args = [str(exe), str(self.steam / "steamapps/shadercache/123/fozpipelinesv6/cache.foz")]
        (path / "cmdline").write_bytes(b"\0".join(a.encode() for a in args) + b"\0")
        (path / "cgroup").write_text(f"0::{cgroup}\n")
        return path

    def valid_processes(self):
        self.fake_proc(100, self.steam / "steam", 1)
        self.fake_proc(200, self.steam / "ubuntu12_64/fossilize_replay", 100)
        self.fake_proc(201, self.steam / "ubuntu12_64/fossilize_replay", 200)
        return sw.Processes(self.catalog, self.root / "proc")


class ProcessTests(Fixture):
    def test_targets_only_verified_steam_replay_and_its_children(self):
        proc = self.valid_processes()
        self.fake_proc(300, self.steam / "steamapps/common/game.exe", 100)
        self.fake_proc(301, self.root / "unrelated/fossilize_replay", 100)
        self.fake_proc(302, self.steam / "ubuntu12_64/fossilize_replay", 1)
        self.assertEqual({w.pid for w in proc.scan()}, {200, 201})
        self.assertEqual(proc.inspect(200).ticks, 10)

    def test_reused_pid_is_rejected(self):
        proc = self.valid_processes()
        worker = proc.inspect(200)
        path = self.root / "proc/200/stat"
        path.write_text(path.read_text().replace("222", "223"))
        self.assertFalse(proc.unchanged(worker))

    def test_conflicting_appids_and_relative_cache_paths_rejected(self):
        proc = self.valid_processes()
        path = self.root / "proc/200/cmdline"
        exe = str(self.steam / "ubuntu12_64/fossilize_replay")
        path.write_bytes((exe + "\0" + str(self.steam / "steamapps/shadercache/123/a.foz") + "\0" +
                          str(self.steam / "steamapps/shadercache/456/b.foz") + "\0").encode())
        self.assertIsNone(proc.inspect(200))
        path.write_bytes((exe + "\0steamapps/shadercache/123/a.foz\0").encode())
        self.assertIsNone(proc.inspect(200))

    def test_wrong_owner_never_targeted(self):
        proc = self.valid_processes()
        proc.uid = os.getuid() + 1
        self.assertEqual(proc.scan(), [])

    def test_steam_named_executable_outside_install_is_not_ancestor(self):
        proc = self.valid_processes()
        (self.root / "proc/100/exe").unlink()
        fake = self.root / "rogue/steam"
        fake.parent.mkdir()
        fake.touch()
        (self.root / "proc/100/exe").symlink_to(fake)
        self.assertEqual(proc.scan(), [])


class ProgressTests(Fixture):
    def tracker(self):
        return sw.JobTracker(self.catalog)

    def test_new_shader_download_is_downloading_not_compile_queue(self):
        tracker = self.tracker()
        tracker.parse("[AppID 123] Starting Shader Swarm download job.", now=50)
        self.assertEqual(tracker.snapshot(50)[0]["state"], "downloading")

    def test_shader_download_completion_is_available_not_compiled(self):
        tracker = self.tracker()
        tracker.parse("[AppID 123] Starting Shader Swarm download job.", now=50)
        tracker.parse("[AppID 123] Finished Shader Swarm download job: No Error", now=51)
        job = tracker.snapshot(51)[0]
        self.assertEqual(job["state"], "available")
        self.assertIsNone(job["percent"])
        self.assertEqual((job["completed"], job["total"]), (0, 0))

    def test_shader_download_suspended_is_not_left_active(self):
        tracker = self.tracker()
        tracker.parse("[AppID 123] Starting Shader Swarm download job.", now=50)
        tracker.parse("[AppID 123] Finished Shader Swarm download job: Suspended", now=51)
        self.assertEqual(tracker.snapshot(51)[0]["state"], "download-stopped")

    def test_new_shader_download_clears_previous_interrupted_progress(self):
        tracker = self.tracker()
        tracker.parse("Still replaying 2357570 (0%, 5/541).", now=50)
        tracker.parse("[ App ID 2357570 ] fossilize_replay wait() returned exit code -10", now=51)
        tracker.parse("Destroyed compile job 2357570.", now=52)
        tracker.parse("[AppID 2357570] Starting Shader Swarm download job.", now=60)
        job = tracker.snapshot(60)[0]
        self.assertEqual(job["state"], "downloading")
        self.assertIsNone(job["percent"])
        self.assertEqual((job["completed"], job["total"]), (0, 0))
        tracker.parse("[AppID 2357570] Finished Shader Swarm download job: No Error", now=61)
        self.assertEqual(tracker.snapshot(61)[0]["state"], "available")

    def test_historical_deadlock_and_overwatch_downloads_are_hidden(self):
        tracker = self.tracker()
        tracker.parse("[AppID 1422450] Starting Shader Swarm download job.", now=1796866293)
        tracker.parse("Still replaying 2357570 (0%, 5/541).", now=1796937000)
        tracker.parse("[ App ID 2357570 ] fossilize_replay wait() returned exit code -10", now=1796937010)
        tracker.parse("Destroyed compile job 2357570.", now=1796937011)
        tracker.parse("[AppID 2357570] Starting Shader Swarm download job.", now=1796937020)
        tracker.parse("[AppID 2357570] Finished Shader Swarm download job: No Error", now=1796937050)
        tracker.reconcile([], 1796945000)
        self.assertEqual(tracker.snapshot(1796945000), [])

    def test_download_without_finish_does_not_stay_active_indefinitely(self):
        tracker = self.tracker()
        tracker.parse("[AppID 123] Starting Shader Swarm download job.", now=50)
        tracker.reconcile([], 651)
        self.assertEqual(tracker.snapshot(651)[0]["state"], "download-stopped")
        self.assertEqual(tracker.snapshot(1851), [])

    def test_live_replay_survives_parallel_download_and_history_expiry(self):
        tracker = self.tracker()
        tracker.parse("Still replaying 123 (3%, 15513/229438).", now=50)
        worker = sw.Worker(10, 20, "123", 1, 0, "/shaderwatcher.slice/a.scope")
        tracker.reconcile([worker], 51)
        tracker.parse("[AppID 123] Starting Shader Swarm download job.", now=52)
        tracker.parse("[AppID 123] Finished Shader Swarm download job: No Error", now=53)
        tracker.reconcile([worker], 4000)
        job = tracker.snapshot(4000)[0]
        self.assertEqual(job["state"], "compiling")
        self.assertEqual(job["percent"], 3)
        self.assertEqual(job["workers"], 1)

    def test_steam_percent_is_not_inferred_from_pipeline_count(self):
        tracker = self.tracker()
        tracker.parse("Still replaying 123 (3%, 15513/229438).", now=50)
        job = tracker.snapshot(50)[0]
        self.assertEqual(job["percent"], 3)
        self.assertEqual(job["name"], "<img src=evil> & Game")
        self.assertEqual(job["completed"], 15513)

    def test_destroyed_job_alone_is_not_success(self):
        tracker = self.tracker()
        tracker.parse("Starting processing job for app 123!", now=50)
        tracker.parse("Destroyed compile job 123.", now=51)
        self.assertEqual(tracker.snapshot(51)[0]["state"], "stopped")
        self.assertIsNone(tracker.snapshot(51)[0]["percent"])

    def test_killed_then_cache_merge_does_not_show_success(self):
        tracker = self.tracker()
        tracker.parse("Starting processing job for app 123!", now=50)
        tracker.parse("[ App ID 123 ] fossilize_replay wait() returned exit code -10, is_process_complete() returned 0. Considering it killed.", now=51)
        tracker.parse("Done with replay, merging validation whitelist in /Steam/shadercache/123.", now=52)
        tracker.parse("Destroyed compile job 123.", now=53)
        self.assertEqual(tracker.snapshot(53)[0]["state"], "interrupted")

    def test_explicit_complete_and_new_job_reset(self):
        tracker = self.tracker()
        tracker.parse("Still replaying 123 (100%, 1/1).", now=50)
        tracker.parse("Destroyed compile job 123.", now=51)
        self.assertEqual(tracker.snapshot(51)[0]["state"], "complete")
        tracker.parse("Starting processing job for app 123!", now=52)
        job = tracker.snapshot(52)[0]
        self.assertEqual(job["state"], "compiling")
        self.assertIsNone(job["percent"])

    def test_initial_historical_active_job_reconciles_as_stopped(self):
        tracker = self.tracker()
        tracker.parse("Still replaying 123 (50%, 1/2).", now=50)
        tracker.reconcile([], 100)
        self.assertEqual(tracker.snapshot(100)[0]["state"], "stopped")

    def test_later_success_does_not_hide_earlier_failed_phase(self):
        tracker = self.tracker()
        tracker.parse("Starting processing job for app 123!", now=1)
        tracker.parse("[ App ID 123 ] fossilize_replay wait() returned exit code -10", now=2)
        tracker.parse("Starting replay of FOZ databases for AppID 123 with replay in:", now=3)
        tracker.parse("[ App ID 123 ] fossilize_replay wait() returned exit code 0", now=4)
        tracker.parse("Destroyed compile job 123.", now=5)
        self.assertEqual(tracker.snapshot(5)[0]["state"], "interrupted")


class TailTests(Fixture):
    def test_incomplete_write_is_held_until_newline(self):
        path = self.root / "shader_log.txt"
        path.write_bytes(b"one\npar")
        tail = sw.LogTail(path)
        self.assertEqual(tail.read_lines(), ["one"])
        with path.open("ab") as stream:
            stream.write(b"tial\r\n")
        self.assertEqual(tail.read_lines(), ["partial"])
        self.assertEqual(tail.read_lines(), [])

    def test_rotation_and_truncation(self):
        path = self.root / "shader_log.txt"
        path.write_text("original\n")
        tail = sw.LogTail(path)
        self.assertEqual(tail.read_lines(), ["original"])
        path.rename(path.with_suffix(".old"))
        path.write_text("new\n")
        self.assertEqual(tail.read_lines(), ["new"])
        path.write_text("x\n")
        self.assertEqual(tail.read_lines(), ["x"])

    def test_missing_log_can_appear_later(self):
        path = self.root / "shader_log.txt"
        tail = sw.LogTail(path)
        self.assertEqual(tail.read_lines(), [])
        path.write_text("appeared\n")
        self.assertEqual(tail.read_lines(), ["appeared"])


class SettingsTests(Fixture):
    def test_atomic_settings_and_validation(self):
        path = self.root / "config/settings.json"
        self.assertEqual(sw.read_limit(path), 100)
        sw.atomic_json(path, {"limit_percent": 75})
        self.assertEqual(sw.read_limit(path), 75)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        for value in (True, 0, 401, "100", 99.5, None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                sw.validate_limit(value)

    def test_cli_limit_writes_only_user_settings(self):
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(self.root / "settings")}), mock.patch("builtins.print"):
            self.assertEqual(sw.main(["set-limit", "200", "--json"]), 0)
        self.assertEqual(sw.read_limit(self.root / "settings/shader-watcher/settings.json"), 200)


class ControllerTests(Fixture):
    def test_pidfd_attach_rechecks_identity_and_uses_scope_slice(self):
        proc = self.valid_processes()
        worker = proc.inspect(200)
        import dbus
        manager, bus = mock.Mock(), mock.Mock()
        controller = sw.SystemdController(manager=manager, bus=bus)
        controller.cgroup = "/shaderwatcher.slice"
        controller._wait_active = mock.Mock(return_value="/shaderwatcher.slice/shader-watcher-200-222.scope")
        with tempfile.TemporaryFile() as handle, mock.patch.object(os, "pidfd_open", return_value=handle.fileno()), mock.patch.object(os, "close") as close:
            self.assertTrue(controller.attach(worker, proc))
            close.assert_called_once_with(handle.fileno())
        properties = dict(manager.StartTransientUnit.call_args.args[2])
        self.assertEqual(str(properties["Slice"]), sw.SLICE)
        self.assertIn("PIDFDs", properties)
        self.assertNotIn("PIDs", properties)

    def test_identity_changed_after_pidfd_open_skips_attachment(self):
        proc = self.valid_processes()
        worker = proc.inspect(200)
        manager, bus = mock.Mock(), mock.Mock()
        controller = sw.SystemdController(manager=manager, bus=bus)
        with mock.patch.object(proc, "unchanged", side_effect=[True, False]), mock.patch.object(os, "pidfd_open", return_value=50), mock.patch.object(os, "close"):
            self.assertFalse(controller.attach(worker, proc))
        manager.StartTransientUnit.assert_not_called()

    def test_scope_inherited_workers_are_not_reattached(self):
        proc = self.valid_processes()
        worker = dataclasses_replace(proc.inspect(200), cgroup="/shaderwatcher.slice/a.scope")
        manager, bus = mock.Mock(), mock.Mock()
        controller = sw.SystemdController(manager=manager, bus=bus)
        controller.cgroup = "/shaderwatcher.slice"
        self.assertTrue(controller.attach(worker, proc))
        manager.StartTransientUnit.assert_not_called()

    def test_cached_identity_does_not_mask_scope_escape(self):
        proc = self.valid_processes()
        worker = proc.inspect(200)
        manager, bus = mock.Mock(), mock.Mock()
        controller = sw.SystemdController(manager=manager, bus=bus)
        controller.known.add((worker.pid, worker.starttime))
        with mock.patch.object(os, "pidfd_open", side_effect=PermissionError("scope moved")):
            with self.assertRaises(PermissionError):
                controller.attach(worker, proc)

    def test_release_removes_limit_without_stopping_workers(self):
        manager, bus = mock.Mock(), mock.Mock()
        controller = sw.SystemdController(manager=manager, bus=bus)
        controller.release()
        values = dict(manager.SetUnitProperties.call_args.args[2])
        self.assertEqual(int(values["CPUQuotaPerSecUSec"]), sw.UINT64_MAX)
        manager.StopUnit.assert_not_called()
        manager.KillUnit.assert_not_called()


def dataclasses_replace(value, **kwargs):
    import dataclasses
    return dataclasses.replace(value, **kwargs)


if __name__ == "__main__":
    unittest.main()


class IdleRegressionTests(unittest.TestCase):
    def test_cache_fragment_noise_does_not_parse_timestamps(self):
        tracker=sw.JobTracker(mock.Mock())
        with mock.patch.object(sw.dt,'datetime') as clock:
            tracker.parse('[2026-12-11 10:00:00] Processing FOZ cache file at /tmp/a.foz')
            clock.strptime.assert_not_called()
        self.assertEqual(tracker.jobs,{})

    def test_idle_poll_never_contacts_systemd_and_keeps_heartbeat(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ,{'XDG_RUNTIME_DIR':d,'XDG_CONFIG_HOME':d}),mock.patch.object(sw,'SteamCatalog') as catalog, mock.patch.object(sw.signal,'signal'),mock.patch.object(sw,'SystemdController') as controller:
            catalog.return_value.logs.return_value=[]
            daemon=sw.Daemon();daemon.proc=mock.Mock();daemon.proc.scan.return_value=[]
            def finish(delay):daemon.stopping=True
            with mock.patch.object(sw.time,'sleep',side_effect=finish):daemon.run()
            # Shutdown releases a pre-existing cap once; the idle poll itself
            # must not create/ensure a slice or attach anything.
            controller.return_value.ensure_slice.assert_not_called()
            controller.return_value.attach.assert_not_called()

class GameCompilerTests(Fixture):
    def game(self):
        path=self.fake_proc(300,self.steam/'steamapps/common/Overwatch/game.exe',100)
        (path/'environ').write_bytes(b'SteamAppId=123\0UNRELATED_SECRET=never-read-or-published\0')
        thread=path/'task/301';thread.mkdir(parents=True)
        fields=['0']*50;fields[0]='R';fields[11]='10';fields[19]='700'
        (thread/'stat').write_text('301 (dxvk-shader-l) '+' '.join(fields))
        return path,thread,[{'pid':300,'class':'steam_app_123'}]
    def test_measures_real_thread_deltas_without_claiming_progress_or_throttling(self):
        path,thread,windows=self.game();detector=sw.GameCompilers(self.catalog,self.root/'proc')
        first=detector.scan(1,windows)[0];self.assertEqual(first['state'],'sampling')
        text=(thread/'stat').read_text();parts=text[text.rindex(')')+2:].split();parts[11]=str(10+os.sysconf('SC_CLK_TCK')//2)
        (thread/'stat').write_text('301 (dxvk-shader-l) '+' '.join(parts))
        result=detector.scan(2,windows)[0]
        self.assertEqual(result['state'],'compiling');self.assertEqual(result['active_threads'],1)
        self.assertAlmostEqual(result['cpu_percent'],50,delta=1)
        self.assertIsNone(result['percent']);self.assertFalse(result['throttled'])
        self.assertEqual(sw.Processes(self.catalog,self.root/'proc').scan(),[])
    def test_idle_named_threads_are_not_reported_as_compiling_or_complete(self):
        _,_,windows=self.game();detector=sw.GameCompilers(self.catalog,self.root/'proc')
        detector.scan(1,windows);result=detector.scan(2,windows)[0]
        self.assertEqual(result['state'],'no-activity');self.assertIsNone(result['percent'])
    def test_wrong_owner_or_mismatched_app_id_is_ignored(self):
        path,_,windows=self.game()
        self.assertEqual(sw.GameCompilers(self.catalog,self.root/'proc',uid=os.getuid()+1).scan(1,windows),[])
        (path/'environ').write_bytes(b'SteamAppId=999\0')
        self.assertEqual(sw.GameCompilers(self.catalog,self.root/'proc').scan(1,windows),[])
    def test_tid_reuse_resets_cpu_sample(self):
        _,thread,windows=self.game();detector=sw.GameCompilers(self.catalog,self.root/'proc');detector.scan(1,windows)
        (thread/'stat').write_text((thread/'stat').read_text().replace('700','900'))
        self.assertEqual(detector.scan(2,windows)[0]['state'],'sampling')
    def test_unknown_engines_do_not_report_compilation_finished(self):
        _,thread,windows=self.game();(thread/'stat').write_text((thread/'stat').read_text().replace('dxvk-shader-l','engine-worker'))
        row=sw.GameCompilers(self.catalog,self.root/'proc').scan(1,windows)[0]
        self.assertEqual(row['renderer'],'unknown');self.assertEqual(row['state'],'no-activity');self.assertIsNone(row['percent'])


class StableBudgetTests(unittest.TestCase):
    def test_verified_unchanged_budget_does_not_keep_starting_systemd_jobs(self):
        controller=sw.SystemdController(manager=mock.Mock(),bus=mock.Mock())
        controller.limit=100;controller.cgroup='/shaderwatcher.slice'
        with mock.patch.object(controller,'verify',return_value=True):controller.ensure_slice(100)
        controller.manager.StartUnit.assert_not_called();controller.manager.SetUnitProperties.assert_not_called()
