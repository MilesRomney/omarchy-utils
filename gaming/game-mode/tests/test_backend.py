"""Recovery and targeting tests use synthetic resources, never desktop limits."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

path = Path(__file__).resolve().parents[1] / 'game_mode.py'
spec = importlib.util.spec_from_file_location('game_mode_backend', path)
gm = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = gm
spec.loader.exec_module(gm)


class FakeManager:
    def __init__(self, resources):
        self.resources = {r['id']: copy.deepcopy(r) for r in resources}
        self.calls = []
        self.fail_after = None
        self.before_write = None

    def current(self, entry):
        resource = self.resources.get(entry['id'])
        if not resource or resource['identity'] != entry['identity']:
            return None
        return dict(resource['values'])

    def apply(self, entry, changes):
        if self.before_write:
            self.before_write(entry, changes)
        self.calls.append((entry['id'], dict(changes)))
        for index, (field, value) in enumerate(changes.items()):
            self.resources[entry['id']]['values'][field] = value
            if index == self.fail_after:
                self.fail_after = None
                raise RuntimeError('injected partial transaction failure')

    def verify(self, entry, target):
        return self.current(entry) == target

    def cpu_usage(self, entry):
        return 100000


def unit(name='app-background.scope', identity='first', quota=gm.UINT64_MAX, weight=gm.UINT64_MAX):
    return dict(id=name, identity=identity, label=name, kind='unit', active=True,
        cgroup='/user.slice/user-1000.slice/user@1000.service/app.slice/' + name,
        values={'CPUQuotaPerSecUSec': quota, 'CPUWeight': weight})


def container(identifier='a' * 64, nano=4000000000, period=0, quota=0, shares=0):
    return dict(id=identifier, identity=identifier, label='runner-project-build', kind='container',
        values=dict(NanoCpus=nano, CpuPeriod=period, CpuQuota=quota, CpuShares=shares))


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.ledger = gm.Ledger(self.root / 'journal.json')

    def controller(self, resources):
        managers = {kind: FakeManager([r for r in resources if r['kind'] == kind])
                    for kind in ('unit', 'container')}
        return gm.Controller(managers, self.ledger), managers


class RecoveryTests(Fixture):
    def test_original_unset_defaults_and_existing_container_limit_restore_exactly(self):
        resources = [unit(), container()]
        controller, managers = self.controller(resources)
        rows, errors = controller.apply(resources, 100)
        self.assertFalse(errors)
        self.assertEqual(sum(r['limit_percent'] for r in rows), 100)
        self.assertTrue(self.ledger.path.exists())
        self.assertFalse(self.ledger.recover(managers))
        self.assertFalse(self.ledger.path.exists())
        for resource in resources:
            self.assertEqual(managers[resource['kind']].current(resource), resource['values'])

    def test_journal_is_persisted_before_first_resource_change(self):
        resource = unit()
        controller, managers = self.controller([resource])
        def inspect_before(entry, changes):
            persisted = gm.Ledger(self.ledger.path)
            self.assertEqual(persisted.entries['unit:' + resource['id']]['applied'], changes)
        managers['unit'].before_write = inspect_before
        self.assertFalse(controller.apply([resource], 100)[1])

    def test_partial_unit_application_recovers_after_controller_crash(self):
        resource = unit()
        controller, managers = self.controller([resource])
        managers['unit'].fail_after = 0
        self.assertTrue(controller.apply([resource], 100)[1])
        recovered = gm.Ledger(self.ledger.path)
        self.assertFalse(recovered.recover(managers))
        self.assertEqual(managers['unit'].current(resource), resource['values'])

    def test_budget_change_restores_old_transaction_before_replacing_target(self):
        resource = unit()
        controller, managers = self.controller([resource])
        controller.apply([resource], 100)
        managers['unit'].calls.clear()
        self.assertFalse(controller.apply([resource], 200)[1])
        self.assertEqual(managers['unit'].calls[0][1], resource['values'])
        self.assertEqual(managers['unit'].calls[1][1]['CPUQuotaPerSecUSec'], 2000000)
        self.assertFalse(gm.Ledger(self.ledger.path).recover(managers))
        self.assertEqual(managers['unit'].current(resource), resource['values'])

    def test_crash_before_new_budget_application_still_recovers(self):
        resource = unit()
        controller, managers = self.controller([resource])
        controller.apply([resource], 100)
        def fail_new(entry, changes):
            if changes.get('CPUQuotaPerSecUSec') == 2000000:
                raise RuntimeError('crashed before second application')
        managers['unit'].before_write = fail_new
        self.assertTrue(controller.apply([resource], 200)[1])
        managers['unit'].before_write = None
        self.assertFalse(gm.Ledger(self.ledger.path).recover(managers))
        self.assertEqual(managers['unit'].current(resource), resource['values'])

    def test_restarted_unit_is_not_restored_with_old_invocation_limits(self):
        old = unit()
        controller, managers = self.controller([old])
        controller.apply([old], 100)
        replacement = unit(identity='second', quota=3000000, weight=50)
        managers['unit'].resources[old['id']] = replacement
        self.assertFalse(self.ledger.recover(managers))
        self.assertEqual(managers['unit'].resources[old['id']]['values'], replacement['values'])

    def test_external_change_preserved_and_journal_retained(self):
        resource = unit()
        controller, managers = self.controller([resource])
        controller.apply([resource], 100)
        managers['unit'].resources[resource['id']]['values']['CPUQuotaPerSecUSec'] = 770000
        errors = self.ledger.recover(managers)
        self.assertTrue(errors)
        self.assertTrue(self.ledger.path.exists())
        self.assertEqual(managers['unit'].current(resource)['CPUQuotaPerSecUSec'], 770000)
        self.assertEqual(managers['unit'].current(resource)['CPUWeight'], gm.UINT64_MAX)

    def test_external_container_change_leaves_whole_resource_tuple_untouched(self):
        resource = container()
        controller, managers = self.controller([resource])
        controller.apply([resource], 100)
        managers['container'].resources[resource['id']]['values']['NanoCpus'] = 770000000
        before = managers['container'].current(resource)
        self.assertTrue(self.ledger.recover(managers))
        self.assertEqual(managers['container'].current(resource), before)

    def test_newly_protected_workload_restored_before_other_limits_change(self):
        resources = [unit('app-game-now.scope'), unit('app-background.scope')]
        controller, managers = self.controller(resources)
        controller.apply(resources, 100)
        managers['unit'].calls.clear()
        controller.apply([resources[1]], 100)
        self.assertEqual(managers['unit'].calls[0], (resources[0]['id'], resources[0]['values']))

    def test_stricter_limits_below_one_percent_are_never_raised(self):
        resources = [unit(quota=2500), container(nano=5000000)]
        controller, managers = self.controller(resources)
        rows, errors = controller.apply(resources, 400)
        self.assertFalse(errors)
        self.assertEqual(managers['unit'].current(resources[0])['CPUQuotaPerSecUSec'], 2500)
        self.assertEqual(managers['container'].current(resources[1])['NanoCpus'], 5000000)
        self.assertLess(sum(r['limit_percent'] for r in rows), 1)

    def test_aggregate_budget_is_divided_across_user_and_container_workloads(self):
        resources = [unit('app-a.scope'), unit('app-b.scope'), container()]
        controller, _ = self.controller(resources)
        rows, errors = controller.apply(resources, 400)
        self.assertFalse(errors)
        self.assertAlmostEqual(sum(r['limit_percent'] for r in rows), 400, delta=.05)

    def test_no_targets_restores_previous_limits(self):
        resource = unit()
        controller, managers = self.controller([resource])
        controller.apply([resource], 100)
        self.assertFalse(controller.apply([], 100)[1])
        self.assertEqual(managers['unit'].current(resource), resource['values'])

    def test_malformed_ledger_is_preserved_and_rejected(self):
        self.ledger.path.write_text('{invalid')
        with self.assertRaises(ValueError):
            gm.Ledger(self.ledger.path)
        self.assertEqual(self.ledger.path.read_text(), '{invalid')


class FakeDockerManager(FakeManager):
    """Model Docker's zero-valued update fields being ignored."""
    def apply(self, entry, changes):
        self.calls.append((entry['id'], dict(changes)))
        for field, value in changes.items():
            if value != 0:
                self.resources[entry['id']]['values'][field] = value


class AdditionalSafetyTests(Fixture):
    def test_docker_unlimited_default_restores_effective_unlimited_without_zero_reset(self):
        resource = container(nano=0, quota=0, shares=0)
        docker = FakeDockerManager([resource])
        managers = {'unit': FakeManager([]), 'container': docker}
        controller = gm.Controller(managers, self.ledger)
        rows, errors = controller.apply([resource], 50)
        self.assertFalse(errors)
        self.assertEqual(docker.current(resource), dict(NanoCpus=0, CpuPeriod=0, CpuQuota=50000, CpuShares=0))
        self.assertFalse(self.ledger.recover(managers))
        self.assertEqual(docker.current(resource), dict(NanoCpus=0, CpuPeriod=0, CpuQuota=-1, CpuShares=0))
        self.assertFalse(self.ledger.path.exists())

    def test_docker_positive_nano_preserves_default_period_quota_and_shares(self):
        resource = container(nano=4000000000)
        controller, managers = self.controller([resource])
        controller.apply([resource], 50)
        self.assertEqual(managers['container'].current(resource), dict(NanoCpus=500000000, CpuPeriod=0, CpuQuota=0, CpuShares=0))
        self.assertFalse(self.ledger.recover(managers))
        self.assertEqual(managers['container'].current(resource), resource['values'])

    def test_docker_update_body_sends_only_changed_nondefault_fields(self):
        resource = container()
        docker = gm.Docker('/tmp/fake.sock')
        with mock.patch.object(docker, 'current', return_value=resource['values']):
            with mock.patch.object(docker, 'request', return_value={}) as request:
                docker.apply(resource, dict(NanoCpus=500000000, CpuPeriod=0, CpuQuota=0, CpuShares=0))
                self.assertEqual(request.call_args.args[2], {'NanoCpus': 500000000})

    def test_newly_protected_restore_failure_aborts_before_other_mutations(self):
        resources = [unit('app-game-now.scope'), unit('app-background.scope')]
        controller, managers = self.controller(resources)
        controller.apply(resources, 100)
        managers['unit'].resources[resources[0]['id']]['values']['CPUQuotaPerSecUSec'] = 999000
        managers['unit'].calls.clear()
        with self.assertRaises(gm.RecoveryError):
            controller.apply([resources[1]], 200)
        self.assertFalse(any(name == resources[1]['id'] for name, changes in managers['unit'].calls))

    def test_unchanged_poll_does_not_rewrite_or_fsync_journal(self):
        resource = unit()
        controller, managers = self.controller([resource])
        controller.apply([resource], 100)
        with mock.patch.object(self.ledger, 'save', wraps=self.ledger.save) as save:
            self.assertFalse(controller.apply([resource], 100)[1])
            save.assert_not_called()

    def test_too_many_workloads_for_budget_fail_safe_without_overshooting(self):
        resources = [unit('app-' + str(index) + '.scope') for index in range(101)]
        controller, managers = self.controller(resources)
        with self.assertRaisesRegex(gm.RecoveryError, 'too low'):
            controller.apply(resources, 100)
        self.assertEqual(managers['unit'].calls, [])
        self.assertFalse(self.ledger.entries)

    def test_parent_candidate_of_nested_game_cgroup_is_protected(self):
        parent = unit('app-mixed.scope')
        group = parent['cgroup'] + '/nested-game.scope'
        process = gm.Process(100, 1, 30, 'game', '/games/game', group, '123')
        protected = gm.protected_units({100: process}, [{'pid': 100, 'unit': 'nested-game.scope'}])
        self.assertFalse(gm.eligible_unit(parent, protected))

    def test_game_bearing_ci_container_excluded_from_discovery(self):
        resource = container()
        group = '/system.slice/docker-' + resource['id'] + '.scope/child'
        process = gm.Process(100, 1, 30, 'game', '/games/game', group, '123')
        daemon = gm.Daemon.__new__(gm.Daemon)
        daemon.games = mock.Mock()
        daemon.games.detect.return_value = [{'pid': 100, 'unit': 'child', 'appid': '123', 'name': 'Game'}]
        daemon.processes = mock.Mock()
        daemon.processes.scan.return_value = {100: process}
        daemon.managers = {'unit': mock.Mock(), 'container': mock.Mock()}
        daemon.managers['unit'].discover.return_value = []
        daemon.managers['container'].discover.return_value = [resource]
        self.assertEqual(daemon.discover()[1], [])


class TargetingTests(unittest.TestCase):
    def test_launcher_prefix_does_not_protect_browser(self):
        self.assertTrue(gm.eligible_unit(unit('app-Hyprland-gtk\\x2dlaunch-ca3493f8.scope'), set()))

    def test_services_and_parent_slices_not_background_candidates(self):
        for name in ('app.slice', 'system.slice', 'user@1000.service', 'pipewire.service',
                     'wireplumber.service', 'dbus-broker.service', 'game-mode.service', 'init.scope'):
            self.assertFalse(gm.eligible_unit(unit(name), set()), name)
        self.assertTrue(gm.eligible_unit(unit('localsearch-3.service'), set()))

    def test_essential_and_voice_apps_remain_exempt(self):
        for name in ('app-steam.scope', 'app-vesktop.scope', 'app-slack.scope',
                     'app-com.onepassword.OnePassword.scope', 'app-Hyprland-omarchy-monitor.scope'):
            self.assertFalse(gm.eligible_unit(unit(name), set()), name)

    def test_game_bearing_mixed_unit_and_descendants_are_protected(self):
        prefix = '/user.slice/user-1000.slice/user@1000.service/app.slice/'
        processes = {
            1: gm.Process(1, 0, 2, 'game', '/games/game', prefix + 'app-mixed.scope', '123'),
            2: gm.Process(2, 1, 3, 'helper', '/games/helper', prefix + 'app-helper.scope'),
            3: gm.Process(3, 0, 4, 'node', '/usr/bin/node', prefix + 'app-build.scope')}
        protected = gm.protected_units(processes, [{'pid': 1, 'unit': 'app-mixed.scope'}])
        self.assertIn('app-mixed.scope', protected)
        self.assertIn('app-helper.scope', protected)
        self.assertNotIn('app-build.scope', protected)

    def test_only_known_ci_names_match_container_policy(self):
        for name in ('runner-project-concurrent-0-build', 'runner-project-docker-0', 'buildx_buildkit_builder0'):
            self.assertIsNotNone(gm.CI_NAME.fullmatch(name))
        for name in ('postgres', 'coolify', 'redis', 'production-web', 'runner-db', 'docker-build-unknown'):
            self.assertIsNone(gm.CI_NAME.fullmatch(name))

    def test_container_original_quota_form_preserved_when_already_stricter(self):
        resource = container(nano=0, period=100000, quota=500)
        entry = {**resource, 'original': resource['values']}
        target = gm.limited_values(entry, 200)
        self.assertEqual((target['NanoCpus'], target['CpuPeriod'], target['CpuQuota']), (0, 100000, 500))


class GameDetectionTests(unittest.TestCase):
    def test_duplicate_proton_registrations_display_one_game(self):
        games = [dict(appid='2357570', name='Overwatch', pid=pid, unit='game.scope')
                 for pid in (100, 101, 102)]
        self.assertEqual(gm.displayed_games(games), [{'appid': '2357570', 'name': 'Overwatch'}])
        self.assertEqual(len(games), 3)

    def setUp(self):
        self.process = gm.Process(100, 2, 30, 'Game.exe', '/wine/wine64',
            '/user.slice/app.slice/app-game.scope', '123')
        self.processes = mock.Mock()
        self.processes.inspect.return_value = self.process
        self.games = gm.Games(self.processes)
        self.games.names = {'123': 'Example game'}
        self.windows = [{'pid': 100, 'class': 'steam_app_123'}]

    def test_window_and_matching_steam_app_id_required(self):
        self.assertEqual(self.games.detect(self.windows, [])[0]['appid'], '123')
        self.process.appid = '999'
        self.assertEqual(self.games.detect(self.windows, []), [])

    def test_pid_reuse_between_checks_rejected(self):
        changed = copy.copy(self.process)
        changed.start += 1
        self.processes.inspect.side_effect = [self.process, changed]
        self.assertEqual(self.games.detect(self.windows, []), [])

    def test_native_gamemode_registration_protects_matching_user_process(self):
        self.process.appid = ''
        self.assertEqual(self.games.detect([], [100])[0]['source'], 'gamemode')
        self.processes.inspect.return_value = None
        self.assertEqual(self.games.detect([], [100]), [])


class SettingsAndDockerTests(Fixture):
    def test_defaults_and_persisted_mode_budget_and_validation(self):
        with mock.patch.dict(os.environ, {'XDG_CONFIG_HOME': str(self.root)}):
            self.assertEqual(gm.settings(), {'mode': 'auto', 'budget_percent': 400})
            gm.write_settings(mode='on')
            gm.write_settings(budget_percent=200)
            self.assertEqual(gm.settings(), {'mode': 'on', 'budget_percent': 200})
            for value in (True, 99, 2001, '400'):
                with self.assertRaises(ValueError):
                    gm.write_settings(budget_percent=value)
            self.assertEqual(gm.settings()['budget_percent'], 200)

    def test_stopped_existing_container_remains_recoverable(self):
        docker = gm.Docker('/tmp/fake.sock')
        resource = container()
        with mock.patch.object(docker, 'narrow_info', return_value={'Running': False, **resource['values']}):
            self.assertEqual(docker.current(resource), resource['values'])

    def test_remote_docker_endpoint_rejected(self):
        with mock.patch.dict(os.environ, {'DOCKER_HOST': 'tcp://remote:2375'}):
            with self.assertRaises(RuntimeError):
                gm.Docker()

    def test_manual_recover_refuses_live_daemon_lock(self):
        runtime = self.root / 'runtime'
        runtime.mkdir()
        with mock.patch.dict(os.environ, {'XDG_RUNTIME_DIR': str(runtime), 'XDG_STATE_HOME': str(self.root)}):
            directory = gm.runtime_dir()
            with (directory / 'daemon.lock').open('a+') as lock:
                gm.fcntl.flock(lock, gm.fcntl.LOCK_EX | gm.fcntl.LOCK_NB)
                with self.assertRaisesRegex(RuntimeError, 'Stop game-mode.service'):
                    gm.recover()

    def test_empty_recovery_does_not_need_dbus_or_docker(self):
        runtime = self.root / 'runtime'
        runtime.mkdir()
        with mock.patch.dict(os.environ, {'XDG_RUNTIME_DIR': str(runtime), 'XDG_STATE_HOME': str(self.root)}):
            with mock.patch.object(gm, 'Systemd', side_effect=AssertionError('must not connect')):
                self.assertEqual(gm.recover(), [])


if __name__ == '__main__':
    unittest.main()
