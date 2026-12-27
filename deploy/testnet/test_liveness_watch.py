"""Exercise the watcher with the metrics and operator replies from a private generation."""
from contextlib import contextmanager, redirect_stderr, redirect_stdout
import copy
import io
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import liveness_watch as watch


FIXTURE = Path(__file__).with_name('testdata') / 'liveness-snapshot.json'
STALL = 300
EXPECTED = {'7/80', '8/80'}


def set_metric(pod, endpoint, metric, value):
    lines = pod[endpoint]['data'].splitlines()
    pod[endpoint]['data'] = '\n'.join(
        [line for line in lines if line.split('{', 1)[0].split()[0] != metric] + [f'{metric} {value}'])


def bump_metric(pod, endpoint, metric):
    value = watch.parse_metrics(pod[endpoint]['data'], {metric})[metric]
    set_metric(pod, endpoint, metric, value + 1)


@contextmanager
def temporary_tree():
    # Root-mode tests also need a trusted parent outside world-writable /tmp.
    parent = pwd.getpwuid(0).pw_dir if os.geteuid() == 0 else None
    with tempfile.TemporaryDirectory(dir=parent) as directory:
        yield Path(directory).resolve()


def write_generation(directory, aggregator=7):
    generation = directory / 'tn-watch'
    network = generation / 'network'
    network.mkdir(parents=True)
    (generation / 'manifest.json').write_text(json.dumps({
        'generation': generation.name, 'validators': 4, 'genesis_hash': '0x' + '1' * 64,
    }))
    for name, partition in (('full-shard-conf.json', 8), ('aggregator-conf.json', aggregator)):
        (network / name).write_text(json.dumps({'partitionId': partition, 'shardId': '0x80'}))
    return generation


def run_cli(*args, now=None, times=None):
    stdout, stderr = io.StringIO(), io.StringIO()
    argv = ['liveness_watch.py', *map(str, args)]
    with (patch('sys.argv', argv), patch.object(watch.time, 'time', return_value=now, side_effect=times),
          redirect_stdout(stdout), redirect_stderr(stderr)):
        code = watch.main()
    return code, stdout.getvalue(), stderr.getvalue()


class LivenessWatchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.recorded = json.loads(FIXTURE.read_text())

    def setUp(self):
        self.now = self.recorded['observed_at']
        self.snapshot = copy.deepcopy(self.recorded['pods'])

    def evaluate(self, snapshot=None, previous=None, elapsed=0):
        return watch.evaluate(self.snapshot if snapshot is None else snapshot, previous or {},
                              self.now + elapsed, 4, STALL, 5, 75, EXPECTED)

    def advancing(self, elapsed=STALL):
        """Move every certificate and height forward. Individual tests hold one signal back."""
        snapshot = copy.deepcopy(self.snapshot)
        for pod in snapshot.values():
            for metric in ('unicity_root_round', 'unicity_root_committed_round'):
                bump_metric(pod, 'root_metrics', metric)
            for metric in watch.EVM_METRICS.values():
                bump_metric(pod, 'shard_metrics', metric)
            set_metric(pod, 'shard_metrics', 'ab_shardnode_certification_last_timestamp_seconds', self.now + elapsed)
            for shard in pod['round_info']['data']['partitionShards']:
                shard['roundNumber'] = str(int(shard['roundNumber']) + 1)
            health = pod['health']['data']
            health['lastUCRound'] += 1
            journal = pod['journal']['data']
            if 'pruneFrontier' in journal:
                journal['pruneFrontier']['height'] += 1
        return snapshot

    def test_healthy(self):
        first = self.evaluate()
        second = self.evaluate(self.advancing(), first, STALL)
        for status in (first, second):
            self.assertEqual('ok', status['state'])
            self.assertIsNone(status['first_failure_at'])
            self.assertEqual(4, status['checks']['root.quorum']['value']['progressing'])
            self.assertEqual('ok', status['checks']['shard.8/80.uc']['state'])
            self.assertEqual('ok', status['checks']['shard.7/80.uc']['state'])

    def test_rotation_overdue_while_the_chain_keeps_advancing(self):
        def rotation(snapshot, previous, elapsed, opened, reservation=None, *, cadence=300):
            for pod in snapshot.values():
                pod['rotation'] = {'data': {'block': 50 + elapsed, 'open_result': '0x' + ('1' if opened else '0') * 64,
                                            'attempt_at': int(self.now) if reservation is None else reservation}}
            return watch.evaluate(snapshot, previous, self.now + elapsed, 4, STALL, 5, 75, EXPECTED,
                                  rotation_cadence=cadence)

        for cadence in (300, 1200):
            with self.subTest(cadence=cadence):
                budget = 3 * cadence
                first = rotation(self.snapshot, {}, 0, True, cadence=cadence)
                early = rotation(self.advancing(budget - 1), first, budget - 1, True, cadence=cadence)
                late = rotation(self.advancing(budget), early, budget, True, cadence=cadence)
                self.assertEqual(early['checks']['vr.rotation']['state'], 'ok')
                self.assertEqual(late['checks']['root.quorum']['state'], 'ok')
                self.assertEqual(late['checks']['vr.rotation']['reason'], 'rotation overdue')
                self.assertEqual(late['checks']['vr.rotation']['state'], 'stalled')
                self.assertEqual(late['checks']['vr.rotation']['value']['budget_seconds'], budget)
                closed = rotation(self.advancing(budget + 1), late, budget + 1, False, cadence=cadence)
                self.assertEqual(closed['checks']['vr.rotation']['state'], 'ok')

        empty = rotation(self.snapshot, {}, 0, False)
        fresh = rotation(self.advancing(1_801), empty, 1_801, True, reservation=int(self.now) + 1_800)
        self.assertAlmostEqual(fresh['checks']['vr.rotation']['value']['age_seconds'], 1, delta=1)
        self.assertEqual(fresh['checks']['vr.rotation']['state'], 'ok')
        old = rotation(self.advancing(1_801), {}, 1_801, True)
        self.assertEqual(old['checks']['vr.rotation']['state'], 'stalled')

    def test_finalized_height_stops_while_head_moves_and_recovers(self):
        first = self.evaluate()
        next_snapshot = self.advancing()
        metric = watch.EVM_METRICS['finalized']
        height = watch.parse_metrics(self.snapshot['1']['shard_metrics']['data'], {metric})[metric]
        set_metric(next_snapshot['1'], 'shard_metrics', metric, height)
        stalled = self.evaluate(next_snapshot, first, STALL)
        check = stalled['checks']['evm.1.height']
        self.assertEqual('stalled', stalled['state'])
        self.assertEqual('stalled', check['state'])
        self.assertEqual(['finalized', height], check['value'])
        self.assertEqual(first['checks']['evm.1.height']['last_good'], check['last_good'])
        self.assertEqual(self.now + STALL, stalled['first_failure_at'])

        repeated = self.evaluate(next_snapshot, stalled, STALL + 45)
        self.assertEqual(stalled['first_failure_at'], repeated['first_failure_at'])
        recovered = self.evaluate(self.advancing(STALL + 90), repeated, STALL + 90)
        self.assertEqual('ok', recovered['state'])
        self.assertIsNone(recovered['first_failure_at'])

    def test_height_divergence(self):
        set_metric(self.snapshot['1'], 'shard_metrics', watch.EVM_METRICS['finalized'], 1_000_000)
        status = self.evaluate()
        check = status['checks']['evm.divergence']
        self.assertEqual('degraded', check['state'])
        self.assertEqual('finalized', check['value']['source'])
        self.assertGreater(check['value']['gap'], 5)

    def test_journal_stalls_with_backlog_and_warns_at_capacity(self):
        journal = self.snapshot['1']['journal']['data']
        journal['archive'] = {'journalPercent': 76, 'uncoveredBlocks': 1}
        journal['pruneFrontier'] = {'height': 100}
        first = self.evaluate()
        self.assertEqual('degraded', first['checks']['journal.1.capacity']['state'])
        later = self.advancing()
        journal = later['1']['journal']['data']
        journal['pruneFrontier']['height'] = 100
        stalled = self.evaluate(later, first, STALL)
        self.assertEqual('stalled', stalled['checks']['journal.1.frontier']['state'])
        self.assertEqual([100], stalled['checks']['journal.1.frontier']['last_good']['value'])
        self.assertEqual(self.now, stalled['first_failure_at'])

        journal['archive']['uncoveredBlocks'] = 0
        idle = self.evaluate(later, stalled, STALL + 45)
        self.assertEqual('ok', idle['checks']['journal.1.frontier']['state'])

    def test_installed_votes_drive_quorum(self):
        def quorum(previous=None, elapsed=0):
            return watch.evaluate(self.snapshot, previous or {}, self.now + elapsed, 5, STALL, 5, 75,
                                  EXPECTED, weighted=True)

        self.snapshot['5'] = copy.deepcopy(self.snapshot['4'])
        self.assertEqual('degraded', quorum()['checks']['root.quorum']['state'])
        for i, votes in enumerate((9999, 9999, 9999, 5000, 4999), 1):
            pod = self.snapshot[str(i)]
            set_metric(pod, 'root_metrics', 'unicity_root_committee_size', 5)
            set_metric(pod, 'root_metrics', 'unicity_root_committee_seat', i)
            set_metric(pod, 'root_metrics', 'unicity_root_vote_weight', votes)
            set_metric(pod, 'root_metrics', 'unicity_root_quorum_threshold', 26665)
        initial = quorum()
        for i in ('1', '2'):
            bump_metric(self.snapshot[i], 'root_metrics', 'unicity_root_round')
        for i in ('3', '4', '5'):
            for metric in ('unicity_root_round', 'unicity_root_committed_round'):
                bump_metric(self.snapshot[i], 'root_metrics', metric)
        result = quorum(initial, STALL)['checks']['root.quorum']
        self.assertEqual('stalled', result['state'])
        self.assertEqual(19998, result['value']['progressing'])
        for i in ('4', '5'):
            self.snapshot[i] = {}
        result = quorum()['checks']['root.quorum']
        self.assertEqual('ok', result['state'])
        self.assertEqual(29997, result['value']['reachable'])
        pod = self.snapshot['1']
        for field, bad, correct in [('committee_seat', 2, 1), ('quorum_threshold', 4, 26665)]:
            set_metric(pod, 'root_metrics', 'unicity_root_' + field, bad)
            self.assertEqual('degraded', quorum()['checks']['root.quorum']['state'])
            set_metric(pod, 'root_metrics', 'unicity_root_' + field, correct)
        bump_metric(pod, 'root_metrics', 'unicity_root_epoch')
        result = quorum()['checks']['root.quorum']
        self.assertEqual('stalled', result['state'])
        self.assertEqual(9999, result['value']['reachable'])

    def test_root_quorum_lost_when_two_roots_are_unreachable(self):
        first = self.evaluate()
        next_snapshot = self.advancing()
        for i in ('1', '2'):
            next_snapshot[i]['root_metrics'] = {'error': 'TimeoutError'}
        status = self.evaluate(next_snapshot, first, 45)
        quorum = status['checks']['root.quorum']
        self.assertEqual('stalled', quorum['state'])
        self.assertEqual(2, quorum['value']['reachable'])
        self.assertEqual(3, quorum['value']['quorum'])
        self.assertEqual(first['checks']['root.1.commit']['last_good'],
                         status['checks']['root.1.commit']['last_good'])

    def test_root_quorum_lost_when_rounds_move_without_commits(self):
        first = self.evaluate()
        next_snapshot = self.advancing()
        for i in ('1', '2'):
            next_snapshot[i]['root_metrics'] = self.snapshot[i]['root_metrics'].copy()
            bump_metric(next_snapshot[i], 'root_metrics', 'unicity_root_round')
        status = self.evaluate(next_snapshot, first, STALL)
        quorum = status['checks']['root.quorum']
        self.assertEqual('stalled', quorum['state'])
        self.assertEqual((4, 2), (quorum['value']['reachable'], quorum['value']['progressing']))

    def test_stale_uc_detected_even_when_roots_and_other_shards_advance(self):
        first = self.evaluate()
        next_snapshot = self.advancing()
        for i, pod in next_snapshot.items():
            old = self.snapshot[i]['round_info']['data']['partitionShards']
            old_rounds = {watch.shard_key(shard): shard['roundNumber'] for shard in old}
            for shard in pod['round_info']['data']['partitionShards']:
                if watch.shard_key(shard) == '7/80':
                    shard['roundNumber'] = old_rounds['7/80']
        status = self.evaluate(next_snapshot, first, STALL)
        check = status['checks']['shard.7/80.uc']
        self.assertEqual('stalled', check['state'])
        self.assertEqual(STALL, check['age_seconds'])
        self.assertEqual('ok', status['checks']['root.quorum']['state'])
        self.assertEqual('ok', status['checks']['shard.8/80.uc']['state'])

    def test_certification_timestamp_reports_old_evm_uc_on_first_sample(self):
        highest = max(
            (int(row['epochNumber']), int(row['roundNumber']))
            for pod in self.snapshot.values() for row in pod['round_info']['data']['partitionShards']
            if watch.shard_key(row) == '8/80')
        for pod in self.snapshot.values():
            health = pod['health']['data']
            health['binding'] = {'partitionId': 8, 'shardId': '', 'shardEpoch': highest[0]}
            health['lastUCRound'] = highest[1]
            set_metric(pod, 'shard_metrics', 'ab_shardnode_certification_last_timestamp_seconds', self.now - STALL)
        check = self.evaluate()['checks']['shard.8/80.uc']
        self.assertEqual('stalled', check['state'])
        self.assertEqual(STALL, check['age_seconds'])

    def test_latched_journal_refusal_detected_before_heights_stall(self):
        self.snapshot['1']['health']['data'].update(executionRecovery='stopped',
                                                    executionRecoveryDetail='configuredprogress: durable state is damaged or untrusted')
        status = self.evaluate()
        self.assertEqual('stalled', status['state'])
        self.assertEqual('ok', status['checks']['evm.1.height']['state'])
        self.assertEqual('execution journal stopped (untrusted)', status['checks']['journal.1.refusal']['reason'])

    def test_once_resumes_from_status_and_appends(self):
        with temporary_tree() as directory:
            gen = write_generation(directory)
            evidence = directory / 'evidence'
            evidence.mkdir()
            opts = (gen / 'manifest.json', '--evidence-dir', evidence, '--once')
            with patch.object(watch, 'collect', return_value=self.snapshot):
                self.assertEqual(0, run_cli(*opts, now=self.now)[0])
                self.assertEqual(2, run_cli(*opts, now=self.now + STALL + 45)[0])
            out = evidence / gen.name
            first, second = (json.loads(line) for line in (out / 'samples.jsonl').read_text().splitlines())
            self.assertEqual('ok', first['state'])
            self.assertEqual('stalled', second['state'])
            self.assertEqual(second, json.loads((out / 'status.json').read_text()))

    def test_failed_or_invalid_round_info_degrades_that_root_and_keeps_peer_tips(self):
        cases = {
            'missing': None,
            '503': {'error': 'HTTP 503'},
            'timeout': {'error': 'TimeoutError'},
            'null': {'data': {'partitionShards': None}},
            'invalid reply': {'data': ['not an object']},
            'invalid row': {'data': {'partitionShards': [None]}},
            'empty list': {'data': {'partitionShards': []}},
        }
        for name, reply in cases.items():
            with self.subTest(name=name):
                snapshot = self.advancing()
                if reply is None:
                    del snapshot['1']['round_info']
                else:
                    snapshot['1']['round_info'] = reply
                first = self.evaluate()
                status = self.evaluate(snapshot, first, STALL)
                self.assertEqual('degraded', status['state'])
                self.assertEqual('degraded', status['checks']['root.1.round_info']['state'])
                self.assertEqual('ok', status['checks']['root.2.round_info']['state'])
                for key in EXPECTED:
                    self.assertEqual('ok', status['checks'][f'shard.{key}.uc']['state'])

    def test_first_sample_requires_every_configured_shard(self):
        for aggregator in (7, 17):
            with self.subTest(aggregator=aggregator), temporary_tree() as directory:
                gen = write_generation(directory, aggregator=aggregator)
                evidence = directory / 'evidence'
                evidence.mkdir()
                snapshot = copy.deepcopy(self.snapshot)
                for pod in snapshot.values():
                    rows = pod['round_info']['data']['partitionShards']
                    rows[:] = [row for row in rows if row['partitionId'] == 8]
                with patch.object(watch, 'collect', return_value=snapshot):
                    code, _, err = run_cli(gen, '--once', '--evidence-dir', evidence, now=self.now)
                self.assertEqual(1, code, err)
                status = json.loads((evidence / gen.name / 'status.json').read_text())
                self.assertEqual('degraded', status['state'])
                self.assertEqual('degraded', status['checks'][f'shard.{aggregator}/80.uc']['state'])
                self.assertEqual('ok', status['checks']['shard.8/80.uc']['state'])

    def test_once_publishes_degraded_status_for_malformed_endpoints(self):
        with temporary_tree() as directory:
            gen = write_generation(directory)
            evidence = directory / 'evidence'
            evidence.mkdir()
            invalid = self.advancing(elapsed=45)
            invalid['1']['round_info']['data']['partitionShards'] = None
            invalid['2']['journal']['data']['archive'] = 7
            invalid['3']['health']['data']['binding'] = 'invalid'
            invalid['4']['journal'] = ['invalid']
            opts = (gen, '--evidence-dir', evidence)
            with patch.object(watch, 'collect', side_effect=[self.snapshot, invalid]):
                self.assertEqual(0, run_cli(*opts, '--once', now=self.now)[0])
                self.assertEqual(1, run_cli(*opts, '--once', now=self.now + 45)[0])
            code, out, _ = run_cli(*opts, '--status', now=self.now + 46)
            self.assertEqual(1, code)
            status = json.loads(out)
            self.assertEqual(self.now + 45, status['observed_at'])
            for name in ('root.1.round_info', 'journal.2.capacity', 'journal.3.refusal', 'journal.4.frontier'):
                self.assertEqual('degraded', status['checks'][name]['state'])

    def test_continuous_watcher_recovers_after_bad_reply_and_compose_read_error(self):
        with temporary_tree() as directory:
            gen = write_generation(directory)
            evidence = directory / 'evidence'
            evidence.mkdir()
            bad = self.advancing(elapsed=45)
            bad['1']['round_info']['data']['partitionShards'] = None
            samples = [self.snapshot, bad, FileNotFoundError('compose.yaml unavailable'), self.advancing(elapsed=135)]
            with (patch.object(watch, 'collect', side_effect=samples) as collect,
                  patch.object(watch.time, 'sleep', side_effect=[None, None, None, KeyboardInterrupt])):
                self.assertEqual(0, run_cli(gen, '--evidence-dir', evidence,
                                            times=[self.now + 45 * n for n in range(4)])[0])
            self.assertEqual(4, collect.call_count)
            log = evidence / gen.name / 'samples.jsonl'
            written = [json.loads(line) for line in log.read_text().splitlines()]
            self.assertEqual(['ok', 'degraded', 'degraded', 'ok'], [entry['state'] for entry in written])
            failed = written[2]
            self.assertIn('compose.yaml', failed['checks']['watcher.collection']['reason'])
            self.assertEqual(written[1]['checks']['shard.8/80.uc']['last_good'],
                             failed['checks']['shard.8/80.uc']['last_good'])

    def test_shard_config_read_error_degrades_and_recovers(self):
        with temporary_tree() as directory:
            gen = write_generation(directory)
            evidence = directory / 'evidence'
            evidence.mkdir()
            config = gen / 'network/aggregator-conf.json'
            valid = config.read_text()
            config.write_text('null')
            opts = (gen, '--evidence-dir', evidence)
            with patch.object(watch, 'collect', return_value=self.snapshot):
                self.assertEqual(1, run_cli(*opts, '--once', now=self.now)[0])
                _, out, _ = run_cli(*opts, '--status', now=self.now)
                self.assertIn('watcher.shard_config', json.loads(out)['checks'])
                config.write_text(valid)
                self.assertEqual(0, run_cli(*opts, '--once', now=self.now + 45)[0])

    def test_status_refuses_expired_result_after_watcher_exit_or_failed_write(self):
        with temporary_tree() as directory:
            gen = write_generation(directory)
            evidence = directory / 'evidence'
            evidence.mkdir()
            opts = (gen, '--evidence-dir', evidence)
            with patch.object(watch, 'collect', return_value=self.snapshot):
                self.assertEqual(0, run_cli(*opts, '--once', now=self.now)[0])
                with patch.object(watch, 'publish', side_effect=OSError('disk full')):
                    self.assertEqual(3, run_cli(*opts, '--once', now=self.now + 45)[0])
            with patch.object(watch, 'collect') as collect:
                code, out, _ = run_cli(*opts, '--status', now=self.now + 120)
                self.assertEqual(0, code)
                self.assertEqual(self.now, json.loads(out)['observed_at'])
                code, out, err = run_cli(*opts, '--status', now=self.now + 121)
                self.assertEqual(3, code)
                self.assertEqual('', out)
                self.assertIn('older than 120 seconds', err)
                collect.assert_not_called()

    def test_privileged_invocation_requires_explicit_trusted_evidence_parent(self):
        with temporary_tree() as directory:
            gen = write_generation(directory)
            with patch.object(watch.os, 'geteuid', return_value=0):
                code, _, err = run_cli(gen, '--once', now=self.now)
                self.assertEqual(3, code)
                self.assertIn('explicit absolute --evidence-dir', err)

                untrusted = directory / 'untrusted'
                evidence = untrusted / 'evidence'
                evidence.mkdir(parents=True)
                untrusted.chmod(0o777)
                code, _, err = run_cli(gen, '--once', '--evidence-dir', evidence, now=self.now)
                self.assertEqual(3, code)
                self.assertIn('evidence directory must be owned', err)
                self.assertFalse((evidence / gen.name).exists())

    def test_evidence_parent_must_exist_and_directory_symlinks_are_refused(self):
        with temporary_tree() as directory:
            gen = write_generation(directory)
            outside = directory / 'outside'
            outside.mkdir()
            evidence = directory / 'evidence'
            evidence.mkdir()
            alias = directory / 'alias'
            alias.symlink_to(outside, target_is_directory=True)
            (evidence / gen.name).symlink_to(outside, target_is_directory=True)
            missing = directory / 'missing'
            with patch.object(watch, 'collect') as collect:
                for parent in (alias, alias / 'evidence', evidence, missing / 'evidence'):
                    with self.subTest(parent=parent):
                        self.assertEqual(3, run_cli(gen, '--once', '--evidence-dir', parent, now=self.now)[0])
                collect.assert_not_called()
            self.assertEqual([], list(outside.iterdir()))
            self.assertFalse(missing.exists())

    def test_evidence_file_links_cannot_modify_an_outside_file(self):
        for name in ('.watch.lock', 'samples.jsonl', 'status.json'):
            for hardlink in (False, True):
                with self.subTest(name=name, hardlink=hardlink), temporary_tree() as directory:
                    gen = write_generation(directory)
                    evidence = directory / 'evidence'
                    out = evidence / gen.name
                    out.mkdir(parents=True)
                    outside = directory / 'untouched'
                    outside.write_text('unchanged')
                    link = out / name
                    if hardlink:
                        os.link(outside, link)
                    else:
                        link.symlink_to(outside)
                    with patch.object(watch, 'collect', return_value=self.snapshot):
                        code, _, _ = run_cli(gen, '--once', '--evidence-dir', evidence, now=self.now)
                    self.assertEqual(3, code)
                    self.assertEqual('unchanged', outside.read_text())

    def test_host_and_container_invocations_disable_bytecode_writes(self):
        with temporary_tree() as directory:
            for name in ('liveness_watch.py', 'handoff_ops.py', 'operator_rpc.py', 'utb_protocol.py', 'compose_guard.py'):
                shutil.copy(Path(watch.__file__).with_name(name), directory)
            subprocess.run([sys.executable, '-E', '-B', str(directory / 'liveness_watch.py'), '--help'],
                           capture_output=True, check=True, timeout=10)
            self.assertFalse((directory / '__pycache__').exists())

        container = 'a' * 64
        services = {
            'pod1': {},
            'metrics1': {'network_mode': 'service:pod1'},
            'root1': {'network_mode': 'service:pod1', 'entrypoint': ['--rpc-server-address', '127.0.0.1:8002']},
            'shard1': {'network_mode': 'service:pod1', 'entrypoint': ['--rpc-server-address', '127.0.0.1:9101']},
        }
        with (patch.object(watch, 'load_compose', return_value={'name': 'test', 'services': services}),
              patch.object(watch.subprocess, 'run', side_effect=[
                  subprocess.CompletedProcess([], 0, f'{container} metrics1\n'),
                  subprocess.CompletedProcess([], 0, b'{}'),
              ]) as run):
            self.assertEqual({'1': {}}, watch.collect(Path('.'), 'test', 1))
        self.assertEqual(['docker', '--host', 'unix:///var/run/docker.sock', 'exec', container, 'python3', '-B', '-c'],
                         run.call_args.args[0][:8])

    def test_connections_use_literal_loopback_addresses(self):
        def service(address):
            return {'entrypoint': ['node', '--rpc-server-address', address]}

        self.assertEqual('127.0.0.2:9101', watch.loopback_address(service('127.0.0.2:9101')))
        for address in ('localhost:9101', '10.0.0.1:9101', '127.0.0.1:9101/path', '127.0.0.1:0'):
            with self.subTest(address=address), self.assertRaises(ValueError):
                watch.loopback_address(service(address))


if __name__ == '__main__':
    unittest.main()
