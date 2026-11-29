"""Exercise the watcher with the metrics and operator replies from a private generation."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import liveness_watch as watch


FIXTURE = Path(__file__).with_name('testdata') / 'liveness-snapshot.json'
STALL = 300


def set_metric(pod, endpoint, metric, value):
    lines = pod[endpoint]['data'].splitlines()
    pod[endpoint]['data'] = '\n'.join(
        [line for line in lines if line.split('{', 1)[0].split()[0] != metric] + [f'{metric} {value}'])


def bump_metric(pod, endpoint, metric):
    value = watch.parse_metrics(pod[endpoint]['data'], {metric})[metric]
    set_metric(pod, endpoint, metric, value + 1)


class LivenessWatchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.recorded = json.loads(FIXTURE.read_text())

    def setUp(self):
        self.now = self.recorded['observed_at']
        self.snapshot = copy.deepcopy(self.recorded['pods'])

    def evaluate(self, snapshot=None, previous=None, elapsed=0):
        return watch.evaluate(self.snapshot if snapshot is None else snapshot, previous or {},
                              self.now + elapsed, 4, STALL, 5, 75)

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
        with tempfile.TemporaryDirectory() as directory:
            gen = Path(directory, 'tn-watch')
            gen.mkdir()
            manifest = gen / 'manifest.json'
            manifest.write_text(json.dumps({'generation': gen.name, 'validators': 4, 'genesis_hash': '0x' + '1' * 64}))
            evidence = Path(directory, 'evidence')
            opts = ['liveness_watch.py', str(manifest), '--evidence-dir', str(evidence), '--once']
            with patch('sys.argv', opts), patch.object(watch, 'collect', return_value=self.snapshot):
                with patch.object(watch.time, 'time', return_value=self.now):
                    self.assertEqual(0, watch.main())
                with patch.object(watch.time, 'time', return_value=self.now + STALL + 45):
                    self.assertEqual(2, watch.main())
            out = evidence / gen.name
            first, second = (json.loads(line) for line in (out / 'samples.jsonl').read_text().splitlines())
            self.assertEqual('ok', first['state'])
            self.assertEqual('stalled', second['state'])
            self.assertEqual(second, json.loads((out / 'status.json').read_text()))

    def test_connections_use_literal_loopback_addresses(self):
        def service(address):
            return {'entrypoint': ['node', '--rpc-server-address', address]}

        self.assertEqual('127.0.0.2:9101', watch.loopback_address(service('127.0.0.2:9101')))
        for address in ('localhost:9101', '10.0.0.1:9101', '127.0.0.1:9101/path', '127.0.0.1:0'):
            with self.subTest(address=address), self.assertRaises(ValueError):
                watch.loopback_address(service(address))


if __name__ == '__main__':
    unittest.main()
