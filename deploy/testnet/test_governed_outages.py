"""Regression cases for the governed outage evidence."""
import io
import json
import unittest
from unittest.mock import Mock, patch

import governed_outages as stage
from vr_exactk import word_hex


def record(index, ident, previous):
    return '0x' + ''.join(f'{word:064x}' for word in (32, index, ident, previous, 1, index, index, 224, 32, 7))


class OutageEvidence(unittest.TestCase):
    def setUp(self):
        self.records = [record(0, 5, 0), record(1, 9, 5)]
        self.state = dict(count=2, target=2, registry=2, custody=2, pool=2, custodyTip=9, poolTip=9,
                          balance=100, free=10, encumbered=70, draining=15, credits=5,
                          funding=80, available=60, rewards=20, accounted=80)

    def test_gossip_requires_a_different_sealer_and_one_submission(self):
        r = Mock()
        r.members.return_value = [1, 2]
        r.wait.side_effect = lambda _, probe, *args, **kwargs: probe()
        r.compose.side_effect = lambda *args: 'msg="sealed execution payload" blockHash=' + args[-1][-1]
        r.ureth.side_effect = [
            {'hash': '0x1'}, '0x0', '0x1', '0xtx',
            {'status': '0x1', 'transactionHash': '0xtx', 'blockNumber': '0x9', 'blockHash': '0x2'},
            {'number': '0xa'}, {'hash': '0x2'},
        ]
        self.assertEqual(stage.gossip(r), dict(sender=1, sealer=2, transaction='0xtx', block='0x2'))
        sends = [c.args for c in r.ureth.call_args_list if c.args[1] == 'eth_sendRawTransaction']
        self.assertEqual(sends, [(1, 'eth_sendRawTransaction', [r.raw_tx.return_value])])
        self.assertIsNone(stage.sealer({1: 'verified execution payload blockHash=2'}, '0x2'))
        with self.assertRaises(ValueError):
            stage.sealer({1: 'sealed execution payload blockHash=2', 2: 'sealed execution payload blockHash=2'}, '0x2')

    def test_finalized_heads_survive_a_stop_and_agree_at_each_shared_height(self):
        previous = {1: (5, 'a'), 2: (5, 'a')}
        stage.check_finalized(previous, {1: (6, 'b')}, {1: {'5': 'a', '6': 'b'}})
        heads = {1: (7, 'c'), 2: (6, 'b')}
        hashes = {1: {'5': 'a', '6': 'b', '7': 'c'}, 2: {'5': 'a', '6': 'b'}}
        stage.check_finalized(previous, heads, hashes)
        for bad in ({1: (7, 'c'), 2: (5, 'a')}, {1: (7, 'c'), 2: (6, 'x')}):
            with self.assertRaises(ValueError):
                stage.check_finalized(previous, bad, hashes)
        with self.assertRaises(ValueError):
            stage.check_finalized(previous, heads, {1: {**hashes[1], '6': 'x'}, 2: hashes[2]})

    def test_an_unanswered_finality_sample_is_counted_and_a_regression_is_not_excused(self):
        r = Mock()
        r.members.return_value = [1, 2]
        answers = {}
        with patch.object(stage, 'probe', lambda _r, mode, _config, _members: answers[mode]):
            monitor = stage.Finality(r, {}, {})
            answers.update(finalized=[(5, 'a'), None], hashes=[{'5': 'a'}, {'5': 'a'}])
            self.assertFalse(monitor.sample())
            answers.update(finalized=[(5, 'a'), (5, 'a')])
            self.assertTrue(monitor.sample())
            answers.update(finalized=[(4, 'z'), (5, 'a')], hashes=[{'4': 'z', '5': 'a'}, {'4': 'z', '5': 'a'}])
            with self.assertRaises(ValueError):
                monitor.sample()
            self.assertEqual(len(monitor.samples), 1)

    def test_each_replica_must_reach_the_head_the_writer_had_first(self):
        def row(tip, *acks, uncovered=0, configured=2, frozen=False, error=None):
            return dict(certifiedTip={'height': tip},
                        archive=dict(uncoveredBlocks=uncovered, frozen=frozen, replicasConfigured=configured),
                        replicas=[dict(lastAcknowledgedHeight=a, error=error) for a in acks])

        # A growing chain: no sample has every replica at the newest block, and the writers finish one after the other.
        coverage = stage.ArchiveCoverage(8)
        self.assertIsNone(coverage.observe([row(9, 8, 9), None]))
        self.assertIsNone(coverage.observe([row(11, 9, 10, uncovered=2), row(10, 9, 9)]))
        self.assertIsNone(coverage.observe([row(12, 1, 1), row(11, 10, 9)]))
        self.assertEqual([9, 10], [r['target'] for r in coverage.observe([row(13, 1, 1), row(12, 10, 11, uncovered=1)])])
        for bad in (row(9, 9), row(9, 9, 8), row(9, 9, 9, uncovered=1), row(9, 9, 9, frozen=True),
                    row(9, 9, 9, error='down'), row(7, 9, 9), dict(row(9, 9, 9), certifiedTip=None)):
            self.assertIsNone(stage.ArchiveCoverage(8).observe([row(9, 9, 9), bad]))
        self.assertIsNone(stage.ArchiveCoverage(8).observe([]))

    def test_records_are_linked_and_the_old_prefix_survives(self):
        self.assertEqual(stage.replay(self.records, self.records[:1]), word_hex(9))
        for bad in ([self.records[1], self.records[0]], [self.records[0], record(1, 9, 0)],
                    [self.records[0], record(1, 5, 5)], self.records[:1], [record(0, 6, 0), record(1, 9, 6)]):
            with self.assertRaises(ValueError):
                stage.replay(bad, self.records)

    def test_each_cursor_and_both_books_must_agree(self):
        stage.check_books(self.state, 9)
        for key in self.state:
            with self.subTest(key=key), self.assertRaises(ValueError):
                stage.check_books({**self.state, key: self.state[key] + 1}, 9)

    def test_rejects_rewritten_bytes_and_a_lagging_peer(self):
        before = ['a', 'b']
        stage.check_blocks([before + ['c']] * 5, before, 3)
        for blocks in ([['a', 'x', 'c']] * 5, [before + ['c']] * 4 + [before],
                       [before + ['c']] * 4 + [before + ['d']]):
            with self.assertRaises(ValueError):
                stage.check_blocks(blocks, before, 3)

    def test_the_record_trigger_raises_a_light_seat_and_accounts_for_the_value(self):
        r = Mock()
        r.members.return_value = [1, 2]
        plan = dict(pos=dict(bondUnit='10'), identities=[dict(rootNodeID='a', principal='200'),
                                                         dict(rootNodeID='b', principal='100')])
        with patch.object(stage.vr_recover, 'genesis_identity', side_effect=[(1, None, 'a', None),
                                                                            (2, None, 'b', None)]), \
                patch.object(stage.vr_recover, 'Recovery') as recovery, \
                patch.object(stage.vr_recover, 'authority_dir'):
            rec = recovery.return_value
            rec.cli.return_value.stdout = 'sent: 0x1234'
            rec.status.return_value = {'stake': {'live': '110'}}
            self.assertEqual(stage.stage_record(r, plan), (310, rec, rec.home.return_value))
            self.assertEqual(rec.cli.call_args.args[0], 2)
            self.assertEqual(rec.cli.call_args.args[-4:], ('--amount', '10', '--expected-principal', '100'))
            self.assertTrue(r.wait.call_args.args[1]())

    def test_pool_lag_triggers_settlement_then_a_fresh_certified_read(self):
        r = Mock()
        r.wait.side_effect = lambda _, probe, *args, **kwargs: probe()
        r.expect.side_effect = lambda ok, *args: self.assertTrue(ok)
        settle = Mock()
        lag = {**self.state, 'pool': 0, 'poolTip': 0}
        def probe(_, mode, config):
            if mode == 'root':
                return [[30, 7, 2]] * 5
            if mode == 'tip':
                return [{'height': 7 if not settle.called else 8}] * 5
            if mode == 'calls':
                return [{str(i): row for i, row in enumerate(self.records)}] * 5
            return [['a'] * 8] * 5
        with patch.object(stage, 'probe', side_effect=probe), patch.object(stage, 'books', side_effect=[lag, self.state]), \
                patch.object(stage, 'queries'):
            result = stage.snapshot(r, {}, 'recipient', 'root', dict(records=[], blocks=[]), 1, 100, settle)
        settle.assert_called_once_with()
        self.assertEqual(result['height'], 8)
        self.assertEqual(result['state']['pool'], 2)

    def test_outage_keeps_roots_live_for_full_window_and_restarts_on_error(self):
        r = Mock(n=5)
        roots = Mock(side_effect=[[(10, 4)] * 5, [(19, 5)] * 5, [(20, 6)] * 5, [(21, 8)] * 5])
        services = [f'shard{i}' for i in range(1, 6)]
        with patch.object(stage.time, 'sleep') as sleep:
            stage.restart(r, services, roots)
            sleep.assert_called_once_with(300)
            self.assertEqual(r.compose.call_args_list[0].args, ('stop', *services))
            self.assertEqual(r.compose.call_args_list[-1].args, ('start', *services))
            with self.assertRaises(ValueError):
                stage.restart(r, services, roots)
            self.assertEqual(r.compose.call_args_list[-1].args, ('start', *services))
        with self.assertRaises(ValueError):
            stage.restart(r, [], None)


class PodProbe(unittest.TestCase):
    def run_probe(self, mode, config, replies):
        with patch('sys.argv', ['probe', mode, json.dumps(config)]), patch('sys.stdout', new_callable=io.StringIO) as out, \
                patch('urllib.request.urlopen', side_effect=[io.BytesIO(json.dumps(r).encode()) for r in replies]) as rpc:
            exec(stage.PROBE, {})
            for call in rpc.call_args_list:
                request = call.args[0]
                if mode != 'root':
                    self.assertEqual(request.get_header('Content-type'), 'application/json')
                    self.assertEqual(json.loads(request.data)['jsonrpc'], '2.0')
            return json.loads(out.getvalue())

    def test_only_a_verified_tip_served_by_its_own_execution_client_counts(self):
        uc = dict(blockHash='0x12', rootRound=30, rootEpoch=1)
        with patch('subprocess.check_output', return_value=b'null'):
            self.assertIsNone(self.run_probe('tip', 'http://localhost', []))
        with patch('subprocess.check_output', return_value=json.dumps(uc).encode()) as verify:
            self.assertIsNone(self.run_probe('tip', 'http://localhost', [{'result': {'hash': '0x34'}}]))
            block = {'hash': '0x12', 'number': '0xa'}
            self.assertEqual(self.run_probe('tip', 'http://localhost', [{'result': block}]),
                             dict(height=10, hash='0x12', rootRound=30, rootEpoch=1))
            self.assertIn('last-signed-uc', verify.call_args.args[0])

    def test_finalized_reads_use_the_tag_then_the_observed_heights(self):
        block = {'number': '0x9', 'hash': '0x1234'}
        self.assertEqual(self.run_probe('finalized', None, [{'result': block}]), [9, '0x1234'])
        self.assertEqual(self.run_probe('hashes', [9, 10], [{'result': block}, {'result': None}]),
                         {'9': '0x1234', '10': None})

    def test_block_bytes_are_checked_even_when_the_height_is_unchanged(self):
        first = self.run_probe('blocks', 1, [{'result': '0x1234'}])
        changed = self.run_probe('blocks', 1, [{'result': '0x1235'}])
        self.assertNotEqual(first, changed)
        with self.assertRaises(ValueError):
            self.run_probe('blocks', 1, [{'result': None}])
