import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import rolling_update as roll


OLD = 'sha256:' + '1' * 64
NEW = 'sha256:' + '2' * 64


class RollingUpdate(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.gen = Path(tmp.name) / 'tn-test'
        self.gen.mkdir()
        services = {s: {'image': OLD} for targets in roll.plan({}, NEW, NEW, NEW).values() for s in targets}
        services['rpc']['ports'] = ['127.0.0.1:9545:8545']
        services.update({f'authority{i}': {'image': OLD} for i in range(1, 5)})
        (self.gen / 'compose.yaml').write_text(json.dumps({'name': self.gen.name, 'services': services}))
        manifest = dict(generation=self.gen.name, validators=4, chain_id=123,
                        checkpoint_voting_generation=OLD, utb={'genesis_id': OLD},
                        root_signing_keys=[dict(validator=i, node_id=str(i)) for i in range(1, 5)])
        (self.gen / 'manifest.json').write_text(json.dumps(manifest))
        self.args = argparse.Namespace(generation=self.gen, public=False, node=NEW, rpc=None,
                                       guard=None, only=None, apply=True, skip_signer=False, timeout=1, rollback=False,
                                       allow_no_tmux=False)
        check = patch.object(roll, 'check_image')
        self.addCleanup(check.stop)
        self.check = check.start()

    def test_dry_run(self):
        with patch.object(roll.Rollout, 'dc') as dc, contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(0, roll.main([str(self.gen), NEW]))
        dc.assert_not_called()
        self.check.assert_called_once()
        self.assertFalse((self.gen / 'rolling.json').exists())
        self.assertIn('validator4 root4 shard4 participant4', output.getvalue())

    def test_scope_and_order(self):
        groups = roll.plan({'snapshot-shard': {}}, NEW, OLD, OLD)
        self.assertEqual(list(groups), ['aggregator', 'validator1', 'validator2', 'validator3',
                                        'validator4', 'rpc', 'relay', 'faucet', 'snapshot'])
        names = {s for group in groups.values() for s in group}
        self.assertFalse(any(s.startswith(roll.KEEP) for s in names))
        self.assertNotIn('signer', names)

    def test_stop_on_failed_gate(self):
        r = roll.Rollout(self.args)
        with patch('subprocess.run'), patch.object(r, 'gate', side_effect=[(1, 2, 3, set()), ValueError('vote missing')]), \
                patch.object(r, 'dc') as dc, patch('time.sleep'):
            with self.assertRaisesRegex(ValueError, 'vote missing'):
                r.run()
        dc.assert_called_once()
        self.assertEqual(dc.call_args.args[-1], 'aggregator')
        self.assertIn(OLD, r.rollback)
        self.assertEqual(roll.compose_guard.load(r.overlay)['services'], {'aggregator': {'image': NEW}})

    def test_preflight_failure_leaves_no_override(self):
        r = roll.Rollout(self.args)
        with patch('subprocess.run'), patch.object(r, 'gate', side_effect=ValueError('bad quorum')), patch.object(r, 'dc') as dc:
            with self.assertRaisesRegex(ValueError, 'bad quorum'):
                r.run()
        dc.assert_not_called()
        self.assertFalse(r.overlay.exists())

    def test_retry_rechecks_current_image(self):
        r = roll.Rollout(self.args)
        r.images['aggregator'] = {'image': NEW}
        with patch.object(r, 'gate', side_effect=ValueError('bad quorum')), patch.object(r, 'dc') as dc:
            with self.assertRaisesRegex(ValueError, 'bad quorum'):
                r.run()
        dc.assert_not_called()

    def test_wait_for_every_peer(self):
        r = roll.Rollout(self.args)
        r.live = {'root1': 'original'}
        r.changed = {'root1': NEW}
        ids = {v: 10 for v in r.ids.values()}
        before = ({1: 5, 2: 6}, {1: 7, 2: 7}, 12, ids, 27, 1)
        stalled = ({1: 6, 2: 6}, {1: 8, 2: 8}, 13, ids, 27, 1)
        advanced = ({1: 7, 2: 7}, {1: 9, 2: 9}, 14, ids, 27, 1)
        with patch.object(r, 'running', return_value={'root1': 'replacement'}), \
                patch.object(r, 'sample', side_effect=[None, stalled, advanced]), \
                patch.object(r, 'signed', return_value=True), patch('time.sleep'):
            self.assertEqual(r.gate(before, 1), advanced)

    def test_starting_target_does_not_hide_unhealthy_peer(self):
        r = roll.Rollout(self.args)
        r.starting = True
        r.changed = {'rpc': OLD}
        rows = [dict(Service=s, State='running', Health='', Image=OLD, ID=s) for s in r.services]
        next(row for row in rows if row['Service'] == 'rpc')['Health'] = 'starting'
        with patch.object(r, 'dc', return_value='\n'.join(map(json.dumps, rows))):
            self.assertIsNone(r.running())
        rows[-1]['State'] = 'exited'
        with patch.object(r, 'dc', return_value='\n'.join(map(json.dumps, rows))):
            with self.assertRaisesRegex(ValueError, 'stopped'):
                r.running()

    def test_snapshot_startup_only(self):
        r = roll.Rollout(self.args)
        r.starting = True
        r.changed = {'snapshot-shard': NEW}
        with patch.object(r, 'dc', return_value='[false, 0]'):
            self.assertFalse(r.check_snapshot(50))
            r.starting = False
            with self.assertRaisesRegex(ValueError, 'unverified'):
                r.check_snapshot(50)

    def test_quorum_with_volunteer(self):
        weights = {'a': 12, 'b': 7, 'c': 7, 'd': 7, 'volunteer': 5}
        self.assertTrue(roll.remaining_weight(weights, 'a', 26))
        self.assertFalse(roll.remaining_weight(weights, 'a', 27))

    def test_terminal_required(self):
        with patch.dict(os.environ, {}, clear=True), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                roll.main([str(self.gen), NEW, '--apply'])

    def test_snapshot_override_is_separate(self):
        r = roll.Rollout(self.args)
        r.snapshot_overlay.parent.mkdir()
        r.write_override('aggregator', {'aggregator': NEW})
        r.write_override('snapshot', {'snapshot-shard': NEW, 'snapshot-publisher': NEW})
        self.assertEqual(list(roll.compose_guard.load(r.overlay)['services']), ['aggregator'])
        self.assertEqual(set(roll.compose_guard.load(r.snapshot_overlay)['services']), set(roll.SNAPSHOT))

    def test_interrupted_rollback_keeps_old_image(self):
        self.args.node = OLD
        self.args.rollback = True
        r = roll.Rollout(self.args)
        r.images['aggregator'] = {'image': NEW}
        with patch('subprocess.run'), patch.object(r, 'gate'), patch.object(r, 'clear_incomplete'), \
                patch.object(r, 'dc', side_effect=roll.RolloutInterrupted('SIGHUP')):
            with self.assertRaises(roll.RolloutInterrupted):
                r.change('aggregator', {'aggregator': OLD})
        self.assertIn(OLD, r.rollback)
        self.assertNotIn(NEW, r.rollback)
        self.assertIn('sudo -n', r.rollback)

    def test_signal_is_not_a_retryable_system_call(self):
        for sig in (roll.signal.SIGINT, roll.signal.SIGHUP, roll.signal.SIGTERM):
            with self.assertRaisesRegex(roll.RolloutInterrupted, sig.name):
                roll.stop(sig, None)
        self.assertFalse(issubclass(roll.RolloutInterrupted, OSError))


class ImageChecks(unittest.TestCase):
    def test_image_pin_and_revision(self):
        manifest = {'checkpoint_voting_generation': OLD, 'utb': {'genesis_id': OLD}}
        report = {'checkpointVotingGenerations': [OLD], 'revision': roll.PINS['bft'], 'modified': False}
        with patch('subprocess.check_output', side_effect=[json.dumps(report), roll.PINS['aggregator-go']]):
            roll.check_image(NEW, manifest)
        for field, value in (('checkpointVotingGenerations', []), ('revision', ''), ('modified', True)):
            with patch('subprocess.check_output', return_value=json.dumps({**report, field: value})):
                with self.assertRaises(ValueError):
                    roll.check_image(NEW, manifest)

    def test_rollback_accepts_the_image_of_an_earlier_update(self):
        manifest = {'checkpoint_voting_generation': OLD, 'utb': {'genesis_id': OLD}}
        report = {'checkpointVotingGenerations': [OLD], 'revision': '1' * 40, 'modified': False}
        with patch('subprocess.check_output', side_effect=[json.dumps(report), '2' * 40]):
            roll.check_image(NEW, manifest, rollback=True)
        with patch('subprocess.check_output', return_value=json.dumps({**report, 'checkpointVotingGenerations': []})):
            with self.assertRaises(ValueError):
                roll.check_image(NEW, manifest, rollback=True)


if __name__ == '__main__':
    unittest.main()
