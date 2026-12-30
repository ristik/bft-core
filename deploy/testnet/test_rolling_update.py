import argparse
import contextlib
import io
import json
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
                        root_signing_keys=[dict(validator=i, node_id=str(i)) for i in range(1, 5)])
        (self.gen / 'manifest.json').write_text(json.dumps(manifest))
        self.args = argparse.Namespace(generation=self.gen, public=False, node=NEW, rpc=None,
                                       guard=None, only=None, apply=True, skip_signer=False, timeout=1, rollback=False)

    def test_dry_run(self):
        with patch.object(roll.Rollout, 'dc') as dc, contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(0, roll.main([str(self.gen), NEW]))
        dc.assert_not_called()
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
        ids = set(r.ids.values())
        before = ({1: 5, 2: 6}, {1: 7, 2: 7}, 12, ids)
        stalled = ({1: 6, 2: 6}, {1: 8, 2: 8}, 13, ids)
        advanced = ({1: 7, 2: 7}, {1: 9, 2: 9}, 14, ids)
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


if __name__ == '__main__':
    unittest.main()
