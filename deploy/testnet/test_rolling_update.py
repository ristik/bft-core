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


if __name__ == '__main__':
    unittest.main()
