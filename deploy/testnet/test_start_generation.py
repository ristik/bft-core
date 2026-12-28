import contextlib
import io
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import compose_guard
import start_generation


class StartClock(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.gen = Path(tmp.name)
        (self.gen / 'network').mkdir()
        (self.gen / 'network/b1-profile.json').write_text(json.dumps({'genesisUcTime': 10000}))
        (self.gen / 'manifest.json').write_text(json.dumps({'genesis_uc_time': 10000, 'offline_validation_only': False}))

    def test_limit_is_the_consensus_limit(self):
        source = Path(__file__).parents[2] / 'core/rootchain/consensus/types/clock.go'
        [limit] = re.findall(r'^const MaxClockSkewSeconds = (\d+)$', source.read_text(), re.MULTILINE)
        self.assertEqual(int(limit), start_generation.MAX_CLOCK_SKEW_SECONDS)

    @patch('start_generation.compose_guard')
    def test_refuses_before_compose(self, compose):
        for now in (6400, 9994):
            with patch('start_generation.time.time', return_value=now), self.assertRaisesRegex(
                    ValueError, f'genesis start 10000 .*5s ahead of host time {now} .*generator clock.*host'):
                start_generation.start_generation(self.gen)
        self.assertEqual([], compose.mock_calls)

    @patch('start_generation.compose_guard')
    def test_boundary_preserves_authorities(self, compose):
        compose.output.return_value = 'authority1 root1 shard1'
        with patch('start_generation.time.time', return_value=9995):
            start_generation.start_generation(self.gen)
        compose.run.assert_called_once_with(self.gen, 'up', '-d', '--no-deps', 'root1', 'shard1', capture_output=False,
                                            public=False, require_root=False)

    @patch('start_generation.compose_guard')
    def test_rehearsal_preserves_authorities_and_leaves_signer_stopped(self, compose):
        compose.output.return_value = 'authority1 root1 shard1 signer'
        start_generation.start_generation(self.gen, skip_signer=True)
        self.assertEqual(compose.run.call_args.args, (self.gen, 'up', '-d', '--no-deps', 'root1', 'shard1'))

    @patch('start_generation.compose_guard')
    def test_warns_without_bbr_and_starts(self, compose):
        compose.Refused = compose_guard.Refused
        failed = subprocess.CalledProcessError(1, 'docker')
        unreadable = compose_guard.Refused('compose.yaml is not readable')
        for value, warning in (('bbr\n', ''), ('cubic\n', "'cubic', not bbr"), (failed, 'cannot read'),
                               (unreadable, 'cannot read')):
            compose.output.side_effect = ['pod1 root1', value]
            with self.subTest(value=value), contextlib.redirect_stderr(io.StringIO()) as err:
                start_generation.start_generation(self.gen)
            self.assertIn(warning, err.getvalue())
            self.assertEqual(bool(warning), 'WARNING' in err.getvalue())
            self.assertEqual('pod1', compose.output.call_args.args[3])
            self.assertEqual('up', compose.run.call_args.args[1])

    def test_stale_manifest(self):
        (self.gen / 'network/b1-profile.json').write_text(json.dumps({'genesisUcTime': 10001}))
        with self.assertRaisesRegex(ValueError, 'manifest'):
            start_generation.check_start(self.gen)

    @patch('compose_guard.subprocess.run')
    def test_public_start_requires_opt_in_and_preserves_authorities_and_signer(self, run):
        gen = self.gen / 'tn-public-fixture'
        gen.mkdir()
        (gen / 'compose.yaml').write_text(json.dumps({'name': gen.name}))
        with patch('start_generation.check_start'), patch('start_generation.check_congestion_control'), patch('compose_guard.root', return_value=gen.parent):
            with self.assertRaises(compose_guard.Refused):
                start_generation.start_generation(gen)
            run.assert_not_called()
            run.return_value.stdout = 'authority1 root1 shard1 signer'
            start_generation.start_generation(gen, public=True)
            self.assertEqual(len(run.call_args_list), 2)
            for call in run.call_args_list:
                self.assertEqual(call.args[0][2:4], ['-p', gen.name])
            self.assertEqual(run.call_args.args[0][-5:], ['up', '-d', '--no-deps', 'root1', 'shard1'])
