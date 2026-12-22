import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import start_generation


class StartClock(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.gen = Path(tmp.name)
        (self.gen / 'network').mkdir()
        (self.gen / 'network/b1-profile.json').write_text(json.dumps({'genesisUcTime': 10000}))
        (self.gen / 'manifest.json').write_text(json.dumps({'genesis_uc_time': 10000, 'offline_validation_only': False}))

    @patch('start_generation.compose_guard')
    def test_refuses_before_compose(self, compose):
        for now in (6400, 9969):
            with patch('start_generation.time.time', return_value=now), self.assertRaisesRegex(
                    ValueError, f'genesis start 10000 .*30s ahead of host time {now} .*generator clock.*host'):
                start_generation.start_generation(self.gen)
        self.assertEqual([], compose.mock_calls)

    @patch('start_generation.compose_guard')
    def test_boundary_preserves_authorities(self, compose):
        compose.output.return_value = 'authority1 root1 shard1'
        with patch('start_generation.time.time', return_value=9970):
            start_generation.start_generation(self.gen)
        compose.run.assert_called_once_with(self.gen, 'up', '-d', '--no-deps', 'root1', 'shard1', capture_output=False)

    def test_stale_manifest(self):
        (self.gen / 'network/b1-profile.json').write_text(json.dumps({'genesisUcTime': 10001}))
        with self.assertRaisesRegex(ValueError, 'manifest'):
            start_generation.check_start(self.gen)
