import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import joiner
import vr_weighted_roster


class WeightedRosterTest(unittest.TestCase):
    def test_following_joiner_keeps_the_earlier_services(self):
        with tempfile.TemporaryDirectory() as work:
            generation = Path(work)
            (generation / 'compose.yaml').write_text(json.dumps({'services': {'pod4': {}}}))
            old = {'pod5': {'entrypoint': ['started']}, 'root5': {'entrypoint': ['installed']}}
            override = generation / 'compose.joiner.json'
            override.write_text(json.dumps({'services': old}))
            created = {'pod6': {}, 'root6': {}}
            with patch.object(joiner.subprocess, 'run', return_value=SimpleNamespace(stdout='node-id\n')), \
                 patch.object(joiner.root_keys, 'check_generation'), patch.object(joiner.root_keys, 'node_info_key'), \
                 patch.object(joiner.ureth_key, 'create'), patch.object(joiner, 'joiner_services', return_value=created), \
                 patch.object(joiner.os, 'geteuid', return_value=1):
                result = joiner.prepare(generation, 'ubft')
            self.assertEqual(result['index'], 6)
            self.assertEqual(json.loads(override.read_text())['services'], old | created)

    def test_weighted_profile_refuses_public_and_legacy_generations_before_ceremony(self):
        base = [sys.executable, '-B', str(Path(__file__).with_name('generate.py')), '--vr-weighted-rehearsal',
                '--out', '/tmp/tn-weighted-profile-probe', '--captcha-sitekey', 'synthetic', '--captcha-secret-file', '/does-not-exist']
        for flags in (['--pos'], ['--vr-pos', '--successor-derivation', '--public-project-name']):
            with self.subTest(flags=flags):
                result = subprocess.run(base + flags, capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, 2)
                self.assertIn('--vr-weighted-rehearsal needs a private generation', result.stderr)

    def test_both_installed_rosters_must_match_the_frozen_weights(self):
        r = SimpleNamespace(expect=lambda condition, reason: self.assertTrue(condition, reason))
        seats = [{'ident': 7, 'root': 'root7', 'evm': 'evm7', 'weight': 2}]
        election = [{'stakingId': 7, 'weight': 2}]
        root = {'rootNodes': [{'nodeId': 'root7', 'stake': 2}]}
        shard = {'validators': [{'nodeId': 'evm7', 'stake': 2}]}
        vr_weighted_roster.assert_weights(r, seats, election, root, shard)
        shard['validators'][0]['stake'] = 1
        with self.assertRaisesRegex(AssertionError, 'installed shard weights'):
            vr_weighted_roster.assert_weights(r, seats, election, root, shard)
