import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import joiner
import vr_weighted_roster
from vr_exactk import RECORD_ACK, SEAL_REGISTRY, word_hex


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

    def generate(self, name, *flags):
        base = [sys.executable, '-B', str(Path(__file__).with_name('generate.py')), '--vr-weighted-rehearsal',
                '--out', f'/tmp/{name}', '--captcha-sitekey', 'synthetic', '--captcha-secret-file', '/does-not-exist']
        result = subprocess.run(base + list(flags), capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 2, result.stderr)
        return result.stderr

    def test_weighted_profile_refuses_public_and_legacy_generations_before_ceremony(self):
        for name, flags in (('tn-cp-live-1511-probe', ['--pos']),
                            ('tn-public-weighted', ['--vr-pos', '--successor-derivation', '--public-project-name'])):
            with self.subTest(flags=flags):
                self.assertIn('--vr-weighted-rehearsal needs a private generation', self.generate(name, *flags))

    def test_direct_generation_enforces_weighted_private_preflight(self):
        cases = [
            ('tn-cp-live-other-probe', ['--port-offset', '1000'], 'needs a dedicated tn-cp-live-1511-* generation'),
            ('tn-cp-live-1511-', ['--port-offset', '1000'], 'needs a dedicated tn-cp-live-1511-* generation'),
            ('tn-cp-live-1511-probe', [], 'needs private slot 1 or 3'),
            ('tn-cp-live-1511-probe', ['--port-offset', '2000'], 'needs private slot 1 or 3'),
            ('tn-cp-live-1511-probe', ['--port-offset', '1000', '--public-p2p-ip', '192.0.2.1'], 'forbids --public-p2p-ip and --public-rpc-url'),
            ('tn-cp-live-1511-probe', ['--port-offset', '3000', '--public-rpc-url', 'https://example.test'], 'forbids --public-p2p-ip and --public-rpc-url'),
            ('tn-cp-live-1511-probe', ['--port-offset', '3000', '--rpc-bind', '0.0.0.0'], 'operator RPC has no authentication and is loopback only'),
            ('tn-cp-live-1511-probe', ['--port-offset', '1000'], '--vr-pos needs four validators'),
            ('tn-cp-live-1511-probe', ['--port-offset', '3000'], '--vr-pos needs four validators'),
        ]
        for name, flags, error in cases:
            with self.subTest(name=name, flags=flags):
                self.assertIn(error, self.generate(name, '--vr-pos', '--successor-derivation', *flags))

    def test_primary_ack_is_bound_to_this_handoff_even_when_the_roster_repeats(self):
        old, selected, domain, old_assignment, assignment = map(word_hex, range(1, 6))
        deployment = {'registry': 'vr', 'custody': 'custody', 'election': 'election'}
        frozen = '[' + ','.join(f'({seat}, 1, 1, 1, {word_hex(seat)})' for seat in range(1, 7)) + ']'
        records = []
        last_acked, custody = old, old_assignment

        def ack(index, rid, h_round, boundary):
            words = (32, index, 15, 0, RECORD_ACK, 80, 90, 224, 128, int(rid, 16), h_round, 79, boundary)
            return '0x' + ''.join(word_hex(w)[2:] for w in words)

        def call(address, signature, *args):
            if (address, signature) == (SEAL_REGISTRY, 'recordCount()'):
                return word_hex(len(records))
            if (address, signature) == (SEAL_REGISTRY, 'recordAt(uint64)'):
                return records[int(args[0])]
            if (address, signature) == ('vr', 'lastAcked()'):
                return last_acked
            if (address, signature) == ('custody', 'lastAckedAssignment()'):
                return custody
            if (address, signature) == ('election', 'frozenMembers(bytes32)'):
                self.assertIn(args[0], (old, selected))
                return frozen
            self.fail(f'unexpected read {address} {signature}')

        def cast(command, arg, *args):
            if command == 'abi-decode':
                return args[0]
            return {'unicity.p85.primary-assignment': domain, domain + old[2:]: old_assignment,
                    domain + selected[2:]: assignment}[arg]

        r = SimpleNamespace(expect=lambda ok, msg: self.assertTrue(ok, msg), cast_run=cast)
        probe = Mock(side_effect=call)

        def read():
            return vr_weighted_roster.acknowledged_roster(r, deployment, probe, 0, 100, 110)

        # The previous election matches the expected six-unit roster, but neither a wrong H
        # nor a wrong successor boundary certifies this acknowledgement.
        records[:] = [ack(0, old, 89, 110), ack(1, old, 100, 109)]
        self.assertIsNone(read())
        records.append(ack(2, selected, 100, 110))
        with self.assertRaisesRegex(AssertionError, 'VR lastAcked matches'):
            read()
        last_acked = selected
        with self.assertRaisesRegex(AssertionError, 'custody acknowledged'):
            read()
        custody = assignment
        primary, bound_assignment, members = read()
        self.assertEqual(primary['data'][0], selected)
        self.assertEqual(bound_assignment, assignment)
        self.assertEqual([m['stakingId'] for m in members], list(range(1, 7)))
        probe.assert_called_with('election', 'frozenMembers(bytes32)', selected)

    def test_departing_service_outage_cannot_pass_even_if_check_stop_can_succeed(self):
        for changes, error in [({'running': False}, 'is not running'), ({'startedAt': 'after restart'}, 'was stopped'),
                               ({'id': 'new-id'}, 'was stopped'), (None, 'status unavailable')]:
            with self.subTest(changes=changes), tempfile.TemporaryDirectory() as work:
                name = 'tn-cp-live-1511-probe'
                evidence = Path(work) / 'departing.jsonl'
                watch = vr_weighted_roster.DepartureWatch(SimpleNamespace(gen=Path(name)), 7, evidence)
                baseline = [dict(service=service, project=name, id=service, running=True, paused=False,
                                 restarting=False, startedAt='before retirement', finishedAt='', restarts=0)
                            for service in watch.services]
                failed = [dict(row) for row in baseline]
                if changes is None:
                    failed = subprocess.TimeoutExpired('status unavailable', 15)
                else:
                    next(row for row in failed if row['service'] == 'shard7').update(changes)
                wait = SimpleNamespace(wait=lambda _label, probe, _seconds, **kw: probe())
                can_stop = Mock(return_value=True)
                with patch.object(watch, 'snapshot', side_effect=[baseline, baseline, failed]):
                    watch.check('before retirement')
                    self.assertTrue(watch.wait(wait, 'waiting for exclusion', lambda: True, 60))
                    with self.assertRaisesRegex(vr_weighted_roster.DepartureError, error):
                        watch.wait(wait, 'before check-stop', can_stop, 60)
                can_stop.assert_not_called()
                first, healthy, failure = map(json.loads, evidence.read_text().splitlines())
                self.assertEqual(set(row['service'] for row in first['services']), set(watch.services))
                self.assertIsNone(healthy['error'])
                self.assertIn(error, failure['error'])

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
