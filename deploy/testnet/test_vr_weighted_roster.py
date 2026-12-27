import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import governed_join
import governed_rehearsal
import joiner
import vr_exactk_member
import vr_weighted_roster
from vr_contracts import SEAL_REGISTRY, VR_REGISTRY
from vr_exactk import RECORD_ACK, word_hex


class WeightedRosterTest(unittest.TestCase):
    def test_checkpoint_retries_only_persistence_refusals(self):
        r = Mock()
        r.scrub.side_effect = lambda text: text
        rec = Mock()
        refused = subprocess.CompletedProcess(
            [], 1, 'Error: block 92 is not persisted and finalized (tip 90, finalized 90)\n',
            'Error: execution checkpoint export at block 92: exit status 1')
        rec.cli.side_effect = [refused, subprocess.CompletedProcess([], 0, '', '')]
        with patch.object(governed_rehearsal.time, 'sleep') as sleep:
            governed_rehearsal.publish_with_retry(r, rec, Path('home'), ['seed', 'publish'], [])
            self.assertEqual(rec.cli.call_count, 2)
            sleep.assert_called_once()
            rec.cli.reset_mock()
            for error in ('invalid activation', 'execution checkpoint export at block 92: exit status 1'):
                with self.subTest(error=error):
                    rec.cli.reset_mock()
                    rec.cli.side_effect = [subprocess.CompletedProcess([], 1, '', 'Error: ' + error)]
                    with self.assertRaisesRegex(RuntimeError, error):
                        governed_rehearsal.publish_with_retry(r, rec, Path('home'), ['seed', 'publish'], [])
                    rec.cli.assert_called_once()
            sleep.assert_called_once()

    def test_checkpoint_retry_budget_includes_the_export(self):
        rec = Mock()
        rec.cli.return_value = subprocess.CompletedProcess([], 1, '', 'Error: no persisted finality')
        with patch.object(governed_rehearsal.time, 'monotonic', side_effect=[0, 0, 299, 300]), \
                patch.object(governed_rehearsal.time, 'sleep') as sleep:
            with self.assertRaisesRegex(RuntimeError, 'after 300 s'):
                governed_rehearsal.publish_with_retry(Mock(), rec, Path('home'), ['seed', 'publish'], [])
        sleep.assert_called_once_with(1)
        rec.cli.assert_called_once()

    def test_decisive_vote_uses_installed_stake_not_the_number_of_signers(self):
        weights = {'a': 14, 'b': 10, 'c': 10, 'd': 10, 'e': 10}
        trust = dict(epoch=2, quorumThreshold=37, rootNodes=[dict(nodeId=k, stake=v) for k, v in weights.items()])
        signers = [dict(nodeId=k, weight=weights[k]) for k in 'acde']
        qc = dict(epoch=2, threshold=37, signers=signers, signedTotal=44, quorum=True)
        self.assertTrue(governed_join.decisive_vote(qc, trust, 'e', 'b'))
        self.assertTrue(governed_join.quorum_without(qc, trust, 'b'))
        self.assertFalse(governed_join.quorum_without(qc, trust, 'e'))
        for bad in (dict(epoch=1), dict(threshold=34), dict(signedTotal=43), dict(quorum=False),
                    dict(signers=signers + [signers[-1]], signedTotal=54),
                    dict(signers=[dict(nodeId='a', weight=13), *signers[1:]], signedTotal=43),
                    dict(signers=signers + [dict(nodeId='b', weight=10)], signedTotal=54)):
            with self.subTest(bad=bad):
                self.assertFalse(governed_join.decisive_vote(dict(qc, **bad), trust, 'e', 'b'))
                self.assertFalse(governed_join.quorum_without(dict(qc, **bad), trust, 'b'))
        self.assertFalse(governed_join.decisive_vote(qc, trust, 'b', 'e'))

    def test_joiner_cannot_be_counted_as_decisive_when_the_other_signers_already_have_quorum(self):
        weights = {'a': 14, 'b': 10, 'c': 10, 'd': 10, 'e': 10, 'f': 10}
        trust = dict(epoch=2, quorumThreshold=43, rootNodes=[dict(nodeId=k, stake=v) for k, v in weights.items()])
        qc = dict(epoch=2, threshold=43, signers=[dict(nodeId=k, weight=weights[k]) for k in 'acdef'],
                  signedTotal=54, quorum=True)
        self.assertFalse(governed_join.decisive_vote(qc, trust, 'e', 'b'))

    def test_second_ballot_includes_both_joiners_in_manual_publication(self):
        job = governed_join.GovernedJoin.__new__(governed_join.GovernedJoin)
        job.r = Mock()
        job.r.expect.side_effect = lambda ok, what, *detail: self.assertTrue(ok, what)
        job.r.wait.side_effect = lambda what, probe, seconds: probe()
        job.rec = Mock()
        job.rec.participate_until.return_value = 3
        job.rec.root_view.return_value = {'activeEpoch': 3}
        job.active = lambda: 2
        job.joiners = [dict(index=5, ident=50, home='first', auth='a')]
        bidder = dict(index=6, ident=60, home='second', auth='b')
        with tempfile.TemporaryDirectory() as work, patch.object(vr_weighted_roster.Rehearsal, 'poll_roster', return_value=(3, {})):
            job.ev = Path(work)
            self.assertEqual(job.poll_roster('seat', bidder, True), (3, {}))
        args, kwargs = job.rec.participate_until.call_args
        self.assertEqual(args, (2,))
        self.assertEqual(kwargs['extra'], {5: (50, 'first', 'a'), 6: (60, 'second', 'b')})
        self.assertEqual(kwargs['pods'], {5: 1, 6: 1})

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
        for name, flags in (('tn-cp-live-1511-probe', []),
                            ('tn-public-weighted', ['--vr-pos', '--governed-genesis', '--quality-profile', '1', '--public-project-name'])):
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
            ('tn-cp-live-1511-probe', ['--port-offset', '1000'], '--vr-pos needs --pos-contracts'),
            ('tn-cp-live-1511-probe', ['--port-offset', '3000'], '--vr-pos needs --pos-contracts'),
        ]
        for name, flags, error in cases:
            with self.subTest(name=name, flags=flags):
                self.assertIn(error, self.generate(name, '--vr-pos', '--governed-genesis', '--quality-profile', '1', *flags))

    def test_first_joiner_enrolls_in_the_genesis_epoch(self):
        genesis = {'rootEpoch': 1, 'shardEpoch': 0}
        self.enroll_first([genesis], root_epoch=1, shard_epoch=0)

    def test_boundary_enrollment_provisions_the_successor_of_the_installed_shard_epoch(self):
        self.enroll_first([
            {'rootEpoch': 2, 'shardEpoch': 0},  # The first enrollment probe still sees the handoff's older shard input.
            {'rootEpoch': 2, 'shardEpoch': 1},  # The installed shard configuration now certified an input.
        ], root_epoch=2, shard_epoch=1)

    def enroll_first(self, certificates, root_epoch, shard_epoch):
        """Run the rehearsal until the first joiner's authority starts. Another read of a certificate fails."""
        class AuthorityStarted(Exception):
            pass

        with tempfile.TemporaryDirectory() as work:
            gen = Path(work)
            (gen / 'validator5/auth').mkdir(parents=True)
            (gen / 'network').mkdir()
            (gen / 'network/vr-deployment.json').write_text('{"networkWord": 1}')
            (gen / 'network/ureth-flags.txt').write_text('')
            override = gen / 'compose.joiner.json'
            override.write_text(json.dumps({'services': {
                'authority5': {'entrypoint': ['ubft', '--node-id', 'genesis-shard', '--root-epoch', '1',
                                             '--shard-epoch', '0', '--trust-base', '/network/trust-base.json',
                                             '--pop-socket', '/authority/pop/pop.sock', '--require-pos-policy']},
                'root5': {'entrypoint': ['ubft']},
                'ureth5': {'entrypoint': ['ureth', '--log.file.max-files', '3']},
            }}))
            uc = Mock(side_effect=certificates)

            def fetch(_service, _group, query, *_flags):
                return json.dumps({'epoch': shard_epoch}).encode() if query == 'shard-conf' else b'{}'

            def wait(message, probe, _seconds):
                for _ in range(2):
                    value = probe()
                    if value:
                        return value
                self.fail(message)

            def compose(*args):
                if args[-1] != 'authority5':
                    return
                entry = json.loads(override.read_text())['services']['authority5']['entrypoint']
                self.assertEqual(entry[entry.index('--shard-epoch') + 1], str(shard_epoch + 1))
                self.assertEqual(entry[entry.index('--root-epoch') + 1], str(root_epoch))
                self.assertIn('--pending-join-scope', entry)
                self.assertEqual(uc.call_count, len(certificates))
                rec.fetch.assert_any_call('root1', 'q3', 'shard-conf', '--root-rpc', 'root', '--epoch', str(root_epoch - 1))
                raise AuthorityStarted

            (gen / 'network').mkdir(exist_ok=True)
            (gen / 'network/vr-input.json').write_text(json.dumps({'pos': {'bondUnit': str(10 * 10**18)},
                'identities': [{'rootNodeID': f'root{i}', 'principal': str(100 * 10**18)} for i in range(1, 5)]}))
            r = SimpleNamespace(gen=gen, ubft='ubft', evidence=gen / 'evidence', members=list,
                                manifest={'chain_id': 3, 'genesis_hash': 'genesis', 'pos': {'cadence_seconds': 300}},
                                expect=lambda ok, msg: self.assertTrue(ok, msg), wait=wait, rescan=Mock())
            rec = SimpleNamespace(i=1, root_rpc='root', root_view=Mock(return_value={'activeEpoch': root_epoch}),
                                  verified_uc=uc, fetch=Mock(side_effect=fetch), dc=compose, deployment={'registry': 'vr'},
                                  exec=Mock(return_value=SimpleNamespace(stdout=json.dumps(certificates[0]))))
            m = vr_exactk_member
            with patch.object(m.joiner_lib, 'prepare', return_value={'index': 5, 'evm': 'evm5'}), \
                 patch.object(m.subprocess, 'run'), patch.object(m.shutil, 'copyfile'), \
                 patch.object(m.vr_recover, 'standing_pin', return_value={}), patch.object(m.vr_recover, 'chown'), \
                 patch.object(m.pos_join, 'new_wallet', return_value={'address': 'owner', 'private_key': 'fixture'}), \
                 patch.object(m.handoff_ops, 'DockerTransport'), patch.object(m, 'joiner_execution_height', return_value=1), \
                 patch.object(m.vr_recover, 'Recovery', return_value=rec):
                with self.assertRaises(AuthorityStarted):
                    vr_weighted_roster.Rehearsal(r).run()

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
            if (address, signature) == (VR_REGISTRY, 'lastAcked()'):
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

    def test_the_wait_for_votes_ignores_the_entry_epoch_and_other_weights(self):
        rehearsal = object.__new__(vr_weighted_roster.Rehearsal)
        rehearsal.budget = 1
        seen = [(4, 14), (5, 10), (6, 14)]

        def poll(_label, node, want_member):
            self.assertTrue(want_member)
            epoch, stake = seen.pop(0)
            return epoch, {'validators': [{'nodeId': 'evm1', 'stake': 10}, {'nodeId': node['evm'], 'stake': stake}]}

        def wait(_label, probe, _seconds, **_kwargs):
            while seen:
                if value := probe():
                    return value
            self.fail('no epoch matched')

        rehearsal.poll_roster, rehearsal.r = poll, SimpleNamespace(wait=wait)
        epoch, _ = rehearsal.poll_votes({'index': 7, 'evm': 'evm7'}, 4, 14)
        self.assertEqual((epoch, seen), (6, []))

    def test_leaver_stop_requires_fresh_shard_and_root_progress(self):
        with tempfile.TemporaryDirectory() as work:
            ev = Path(work)
            rec = Mock(gen=ev)
            rec.dc.return_value = SimpleNamespace(stdout='', stderr='')
            watch = vr_weighted_roster.DepartureWatch(rec, 7, ev / 'departing.jsonl')
            running = [dict(service=service, project=ev.name, id=service, running=True,
                            paused=False, restarting=False, startedAt='before retirement', restarts=0)
                       for service in watch.services]
            stopped = [dict(row, running=False) for row in running]

            def wait(_label, probe, _seconds, **kwargs):
                if not kwargs:
                    rec.dc.assert_called_once_with('stop', *watch.services, timeout=180)
                    return probe()
                self.assertIsNone(probe(), 'fresh root QC alone is insufficient')
                self.assertIsNone(probe(), 'fresh shard UC alone is insufficient')
                return probe()

            rec.verified_uc.side_effect = [{'rootEpoch': 6, 'blockHash': str(h)} for h in (100, 100, 110, 110)]
            rec.block.side_effect = lambda block_hash: {'number': hex(int(block_hash))}
            rec.transport.post.side_effect = [(200, json.dumps({'epoch': 6, 'round': round_number,
                                                                'signers': [{'nodeId': 'remaining'}],
                                                                'signedTotal': 5, 'threshold': 5, 'quorum': True}))
                                              for round_number in (200, 211, 200, 211)]
            rehearsal = vr_weighted_roster.Rehearsal.__new__(vr_weighted_roster.Rehearsal)
            rehearsal.rec, rehearsal.ev = rec, ev
            rehearsal.active = lambda: 6
            rehearsal.r = SimpleNamespace(wait=wait, keep_redacted=Mock(), expect=self.assertTrue)
            with patch.object(watch, 'snapshot', side_effect=[running, stopped, stopped]):
                watch.check('after successful check-stop')
                rehearsal.verify_after_stop({'root': 'leaver', 'evm': 'leaver-evm'}, watch)
            evidence = json.loads((ev / 'leaver-stopped.json').read_text())
            self.assertEqual(evidence['afterStopBaseline']['height'], 100)
            self.assertEqual(evidence['after']['height'], 110)
            self.assertEqual(evidence['after']['qc']['round'], 211)
