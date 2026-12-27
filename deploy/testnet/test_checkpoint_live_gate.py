"""The checkpoint live gate's harness: the commands a stage runs, without a generation.

These tests hold the shape the run-5 recipe depends on, all of which used to be different: the qualification build is the package's own
allowlisted `ubft` and the node image that ships it (`build-images.py --checkpoint-voting-generation`), so no stage mounts a separate
binary and there is no `-tags` duty stub; and the replacement root runs the entity's own command line with the imported home, its entry
store and signer custody.
"""
import json
import pathlib
import tempfile
import unittest
from unittest import mock

import checkpoint_live_gate
import docker_guard
import handoff_ops

HERE = pathlib.Path(__file__).resolve().parent
GID = '0x' + 'ab' * 32
ENTRYPOINT = ['ubft', 'root-node', 'run', '--home', '/data/root', '--utb-entries-db', '/data/root/utb-entries.db',
              '--address', '/ip4/127.0.0.1/tcp/8000', '--rpc-server-address', '127.0.0.1:8002',
              '--vr-evm-authority-socket', '/authority/authority.sock', '--vr-evm-authority-credential', '/authority/operator.cred',
              '--vr-shard-rpc', 'http://127.0.0.1:8545', '--utb-genesis-id', GID]


class FakeRun:
    """The rehearsal's interface as the gate uses it: expect/keep/say and the generation."""

    def __init__(self):
        self.findings = []
        self.failures = []

    def expect(self, ok, what, detail=''):
        (self.findings if ok else self.failures).append((what, detail))

    def say(self, message):
        pass

    def scrub(self, text):
        return text


class FakeTransport:
    def holder(self, i):
        return f'validators{i}'


def gate(directory, entrypoint=ENTRYPOINT):
    """A LiveGate with the attributes the command builders read and no Recovery: these tests never talk to a generation."""
    g = object.__new__(checkpoint_live_gate.LiveGate)
    g.r = FakeRun()
    g.i = 4
    g.gid, g.config_id = GID, '0x' + 'cd' * 32
    g.gen = pathlib.Path(directory) / 'tn-test'
    g.work = g.gen / 'validator4' / 'checkpoint-live'
    g.ev = pathlib.Path(directory)
    g.image = 'sha256:' + 'ef' * 32
    g.compose = {'name': 'tn-test', 'services': {'root4': {'image': g.image, 'entrypoint': entrypoint},
                                                 'rpc': {'image': 'sha256:' + '12' * 32}}}
    g.transport = FakeTransport()
    g.project = 'tn-test'
    g.r.n = 4
    g.times = {}
    return g


class ReplacementCommand(unittest.TestCase):
    def test_the_home_the_entry_store_and_custody_replace_the_entity_s_own(self):
        import tempfile
        g = gate(tempfile.mkdtemp())
        args = g.run_args('/w/home')
        self.assertEqual(args[-1], '--signer-custody')
        for flag, value in (('--home', '/w/home'), ('--utb-entries-db', '/w/home/root-utb-entries.db'),
                            ('--address', '/ip4/127.0.0.1/tcp/8000'), ('--rpc-server-address', '127.0.0.1:8002')):
            self.assertEqual(args[args.index(flag) + 1], value, flag)
        self.assertEqual(args.count('--signer-custody'), 1)
        # the VR member flags stay: the replacement is a member with a shard and an authority
        self.assertIn('--vr-shard-rpc', args)

    def test_a_copy_runs_no_vr_member(self):
        import tempfile
        g = gate(tempfile.mkdtemp())
        args = g.run_args('/w/twin', address='/ip4/0.0.0.0/tcp/8020', rpc='127.0.0.1:8022', bundle='127.0.0.1:8021', member=False)
        for flag in ('--vr-evm-authority-socket', '--vr-evm-authority-credential', '--vr-shard-rpc'):
            self.assertNotIn(flag, args)
        self.assertEqual(args[args.index('--address') + 1], '/ip4/0.0.0.0/tcp/8020')
        self.assertEqual(args[args.index('--rpc-server-address') + 1], '127.0.0.1:8022')

class ReferenceBracket(unittest.TestCase):
    """cp-reference brackets the status read between two incumbent reads: the chain commits a round a second and each read is a container run."""

    def sample(self, replacement, before, after):
        return {'replacement': list(replacement), 'incumbentsBefore': list(before) if before else None,
                'incumbentsAfter': list(after) if after else None}

    def test_a_slow_read_does_not_look_like_a_lag(self):
        # the run-5-c shape: the incumbent positions are 16 rounds apart, the status sits between them
        behind, ahead = checkpoint_live_gate.reference_lag(self.sample((4, 1723), (4, 1723), (4, 1739)))
        self.assertLessEqual(behind, checkpoint_live_gate.REFERENCE_TOLERANCE)   # not behind the earlier read
        self.assertLessEqual(ahead, checkpoint_live_gate.REFERENCE_TOLERANCE)    # not ahead of the later one (negative: it is behind it)

    def test_a_replacement_behind_the_earlier_read_fails_the_bound(self):
        behind, _ = checkpoint_live_gate.reference_lag(self.sample((4, 1700), (4, 1723), (4, 1739)))
        self.assertGreater(behind, checkpoint_live_gate.REFERENCE_TOLERANCE)

    def test_a_replacement_ahead_of_the_later_read_fails_the_bound(self):
        _, ahead = checkpoint_live_gate.reference_lag(self.sample((4, 1790), (4, 1723), (4, 1739)))
        self.assertGreater(ahead, checkpoint_live_gate.REFERENCE_TOLERANCE)

    def test_a_failed_or_rotating_read_yields_no_bracket(self):
        for sample in (self.sample((4, 1730), None, (4, 1739)), self.sample((4, 1730), (4, 1723), None),
                       self.sample((5, 1730), (4, 1723), (4, 1739)), self.sample((4, 1730), (4, 1730), (5, 1)),
                       {'replacement': [4, None], 'incumbentsBefore': [4, 1], 'incumbentsAfter': [4, 2]},
                       {'replacement': [4, 1]}):
            with self.subTest(sample=sample):
                self.assertIsNone(checkpoint_live_gate.reference_lag(sample))

    def run_verdict(self, samples):
        return checkpoint_live_gate.reference_verdict(samples)

    def test_the_samples_that_sit_inside_their_bracket_pass(self):
        samples = [self.sample((4, 1000 + 10 * k), (4, 995 + 10 * k), (4, 1007 + 10 * k)) for k in range(10)]
        ok, detail = self.run_verdict(samples)
        self.assertTrue(ok, detail)

    def test_one_usable_sample_out_of_ten_does_not_pass(self):
        # nine samples where the replacement names an epoch the incumbents left: no bracket, and a count is required
        samples = [self.sample((3, 900), (4, 1723 + 10 * k), (4, 1739 + 10 * k)) for k in range(9)]
        samples.append(self.sample((4, 1800), (4, 1799), (4, 1810)))
        ok, detail = self.run_verdict(samples)
        self.assertFalse(ok, detail)
        self.assertIn('1 of 10 brackets usable', detail)

    def test_a_replacement_that_lags_in_most_samples_fails(self):
        samples = [self.sample((4, 1700 + 10 * k), (4, 1723 + 10 * k), (4, 1739 + 10 * k)) for k in range(10)]
        ok, _ = self.run_verdict(samples)
        self.assertFalse(ok)


class EquivocationWarnings(unittest.TestCase):
    """The equivocation check: counted as the roots actually log it, and a failed or empty read fails the stage. The warning names no voter —
    `vote_register.go` renders it as `equivocating vote, previous %X, new %X` and its wrappers log it as the VoteMsg error — so a matcher that
    requires the replacement's node id on the same line counts zero however many times it happens. That is what run 5's "zero equivocations"
    was worth before this test."""
    # a real line from the run-5 logs (slog JSON from consensus_manager.go:987), ids and hashes replaced
    JSON_WARN = ('2026-12-11T22:12:26.639674927Z {"time":"2026-12-11T22:12:26.6393Z","level":"WARN","log":{"origin":{"function":'
                 '"(*ConsensusManager).loop","file":{"name":"/home/risto/dev/cp-live-run5/src/core/rootchain/consensus/consensus_manager.go",'
                 '"line":987}}},"message":"processing *abdrc.VoteMsg","service":{"node":{"name":"16Uiu2HAmUnT7LW2PupGnvKHfgvJ4LaDvsio87xvSnfUuXE22Ep5u"}},'
                 '"error":{"message":"vote register error: equivocating vote, previous 04A1B2C3, new 99D8E7F6"},"round":1234,"go_id":358}')
    TEXT_WARN = ('time=2026-12-11T22:12:26.6393Z level=WARN msg="processing *abdrc.VoteMsg" '
                 'error="vote register error: equivocating vote, previous 04A1B2C3, new 99D8E7F6" round=1234')
    OTHER_WARN = ('2026-12-11T22:12:26.639674927Z {"level":"WARN","message":"processing *abdrc.VoteMsg","service":{"node":{"name":"16Uiu2HAmUn"}},'
                  '"error":{"message":"stale vote for round 2 from 16Uiu2HAmE2Fp5A2T9yLE3Q9TaNK9S9UMDKYBsDzjan6dZN7G7MQM"},"round":3}')

    class Rec:
        def __init__(self, done):
            self.done = done

        def dc(self, *args, check=True, timeout=None):
            assert check is False   # the gate inspects the result itself
            return self.done

    def equivocations(self, done):
        import tempfile
        g = gate(tempfile.mkdtemp())
        g.rec = self.Rec(done)
        g.node_id = 'node-4'
        return g.equivocations('2026-12-11T00:00:00Z')

    def test_a_failed_log_read_fails_the_stage(self):
        done = mock.Mock(returncode=1, stdout='', stderr='no such service: root1')
        with self.assertRaisesRegex(RuntimeError, 'no such service'):
            self.equivocations(done)

    def test_an_empty_log_read_fails_the_stage(self):
        with self.assertRaisesRegex(RuntimeError, 'empty'):
            self.equivocations(mock.Mock(returncode=0, stdout='\n', stderr=''))

    def test_the_warning_is_counted_without_a_voter(self):
        # both handlers, and no voter anywhere on the line: the count is the lane's
        self.assertEqual(checkpoint_live_gate.equivocation_lines(self.JSON_WARN), (1, []))
        self.assertEqual(checkpoint_live_gate.equivocation_lines(self.TEXT_WARN), (1, []))
        self.assertEqual(checkpoint_live_gate.equivocation_lines(self.JSON_WARN + '\n' + self.OTHER_WARN + '\n' + self.TEXT_WARN), (2, []))
        self.assertEqual(self.equivocations(mock.Mock(returncode=0, stdout=self.JSON_WARN + '\n', stderr='')), {1: (1, []), 2: (1, []), 3: (1, [])})

    def test_the_earlier_matcher_counted_zero(self):
        # the review's finding, kept as a regression: requiring the replacement's id on the line finds it in no warning the roots log
        self.assertEqual(sum(checkpoint_live_gate.EQUIVOCATION_LINE in line and 'node-4' in line
                             for line in self.JSON_WARN.splitlines()), 0)
        self.assertEqual(checkpoint_live_gate.equivocation_lines(self.JSON_WARN)[0], 1)

    def test_other_warnings_are_not_equivocations(self):
        self.assertEqual(checkpoint_live_gate.equivocation_lines(self.OTHER_WARN), (0, []))
        self.assertEqual(checkpoint_live_gate.equivocation_lines('level=WARN error="duplicate vote from \"16Uiu2HAmE\""'), (0, []))

    def test_a_voter_the_warning_names_is_reported(self):
        line = ('level=WARN msg="processing *abdrc.VoteMsg" error="vote register error: equivocating vote from \"16Uiu2HAmE2Fp5A2T9yLE3Q9TaNK9S9UMDKYBsDzjan6dZN7G7MQM\", '
                'previous 04A1B2C3, new 99D8E7F6"')
        self.assertEqual(checkpoint_live_gate.equivocation_lines(line), (1, ['16Uiu2HAmE2Fp5A2T9yLE3Q9TaNK9S9UMDKYBsDzjan6dZN7G7MQM']))


class CrashAtActivation(unittest.TestCase):
    """cp-activation-crash kills the replacement at the first certificate of a new epoch: a kill that kills nothing must fail the stage, not
    turn it into a plain restart."""

    def docker(self, *answers):
        """subprocess.run as the guard asks: the inspect that reads the identity and the owner label (docker_guard checks it before a kill)
        answers with this gate's project, then the given answers in order."""
        queue = list(answers)
        def run(argv, **kwargs):
            run.calls.append(argv)
            if argv[:3] == ['docker', 'inspect', '--format'] and 'Config.Labels' in argv[3]:
                name = argv[-1]
                return mock.Mock(returncode=0, stdout=f'{name}-id\t{json.dumps({docker_guard.OWNER_LABEL: "tn-test"})}', stderr='')
            return queue.pop(0)
        run.calls = []
        return run

    def test_a_container_that_is_not_running_is_not_a_crash_test(self):
        import tempfile
        g = gate(tempfile.mkdtemp())
        with mock.patch('subprocess.run', side_effect=self.docker(mock.Mock(returncode=0, stdout='false\n', stderr=''))) as run:
            with self.assertRaisesRegex(RuntimeError, 'not running before the kill'):
                g.kill('replacement')
        self.assertEqual(run.call_args.args[0][:3], ['docker', 'inspect', '--format'])   # only the state read ran
        self.assertFalse([c for c in run.side_effect.calls if c[:2] == ['docker', 'kill']], 'the kill was never issued')

    def test_a_running_container_is_killed_with_docker_kill(self):
        import tempfile
        g = gate(tempfile.mkdtemp())
        with mock.patch('subprocess.run', side_effect=self.docker(mock.Mock(returncode=0, stdout='true\n', stderr=''),
                                                                  mock.Mock(returncode=0, stdout='', stderr=''))) as run:
            g.kill('replacement')
        self.assertEqual(run.call_args.args[0][:3], ['docker', 'kill', 'tn-test-root4-replacement-id'], 'the action addresses the inspected id')

    def test_a_container_of_another_generation_is_never_killed(self):
        # bft-core#1623: the kill checks the owner label the launch set, so a same-named container of another run is refused, not killed
        import tempfile
        g = gate(tempfile.mkdtemp())
        def wrong_owner(argv, **kwargs):
            if argv[:3] == ['docker', 'inspect', '--format'] and 'Config.Labels' in argv[3]:
                return mock.Mock(returncode=0, stdout=f'{argv[-1]}-id\t{json.dumps({docker_guard.OWNER_LABEL: "tn-other"})}', stderr='')
            return mock.Mock(returncode=0, stdout='true\n', stderr='')   # it is running; it is just not this run's
        with mock.patch('subprocess.run', side_effect=wrong_owner) as run:
            with self.assertRaisesRegex(docker_guard.Refused, 'tn-other'):
                g.kill('replacement')
        self.assertNotEqual(run.call_args.args[0][:2], ['docker', 'kill'], 'the kill was never issued')


class RestartIsVerified(unittest.TestCase):
    """bft-core#1623 review: a restart is a use of an existing container, so it is checked and the action names the object that was checked."""

    def test_a_restart_goes_through_the_guard_by_identity(self):
        import tempfile
        g = gate(tempfile.mkdtemp())
        seen = []
        def run(argv, **kwargs):
            seen.append(argv)
            if argv[:3] == ['docker', 'inspect', '--format'] and 'Config.Labels' in argv[3]:
                return mock.Mock(returncode=0, stdout=f'{argv[-1]}-id\t{json.dumps({docker_guard.OWNER_LABEL: "tn-test"})}', stderr='')
            if argv[:3] == ['docker', 'inspect', '--format']:
                return mock.Mock(returncode=0, stdout='true\n', stderr='')
            return mock.Mock(returncode=0, stdout='', stderr='')
        with mock.patch('subprocess.run', side_effect=run):
            g.start('replacement')
        self.assertIn(['docker', 'start', 'tn-test-root4-replacement-id'], seen)

    def test_a_container_of_another_generation_is_never_restarted(self):
        import tempfile
        g = gate(tempfile.mkdtemp())
        def run(argv, **kwargs):
            if argv[:3] == ['docker', 'inspect', '--format'] and 'Config.Labels' in argv[3]:
                return mock.Mock(returncode=0, stdout=f'{argv[-1]}-id\t{json.dumps({docker_guard.OWNER_LABEL: "tn-other"})}', stderr='')
            return mock.Mock(returncode=0, stdout='true\n', stderr='')
        with mock.patch('subprocess.run', side_effect=run) as calls:
            with self.assertRaisesRegex(docker_guard.Refused, 'tn-other'):
                g.start('replacement')
        self.assertNotIn('start', [a for call in [calls.call_args.args[0]] for a in call[:2]])


class ReferenceVotes(unittest.TestCase):
    """cp-reference's vote check: a bounded wait on the replacement's own status, failing with the status's own reason."""

    class Strict(FakeRun):
        def expect(self, ok, what, detail=''):
            if not ok:
                raise AssertionError(f'{what}: {detail}')
            super().expect(ok, what, detail)

    def status(self, voting, missing='duties', detail=''):
        return {'epoch': 4, 'round': 1700, 'voting': {'voting': voting, 'missing': missing, 'detail': detail, 'state': 'active'}}

    def test_a_voting_status_is_returned(self):
        import tempfile
        g = gate(tempfile.mkdtemp())
        g.r = self.Strict()
        g.checkpoint_status = lambda port, *, deadline: self.status(True, missing=None)
        self.assertEqual(g.wait_voting(5)['voting']['voting'], True)

    def test_a_closed_status_fails_with_the_status_s_reason(self):
        import tempfile
        g = gate(tempfile.mkdtemp())
        g.r = self.Strict()
        g.checkpoint_status = lambda port, *, deadline: self.status(
            False, missing='duties', detail='vr: missing: acknowledged result 0xab; the open intent\'s first certified publication is not established')
        with mock.patch.object(checkpoint_live_gate.time, 'sleep', lambda s: None), \
                self.assertRaisesRegex(AssertionError, 'first certified publication'):
            g.wait_voting(0.5)

    def test_no_status_at_all_fails_the_stage(self):
        import tempfile
        g = gate(tempfile.mkdtemp())
        g.r = self.Strict()
        g.checkpoint_status = lambda port, *, deadline: None
        with mock.patch.object(checkpoint_live_gate.time, 'sleep', lambda s: None), \
                self.assertRaisesRegex(AssertionError, 'no status'):
            g.wait_voting(0.5)

    def test_namespace_lookup_and_status_subprocess_share_the_remaining_budget(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            g = gate(directory)
            g.transport = object.__new__(handoff_ops.DockerTransport)
            g.transport.generation, g.transport.overrides = g.gen, []
            g.transport.root_rpc, g.transport.image = 'http://127.0.0.1:8002', g.image
            g.transport.public = False
            clock = [0.0]

            def lookup(*args, timeout, **kwargs):
                self.assertEqual(timeout, 5)
                clock[0] += 2
                return mock.Mock(returncode=0, stdout='pod-id\n')

            response = mock.Mock(returncode=0, stdout=b'200\n{"voting":{"voting":true}}')
            with mock.patch.object(handoff_ops.compose_guard, 'run', side_effect=lookup), \
                    mock.patch.object(checkpoint_live_gate.time, 'monotonic', lambda: clock[0]), \
                    mock.patch('subprocess.run', return_value=response) as run:
                self.assertTrue(g.wait_voting(5)['voting']['voting'])
            self.assertEqual(run.call_args.kwargs['timeout'], 3)


class ReturningVotes(unittest.TestCase):
    def test_missing_q3_journal_stops_the_move_before_export(self):
        with tempfile.TemporaryDirectory() as directory:
            g = gate(directory)
            g.r = ReferenceVotes.Strict()
            g.r.checkpoint_evidence = g.r.checkpoint_archive = g.r.ubft = 'tool'
            g.checkpoint_home = mock.Mock()
            g.ubft = mock.Mock()
            g.rec = mock.Mock()
            with self.assertRaisesRegex(AssertionError, 'Q3 journal'):
                g.returning()
            g.ubft.assert_not_called()
            g.rec.dc.assert_not_called()

    def test_returning_waits_for_vr_readiness_after_the_first_certificate(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            g = gate(directory)
            g.r = ReferenceVotes.Strict()
            g.r.checkpoint_evidence = g.r.checkpoint_archive = g.r.ubft = 'tool'
            g.boundary_epoch = 2
            recovered = {'epoch': 2, 'round': 490, 'recoveryJumps': 1}
            installs = [{'jump': 1, 'fromEpoch': 2, 'fromRound': 446, 'toEpoch': 2, 'toRound': 486}]
            g.r.wait = mock.Mock(return_value=(recovered, (2, 489), (2, 491), installs))
            g.checkpoint_home = mock.Mock()
            g.host_home().mkdir(parents=True, exist_ok=True)
            (g.host_home() / 'q3-journal.db').touch()
            g.ubft = mock.Mock(return_value=mock.Mock(stdout='0x' + 'a' * 64))
            g.rec = mock.Mock()
            g.chown = mock.Mock()
            g.chain_position = mock.Mock(return_value=((2, 480), False))
            g.launch = mock.Mock(side_effect=lambda *args, **kwargs: g.mark('replacement-started'))
            g.wait_signed = mock.Mock(side_effect=[(2, 495), (3, 560)])
            g.wait_epoch_after = mock.Mock(return_value=(3, 550))
            replaying = {'epoch': 2, 'round': 496, 'voting': {'gate': True, 'voting': False, 'missing': 'duties'}}
            ready = {'epoch': 2, 'round': 500, 'voting': {'gate': True, 'voting': True},
                     'backfillSources': {'roots': 3, 'connected': 3, 'configured': 0}}
            g.checkpoint_status = mock.Mock(side_effect=[replaying, ready])

            with mock.patch.object(checkpoint_live_gate.shutil, 'copyfile'), \
                    mock.patch.object(checkpoint_live_gate.os, 'chmod'), \
                    mock.patch.object(checkpoint_live_gate.time, 'sleep'):
                g.returning()

            g.ubft.assert_any_call('root-node', 'signer-custody', 'import', '--home', '/w/home', '--package', '/w/transfer.pkg',
                                   '--utb-genesis-id', g.gid, '--utb-protocol-config-id', g.config_id)
            self.assertEqual(g.checkpoint_status.call_count, 2)
            self.assertEqual(json.loads((g.ev / 'replacement-status.json').read_text()), ready)
            self.assertEqual([call.kwargs['after'] for call in g.wait_signed.call_args_list], [(2, 480), (3, 0)])


class WaitSigned(unittest.TestCase):
    """A timed-out vote wait records the replacement's own status: why it was not voting is the evidence the stage exists to produce."""

    class Wait:
        def __init__(self, outcome):
            self.outcome = outcome

        def wait(self, what, probe, seconds, every=1):
            if isinstance(self.outcome, Exception):
                raise self.outcome
            return self.outcome

    def test_a_timeout_writes_the_status_and_reraises(self):
        import tempfile
        g = gate(tempfile.mkdtemp())
        g.r = self.Wait(RuntimeError('not within 900 s (last: None)'))
        g.r.scrub = lambda text, tail=False: text
        g.logs = lambda name, since=None: 'the replacement\'s log'
        g.container = lambda role: f'tn-test-root4-{role}'
        g.checkpoint_status = lambda port: {'epoch': 8, 'round': 1900,
                                            'voting': {'voting': False, 'missing': 'duties', 'detail': 'vr: missing: …'}}
        with self.assertRaisesRegex(RuntimeError, 'not within 900 s'):
            g.wait_signed('a committed certificate carries the returning signer', 1)
        written = json.loads((g.ev / 'status-at-timeout.json').read_text())
        self.assertEqual(written['voting']['missing'], 'duties')
        self.assertIn('log', (g.ev / 'replacement-at-timeout.log').read_text())

    def test_a_signature_returns_without_writing_anything(self):
        import tempfile
        g = gate(tempfile.mkdtemp())
        g.r = self.Wait((4, 1739))
        g.checkpoint_status = lambda port: self.fail('no status read on the happy path')
        self.assertEqual(g.wait_signed('a committed certificate', 1), (4, 1739))
        self.assertFalse((g.ev / 'status-at-timeout.json').exists())


class Timing(unittest.TestCase):
    """cp-timing: the checkpoint-started root's lag to the incumbents over a window, and its own round time (#1602)."""

    def sample(self, at, replacement, before, after):
        return {'at': at, 'replacement': list(replacement), 'incumbentsBefore': list(before), 'incumbentsAfter': list(after)}

    def test_a_steady_lag_is_not_growth(self):
        # the run-5-merged shape: the replacement trails by ~10 rounds and keeps up (both advance one round per second)
        samples = [self.sample(t, (9, 5098 + t), (9, 5107 + t), (9, 5137 + t)) for t in range(0, 60, 3)]
        summary = checkpoint_live_gate.timing_summary(samples)
        self.assertEqual(summary['lagGrowth'], 0)
        self.assertEqual(summary['secondsPerRound'], 1.0)
        self.assertLessEqual(summary['secondsPerRound'], checkpoint_live_gate.TIMING_RATIO * summary['leadSecondsPerRound'])
        self.assertEqual(summary['roundsCommitted'], 57)

    def test_a_replacement_that_cannot_keep_up_grows_the_lag(self):
        # it commits one round every 1.6 s while the incumbents commit one a second: the lag grows by 0.6 rounds a second
        samples = [self.sample(t, (9, int(100 + t / 1.6)), (9, 200 + t), (9, 230 + t)) for t in range(0, 120, 3)]
        summary = checkpoint_live_gate.timing_summary(samples)
        self.assertGreater(summary['lagGrowth'], checkpoint_live_gate.TIMING_LAG_GROWTH)
        self.assertAlmostEqual(summary['secondsPerRound'], 1.6, places=1)
        self.assertAlmostEqual(summary['leadSecondsPerRound'], 1.0, places=2)
        self.assertGreater(summary['secondsPerRound'], checkpoint_live_gate.TIMING_RATIO * summary['leadSecondsPerRound'])

    def test_a_read_that_straddles_an_epoch_is_not_a_position(self):
        samples = [self.sample(0, (9, 100), (9, 110), (9, 140)), self.sample(3, (10, 5), (9, 113), (10, 6)),
                   self.sample(6, (10, 9), (10, 116), (10, 146)), self.sample(9, (10, 12), (10, 119), (10, 149))]
        summary = checkpoint_live_gate.timing_summary(samples)
        self.assertEqual(summary['usable'], 3)
        self.assertEqual(summary['epoch'], 10)
        self.assertEqual(summary['roundsCommitted'], 3)   # only the samples inside epoch 10: rounds restart at the boundary
        self.assertEqual(summary['secondsPerRound'], 1.0)

    def test_one_epoch_only_keeps_its_own_increments(self):
        samples = [self.sample(t, (9, 100 + t), (9, 110 + t), (9, 140 + t)) for t in range(0, 30, 3)]
        samples += [self.sample(30 + t, (10, 100 + t * 2), (10, 10 + t * 2), (10, 40 + t * 2)) for t in range(0, 30, 3)]
        summary = checkpoint_live_gate.timing_summary(samples)
        self.assertEqual(summary['epoch'], 9)   # the longer run of one epoch
        self.assertEqual(summary['secondsPerRound'], 1.0)
        self.assertEqual(summary['lagGrowth'], 0)

    def test_the_floor_is_on_the_measured_window_not_on_the_samples(self):
        # three samples in one epoch and three in the next: six usable in all, but 20 s of measurement each, which is not a window (the
        # review's mocked 300 s run that passed at 20 s measured)
        samples = [self.sample(t, (9, 100 + t), (9, 110 + t), (9, 140 + t)) for t in (0, 10, 20)]
        samples += [self.sample(30 + t, (10, 5 + t), (10, 10 + t), (10, 40 + t)) for t in (0, 10, 20)]
        summary = checkpoint_live_gate.timing_summary(samples)
        self.assertEqual(summary['usable'], 6)
        self.assertEqual(summary['epochUsable'], 3)
        self.assertLess(summary['windowSeconds'], checkpoint_live_gate.TIMING_MIN_WINDOW)
        self.assertFalse(summary['epochUsable'] >= checkpoint_live_gate.TIMING_MIN_SAMPLES
                         and summary['windowSeconds'] >= checkpoint_live_gate.TIMING_MIN_WINDOW)

    def test_a_failed_status_leaves_a_sample_out(self):
        samples = [self.sample(0, (9, 100), (9, 110), (9, 140)), self.sample(3, (9, None), (9, 113), (9, 143)),
                   self.sample(6, (9, 106), (9, 116), (9, 146))]
        summary = checkpoint_live_gate.timing_summary(samples)
        self.assertEqual(summary['usable'], 2)
        self.assertEqual(summary['roundsCommitted'], 6)


class Boundary(unittest.TestCase):
    """cp-returning fixes where the archive's boundary falls against the next epoch boundary; cp-returning-crossing crosses one on purpose."""

    def test_the_modes_pick_the_boundary(self):
        # the chain entered epoch 7 while this ran, and is at epoch 7 when the archive is built
        self.assertEqual(checkpoint_live_gate.boundary_epoch('fresh', 7, 7), 7)
        self.assertEqual(checkpoint_live_gate.boundary_epoch('current', 7, 7), 7)
        self.assertEqual(checkpoint_live_gate.boundary_epoch('previous', 7, 7), 6)   # one boundary back: the jump crosses 6 -> 7
        with self.assertRaises(ValueError):
            checkpoint_live_gate.boundary_epoch('newest', 7, 7)

    def test_a_switch_between_within_epoch_installs_does_not_count_as_a_crossing(self):
        jumps = [dict(jump=1, fromEpoch=2, fromRound=443, toEpoch=2, toRound=487),
                 dict(jump=2, fromEpoch=3, fromRound=510, toEpoch=3, toRound=550)]
        self.assertTrue(checkpoint_live_gate.jump_sequence_verified(jumps, 2, 2, (3, 551)))
        self.assertTrue(checkpoint_live_gate.returning_caught_up((3, 520), (3, 554),
                        {'epoch': 3, 'round': 551, 'recoveryJumps': 2}, (3, 556)))
        self.assertFalse(checkpoint_live_gate.boundary_crossed(2, jumps))

        jumps[1] = {**jumps[1], 'fromEpoch': 2}
        self.assertTrue(checkpoint_live_gate.jump_sequence_verified(jumps, 2, 2, (3, 551)))
        self.assertTrue(checkpoint_live_gate.boundary_crossed(2, jumps))

    def test_the_stages_choose_their_mode(self):
        calls = []

        class Recorder:
            def returning(self, **kw):
                calls.append(kw)

        for stage, expected in ((checkpoint_live_gate.cp_returning, {'boundary': checkpoint_live_gate.BOUNDARY}),
                                (checkpoint_live_gate.cp_returning_crossing, {'boundary': 'previous'})):
            calls.clear()
            with mock.patch.object(checkpoint_live_gate, 'LiveGate', lambda r: Recorder()):
                stage(object())
            self.assertEqual(calls, [expected])
        self.assertEqual(checkpoint_live_gate.BOUNDARY, 'fresh')   # the deterministic mode, unless CHECKPOINT_LIVE_BOUNDARY says otherwise


class PrivateRun(unittest.TestCase):
    """A stage starts containers before its first expectation, so the run — the generation, its compose project and its allowlist — is refused
    before dispatch, and the compose project is the generation's own name from its own file, never the environment's."""

    MANIFEST = {'utb': {'genesis_id': GID}, 'checkpoint_voting_generation': GID}

    def test_a_private_allowlisted_generation_passes(self):
        self.assertIsNone(checkpoint_live_gate.private_run_reason('tn-cp-live-12112204', 'tn-cp-live-12112204', self.MANIFEST))

    def test_a_public_project_is_refused_whatever_the_directory_is(self):
        for project in ('tn-public-regen10', 'tn-public-20261126', 'tn-public'):
            reason = checkpoint_live_gate.private_run_reason('tn-cp-live-12112204', project, self.MANIFEST)
            self.assertIn('public', reason, project)

    def test_another_project_of_the_same_generation_directory_is_refused(self):
        reason = checkpoint_live_gate.private_run_reason('tn-cp-live-12112204', 'tn-cp-live-99999999-30', self.MANIFEST)
        self.assertIn('another project is selected', reason)

    def test_a_generation_outside_the_harness_is_refused(self):
        for name in ('tn-public-regen10', 'tn-sig1', 'cp-live-12112204', ''):
            self.assertIn('tn-cp-live', checkpoint_live_gate.private_run_reason(name, name, self.MANIFEST), name)

    def test_a_generation_without_the_allowlist_is_refused(self):
        reason = checkpoint_live_gate.private_run_reason('tn-cp-live-1', 'tn-cp-live-1', {'utb': {'genesis_id': GID}})
        self.assertIn('no checkpoint-voting allowlist', reason)
        reason = checkpoint_live_gate.private_run_reason('tn-cp-live-1', 'tn-cp-live-1',
                                                        {'utb': {'genesis_id': GID}, 'checkpoint_voting_generation': '0x' + '99' * 32})
        self.assertIn('is not the allowlisted', reason)

    def test_the_compose_project_comes_from_the_file_not_the_environment(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            gen = pathlib.Path(d) / 'tn-cp-live-1'
            gen.mkdir()
            (gen / 'compose.yaml').write_text(json.dumps({'name': 'tn-cp-live-1', 'services': {}}))
            with mock.patch.dict('os.environ', {'COMPOSE_PROJECT_NAME': 'tn-public-regen10'}):
                self.assertEqual(handoff_ops.compose_project(gen), 'tn-cp-live-1')
                files = handoff_ops.compose_files(gen)
            # -p wins over COMPOSE_PROJECT_NAME in every docker compose call built from these arguments
            self.assertEqual(files[:2], ['-p', 'tn-cp-live-1'])
            self.assertEqual(files[2:4], ['-f', str((gen / 'compose.yaml').resolve())])

    def test_an_override_file_keeps_the_pinned_project(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            gen = pathlib.Path(d) / 'tn-cp-live-1'
            gen.mkdir()
            (gen / 'compose.yaml').write_text(json.dumps({'name': 'tn-cp-live-1', 'services': {}}))
            (gen / 'compose.joiner.json').write_text(json.dumps({'services': {}}))
            files = handoff_ops.compose_files(gen)
            self.assertEqual(files[:2], ['-p', 'tn-cp-live-1'])
            self.assertEqual(files.count('-f'), 2)


class GenerationGateway(unittest.TestCase):
    """A kept generation run directly must reach its own gateway (bft-core#1589 review 3, P2 2): the rehearsal modules default to the public
    testnet's 127.0.0.1:8545, so an archive read or a funding transfer would go to slot 0 unless the gateway is derived from the generation."""

    def compose(self, directory, ports, number=0):
        gen = pathlib.Path(directory) / f'tn-cp-live-{number}'
        gen.mkdir()
        (gen / 'compose.yaml').write_text(json.dumps({'name': gen.name, 'services': {
            'rpc': {'ports': [f'127.0.0.1:{p}:8545' for p in ports]}}}))
        return gen

    def test_the_gateway_is_read_from_the_generation(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(checkpoint_live_gate.published_gateway(self.compose(d, [9545])), '127.0.0.1:9545')

    def test_a_gateway_that_cannot_be_read_is_not_a_default(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            for n, ports in enumerate(([], [9545, 10545])):
                with self.assertRaisesRegex(RuntimeError, 'gateway ports'):
                    checkpoint_live_gate.published_gateway(self.compose(d, ports, n))

    def test_the_public_port_and_a_port_off_the_lane_are_refused(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            for n, (ports, why) in enumerate((([8545], 'public testnet'), ([6545], 'not a lane'), ([13045], 'not a lane'))):
                with self.assertRaisesRegex(RuntimeError, why):
                    checkpoint_live_gate.require_private_gateway(self.compose(d, ports, n))

    def test_the_derived_gateway_is_what_the_rehearsals_use(self):
        import os, rehearse, tempfile
        with tempfile.TemporaryDirectory() as d:
            gen = self.compose(d, [9545])
            with mock.patch.dict('os.environ', {}, clear=True):
                self.assertEqual(checkpoint_live_gate.require_private_gateway(gen), '127.0.0.1:9545')
                self.assertEqual(os.environ['TN_PUBLIC_RPC'], '127.0.0.1:9545')   # the tools a stage spawns read this
                self.assertFalse(hasattr(rehearse, 'PUBLIC_RPC'), 'the rehearsal has no host default at import')
                self.assertEqual(rehearse.Rehearsal.rpc.__defaults__, (None,))

    def test_an_environment_naming_another_gateway_is_refused_not_overridden(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            gen = self.compose(d, [9545])
            for given in ('127.0.0.1:8545', 'http://127.0.0.1:10545'):
                with mock.patch.dict('os.environ', {'TN_PUBLIC_RPC': given}):
                    with self.assertRaisesRegex(RuntimeError, 'own gateway'):
                        checkpoint_live_gate.require_private_gateway(gen)
            with mock.patch.dict('os.environ', {'TN_PUBLIC_RPC': 'http://127.0.0.1:9545/'}):   # the same gateway, however spelled
                self.assertEqual(checkpoint_live_gate.require_private_gateway(gen), '127.0.0.1:9545')

    def test_the_cli_instance_gets_the_gateway_not_an_imported_copy(self):
        # the gateway is bound to the instance the stage is dispatched to, not to an imported module
        import rehearse, tempfile
        class Instance:
            rpc_host = '127.0.0.1:8545'
        with tempfile.TemporaryDirectory() as d:
            gen = self.compose(d, [9545])
            with mock.patch.dict('os.environ', {}, clear=True):
                checkpoint_live_gate.require_private_gateway(gen, Instance)
        self.assertEqual(Instance.rpc_host, '127.0.0.1:9545')

    def test_the_rehearsal_binds_its_generation_s_gateway_at_construction(self):
        # an `up` stage runs before the first checkpoint-live stage: the instance's own gateway must be the generation's from construction on
        import rehearse, tempfile
        with tempfile.TemporaryDirectory() as d:
            gen = self.compose(d, [9545])
            (gen / 'manifest.json').write_text('{"validators": 4, "utb": {}}')
            r = object.__new__(rehearse.Rehearsal)
            r.gen = gen
            self.assertEqual(r.published_gateway(), '127.0.0.1:9545')
            self.assertEqual(rehearse.Rehearsal.rpc.__defaults__, (None,))   # the host is read at call time, never bound at import

    def test_the_stage_guard_derives_the_gateway_before_a_container(self):
        source = (HERE / 'checkpoint_live_gate.py').read_text()
        self.assertLess(source.index('self.gateway = require_private_gateway(self.gen, r)'),
                        source.index("def require_allowlisted"), 'the gateway is checked in __init__, before any stage runs a container')
        # cp-fresh-identity prepares a validator (joiner.prepare) before its first expectation: the guard runs ahead of it
        body = source[source.index('def cp_fresh_identity'):]
        self.assertLess(body.index('refuse_unless_private(r)'), body.index('joiner_lib.prepare('))


class PublishedEndpoints(unittest.TestCase):
    """Every tool acting on a generation derives its own published ports and refuses a missing port or another network's address."""

    def generation(self, directory, rpc=9545, faucet=9088, prometheus=10090):
        import rehearse
        gen = pathlib.Path(directory) / 'tn-x'
        gen.mkdir()
        (gen / 'manifest.json').write_text(json.dumps({'validators': 1, 'chain_id': 1, 'genesis_hash': '0x' + '00' * 32}))
        (gen / 'compose.yaml').write_text(json.dumps({'name': 'tn-x', 'services': {
            'rpc': {'ports': [f'127.0.0.1:{rpc}:8545']},
            'faucet': {'ports': [f'127.0.0.1:{faucet}:8080']},
            'prometheus': {'ports': [f'127.0.0.1:{prometheus}:9090']},
        }}))
        return gen

    def test_offset_generation_uses_its_own_ports_without_environment(self):
        import generation_ports
        import observe
        import rehearse
        with tempfile.TemporaryDirectory() as d:
            gen = self.generation(d)
            with mock.patch.dict('os.environ', {}, clear=True):
                self.assertEqual(generation_ports.resolve(gen, ('rpc', 'faucet', 'prometheus')),
                                 {'rpc': '127.0.0.1:9545', 'faucet': '127.0.0.1:9088', 'prometheus': '127.0.0.1:10090'})
                r = rehearse.Rehearsal(gen, pathlib.Path(d) / 'ev', 'cast')
                self.addCleanup(r.log.close)
                self.assertEqual((r.rpc_host, r.faucet), ('127.0.0.1:9545', '127.0.0.1:9088'))
                seen = []
                def get(host, path, body=None, timeout=10, headers=None):
                    seen.append((host, path))
                    return 200, '{"result":"0x7"}'
                with mock.patch.object(observe, 'get', get), mock.patch('compose_guard.run', return_value=mock.Mock(stdout='')), \
                        mock.patch.object(observe.shutil, 'disk_usage', return_value=mock.Mock(used=1, total=10)), \
                        mock.patch.object(observe.subprocess, 'run', return_value=mock.Mock(stdout='')):
                    sample = observe.collect(gen, type('T', (), {'entities': []})())
                self.assertEqual(sample['gateway']['block'], 7)
                self.assertIn(('127.0.0.1:9545', '/healthz'), seen)
                self.assertIn(('127.0.0.1:9088', '/healthz'), seen)

    def test_environment_naming_another_network_is_refused(self):
        import generation_ports
        import rehearse
        with tempfile.TemporaryDirectory() as d:
            gen = self.generation(d)
            with mock.patch.dict('os.environ', {'TN_PUBLIC_RPC': '127.0.0.1:8545'}, clear=True):
                with self.assertRaisesRegex(RuntimeError, 'own gateway'):
                    generation_ports.resolve_port(gen, 'rpc')
                with self.assertRaisesRegex(RuntimeError, 'own gateway'):
                    rehearse.Rehearsal(gen, pathlib.Path(d) / 'ev', 'cast')
            with mock.patch.dict('os.environ', {'TN_FAUCET': '127.0.0.1:8088'}, clear=True):
                with self.assertRaisesRegex(RuntimeError, 'own faucet'):
                    generation_ports.resolve_port(gen, 'faucet')
            with mock.patch.dict('os.environ', {'TN_PUBLIC_RPC': 'http://127.0.0.1:9545/',
                                                 'TN_FAUCET': '127.0.0.1:9088'}, clear=True):
                self.assertEqual(generation_ports.resolve(gen), {'rpc': '127.0.0.1:9545', 'faucet': '127.0.0.1:9088'})

    def test_generation_without_published_ports_stops_with_the_message(self):
        import generation_ports
        import rehearse
        with tempfile.TemporaryDirectory() as d:
            gen = pathlib.Path(d) / 'tn-none'
            gen.mkdir()
            (gen / 'manifest.json').write_text(json.dumps({'validators': 1, 'chain_id': 1, 'genesis_hash': '0x' + '00' * 32}))
            (gen / 'compose.yaml').write_text(json.dumps({'name': 'tn-none', 'services': {}}))
            with mock.patch.dict('os.environ', {}, clear=True):
                with self.assertRaisesRegex(RuntimeError, 'publishes 0 JSON-RPC gateway ports'):
                    generation_ports.resolve_port(gen, 'rpc')
                with self.assertRaisesRegex(RuntimeError, 'publishes 0 JSON-RPC gateway ports'):
                    rehearse.Rehearsal(gen, pathlib.Path(d) / 'ev', 'cast')
            missing = pathlib.Path(d) / 'tn-missing'
            missing.mkdir()
            with self.assertRaisesRegex(RuntimeError, 'cannot be derived'):
                generation_ports.resolve_port(missing, 'rpc')

    def test_only_the_named_service_mapping_is_read(self):
        import generation_ports
        import public_routes
        import rehearse
        with tempfile.TemporaryDirectory() as d:
            gen = self.generation(d)
            def write(services):
                (gen / 'compose.yaml').write_text(json.dumps({'name': gen.name, 'services': services}))
            write({'rpc': {'ports': []}, 'other': {'environment': {'URL': 'http://127.0.0.1:8545:8545'}}})
            with mock.patch.dict('os.environ', {}, clear=True):
                with self.assertRaisesRegex(RuntimeError, 'refusing a run whose gateway is unknown'):
                    generation_ports.resolve_port(gen, 'rpc')
                with self.assertRaisesRegex(RuntimeError, 'refusing a run whose gateway is unknown'):
                    rehearse.Rehearsal(gen, pathlib.Path(d) / 'ev', 'cast')
            with self.assertRaises(SystemExit):
                public_routes.upstreams(gen)
            write({'faucet': {'ports': ['127.0.0.1:9088:8080']}})
            with self.assertRaisesRegex(RuntimeError, 'refusing a run whose gateway is unknown'):
                generation_ports.resolve_port(gen, 'rpc')
            write({'rpc': {'ports': ['127.0.0.1:9545:8545']}, 'faucet': {'ports': []},
                   'other': {'environment': {'URL': 'http://127.0.0.1:8088:8080'}}})
            with self.assertRaisesRegex(RuntimeError, 'refusing a run whose faucet is unknown'):
                generation_ports.resolve_port(gen, 'faucet')
            write({'rpc': {'ports': ['127.0.0.1:9545:8545']}})
            with self.assertRaisesRegex(RuntimeError, 'refusing a run whose faucet is unknown'):
                generation_ports.resolve_port(gen, 'faucet')

    def test_service_ports_need_one_complete_loopback_tcp_mapping(self):
        import generation_ports
        with tempfile.TemporaryDirectory() as d:
            gen = self.generation(d)
            for ports in (['127.0.0.1:0:8545'], ['127.0.0.1:65536:8545'], ['127.0.0.1:9545:8545/udp'],
                          ['127.0.0.1:9545:8545', '127.0.0.1:9545:8545'], ['127.0.0.1:9545:8545', '127.0.0.1:9546:8545'],
                          ['127.0.0.1:9545:8545', '[::1]:9545:8545'], ['127.0.0.1:9545:8546'],
                          [{'target': 8545, 'published': 9545, 'host_ip': '127.0.0.1', 'protocol': 'tcp'}]):
                with self.subTest(ports=ports):
                    (gen / 'compose.yaml').write_text(json.dumps({'name': gen.name, 'services': {
                        'rpc': {'ports': ports},
                        'faucet': {'ports': ['127.0.0.1:9088:8080']},
                        'prometheus': {'ports': ['127.0.0.1:10090:9090']},
                    }}))
                    with self.assertRaisesRegex(RuntimeError, 'refusing a run whose gateway is unknown'):
                        generation_ports.resolve_port(gen, 'rpc')

    def test_faucet_stage_resolves_its_address_before_starting_the_faucet(self):
        import rehearse
        with tempfile.TemporaryDirectory() as d:
            gen = self.generation(d)
            r = rehearse.Rehearsal(gen, pathlib.Path(d) / 'ev', 'cast')
            self.addCleanup(r.log.close)
            r.compose = mock.Mock()
            r.wait = mock.Mock(side_effect=lambda what, probe, seconds: probe())
            with mock.patch.dict('os.environ', {'TN_FAUCET': '127.0.0.1:8088'}, clear=True):
                with self.assertRaisesRegex(RuntimeError, 'own faucet'):
                    r.faucet_guard()
            r.compose.assert_not_called()
            r.wait.assert_not_called()


class TheDispatchPreflight(unittest.TestCase):
    """bft-core#1589 review 5, P2 2: the private-run check has to happen before the first container, including from the dispatcher, which used to
    call only the reason function and carry on."""

    def test_rehearse_refuses_before_the_first_stage_runs(self):
        source = (HERE / 'rehearse.py').read_text()
        body = source[source.index('checkpoint_stages = '):source.index("if {'cp-returning', 'cp-returning-crossing'}")]
        self.assertIn('refuse_unless_private(r)', body)          # the whole guard, not just its reason
        self.assertNotIn('private_run_reason(r)', body)
        self.assertIn("p.error(", body)                          # and the refusal stops the run
        # and it runs before the loop that dispatches the stages, not inside the try that catches a stage's failure
        self.assertLess(source.index('refuse_unless_private(r)'), source.index('for name, method in ordered:'))


class TwinAndLateSeat(unittest.TestCase):
    """Both stages observe something over time (bft-core#1589 review 3, P2 4/P2 5): a fault at the first read is the pass, an early epoch change
    does not end the interval, a hung inspection does not end the sampler, and the late seat's record must reach past the second rotation."""

    def test_a_fault_at_the_first_read_passes_the_twin_check(self):
        ok, why = checkpoint_live_gate.twin_silence_ok(3.2, 0, 5.0, (9, 100), (9, 105))
        self.assertTrue(ok, why)

    def test_no_fault_needs_the_whole_interval_and_an_epoch_change_inside_it(self):
        self.assertFalse(checkpoint_live_gate.twin_silence_ok(None, 0, 120.0, (9, 100), (10, 5))[0])   # too short
        self.assertFalse(checkpoint_live_gate.twin_silence_ok(None, 0, 400.0, (9, 100), (9, 105))[0])  # no change observed
        self.assertFalse(checkpoint_live_gate.twin_silence_ok(None, 2, 400.0, (9, 100), (10, 5))[0])   # it signed
        self.assertTrue(checkpoint_live_gate.twin_silence_ok(None, 0, 400.0, (9, 100), (10, 5))[0])

    def test_the_baseline_is_taken_after_the_copy_started(self):
        source = (HERE / 'checkpoint_live_gate.py').read_text()
        body = source[source.index('def twin(self):'):source.index('def gate_off(self):')]
        self.assertLess(body.index('operator listener answers'), body.index('baseline, _ = self.chain_position()'))
        self.assertNotIn('reads >= 5', body)   # an early fault is not a failed read count

    def test_both_instances_are_checked_and_the_progress_is_measured_inside_the_interval(self):
        source = (HERE / 'checkpoint_live_gate.py').read_text()
        body = source[source.index('def twin(self):'):source.index('def gate_off(self):')]
        loop = body[body.index('while time.monotonic() < deadline:'):body.index(self.ANCHOR)]
        self.assertIn("self.running('replacement') is not True", loop)   # the original is checked, not only the copy
        self.assertIn('progress = (baseline, position)', body)            # the progress of the interval, not a probe after it
        self.assertNotIn('self.wait_progress()', body)

    ANCHOR = "self.custody_status('/w/home')"

    def test_a_hung_inspection_is_a_sample_and_is_reported(self):
        import subprocess, tempfile
        g = gate(tempfile.mkdtemp())
        with mock.patch.object(g, 'running', side_effect=subprocess.TimeoutExpired('docker inspect', 30)):
            finish = g.watch_stopped('replacement')
            import time
            time.sleep(2.5)
            with self.assertRaisesRegex(RuntimeError, 'failed [12] inspections'):
                finish()

    def test_the_record_must_reach_past_the_second_rotation(self):
        import time, tempfile
        g = gate(tempfile.mkdtemp())
        now = time.time()
        samples = [(now - 10 + 2 * n, False) for n in range(5)]
        g.stayed_stopped('through both rotations', samples, after=now - 12)   # covered: no failure recorded
        self.assertEqual(g.r.failures, [])
        g.stayed_stopped('through both rotations', samples, after=now + 60)   # the last sample is before the rotation
        self.assertTrue(g.r.failures)
        self.assertIn('after the second rotation', g.r.failures[-1][1])

    def test_the_late_seat_records_a_final_sample_after_the_second_rotation(self):
        source = (HERE / 'checkpoint_live_gate.py').read_text()
        body = source[source.index('def late_seat(self):'):source.index('def activation_crash(self):')]
        self.assertIn("final_at, final = time.time(), self.running('replacement')", body)
        self.assertIn("r.expect(final is False, 'the seat is still stopped after the second rotation'", body)
        # the sampler's last sample is not required to be later than the rotation: it normally predates it, and requiring it failed healthy runs
        self.assertNotIn('after=rotated_at', body)

    def test_a_running_or_unreadable_sample_fails(self):
        import time, tempfile
        g = gate(tempfile.mkdtemp())
        now = time.time()
        g.stayed_stopped('through both rotations', [(now - 8 + 2 * n, None) for n in range(5)])
        self.assertIn('unreadable: 5', g.r.failures[-1][1])


class GateOffAndFirstJump(unittest.TestCase):
    """cp-gate-off counts only certificates of the epoch the switch reached (bft-core#1589 review 3, P2 6), and cp-returning's shape is read
    over a recovery install, not over any status that reached the baseline round (P2 7)."""

    def test_only_positions_at_or_beyond_the_switch_count(self):
        switch = (9, 480)
        seen = {(8, 900), (9, 479), (9, 480), (9, 481)}
        self.assertEqual(checkpoint_live_gate.advancing_at_or_beyond(seen, switch), {(9, 480), (9, 481)})
        self.assertEqual(checkpoint_live_gate.advancing_at_or_beyond({(8, 900), (8, 905)}, switch), set())

    def test_ten_reads_of_the_old_epoch_are_not_ten_observations(self):
        old = {(8, 900 + n) for n in range(10)}
        self.assertLess(len(checkpoint_live_gate.advancing_at_or_beyond(old, (9, 480))), checkpoint_live_gate.GATE_OFF_MIN_READS)

    def test_fetch_only_the_shard_epoch_named_by_the_snapshot(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            raw = pathlib.Path(directory)
            g = gate(raw)
            g.r.checkpoint_evidence = 'checkpoint-evidence'
            g.r.wait = mock.Mock(side_effect=lambda what, probe, seconds, every: probe())
            g.tool = mock.Mock(return_value='{"partition":8,"shard":"0x80","epoch":1}')
            g.rec = mock.Mock(root_rpc='http://127.0.0.1:8002')
            g.rec.fetch = mock.Mock(return_value=b'{"epoch":1}')
            g.fetch_boundary_shard_config(11, raw)
            g.tool.assert_called_once_with('checkpoint-evidence', 'shard-config', '--epoch', 11, '--raw', raw)
            g.rec.fetch.assert_called_once_with('root1', 'q3', 'shard-conf', '--root-rpc', g.rec.root_rpc,
                                                '--partition', '8', '--shard', '0x80', '--epoch', '1')
            self.assertEqual(list(raw.glob('shard-conf-*.json')), [raw / 'shard-conf-1.json'])

    def test_a_status_timeout_is_a_failed_read_not_the_end_of_the_wait(self):
        import subprocess, tempfile
        g = gate(tempfile.mkdtemp())
        calls = []
        def status(port, *, deadline):
            calls.append(1)
            if len(calls) < 3:
                raise subprocess.TimeoutExpired('curl', 5)
            return {'voting': {'voting': True, 'missing': None}}
        with mock.patch.object(g, 'checkpoint_status', side_effect=status), \
                mock.patch.object(checkpoint_live_gate.time, 'sleep', lambda s: None):
            g.r = ReferenceVotes.Strict()
            self.assertTrue(g.wait_voting(5)['voting']['voting'])
        self.assertEqual(len(calls), 3)

    def test_a_vote_reported_after_the_deadline_preserves_the_last_closed_reason(self):
        import tempfile
        g = gate(tempfile.mkdtemp())
        g.r = ReferenceVotes.Strict()
        clock = [0.0]

        def status(port, *, deadline):
            if clock[0] == 0:
                return {'voting': {'voting': False, 'missing': 'duties', 'detail': 'VR observation pending'}}
            clock[0] += 60   # the read itself outlasts the whole budget and then reports a vote
            return {'voting': {'voting': True, 'missing': None}}

        with mock.patch.object(g, 'checkpoint_status', side_effect=status), \
                mock.patch.object(checkpoint_live_gate.time, 'monotonic', lambda: clock[0]), \
                mock.patch.object(checkpoint_live_gate.time, 'sleep', lambda s: clock.__setitem__(0, clock[0] + s)):
            with self.assertRaisesRegex(AssertionError, 'VR observation pending'):
                g.wait_voting(30)

    def test_a_confirmed_fault_does_not_require_the_silence_interval(self):
        # a fault at the first read is the evidence, and that read may be the first: the interval's progress checks are skipped then
        source = (HERE / 'checkpoint_live_gate.py').read_text()
        body = source[source.index('def twin(self):'):source.index('def gate_off(self):')]
        after = body[body.index('silent, why = twin_silence_ok'):]
        self.assertIn('if fault is None:', after)
        guarded = after[after.index('if fault is None:'):]
        self.assertLess(guarded.index("'the incumbents kept committing while both instances ran'"),
                        guarded.index("'the epoch changed while both instances ran'"))
        self.assertIn('tuple(progress[1]) > tuple(progress[0])', guarded)   # progress by position, not by epoch alone

    def test_the_loop_counts_what_it_read_at_or_beyond_the_switch(self):
        source = (HERE / 'checkpoint_live_gate.py').read_text()
        body = source[source.index('def gate_off(self):'):source.index('def equivocations(self, since):')]
        self.assertIn('seen |= advancing_at_or_beyond({at}, epoch_at)', body)
        self.assertIn('if len(seen) >= GATE_OFF_MIN_READS:', body)

    def test_two_verified_installs_between_samples(self):
        first = {'jump': 1, 'fromEpoch': 2, 'fromRound': 900, 'toEpoch': 3, 'toRound': 40}
        second = {'jump': 2, 'fromEpoch': 3, 'fromRound': 50, 'toEpoch': 4, 'toRound': 10}
        later = {**second, 'jump': 3, 'toRound': 20}
        log = '\n'.join('2026-12-12T16:31:53.508161805Z ' + json.dumps({'message': checkpoint_live_gate.JUMP_INSTALLED, **jump})
                        for jump in (first, second, later))
        jumps = checkpoint_live_gate.checkpoint_jumps(log, 2)
        self.assertEqual(jumps, [first, second])
        self.assertTrue(checkpoint_live_gate.jump_sequence_verified(jumps, 2, 2, (4, 12)))
        self.assertFalse(checkpoint_live_gate.jump_sequence_verified([second], 2, 2, (4, 12)))
        self.assertFalse(checkpoint_live_gate.jump_sequence_verified([first, first], 2, 2, (4, 12)))
        self.assertFalse(checkpoint_live_gate.jump_sequence_verified([first, {**second, 'fromRound': 39}], 2, 2, (4, 12)))
        self.assertFalse(checkpoint_live_gate.jump_sequence_verified([first, {**second, 'toRound': 13}], 2, 2, (4, 12)))

    def test_a_replacement_catches_up_to_a_stable_incumbent_epoch(self):
        start = (2, 900)
        before, after = (4, 9), (4, 12)
        status = {'epoch': 4, 'round': 10, 'recoveryJumps': 2}
        self.assertTrue(checkpoint_live_gate.returning_caught_up(start, before, status, after))
        self.assertFalse(checkpoint_live_gate.returning_caught_up(start, before, {**status, 'recoveryJumps': 0}, after))
        self.assertFalse(checkpoint_live_gate.returning_caught_up(start, before, {**status, 'epoch': 3, 'round': 1000}, after))
        self.assertFalse(checkpoint_live_gate.returning_caught_up(start, before, status, (5, 1)))
        self.assertFalse(checkpoint_live_gate.returning_caught_up((4, 11), before, status, after))


class CrossingDispatch(unittest.TestCase):
    """cp-returning-crossing is dispatchable: it had neither its import nor a receiver (`NameError`), so the stage could not run at all."""

    def test_the_stage_reaches_the_gate_with_itself(self):
        import rehearse
        with mock.patch('checkpoint_live_gate.cp_returning_crossing') as called:
            fake = mock.Mock()
            rehearse.Rehearsal.cp_returning_crossing(fake)
        called.assert_called_once_with(fake)

    def test_the_checkpoint_stages_are_all_dispatchable(self):
        import rehearse
        for name, method in rehearse.CHECKPOINT_LIVE_STAGES:
            self.assertTrue(callable(getattr(rehearse.Rehearsal, method)), f'{name}: {method}')


class QualificationBuild(unittest.TestCase):
    """The allowlist comes from the package build: the harness checks it and mounts nothing of its own."""

    def one_off_ubft(self, report, returncode=0):
        import tempfile
        g = gate(tempfile.mkdtemp())
        done = mock.Mock(returncode=returncode, stdout=json.dumps(report), stderr='')
        with mock.patch('subprocess.run', return_value=done) as run:
            g.require_allowlisted()
        return g, run

    def test_the_package_ubft_must_permit_this_generation_and_no_other(self):
        g, _ = self.one_off_ubft({'checkpointVotingGenerations': [GID]})
        self.assertEqual(g.r.failures, [])
        self.assertTrue(g.r.findings)

    def test_a_plain_build_or_broader_allowlist_fails_the_stage(self):
        for report in ({'checkpointVotingGenerations': []}, {'checkpointVotingGenerations': [GID, '0x' + 'cd' * 32]}, {}):
            with self.subTest(report=report):
                g, _ = self.one_off_ubft(report)
                self.assertTrue(g.r.failures, 'the stage must fail closed on the build it runs')
                self.assertEqual(g.r.findings, [])

    def test_the_one_off_commands_are_the_image_s_own_ubft(self):
        import tempfile
        g = gate(tempfile.mkdtemp())
        done = mock.Mock(returncode=0, stdout='{}', stderr='')
        with mock.patch('subprocess.run', return_value=done) as run:
            g.ubft('build-info', '--json')
        command = run.call_args.args[0]
        self.assertEqual(command[command.index('--entrypoint') + 1], 'ubft')
        self.assertIn(g.image, command)
        self.assertNotIn('/qual/ubft', command)
        self.assertFalse(any('qual' in str(part) for part in command))

    def test_the_harness_names_no_separate_qualification_binary(self):
        for name in ('checkpoint_live_gate.py', 'rehearse.py'):
            source = (HERE / name).read_text()
            self.assertNotIn('qual_ubft', source, name)
            self.assertNotIn('checkpointqual', source, name)



class EpochChange(unittest.TestCase):
    """An election that changes nothing starts no epoch, so the gate raises every stake before it waits for one."""

    def gate(self, base, sent='sent: 0xabc', limit=500):
        g = checkpoint_live_gate.LiveGate.__new__(checkpoint_live_gate.LiveGate)
        g.gen, g.compose = pathlib.Path(base), {}
        (g.gen / 'network').mkdir()
        (g.gen / 'network/vr-input.json').write_text(json.dumps({'pos': {'bondUnit': '100'}}))
        g.r = mock.Mock(manifest={'validators': 4, 'pos': {'registry': '0xff'}}, scrub=lambda text: text)
        policy = [0] * 38
        policy[18], policy[20] = 100, limit
        g.r.call.return_value = '0x' + ''.join(f'{word:064x}' for word in policy)
        g.r.wait = lambda what, probe, seconds, every: probe() or probe()
        g.rec = mock.Mock()
        g.rec.home = lambda j, name: f'home{j}'
        g.rec.status = lambda j, home, auth: {'stake': {'live': str(100 * j)}}
        g.rec.cli.return_value = mock.Mock(stdout=sent)
        return g

    def test_every_stake_is_raised_before_the_wait(self):
        with tempfile.TemporaryDirectory() as base, mock.patch.object(checkpoint_live_gate.vr_recover, 'authority_dir', return_value='auth'):
            g = self.gate(base)
            g.chain_position = mock.Mock(side_effect=[((3, 90), False), ((4, 1), False)])
            self.assertEqual(g.wait_epoch_after(3, 60), (4, 1))
            self.assertEqual(sorted(c.args for c in g.rec.cli.call_args_list),
                             [(j, f'home{j}', 'validator', 'top-up', '--amount', '100', '--expected-principal', str(100 * j)) for j in range(1, 5)])

    def test_a_raise_over_the_voting_limit_is_refused_before_any_is_sent(self):
        with tempfile.TemporaryDirectory() as base, mock.patch.object(checkpoint_live_gate.vr_recover, 'authority_dir', return_value='auth'):
            g = self.gate(base, limit=499)
            g.chain_position = mock.Mock()
            with self.assertRaisesRegex(RuntimeError, 'validator 4 has a stake of 400 and the voting limit is 499'):
                g.wait_epoch_after(3, 60)
            g.rec.cli.assert_not_called()
            g.chain_position.assert_not_called()

    def test_a_raise_that_was_not_sent_fails(self):
        with tempfile.TemporaryDirectory() as base, mock.patch.object(checkpoint_live_gate.vr_recover, 'authority_dir', return_value='auth'):
            with self.assertRaisesRegex(RuntimeError, 'validator 1: the top-up was not sent'):
                self.gate(base, sent='dry run: nothing sent').raise_stakes()


if __name__ == '__main__':
    unittest.main()
