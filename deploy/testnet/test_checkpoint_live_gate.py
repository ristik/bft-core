"""The checkpoint live gate's harness: the commands a stage runs, without a generation.

These tests hold the shape the run-5 recipe depends on, all of which used to be different: the qualification build is the package's own
allowlisted `ubft` and the node image that ships it (`build-images.py --checkpoint-voting-generation`), so no stage mounts a separate
binary and there is no `-tags` duty stub; and the replacement root runs the entity's own command line with the imported home, its entry
store and signer custody.
"""
import json
import pathlib
import unittest
from unittest import mock

import checkpoint_live_gate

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

    def test_the_suffix_sources_name_the_entities_this_gate_never_replaces(self):
        import tempfile
        g = gate(tempfile.mkdtemp())
        g.r.n = 4
        self.assertEqual(g.suffix_sources(start=False), [f'http://root{j}:{checkpoint_live_gate.SUFFIX_PORT}' for j in (1, 2, 3)])


class SuffixSource(unittest.TestCase):
    """--checkpoint-suffix-source arrives with the backfill work: a build without it must fail on the reconstruction, not on an unknown flag."""

    def help_text(self, takes_flag):
        text = 'Usage:\n  ubft root-node run [flags]\n\nFlags:\n      --home string\n'
        return text + ('      --checkpoint-suffix-source strings\n' if takes_flag else '')

    def launch_command(self, takes_flag):
        import tempfile
        g = gate(tempfile.mkdtemp())
        done = mock.Mock(returncode=0, stdout=self.help_text(takes_flag), stderr='')
        with mock.patch('subprocess.run', return_value=done) as run:
            g.run_args = lambda home, **kw: []
            g.launch('replacement', '/w/home')
        return run.call_args.args[0]

    def test_a_build_with_the_flag_gets_the_relay_urls(self):
        command = self.launch_command(True)
        self.assertIn('--checkpoint-suffix-source', command)
        self.assertIn(f'http://root{1}:{checkpoint_live_gate.SUFFIX_PORT}', command)

    def test_a_build_without_the_flag_is_not_given_it(self):
        command = self.launch_command(False)
        self.assertNotIn('--checkpoint-suffix-source', command)

    def test_the_probe_asks_the_image_it_runs(self):
        import tempfile
        g = gate(tempfile.mkdtemp())
        done = mock.Mock(returncode=0, stdout=self.help_text(True), stderr='')
        with mock.patch('subprocess.run', return_value=done) as run:
            self.assertTrue(g.suffix_flag())
            self.assertTrue(g.suffix_flag())   # cached: one probe per stage, not one per launch
        self.assertEqual(run.call_count, 1)
        self.assertIn(g.image, run.call_args.args[0])

    def test_a_flag_printed_on_stderr_is_still_found_and_a_failed_probe_fails_the_stage(self):
        import tempfile
        g = gate(tempfile.mkdtemp())
        done = mock.Mock(returncode=0, stdout='', stderr=self.help_text(True))
        with mock.patch('subprocess.run', return_value=done):
            self.assertTrue(g.suffix_flag())
        g = gate(tempfile.mkdtemp())
        done = mock.Mock(returncode=1, stdout='', stderr='no such image')
        with mock.patch('subprocess.run', return_value=done):
            with self.assertRaisesRegex(RuntimeError, 'no such image'):
                g.suffix_flag()

    def test_the_marker_and_the_build_must_agree(self):
        # fail closed both ways: an unmarked run needs the flag, and a marked run must not have it
        cases = {(True, False): True, (False, True): True, (False, False): False, (True, True): False}
        for (flag, marked), passes in cases.items():
            with self.subTest(flag=flag, marked=marked):
                ok, detail = checkpoint_live_gate.suffix_expectation(flag, marked)
                self.assertEqual(ok, passes, detail)
                self.assertTrue(detail)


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


class EquivocationReads(unittest.TestCase):
    """The equivocation check counts lines from the incumbents' logs: a read that fails must fail the stage, not count 0."""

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

    def test_the_lines_that_name_the_identity_are_counted(self):
        done = mock.Mock(returncode=0, stdout='2026-12-11T00:00:00Z equivocating vote node-4\n2026-12-11T00:00:01Z committing\n',
                         stderr='')
        self.assertEqual(self.equivocations(done), {1: 1, 2: 1, 3: 1})


class CrashAtActivation(unittest.TestCase):
    """cp-activation-crash kills the replacement at the first certificate of a new epoch: a kill that kills nothing must fail the stage, not
    turn it into a plain restart."""

    def test_a_container_that_is_not_running_is_not_a_crash_test(self):
        import tempfile
        g = gate(tempfile.mkdtemp())
        with mock.patch('subprocess.run', return_value=mock.Mock(returncode=0, stdout='false\n', stderr='')) as run:
            with self.assertRaisesRegex(RuntimeError, 'not running before the kill'):
                g.kill('replacement')
        self.assertEqual(run.call_count, 1)   # the kill was never issued

    def test_a_running_container_is_killed_with_docker_kill(self):
        import tempfile
        g = gate(tempfile.mkdtemp())
        with mock.patch('subprocess.run', side_effect=[mock.Mock(returncode=0, stdout='true\n', stderr=''),
                                                       mock.Mock(returncode=0, stdout='', stderr='')]) as run:
            g.kill('replacement')
        self.assertEqual(run.call_args.args[0][:3], ['docker', 'kill', 'tn-test-root4-replacement'])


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
        g.checkpoint_status = lambda port: self.status(True, missing=None)
        self.assertEqual(g.wait_voting(0)['voting']['voting'], True)

    def test_a_closed_status_fails_with_the_status_s_reason(self):
        import tempfile
        g = gate(tempfile.mkdtemp())
        g.r = self.Strict()
        g.checkpoint_status = lambda port: self.status(False, missing='duties',
                                                      detail='vr: missing: acknowledged result 0xab; the open intent\'s first certified '
                                                             'publication is not established')
        with self.assertRaisesRegex(AssertionError, 'first certified publication'):
            g.wait_voting(0)

    def test_no_status_at_all_fails_the_stage(self):
        import tempfile
        g = gate(tempfile.mkdtemp())
        g.r = self.Strict()
        g.checkpoint_status = lambda port: None
        with self.assertRaisesRegex(AssertionError, 'no status'):
            g.wait_voting(0)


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

    def test_a_fresh_boundary_stays_inside_one_epoch(self):
        ok, detail = checkpoint_live_gate.boundary_verdict('fresh', 7, 7)
        self.assertTrue(ok, detail)
        self.assertIn('stays inside', detail)
        # run 5 merged: boundary at the start of epoch 2, head already in epoch 3 — the jump crossed, and with `fresh` that is the harness's
        # own failure, not the product's
        ok, detail = checkpoint_live_gate.boundary_verdict('fresh', 2, 3)
        self.assertFalse(ok)
        self.assertIn('crosses', detail)

    def test_the_crossing_variant_must_cross(self):
        ok, detail = checkpoint_live_gate.boundary_verdict('previous', 6, 7)
        self.assertTrue(ok, detail)
        self.assertIn('crosses', detail)
        ok, detail = checkpoint_live_gate.boundary_verdict('previous', 7, 7)   # a lane so slow the jump stayed inside: the stage did not test it
        self.assertFalse(ok)
        self.assertIn('wants it to cross', detail)

    def test_the_stages_choose_their_mode(self):
        calls = []

        class Recorder:
            def returning(self, **kw):
                calls.append(kw)

        for stage, expected in ((checkpoint_live_gate.cp_returning, {'boundary': checkpoint_live_gate.BOUNDARY}),
                                (checkpoint_live_gate.cp_returning_crossing, {'boundary': 'previous'}),
                                (checkpoint_live_gate.cp_returning_retry, {'hold_sources': True})):
            calls.clear()
            with mock.patch.object(checkpoint_live_gate, 'LiveGate', lambda r: Recorder()):
                stage(object())
            self.assertEqual(calls, [expected])
        self.assertEqual(checkpoint_live_gate.BOUNDARY, 'fresh')   # the deterministic mode, unless CHECKPOINT_LIVE_BOUNDARY says otherwise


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


if __name__ == '__main__':
    unittest.main()
