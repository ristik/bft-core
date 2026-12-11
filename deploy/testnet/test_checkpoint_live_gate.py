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
