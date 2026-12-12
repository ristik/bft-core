"""The build-time checkpoint-voting allowlist: how it is derived, recorded and checked in both directions.

The allowlist is security-relevant: a ubft built with a generation in the list may sign checkpoint-started votes there, so a production
binary must permit none and a testnet package binary must permit exactly the generation it was built for. These tests cover the
build side (`build-images.py`) and the generation side (`generate.py`) without building anything.
"""
import hashlib
import importlib.util
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import generate  # noqa: E402

_spec = importlib.util.spec_from_file_location('build_images', HERE / 'build-images.py')
build_images = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(build_images)

ONE = '0x' + 'ab' * 32
TWO = '0x' + 'cd' * 32
THREE = '0x' + '01' * 32


class BuildSide(unittest.TestCase):
    """build-images.py turns the requested generations into the one linker flag and records the same list."""

    def test_a_plain_build_passes_no_allowlist(self):
        self.assertEqual(build_images.checkpoint_voting_ldflags([]), '')

    def test_one_generation_is_the_ldflags_value_without_the_prefix(self):
        flags = build_images.checkpoint_voting_ldflags([ONE])
        self.assertEqual(flags, '-X ' + build_images.CHECKPOINT_VOTING_VARIABLE + '=' + 'ab' * 32)

    def test_several_generations_keep_their_order(self):
        flags = build_images.checkpoint_voting_ldflags([TWO, ONE])
        self.assertEqual(flags, '-X ' + build_images.CHECKPOINT_VOTING_VARIABLE + '=' + 'cd' * 32 + ',' + 'ab' * 32)

    def test_malformed_generations_are_refused(self):
        for value in ('', '0x', 'ab' * 32, '0X' + 'ab' * 32, '0x' + 'AB' * 32, '0x' + 'ab' * 31, '0x' + 'ab' * 33,
                      '0x' + 'ab' * 31 + 'zz', ' ' + ONE, ONE + '\n'):
            with self.subTest(value=value), self.assertRaises(SystemExit):
                build_images.checkpoint_voting_ldflags([value])

    def test_a_repeated_generation_is_refused(self):
        with self.assertRaises(SystemExit):
            build_images.checkpoint_voting_ldflags([ONE, ONE])

    def test_the_linker_variable_is_the_one_the_consensus_package_reads(self):
        self.assertEqual(build_images.CHECKPOINT_VOTING_VARIABLE,
                         'github.com/unicitynetwork/bft-core/core/rootchain/consensus.checkpointVotingGenerations')
        source = (HERE.parents[1] / 'core/rootchain/consensus/checkpoint_custody.go').read_text()
        self.assertIn('checkpointVotingGenerations', source, 'the consensus package declares the variable this build sets')


class ReadBack(unittest.TestCase):
    def test_the_report_of_a_binary_is_read_and_compared(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = pathlib.Path(directory) / 'ubft'
            binary.write_text('#!/bin/sh\necho \'{"checkpointVotingGenerations":["' + ONE + '"]}\'\n')
            binary.chmod(0o755)
            reported = build_images.reported_allowlist(str(binary))
            self.assertEqual(reported, [ONE])
            build_images.require_reported_allowlist(reported, [ONE], 'ubft')
            for wrong in ([], [TWO], [ONE, TWO]):
                with self.assertRaises(SystemExit):
                    build_images.require_reported_allowlist(reported, wrong, 'ubft')

    def test_the_build_checks_the_binary_and_the_image(self):
        source = (HERE / 'build-images.py').read_text()
        self.assertEqual(source.count('require_reported_allowlist('), 3)   # the definition and both call sites


class GenerationSide(unittest.TestCase):
    """generate.py fails closed in both directions."""

    def test_the_intended_generation_on_its_own_build_is_accepted(self):
        generate.check_checkpoint_voting(ONE, ONE, [ONE])

    def test_another_generation_on_an_allowlisted_build_is_refused(self):
        with self.assertRaises(SystemExit):
            generate.check_checkpoint_voting(TWO, ONE, [ONE])

    def test_an_allowlisted_generation_on_a_broader_build_is_refused(self):
        with self.assertRaises(SystemExit):
            generate.check_checkpoint_voting(ONE, ONE, [ONE, TWO])

    def test_an_allowlisted_generation_on_a_plain_build_is_refused(self):
        with self.assertRaises(SystemExit):
            generate.check_checkpoint_voting(ONE, ONE, [])

    def test_a_plain_generation_on_a_plain_build_is_accepted(self):
        generate.check_checkpoint_voting(ONE, None, [])

    def test_a_plain_generation_on_an_allowlisted_build_is_refused(self):
        # the direction that keeps a production generation from ever starting a checkpoint-started voter
        with self.assertRaises(SystemExit):
            generate.check_checkpoint_voting(ONE, None, [ONE])

    def test_the_report_is_read_back_from_the_binary(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = pathlib.Path(directory) / 'ubft'
            binary.write_text('#!/bin/sh\ncat <<\'JSON\'\n{"checkpointVotingGenerations":["' + ONE + '"]}\nJSON\n')
            binary.chmod(0o755)
            self.assertEqual(generate.build_checkpoint_voting_generations(binary), [ONE])



class ShippedBinary(unittest.TestCase):
    """generate.py checks the ubft that ships (images.json and the node image), not just the host --ubft."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.ubft = pathlib.Path(self.directory.name) / 'ubft'
        self.ubft.write_bytes(b'ubft binary')
        self.sha = hashlib.sha256(b'ubft binary').hexdigest()

    def records(self, generations, sha=None):
        return {'binary_sha256': {'ubft': sha or self.sha}, 'checkpoint_voting_generations': generations}

    def test_matching_records_host_and_image_are_accepted(self):
        self.assertEqual(generate.shipped_checkpoint_voting_generations(self.records([ONE]), self.ubft, [ONE], [ONE]), [ONE])
        self.assertEqual(generate.shipped_checkpoint_voting_generations(self.records([]), self.ubft, [], []), [])

    def test_a_plain_host_ubft_with_an_allowlisted_image_is_refused(self):
        with self.assertRaises(SystemExit):
            generate.shipped_checkpoint_voting_generations(self.records([ONE]), self.ubft, [], [ONE])

    def test_an_allowlisted_image_that_the_records_do_not_name_is_refused(self):
        with self.assertRaises(SystemExit):
            generate.shipped_checkpoint_voting_generations(self.records([]), self.ubft, [], [ONE])

    def test_an_image_that_differs_from_the_records_is_refused(self):
        with self.assertRaises(SystemExit):
            generate.shipped_checkpoint_voting_generations(self.records([ONE]), self.ubft, [ONE], [])

    def test_a_host_ubft_that_is_not_the_recorded_binary_is_refused(self):
        with self.assertRaises(SystemExit):
            generate.shipped_checkpoint_voting_generations(self.records([ONE], sha='0' * 64), self.ubft, [ONE], [ONE])

    def test_an_offline_validation_compares_the_host_with_the_records(self):
        self.assertEqual(generate.shipped_checkpoint_voting_generations({}, self.ubft, [], None), [])
        with self.assertRaises(SystemExit):
            generate.shipped_checkpoint_voting_generations({}, self.ubft, [ONE], None)

    def test_main_runs_the_check_on_the_shipped_binary(self):
        source = (HERE / 'generate.py').read_text()
        self.assertIn('shipped_checkpoint_voting_generations(records, ubft, host_permitted,', source)
        self.assertIn('check_checkpoint_voting(utb_pin, a.checkpoint_voting_generation, permitted)', source)


class PrePass(unittest.TestCase):
    """The pin pre-pass runs before the images exist: it needs no image records, and a real run still reads and checks them."""

    def args(self, prepare_only, images):
        return type('Args', (), {'prepare_only': prepare_only, 'images': images, 'utb_aggregator': 'integration'})()

    def test_a_pre_pass_reads_no_images(self):
        error = self.fail
        records = generate.load_image_records(self.args(True, pathlib.Path('/nonexistent/images.json')), error)
        self.assertEqual(records, {})

    def test_a_real_run_reads_the_records(self):
        with tempfile.TemporaryDirectory() as directory:
            images = pathlib.Path(directory) / 'images.json'
            images.write_text(__import__('json').dumps(self.records()))
            records = generate.load_image_records(self.args(False, images), self.fail)
            self.assertEqual(records['sources'], self.records()['sources'])

    def records(self):
        return {'sources': {**generate.PINS},
                'images': {k: 'sha256:' + 'ab' * 32 for k in ('node', 'guard', 'signer', 'rpc')}}

    def test_a_real_run_refuses_records_of_another_pin(self):
        with tempfile.TemporaryDirectory() as directory:
            images = pathlib.Path(directory) / 'images.json'
            records = self.records()
            records['sources']['ureth'] = '0' * 40
            images.write_text(__import__('json').dumps(records))
            with self.assertRaises(SystemExit):
                generate.load_image_records(self.args(False, images), lambda message: (_ for _ in ()).throw(SystemExit(message)))

    def test_a_real_run_refuses_a_mutable_image_reference(self):
        with tempfile.TemporaryDirectory() as directory:
            images = pathlib.Path(directory) / 'images.json'
            records = self.records()
            records['images']['node'] = 'tnops-node:latest'
            images.write_text(__import__('json').dumps(records))
            with self.assertRaises(SystemExit):
                generate.load_image_records(self.args(False, images), lambda message: (_ for _ in ()).throw(SystemExit(message)))

    def test_the_docker_participant_check_is_skipped_in_a_pre_pass(self):
        source = (HERE / 'generate.py').read_text()
        self.assertIn('if a.vr_pos and not a.offline_validation and not a.prepare_only:', source)
        self.assertIn('records=load_image_records(a, p.error)', source)


class KeysDir(unittest.TestCase):
    def test_scrub_keeps_only_the_node_homes(self):
        with tempfile.TemporaryDirectory() as directory:
            home = pathlib.Path(directory)
            for name in ('root1', 'evm1', 'faucet-secrets', 'pos'):
                (home / name).mkdir()
                (home / name / 'f').write_text('x')
            (home / 'trust-base.json').write_text('x')
            generate.scrub_keys_dir(home, 1)
            self.assertEqual(sorted(p.name for p in home.iterdir()), ['evm1', 'root1'])
            self.assertTrue((home / 'root1' / 'f').exists())


if __name__ == '__main__':
    unittest.main()
