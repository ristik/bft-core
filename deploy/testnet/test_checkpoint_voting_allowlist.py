"""The build-time checkpoint-voting allowlist: how it is derived, recorded and checked in both directions.

The allowlist is security-relevant: a ubft built with a generation in the list may sign checkpoint-started votes there, so a production
binary must permit none and a testnet package binary must permit exactly the generation it was built for. These tests cover the
build side (`build-images.py`) and the generation side (`generate.py`) without building anything.
"""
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


if __name__ == '__main__':
    unittest.main()
