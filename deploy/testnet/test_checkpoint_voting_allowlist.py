"""The build-time checkpoint-voting allowlist: how it is derived, recorded and checked in both directions.

The allowlist is security-relevant: a ubft built with a generation in the list may sign checkpoint-started votes there, so a production
binary must permit none and a testnet package binary must permit exactly the generation it was built for. These tests cover the
build side (`build-images.py`) and the generation side (`generate.py`) without building anything.
"""
import contextlib
import hashlib
import io
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import generate  # noqa: E402
from evm_keys import public_point  # noqa: E402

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

    def test_the_validator_image_carries_the_allowlist_of_its_release(self):
        spec = importlib.util.spec_from_file_location('validator_image_build', HERE / 'validator-container/build.py')
        image = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(image)
        repo = HERE.parents[1]
        for generation, reported, refused in ((None, [], False), (ONE, [ONE], False), (ONE, [], True), (ONE, [TWO], True)):
            with self.subTest(generation=generation, reported=reported), \
                    mock.patch.object(image.subprocess, 'run') as build, \
                    mock.patch.object(image, 'build_env', return_value={}), \
                    mock.patch.object(image.build_images, 'reported_allowlist', return_value=reported):
                with self.assertRaises(SystemExit) if refused else contextlib.nullcontext():
                    image.build_handoff(repo, pathlib.Path('/out/handoff-ubft'), generation)
                command = build.call_args.args[0]
                flags = command[command.index('-ldflags') + 1]
                self.assertIn('-linkmode external -extldflags -static', flags)
                self.assertEqual(flags.count('-X '), 1 if generation else 0)
                if generation:
                    self.assertTrue(flags.endswith(build_images.checkpoint_voting_ldflags([ONE])))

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



class PoolCheck(unittest.TestCase):
    def test_all_networks_fit_at_once_and_are_removed(self):
        args = ['generate.py', '--check-network-pools', '--faucet-subnet', '10.1.0.0/24',
                '--edge-subnet', '10.2.0.0/24', '--public-p2p-ip', '192.0.2.1']
        with (mock.patch.object(sys, 'argv', args),
              mock.patch.object(generate.docker_guard, 'create', return_value=True) as create,
              mock.patch.object(generate.docker_guard, 'remove') as remove,
              contextlib.redirect_stdout(io.StringIO()) as output):
            generate.main()
        self.assertEqual([c.kwargs['extra'] for c in create.call_args_list],
                         [('--subnet', '10.1.0.0/24', '--gateway', '10.1.0.1'),
                          ('--subnet', '10.2.0.0/24', '--gateway', '10.2.0.1'), (), (), ()])
        self.assertEqual(remove.call_args_list,
                         [mock.call(*c.args, owner=c.kwargs['owner']) for c in reversed(create.call_args_list)])
        self.assertIn('3 automatic networks', output.getvalue())

    def test_exhaustion_removes_only_successful_allocations(self):
        error = generate.docker_guard.DockerError('no free pool')
        with (mock.patch.object(generate.docker_guard, 'create', side_effect=[True, True, error]) as create,
              mock.patch.object(generate.docker_guard, 'remove') as remove,
              self.assertRaisesRegex(generate.docker_guard.DockerError, 'no free pool')):
            generate.check_network_pools(generate.bridged_subnets(), False)
        self.assertEqual(remove.call_args_list,
                         [mock.call(*c.args, owner=c.kwargs['owner']) for c in reversed(create.call_args_list[:2])])


class GenerationKeyIsolation(unittest.TestCase):
    root_genesis = '0x' + '99' * 32

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.addCleanup(os.umask, os.umask(0o077))
        self.scratch = pathlib.Path(scratch.name).resolve()
        self.inventory = self.scratch / 'generations'
        self.inventory.mkdir()
        self.keys = self.scratch / 'keys'
        self.gen = self.inventory / 'tn-private'
        self.pre = self.scratch / 'tn-pin'
        self.calls = []
        self.allow_signing = False
        self.installed_epochs = {'root1': 1, 'root2': 1, 'root3': 1}
        self.stopped = set()
        self.verified_epochs = []
        self.history_error = None

    @staticmethod
    def public_key(n):
        x, y = public_point(n)
        return (bytes([2 + (y & 1)]) + x.to_bytes(32, 'big')).hex()

    def write_home(self, home, n, info=None):
        home.mkdir(parents=True, exist_ok=True)
        generate.write(home / 'keys.json', {'sigKey': {'algorithm': 'secp256k1', 'privateKey': f'0x{n:064x}'}})
        generate.write(home / 'node-info.json', {'sigKey': self.public_key(n if info is None else info)})

    def public_generation(self, n, rotated=None, retired=None):
        gen = self.inventory / 'tn-public-fixture'
        net = gen / 'network'
        net.mkdir(parents=True)
        protocol = net / generate.utb_protocol.MANIFEST
        generate.write(protocol, {'inputs': {'networkId': 3}, 'derived': {
            'rootGenesisId': self.root_genesis, 'utbGenesisEntryId': ONE}})
        pins = {protocol.name: hashlib.sha256(protocol.read_bytes()).hexdigest()}
        if retired is not None:
            generate.root_keys.write(net, {generate.root_keys.key_hash(self.public_key(retired))})
            path = net / generate.root_keys.FILE
            pins[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
        ids = ['node2', 'node3', 'node1']
        keys = [self.public_key(i) for i in (101, 102, n)]
        for i, (node, key) in enumerate(zip(ids, keys), 1):
            home = gen / f'validator{i}/root'
            home.mkdir(parents=True)
            generate.write(home / 'node-info.json', {'nodeId': node, 'sigKey': key})
        generate.write(gen / 'manifest.json', {'generation': gen.name, 'validators': 3, 'utb': {'genesis_id': ONE},
                                              'config_sha256': pins, 'root_signing_keys': generate.root_keys.manifest_entries(ids, keys)})
        services = {'rpc': {'ports': ['127.0.0.1:9545:8545']}}
        services.update({root: {'entrypoint': ['ubft', '--rpc-server-address', '127.0.0.1:8001']}
                         for root in self.installed_epochs})
        generate.write(gen / 'compose.yaml', {'name': gen.name, 'services': services})
        self.verified_epochs = [{'epoch': 1, 'keys': keys}]
        self.installed_epochs['root3'] = 1
        if rotated is not None:
            self.verified_epochs.append({'epoch': 2, 'keys': [self.public_key(rotated), *keys[:2]]})
            self.installed_epochs['root3'] = 2
        return gen

    def verify_utb(self, argv, **_):
        self.assertIn('utb-verify', argv)
        self.assertEqual(argv[argv.index('--utb-genesis-id') + 1], ONE)
        if self.history_error:
            raise self.history_error
        if '--save-bundle' in argv:
            pathlib.Path(argv[argv.index('--save-bundle') + 1]).write_bytes(b'verified')
        output = pathlib.Path(argv[argv.index('--keys-out') + 1])
        generate.write(output, {'format': generate.root_keys.HISTORY_FORMAT, 'genesisId': ONE,
                                'networkId': 3, 'epochs': self.verified_epochs})

    def compose_output(self, gen, command, *args, **_):
        if command == 'config':
            return (gen / 'compose.yaml').read_text()
        self.assertEqual((command, *args[:-1]), ('ps', '--all', '--format', 'json'))
        service = args[-1]
        return json.dumps({'Service': service, 'State': 'exited' if service in self.stopped else 'running'})

    def root_status(self, gen, service, command, **_):
        epoch = self.installed_epochs[service]
        if service in self.stopped or epoch is None:
            raise subprocess.CalledProcessError(1, command)
        return json.dumps({'network': 3, 'genesis': self.root_genesis[2:], 'activeEpoch': epoch})

    def ceremony(self, args, permitted=()):
        stderr = io.StringIO()
        argv = ['generate.py', '--validators', '3', '--chain-id', '101', '--first-generation',
                '--captcha-sitekey', 'synthetic', '--captcha-secret-file', str(self.scratch / 'unused'),
                '--block-interval-ms', '0', '--keys-dir', str(self.keys), *args]
        with (mock.patch.object(sys, 'argv', argv),
              mock.patch.object(generate.compose_guard, 'DEFAULT_ROOT', self.inventory),
              mock.patch.object(generate.compose_guard, 'root', return_value=self.inventory),
              mock.patch.object(generate, 'load_image_records', return_value={}),
              mock.patch.object(generate, 'build_checkpoint_voting_generations', return_value=list(permitted)),
              mock.patch.object(generate, 'require_pinned_bft_tools'),
              # This synthetic ceremony exercises the key gate with a matching fresh-network toolchain.
              mock.patch.object(generate.utb_protocol, 'CODEC4_ORDER', 'root-reputation-v3'),
              mock.patch.object(generate.utb_protocol, 'require_binary'),
              mock.patch.object(generate, 'certified_pacing', return_value=([], 2500)),
              mock.patch.object(generate.subprocess, 'run', side_effect=self.verify_utb),
              mock.patch.object(generate.subprocess, 'check_output', side_effect=self.ubft),
              mock.patch.object(generate.compose_guard, 'output', side_effect=self.compose_output),
              mock.patch.object(generate.compose_guard, 'exec_output', side_effect=self.root_status),
              contextlib.redirect_stderr(stderr)):
            with self.assertRaises(SystemExit) as failure:
                generate.main()
        self.assertEqual(failure.exception.code, 2)
        return stderr.getvalue()

    def ubft(self, argv, **_):
        command = tuple(argv[1:3])
        self.calls.append(command)
        if command in (('root-node', 'init'), ('shard-node', 'init')):
            home = pathlib.Path(argv[argv.index('--home') + 1])
            self.write_home(home, int(home.name[-1]) + (command[0] == 'shard-node') * 10)
            return ''
        if argv[1] == 'node-id':
            return 'synthetic-id-' + pathlib.Path(argv[argv.index('--home') + 1]).name
        if self.allow_signing and command == ('trust-base', 'generate'):
            return ''
        if self.allow_signing and command == ('trust-base', 'sign'):
            self.assertFalse((self.keys / generate.KEY_PREPASS).exists())
            raise SystemExit(2)
        self.fail(f'unexpected call past the key gate: {command}')

    def test_stale_allowlist_fails_before_initializing_node_homes(self):
        error = self.ceremony(['--out', str(self.pre), '--prepare-only', '--prepare-for', str(self.gen)], [ONE])
        self.assertIn('empty checkpoint voting list', error)
        self.assertFalse(self.keys.exists())
        self.assertFalse(self.pre.exists())

    def test_private_prepass_rejects_a_published_signing_key_before_signing(self):
        # A copied genesis key and one introduced by a later public epoch
        # are each barred, including on a private --first-generation run.
        for scenario, genesis, rotated in [('genesis', 1, None), ('rotated', 99, 2)]:
            with self.subTest(scenario=scenario):
                keys = self.scratch / scenario
                public = self.inventory / 'tn-public-fixture'
                if public.exists():
                    shutil.rmtree(public)
                self.public_generation(genesis, rotated)
                with mock.patch.object(self, 'keys', keys):
                    message = self.ceremony(['--out', str(self.pre), '--prepare-only', '--prepare-for', str(self.gen)])
                    self.assertIn('locally published root history', message)
                    self.assertNotIn(('trust-base', 'sign'), self.calls)
                    self.assertFalse(self.pre.exists())

    def assert_incomplete_inventory_refused(self, message):
        prepass = ['--out', str(self.pre), '--prepare-only', '--prepare-for', str(self.gen)]
        final = ['--out', str(self.gen), '--offline-validation', '--checkpoint-voting-generation', ONE]
        for args in (prepass, final):
            with self.subTest(args=args):
                result = self.ceremony(args)
                self.assertIn('cannot prove completeness', result)
                self.assertIn(message, result)
                self.assertEqual(self.calls, [])
                self.assertFalse(self.keys.exists())

    def test_retirement_exports_only_the_history_that_covers_installed_roots(self):
        gen = self.public_generation(99, rotated=98)
        out = gen.parent / 'final-history'
        inventory = generate.root_keys
        with (mock.patch.object(generate.compose_guard, 'root', return_value=gen.parent),
              mock.patch.object(generate.subprocess, 'run', side_effect=self.verify_utb),
              mock.patch.object(generate.compose_guard, 'output', side_effect=self.compose_output),
              mock.patch.object(generate.compose_guard, 'exec_output', side_effect=self.root_status)):
            with self.assertRaises(generate.compose_guard.Refused):
                inventory.export_history(gen, 'ubft', ONE, out, public=False)
            with self.assertRaisesRegex(inventory.RetiredKeyError, 'authenticated genesis'):
                inventory.export_history(gen, 'ubft', 'other', out, public=True)
            last = self.verified_epochs.pop()
            with self.assertRaisesRegex(inventory.RetiredKeyError, 'latest installed epoch is 2'):
                inventory.export_history(gen, 'ubft', ONE, out, public=True)
            self.assertFalse(out.exists())
            self.verified_epochs.append(last)
            inventory.export_history(gen, 'ubft', ONE, out, public=True)
        self.assertEqual((out / 'history.cbor').read_bytes(), b'verified')
        self.assertEqual(inventory.history_of(out / 'history-keys.json'), (ONE, 2))
        self.assertIn(inventory.key_hash(self.public_key(98)), inventory.read_list(out / inventory.FILE))

    def test_signed_prefix_cannot_cover_a_later_installed_epoch(self):
        self.public_generation(99, rotated=98)
        self.verified_epochs.pop()
        self.assert_incomplete_inventory_refused('ends at epoch 1, latest installed epoch is 2')

    def test_verified_history_must_be_contiguous(self):
        self.public_generation(99, rotated=98)
        self.verified_epochs[1]['epoch'] = 3
        self.assert_incomplete_inventory_refused('does not contain every epoch from genesis')

    def test_unreadable_signed_history_cannot_fall_back_to_genesis(self):
        self.public_generation(99, rotated=98)
        self.history_error = subprocess.CalledProcessError(1, ['utb-verify'])
        self.assert_incomplete_inventory_refused('utb-verify')

    def test_unavailable_root_cannot_be_ignored_when_checking_installed_epoch(self):
        self.public_generation(99, rotated=98)
        self.installed_epochs['root3'] = None
        self.assert_incomplete_inventory_refused('root3 did not provide its installed epoch')

    def test_stopped_retired_root_keeps_all_epochs_in_the_inventory(self):
        gen = self.public_generation(99, rotated=98)
        self.stopped.add('root3')
        self.installed_epochs['root1'] = 2
        with (mock.patch.object(generate.subprocess, 'run', side_effect=self.verify_utb),
              mock.patch.object(generate.compose_guard, 'output', side_effect=self.compose_output),
              mock.patch.object(generate.compose_guard, 'exec_output', side_effect=self.root_status)):
            keys, network = generate.root_keys.current_generation_hashes(gen, 'ubft')
        self.assertEqual(network, 3)
        self.assertEqual(keys, {generate.root_keys.key_hash(self.public_key(i)) for i in (98, 99, 101, 102)})

    def test_key_used_only_between_genesis_and_latest_epoch_stays_blocked(self):
        gen = self.public_generation(99, rotated=98)
        self.verified_epochs.append({'epoch': 3, 'keys': self.verified_epochs[0]['keys']})
        self.installed_epochs['root1'] = 3
        with (mock.patch.object(generate.subprocess, 'run', side_effect=self.verify_utb),
              mock.patch.object(generate.compose_guard, 'output', side_effect=self.compose_output),
              mock.patch.object(generate.compose_guard, 'exec_output', side_effect=self.root_status)):
            keys, _ = generate.root_keys.current_generation_hashes(gen, 'ubft')
        self.assertIn(generate.root_keys.key_hash(self.public_key(98)), keys)

    def test_timed_out_query_cannot_skip_even_an_exited_retired_root(self):
        gen = self.public_generation(99, rotated=98)
        self.stopped.add('root3')

        def probe(gen, service, command, **kwargs):
            if service == 'root3':
                raise subprocess.TimeoutExpired(command, 25)
            return self.root_status(gen, service, command, **kwargs)

        with (mock.patch.object(generate.subprocess, 'run', side_effect=self.verify_utb),
              mock.patch.object(generate.compose_guard, 'output', side_effect=self.compose_output),
              mock.patch.object(generate.compose_guard, 'exec_output', side_effect=probe)):
            with self.assertRaisesRegex(generate.root_keys.RetiredKeyError, 'root3 did not provide.*TimeoutExpired'):
                generate.root_keys.current_generation_hashes(gen, 'ubft')

    def test_stopped_committee_member_blocks_generation(self):
        self.public_generation(99, rotated=98)
        self.stopped.add('root1')
        self.assert_incomplete_inventory_refused('root1 is stopped but still a member')

    def test_all_stopped_even_if_retired_cannot_establish_latest_epoch(self):
        self.public_generation(99, rotated=98)
        self.verified_epochs[-1]['keys'] = [self.public_key(98)]
        self.stopped.update(self.installed_epochs)
        self.assert_incomplete_inventory_refused('no public root provided its installed epoch')

    def test_stopped_retired_key_cannot_sign_a_new_network(self):
        self.public_generation(2, rotated=98)
        self.stopped.add('root3')
        message = self.ceremony(['--out', str(self.pre), '--prepare-only', '--prepare-for', str(self.gen)])
        self.assertIn('locally published root history', message)
        self.assertNotIn(('trust-base', 'sign'), self.calls)

    def test_stopped_retired_root_does_not_hide_a_newer_installed_epoch(self):
        self.public_generation(99, rotated=98)
        self.stopped.add('root3')
        self.installed_epochs['root2'] = 3
        self.assert_incomplete_inventory_refused('ends at epoch 2, latest installed epoch is 3')

    def test_stopped_root_cannot_claim_another_retired_identity(self):
        gen = self.public_generation(99, rotated=98)
        self.stopped.add('root1')
        shutil.copyfile(gen / 'validator3/root/node-info.json', gen / 'validator1/root/node-info.json')
        self.assert_incomplete_inventory_refused('root1 is stopped and its public identity does not match')

    def test_required_retired_history_must_exist_and_match_its_pin(self):
        gen = self.public_generation(99, retired=98)
        path = gen / 'network' / generate.root_keys.FILE
        generate.root_keys.write(path.parent, set())
        self.assert_incomplete_inventory_refused('differs from its manifest digest')
        path.unlink()
        self.assert_incomplete_inventory_refused('the pinned retired list is unavailable')

    def test_matching_pinned_retired_key_is_refused(self):
        self.public_generation(99, retired=2)
        message = self.ceremony(['--out', str(self.pre), '--prepare-only', '--prepare-for', str(self.gen)])
        self.assertIn('locally published root history', message)
        self.assertNotIn(('trust-base', 'sign'), self.calls)

    def test_existing_template_cannot_claim_a_new_private_prepass(self):
        for i in range(1, 4):
            self.write_home(self.keys / f'root{i}', i)
            self.write_home(self.keys / f'evm{i}', i + 10)
        message = self.ceremony(['--out', str(self.pre), '--prepare-only', '--prepare-for', str(self.gen)])
        self.assertIn('needs an empty --keys-dir', message)
        self.assertFalse(self.calls)

    def test_other_generation_cannot_consume_the_prepass(self):
        for i in range(1, 4):
            self.write_home(self.keys / f'root{i}', i)
            self.write_home(self.keys / f'evm{i}', i + 10)
        receipt = self.keys / generate.KEY_PREPASS
        generate.write(receipt, {'scope': {'generation': str(self.inventory / 'tn-public-fixture'),
                                         'chain_id': 101, 'validators': 3}, 'utb_genesis_id': ONE})
        message = self.ceremony(['--out', str(self.gen), '--offline-validation',
                                 '--checkpoint-voting-generation', ONE])
        self.assertIn('pre-pass belongs to a different generation', message)
        self.assertTrue(receipt.is_file())
        self.assertFalse(self.calls)

    def test_only_the_named_generation_consumes_a_fresh_prepass_once(self):
        self.public_generation(99)
        for i in range(1, 4):
            self.write_home(self.keys / f'root{i}', i)
            self.write_home(self.keys / f'evm{i}', i + 10)
        receipt = self.keys / generate.KEY_PREPASS
        identities = generate.root_keys.manifest_entries(
            [f'synthetic-id-root{i}' for i in range(1, 4)], [self.public_key(i) for i in range(1, 4)])
        with mock.patch.object(generate.compose_guard, 'root', return_value=self.inventory), \
                generate.network_ids.reserve(self.gen, self.keys) as network_id:
            self.assertIn(network_id, generate.network_ids.PRIVATE_POOL)
        generate.write(receipt, {'scope': {'generation': str(self.gen), 'chain_id': 101, 'validators': 3, 'network_id': network_id},
                                 'utb_genesis_id': ONE, 'roots': identities})
        args = ['--out', str(self.gen), '--offline-validation', '--checkpoint-voting-generation', ONE]
        self.allow_signing = True
        message = self.ceremony(args)
        self.assertIn(('trust-base', 'sign'), self.calls, message)
        self.assertFalse(receipt.exists())
        self.calls.clear()
        self.assertIn('needs the completed pre-pass', self.ceremony(args))
        self.assertFalse(self.calls)

    def test_root_key_is_derived_instead_of_trusting_stale_node_info(self):
        self.write_home(self.keys, 1, info=2)
        with self.assertRaisesRegex(generate.root_keys.RetiredKeyError, 'does not match node-info'):
            generate.root_keys.home_signing_key(self.keys)

    def test_unreadable_live_inventory_is_refused(self):
        gen = self.public_generation(99, rotated=98)
        read_bytes = pathlib.Path.read_bytes

        def restrict_manifest(path):
            if path == gen / 'manifest.json':
                raise PermissionError('live manifest is unreadable')
            return read_bytes(path)

        with mock.patch.object(pathlib.Path, 'read_bytes', restrict_manifest):
            self.assert_incomplete_inventory_refused('live manifest is unreadable')

    def test_unreadable_live_root_roster_is_refused(self):
        gen = self.public_generation(99, rotated=98)
        iterdir = pathlib.Path.iterdir

        def restrict_roster(path):
            if path == gen:
                raise PermissionError('live root roster is unreadable')
            return iterdir(path)

        with mock.patch.object(pathlib.Path, 'iterdir', restrict_roster):
            self.assert_incomplete_inventory_refused('live root roster is unreadable')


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
        return type('Args', (), {'prepare_only': prepare_only, 'images': images})()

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
