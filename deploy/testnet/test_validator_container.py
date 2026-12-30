import contextlib
import hashlib
import importlib.util
import io
import itertools
import json
import re
import subprocess
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import tarfile
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

import generate
import handoff_ops
import recovery_election
import utb_protocol
import vr_recover
import vr_release


def module(name):
    path = Path(__file__).parent/'validator-container'/f'{name}.py'
    spec = importlib.util.spec_from_file_location(name, path)
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


validator = module('validator')
builder = module('build')
loader = module('load')
with patch.dict('sys.modules', {'load': loader}):
    packer = module('pack')


class ValidatorImageBuild(unittest.TestCase):
    metadata = {
        'release_url': 'http://127.0.0.1:8000/release',
        'rpc_url': 'http://127.0.0.1:8000/rpc',
        'utb_genesis_id': '0x' + 'a'*64,
        'sha256sums': 'b'*64,
    }

    def test_renewal_checks_the_clean_revision_and_exact_voting_pin(self):
        revision = 'a' * 40
        pin = self.metadata['utb_genesis_id']
        report = {'revision': revision, 'modified': False, 'checkpointVotingGenerations': [pin]}
        with patch.object(builder.subprocess, 'check_output', return_value=json.dumps(report)):
            builder.verify_build(revision, pin, 'ubft')
        for key, value in (('revision', ''), ('modified', True), ('checkpointVotingGenerations', [pin, pin])):
            with patch.object(builder.subprocess, 'check_output', return_value=json.dumps({**report, key: value})), \
                    self.assertRaisesRegex(ValueError, 'reviewed revision'):
                builder.verify_build(revision, pin, 'ubft')

    def test_renewed_node_is_bound_to_both_executables(self):
        node = {'revision': 'a' * 40, 'sha256': validator.digest(b'new')}
        entries = {'ubft': validator.digest(b'original'), 'unicity-reth': validator.digest(b'reth')}
        def hashes(path):
            return entries['unicity-reth'] if 'unicity-reth' in str(path) else node['sha256']
        with patch.dict(validator.os.environ, {}, clear=True), patch.object(validator, 'file_digest', side_effect=hashes):
            validator.check_binaries(entries, {'node_build': node})
            with self.assertRaisesRegex(ValueError, 'authenticated release'):
                validator.check_binaries(entries)
            with self.assertRaisesRegex(ValueError, 'renewed image pin'):
                validator.check_binaries(entries, {'node_build': {**node, 'sha256': '0' * 64}})

    def test_renewed_node_accepts_only_the_packaged_or_explicitly_pinned_pair(self):
        packaged = validator.digest(b'packaged')
        local = validator.digest(b'operator')
        other = validator.digest(b'other')
        pins = {'node_build': {'revision': 'a' * 40, 'sha256': packaged}}
        entries = {'ubft': validator.digest(b'original'), 'unicity-reth': validator.digest(b'reth')}
        override = {'VALIDATOR_UBFT_SHA256': local.upper()}
        for env, node, handoff, error in (
                ({}, packaged, packaged, None),
                ({}, local, packaged, 'renewed image pin'),
                ({}, packaged, local, 'handoff-ubft'),
                (override, local, packaged, None),
                (override, local, local, None),
                (override, packaged, local, 'operator build'),
                (override, local, other, 'handoff-ubft'),
                ({'VALIDATOR_UBFT_SHA256': 'x' * 64}, local, local, '64 hexadecimal digits')):
            hashes = {validator.BINARIES['ubft']: node, '/usr/local/bin/handoff-ubft': handoff,
                      validator.BINARIES['unicity-reth']: entries['unicity-reth']}
            with self.subTest(env=env, node=node, handoff=handoff), patch.dict(validator.os.environ, env, clear=True), \
                    patch.object(validator, 'file_digest', side_effect=hashes.__getitem__):
                if error:
                    with self.assertRaisesRegex(ValueError, error):
                        validator.check_binaries(pins=pins)
                else:
                    expected = {'ubft': local} if env else {}
                    self.assertEqual(validator.check_binaries(pins=pins), expected)
                    self.assertEqual(validator.check_binaries(entries, pins), expected)

    def test_voting_tooling_requires_the_pinned_generation(self):
        genesis = self.metadata['utb_genesis_id']
        for fields in ({}, {'checkpoint_voting_generation': '0x' + 'b'*64}):
            with self.subTest(fields=fields), tempfile.TemporaryDirectory() as d:
                release = Path(d)
                (release/'utb-genesis.id').write_text(genesis)
                (release/'manifest.json').write_text(json.dumps({'utb': {'genesis_id': genesis}, **fields}))
                (release/utb_protocol.MANIFEST).write_text('{}')
                names = ('utb-genesis.id', 'manifest.json', utb_protocol.MANIFEST)
                sums = release/'SHA256SUMS'
                sums.write_text(''.join(f'{builder.sha(release/name)}  {name}\n' for name in names))
                lock = {**self.metadata, 'sha256sums': builder.sha(sums), 'utb_protocol_config_id': 'protocol'}
                argv = ['build.py', d, '--foundry-archive', d, '--handoff-revision', 'a'*40,
                        '--tag', 'validator:test', '--checkpoint-voting-tooling']
                stderr = io.StringIO()
                with patch('sys.argv', argv), patch.object(builder, 'PUBLIC', lock), \
                        patch.object(utb_protocol, 'generation_pin', return_value='protocol'), \
                        redirect_stderr(stderr), self.assertRaises(SystemExit) as error:
                    builder.main()
                self.assertEqual(error.exception.code, 2)
                self.assertIn('checkpoint_voting_generation to match the pinned UTB genesis ID', stderr.getvalue())

    def test_public_peers_preserve_every_verified_seat(self):
        for count in (4, 5, 16):
            with self.subTest(count=count), tempfile.TemporaryDirectory() as tmp:
                release, public = Path(tmp), Path(tmp)/'public'
                public.mkdir()
                entries = {}
                for name in ('root-peers.txt', 'shard-peers.txt'):
                    raw = ''.join(f'/ip4/127.0.0.1/tcp/9000/p2p/{name[:4]}{i}\n' for i in range(count)).encode()
                    (release/name).write_bytes(raw)
                    entries[name] = hashlib.sha256(raw).hexdigest()
                    (public/name).write_bytes(raw.replace(b'127.0.0.1', b'192.0.2.1'))
                self.assertEqual(entries, builder.public_peer_digests(release, release, entries, count))
                self.assertEqual({name: builder.sha(public/name) for name in entries},
                                 builder.public_peer_digests(release, public, entries, count))
                for name in entries:
                    path = public/name
                    lines = path.read_bytes().splitlines(keepends=True)
                    for bad in (lines[1:], lines[::-1], [lines[0], *lines[:-1]],
                                [lines[0].replace(b'0\n', b'X\n'), *lines[1:]]):
                        path.write_bytes(b''.join(bad))
                        with self.assertRaisesRegex(ValueError, name):
                            builder.public_peer_digests(release, public, entries, count)
                    path.write_bytes(b''.join(lines))
                    with self.assertRaisesRegex(ValueError, 'checksum'):
                        builder.public_peer_digests(release, public, {**entries, name: '0'*64}, count)
                with self.assertRaisesRegex(ValueError, 'identities'):
                    builder.public_peer_digests(release, release, entries, count + 1)

    def test_rehearsal_image_lock_uses_only_allowed_metadata(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'rehearsal.json'
            path.write_text(json.dumps({**self.metadata, 'extra': 'dummy-secret',
                                        'private_rehearsal': False, 'public_peers': {'extra': 'unverified'}}))
            self.assertEqual(builder.load_rehearsal_lock(path), {**self.metadata, 'private_rehearsal': True})

    def test_rehearsal_cli_rejects_user_information_in_either_endpoint(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'rehearsal.json'
            argv = ['build.py', d, '--foundry-archive', d, '--handoff-revision', 'a'*40,
                    '--tag', 'validator:test', '--rehearsal-lock', str(path)]
            for field in ('release_url', 'rpc_url'):
                for userinfo in ('dummy-user:dummy-password', ''):
                    with self.subTest(field=field, userinfo=userinfo):
                        credential_url = self.metadata[field].replace('://', f'://{userinfo}@', 1)
                        path.write_text(json.dumps({**self.metadata, field: credential_url}))
                        stderr = io.StringIO()
                        with patch('sys.argv', argv), redirect_stderr(stderr), self.assertRaises(SystemExit) as error:
                            builder.main()
                        self.assertEqual(error.exception.code, 2)
                        self.assertIn(f'{field} must not contain URL user information', stderr.getvalue())
                        self.assertNotIn('dummy-password', stderr.getvalue())


class CheckpointContainer(unittest.TestCase):
    pin = {'network': 5, 'epoch': 2, 'height': 777, 'blockHash': '0x' + '1'*64,
           'bodyId': '0x' + '2'*64, 'entryId': '0x' + '3'*64, 'stateRoot': '0x' + '4'*64}

    def test_operator_status_uses_the_reviewed_handoff_tooling(self):
        with tempfile.TemporaryDirectory() as d:
            release = Path(d)
            (release/'deployment.json').write_text(json.dumps({'custody': '0x' + 'ab'*20}))
            with patch.object(validator, 'RELEASE', release), patch.object(validator, 'command') as run:
                validator.local_status('--sample', 0)
                run.assert_called_once_with('handoff-ubft', 'validator', 'status', '--custody', '0x' + 'ab'*20,
                                            '--json', '--sample', 0, output=True, check=False, timeout=25, poll=True)

    def test_status_shows_root_vote_conflicts_without_governed_genesis(self):
        report = {}
        with patch.object(validator, 'root_status', return_value={'voteConflicts': 1}):
            validator.append_root_and_governed_observations(report, None)
        self.assertEqual(report['rootProgress']['voteConflicts'], 1)

    def test_governed_generation_status_reports_release_digests_and_pair_health(self):
        with tempfile.TemporaryDirectory() as d:
            release = Path(d)
            manifest = {'generation':'tn-private', 'utb': {'protocol_revision': 5,
                'protocol_config_id':'0x'+'ab'*32, 'genesis_id':'0x'+'ef'*32,
                'quorum_profile':utb_protocol.PROFILES[utb_protocol.GOVERNED_GENESIS]},
                'genesis_hash':'0x'+'cd'*32, 'config_sha256':{'full-shard-conf.json':'0'*64},
                'artifacts':{'sources':{'bft':'source-sha'}}}
            raw = json.dumps(manifest).encode()
            (release/'manifest.json').write_bytes(raw)
            (release/'full-shard-conf.json').write_text(json.dumps({'partitionParams':{'validator_quality_profile':'1'}}))
            (release/'deployment.json').write_text(json.dumps({'registryCodeHash':'0x'+'11'*32}))
            with patch.object(validator, 'RELEASE', release):
                status = validator.governed_generation_status()
            self.assertEqual(status['manifestSha256'], hashlib.sha256(raw).hexdigest())
            self.assertEqual(status['profile'], 1)
            self.assertEqual(status['sources'], {'bft':'source-sha'})
            self.assertEqual(status['contractCodeHashes']['registryCodeHash'], '0x'+'11'*32)
            with patch.object(validator, 'root_status', return_value={'activeEpoch':1}), patch.object(validator.urllib.request, 'urlopen') as fetch:
                fetch.return_value.__enter__.side_effect = [io.BytesIO(b'{"roundNumber":"10","epochNumber":"1"}'),
                    io.BytesIO(json.dumps({'lastUCRound':5, 'lastUCRootRound':9,
                        'qualityPair':{'rootRound':9,'status':'available','lookups':3,'failures':1}}).encode())]
                report = {}
                validator.append_root_and_governed_observations(report, status)
            self.assertEqual(report['shardProgress']['lastUCRootRound'], 9)
            self.assertEqual(report['qualityPair']['status'], 'available')
            self.assertEqual(report['rootProgress']['activeEpoch'], 1)
            self.assertEqual(report['rootCommitted'], {'round':10,'epoch':1})

    def test_checkpoint_seed_commands_and_resume_use_the_locked_protocol(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            release = home/'release'
            settings = SimpleNamespace(seed_url='https://seed.example', release_url='https://release.example',
                                       rpc_url='https://rpc.example')
            protocol = '0x' + '6'*64
            pins = {'utb_genesis_id': '0x' + '5'*64, 'utb_protocol_config_id': protocol}
            commands = []

            def ubft(*args, **options):
                commands.append(args[:2])
                self.assertEqual(utb_protocol.flag_values(list(map(str, args)), utb_protocol.NODE_FLAG), [protocol])
                if args[:2] == ('seed', 'fetch'):
                    self.assertEqual(options['executable'], 'handoff-ubft')
                    (home/'checkpoint-seed').mkdir()
                    return
                self.assertNotIn('executable', options)
                raise subprocess.CalledProcessError(-15, 'seed restore-pin')

            with patch.object(validator, 'HOME', home), patch.object(validator, 'RELEASE', release), \
                    patch.object(validator, 'bootstrap') as bootstrap, patch.object(validator, 'ubft', side_effect=ubft):
                with self.assertRaisesRegex(ValueError, 'use --new-checkpoint'):
                    validator.init_checkpoint(settings, pins)
                self.assertEqual(commands, [('seed', 'fetch'), ('seed', 'restore-pin')])
                self.assertEqual(validator.read(validator.checkpoint_start())['protocolConfigId'], protocol)
                wrong = {**pins, 'utb_protocol_config_id': '0x' + '7'*64}
                with self.assertRaisesRegex(ValueError, 'different UTB protocol config'):
                    validator.init_checkpoint(settings, wrong)
                with self.assertRaisesRegex(ValueError, 'different UTB protocol config'):
                    validator.node(settings, wrong)
                bootstrap.assert_called_once()
                self.assertEqual(commands, [('seed', 'fetch'), ('seed', 'restore-pin')])

    def test_ubft_uses_the_requested_tooling_executable(self):
        with patch.object(validator, 'command') as run:
            validator.ubft('seed', 'fetch', executable='handoff-ubft', timeout=None)
            run.assert_called_once_with('handoff-ubft', 'seed', 'fetch', timeout=None)
            run.reset_mock()
            validator.ubft('seed', 'restore-pin', output=True)
            run.assert_called_once_with(validator.BINARIES['ubft'], 'seed', 'restore-pin', output=True)

    def test_import_retry_uses_the_same_checkpoint_and_the_certified_hash(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            release = home/'release'
            release.mkdir()
            (release/'ureth-flags.txt').write_text('--unicity.fee-collector=0xfe --engine.persistence-threshold=64')
            a = SimpleNamespace(action='follow', seed_url='https://seed.example', release_url='https://release.example',
                                rpc_url='https://rpc.example', ports=[27652, 29252, 31452], announce_addresses=None)
            pins = {'utb_genesis_id': '0x' + '5'*64}

            def ubft(*args, **_):
                if args[:2] == ('seed', 'fetch'):
                    (home/'checkpoint-seed').mkdir()
                elif args[:2] == ('seed', 'restore-pin'):
                    dest = args[args.index('--out') + 1]
                    self.assertEqual(args[args.index('--base-evidence') + 1], home/'checkpoint-seed/checkpoint-evidence.cbor')
                    for extension in ('.uc.cbor', '.tr.cbor', '.admission.json'):
                        Path(str(dest) + extension).write_bytes(b'pin evidence')
                    return SimpleNamespace(stdout=json.dumps(self.pin))
                elif args[:2] == ('shard-node', 'init'):
                    dest = args[args.index('--home') + 1]
                    dest.mkdir()
                    (dest/'node-info.json').write_text('{}')

            def interrupted(*args, **_):
                self.assertIn('--trusted-hash', args)
                self.assertEqual(args[args.index('--trusted-hash') + 1], self.pin['blockHash'])
                self.assertEqual(args[args.index('--admission') + 1], home/'seed-pin.admission.json')
                self.assertIn('--unicity.fee-collector=0xfe', args)
                self.assertNotIn('--engine.persistence-threshold=64', args)
                args[args.index('--datadir') + 1].mkdir()  # the importer renamed its completed image
                raise subprocess.TimeoutExpired('checkpoint-import', 10)

            with patch.object(validator, 'HOME', home), patch.object(validator, 'RELEASE', release), \
                    patch.object(validator, 'bootstrap'), patch.object(validator, 'check_pin_age'), \
                    patch.object(validator, 'ubft', side_effect=ubft) as tool, \
                    patch.object(validator, 'command', side_effect=interrupted) as execution:
                with self.assertRaises(subprocess.TimeoutExpired):
                    validator.init(a, pins)
                self.assertNotIn('pin', validator.read(validator.checkpoint_start()))
                validator.init(a, pins)
                validator.init(a, pins)
                self.assertEqual([c.args[:2] for c in tool.call_args_list].count(('seed', 'fetch')), 1)
                execution.assert_called_once()
                self.assertEqual(validator.read(validator.checkpoint_start())['pin'], self.pin)
                self.assertFalse((home/'authority').exists())
                self.assertFalse((home/'validator.json').exists())
                peer_key = (home/'ureth-key/p2p-secret').read_bytes()
                self.assertRegex(peer_key, rb'\A[0-9a-f]{64}\Z')
                self.assertLess(0, int(peer_key, 16))
                self.assertLess(int(peer_key, 16), validator.ureth_key.N)

    def test_independent_confirmation_is_bound_to_the_checkpoint_entry(self):
        with tempfile.TemporaryDirectory() as d, patch.object(validator, 'HOME', Path(d)), \
                patch.object(validator.time, 'time', return_value=2000000):
            a = SimpleNamespace(max_pin_age=7)
            timestamp = 2000000 - 6*86400
            path = Path(d)/'utb-confirmation.json'
            path.write_text(json.dumps({**self.pin, 'confirmedAt': timestamp}))
            validator.check_pin_age(a, self.pin)
            path.write_text(json.dumps({**self.pin, 'entryId': 'another entry', 'confirmedAt': timestamp}))
            with self.assertRaisesRegex(ValueError, 'trust-base utb-compare'):
                validator.check_pin_age(a, self.pin)
            path.write_text(json.dumps({**self.pin, 'confirmedAt': timestamp - 2*86400}))
            with self.assertRaisesRegex(ValueError, '8.0 days ago'):
                validator.check_pin_age(a, self.pin)
            with redirect_stderr(io.StringIO()) as stderr:
                validator.check_pin_age(SimpleNamespace(max_pin_age=None), self.pin)
                self.assertIn('--confirmation-out', stderr.getvalue())

    def test_refused_execution_snapshot_can_be_reselected_in_the_same_volume(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            checkpoint = home/'checkpoint-seed'
            payload = b'newest snapshot manifest'
            older_payload = b'older snapshot manifest'
            refused = '0x' + hashlib.sha256(payload).hexdigest()
            a = SimpleNamespace(action='follow', seed_url='https://seed.example', release_url='https://release.example',
                                rpc_url='https://rpc.example', ports=[27652, 29252, 31452], announce_addresses=None,
                                max_pin_age=7, max_snapshot_age=12)
            pins = {'utb_genesis_id': '0x' + '5'*64}
            calls = []

            def ubft(*args, **kwargs):
                if args[:2] == ('seed', 'fetch'):
                    calls.append(args[args.index('--from') + 1])
                    self.assertIsNone(kwargs['timeout'])
                    self.assertIn('168h', args)
                    self.assertIn('12h', args)
                    if len(calls) == 2:
                        self.assertIn('--new-checkpoint', args)
                        self.assertEqual(args[args.index('--exclude-checkpoint') + 1], refused)
                        raise subprocess.CalledProcessError(-15, 'seed fetch')
                    if len(calls) == 3:
                        self.assertNotIn('--new-checkpoint', args)
                        self.assertEqual(args[args.index('--exclude-checkpoint') + 1], refused)
                    checkpoint.mkdir()
                    (checkpoint/'manifest.json').write_bytes(payload if len(calls) == 1 else older_payload)
                elif args[:2] == ('seed', 'restore-pin'):
                    dest = args[args.index('--out') + 1]
                    for extension in ('.uc.cbor', '.tr.cbor', '.admission.json'):
                        Path(str(dest) + extension).write_bytes(b'pin evidence')
                    return SimpleNamespace(stdout=json.dumps({**self.pin, 'certifiedAt': int(validator.time.time())}))
                elif args[:2] == ('shard-node', 'init'):
                    args[args.index('--home') + 1].mkdir()

            with patch.object(validator, 'HOME', home), patch.object(validator, 'bootstrap'), \
                    patch.object(validator, 'check_pin_age'), patch.object(validator, 'ubft', side_effect=ubft), \
                    patch.object(validator, 'import_checkpoint', side_effect=[subprocess.CalledProcessError(1, 'checkpoint-import'), None]):
                with redirect_stderr(io.StringIO()) as stderr, self.assertRaisesRegex(ValueError, 'use --new-checkpoint'):
                    validator.init(a, pins)
                self.assertIn(refused, stderr.getvalue())
                self.assertFalse(checkpoint.exists())
                with self.assertRaisesRegex(ValueError, 'use --new-checkpoint'):
                    validator.init(a, pins)
                a.new_checkpoint = True
                with self.assertRaises(subprocess.CalledProcessError):
                    validator.init(a, pins)
                a.new_checkpoint = False
                validator.init(a, pins)
                self.assertEqual(calls, [a.seed_url]*3)
                self.assertEqual((checkpoint/'manifest.json').read_bytes(), older_payload)
                a.new_checkpoint = True
                with self.assertRaisesRegex(ValueError, 'fresh volume'):
                    validator.init(a, pins)
                self.assertTrue(checkpoint.exists())

    def test_partial_execution_import_is_retried_in_a_clean_staging_directory(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            release = home/'release'
            release.mkdir()
            (release/'ureth-flags.txt').write_text('--unicity.fee-collector=0xfe')
            abandoned = home/'.checkpoint-execution/.unicity-checkpoint-staging-test'
            abandoned.mkdir(parents=True)
            (abandoned/'checkpoint-import-incomplete').touch()

            def finish(*args, **_):
                self.assertFalse(abandoned.exists())
                self.assertEqual(args[args.index('--max-input-bytes') + 1], 1234)
                dest = args[args.index('--datadir') + 1]
                dest.mkdir()
                (dest/'fixture').touch()

            with patch.object(validator, 'HOME', home), patch.object(validator, 'RELEASE', release), \
                    patch.object(validator, 'command', side_effect=finish) as tool:
                validator.import_checkpoint(home/'checkpoint-seed', self.pin, 1234)
                validator.import_checkpoint(home/'checkpoint-seed', self.pin, 1234)
                tool.assert_called_once()
            self.assertTrue((home/'ureth/fixture').is_file())

    def test_stale_cached_selection_requires_explicit_restart_then_resumes_without_it(self):
        class DownloadStarted(Exception):
            pass

        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            checkpoint = home/'checkpoint-seed'
            checkpoint.mkdir()
            partial_import = home/'.checkpoint-execution/.unicity-checkpoint-staging-test'
            partial_import.mkdir(parents=True)
            pins = {'utb_genesis_id': '0x' + '5'*64}
            a = SimpleNamespace(action='follow', seed_url=None, new_checkpoint=False, max_snapshot_age=1,
                                rpc_url='https://rpc.example')

            def ubft(*args, **_):
                if args[:2] == ('seed', 'restore-pin'):
                    return SimpleNamespace(stdout=json.dumps({**self.pin, 'certifiedAt': int(validator.time.time()) - 7200}))
                self.assertEqual(args[:2], ('seed', 'fetch'))
                self.assertIn('1h', args)
                self.assertEqual('--new-checkpoint' in args, a.new_checkpoint)
                if a.new_checkpoint:
                    self.assertTrue(checkpoint.exists(), 'the fetch command discards the old selection under its lock')
                    self.assertFalse(partial_import.exists())
                    checkpoint.rmdir()  # model an interrupted replacement fetch
                else:
                    self.assertEqual(args[args.index('--from') + 1], 'https://mirror.example')
                raise DownloadStarted

            with patch.object(validator, 'HOME', home), patch.object(validator, 'bootstrap'), \
                    patch.object(validator, 'check_pin_age'), patch.object(validator, 'ubft', side_effect=ubft):
                marker = validator.checkpoint_start()
                marker.write_text(json.dumps({'genesis': pins['utb_genesis_id'], 'source': 'https://seed.example',
                                              'explicitSelection': True}))  # Left by the preceding draft.
                with self.assertRaisesRegex(ValueError, '--max-snapshot-age.*--new-checkpoint'):
                    validator.init(a, pins)
                self.assertTrue(checkpoint.exists())
                self.assertTrue(partial_import.exists())
                a.new_checkpoint = True
                with self.assertRaises(DownloadStarted):
                    validator.init(a, pins)
                a.new_checkpoint = False
                a.seed_url = 'https://mirror.example'
                with self.assertRaises(DownloadStarted):
                    validator.init(a, pins)

    def test_existing_full_replay_volume_retains_its_start_mode(self):
        with tempfile.TemporaryDirectory() as d, patch.object(validator, 'HOME', Path(d)):
            a = SimpleNamespace(action='follow', seed_url=None, full_replay=False)
            self.assertTrue(validator.use_checkpoint(a), 'fresh follow defaults to a checkpoint')
            (Path(d)/'bootstrap.json').touch()
            self.assertFalse(validator.use_checkpoint(a))
            a.seed_url = 'https://seed.example'
            with self.assertRaisesRegex(ValueError, 'this volume uses full replay'):
                validator.use_checkpoint(a)


    def test_checkpoint_scope_requires_verified_install_and_a_matching_nearby_live_tip(self):
        pin = self.pin
        base = {'height': pin['height'], 'hash': pin['blockHash'], 'stateRoot': pin['stateRoot']}
        tip = {'height': 780, 'hash': '0x' + '5'*64, 'rootEpoch': 2, 'stateRoot': pin['stateRoot'], 'inputShardEpoch': 1}
        state = {'startedFrom': 'certified-base', 'restoreBase': base, 'certifiedTip': tip, 'certifiedTipVerified': True,
                 'currentRootEpoch': 3, 'utbEpoch': 3, 'followOnly': True}
        health = {'executorOk': True, 'executionRecovery': 'ready',
                  'binding': {'shardEpoch': 2, 'shardConfHash': '7'*64, 'history': [{'epoch': 3}], 'nodeId': 'node', 'member': True}}
        local = {'number': hex(tip['height']), 'hash': tip['hash'], 'stateRoot': tip['stateRoot']}
        network = {'rpc': 'primary', 'freshnessRpc': ['secondary']}
        with patch.object(validator, 'read', return_value={'pin': pin}), \
             patch.object(validator, 'checkpoint_status', return_value=state), \
             patch.object(validator.urllib.request, 'urlopen', side_effect=lambda *a, **k: io.StringIO(json.dumps(health))), \
             patch.object(validator, 'rpc') as rpc:
            for live, previous in [
                ({'number': '0x310', 'hash': tip['hash']}, None),
                ({'number': local['number'], 'hash': 'other chain'}, None),
                ({'number': '0x30d', 'hash': 'unverified fork'}, {'hash': 'different'}),
            ]:
                with self.subTest(live=live):
                    rpc.side_effect = [local, local, live, previous]
                    self.assertIsNone(validator.checkpoint_scope({'rpc': 'primary'}))
            rpc.side_effect = [local, {**local, 'number': '0x30f'}]
            self.assertIsNone(validator.checkpoint_scope(network), 'execution is three blocks beyond its verified tip')
            rpc.side_effect = [{**local, 'stateRoot': 'different state'}]
            self.assertIsNone(validator.checkpoint_scope(network))
            expected = {'rootEpoch': 3, 'shardEpoch': 2, 'shardConfHash': '7'*64, 'nodeId': 'node', 'member': True, 'sigKey': None,
                        'tipRootEpoch': 2, 'inputShardEpoch': 1, 'authorityClient': None}
            for refused in [TimeoutError('primary unavailable'), {**local, 'hash': 'other chain'}]:
                with self.subTest(refused=refused):
                    rpc.side_effect = [local, local, refused, {'number': '0x30d', 'hash': 'future tip'}, local]
                    self.assertEqual(validator.checkpoint_scope(network), expected)
            with patch.object(validator, 'root_status', return_value={'activeEpoch': 3, 'follower': True}), \
                 patch.object(validator, 'command') as cli:
                tip['rootEpoch'] = 3  # new root epoch, but the handoff's input still names the old shard epoch
                rpc.side_effect = [local, local, TimeoutError('primary unavailable'), local]
                self.assertIsNone(validator.checkpoint_initial_scope(network))
                tip['inputShardEpoch'] = 2
                rpc.side_effect = [local, local, TimeoutError('primary unavailable'), local]
                self.assertEqual(validator.checkpoint_initial_scope(network), {'rootEpoch': 3, 'shardEpoch': 3})
                cli.assert_not_called()
            rpc.reset_mock()
            for field, rejected in [('utbEpoch', 2), ('certifiedTipVerified', False)]:
                with patch.dict(state, {field: rejected}):
                    self.assertIsNone(validator.checkpoint_scope(network))
            health['binding']['history'] = [{'epoch': 2}]
            self.assertIsNone(validator.checkpoint_scope(network))
            rpc.assert_not_called()
            state['restoreBase'] = {**base, 'hash': 'another base'}
            with self.assertRaisesRegex(ValueError, 'base differs'):
                validator.checkpoint_scope(network)

    def test_returning_checkpoint_validator_needs_its_signing_stores(self):
        with tempfile.TemporaryDirectory() as work:
            home = Path(work)
            config = home/'validator.json'
            config.write_text('{"id": 5}')
            root = home/'root'
            root.mkdir()
            auth = home/'authority'
            auth.mkdir()
            with patch.multiple(validator, HOME=home, CONFIG=config), \
                 patch.object(validator, 'command') as inspect, patch.object(validator, 'authority_status') as status:
                (root/'keys.json').write_text('fixture keys are intact')
                with self.assertRaisesRegex(ValueError, 'original bound root signing store'):
                    validator.require_checkpoint_signer_history()
                (home/'network.json').write_text('{"rpc": "public"}')
                (home/'checkpoint-start.json').write_text(json.dumps({'genesis': 'g', 'pin': self.pin}))
                with patch.object(validator, 'bootstrap'), patch.object(validator.subprocess, 'Popen') as launch:
                    with self.assertRaisesRegex(ValueError, 'original bound root signing store'):
                        validator.node(SimpleNamespace(action='run', checkpoint_pin_checked=True), {'utb_genesis_id': 'g'})
                    launch.assert_not_called()
                self.assertFalse((root/'rootchain.db').exists())
                status.assert_not_called()
                (root/'rootchain.db').write_bytes(b'retained root store')
                (root/'rootchain.db.signing').write_bytes(b'retained signing state')
                (home/'checkpoint-root-signing-id').write_text('3'*64)
                with self.assertRaisesRegex(ValueError, 'surviving authority'):
                    validator.require_checkpoint_signer_history()
                (auth/'lifetime').touch()
                validator.write(auth/'fingerprint', b'first-use')
                good = {'signingKeyFingerprint': 'first-use', 'generation': 1, 'faulted': False,
                        'keyLost': False, 'hasReservation': True, 'reservedRound': 50, 'enrollmentComplete': True, 'sessionIssued': True}
                status.return_value = good
                validator.require_checkpoint_signer_history()
                inspect.assert_called_with('handoff-ubft', 'root-node', 'check-retained-signing', '--home', root,
                                           '--signing-store-id', '3'*64, timeout=12)
                status.return_value = {**good, 'signingKeyFingerprint': 'new-holder'}
                with self.assertRaisesRegex(ValueError, 'Authority identity changed'):
                    validator.require_checkpoint_signer_history()
                status.return_value = {**good, 'hasReservation': False}
                with self.assertRaisesRegex(ValueError, 'inconsistent signing history'):
                    validator.require_checkpoint_signer_history()

    def test_checkpoint_run_starts_with_a_follower_and_admits_after_catch_up(self):
        class Served(Exception):
            pass

        with tempfile.TemporaryDirectory() as work:
            home = Path(work)
            config = home/'validator.json'
            config.write_text('{}')
            network = {'rpc': 'public'}
            (home/'network.json').write_text(json.dumps(network))
            (home/'checkpoint-start.json').write_text(json.dumps({'genesis': 'g', 'pin': self.pin}))
            stages = []
            children = []

            def process(args, **_):
                stages.append('root' if args[1:2] == ['root-node'] else args[0])
                proc = Mock()
                proc.poll.return_value = None
                children.append(proc)
                return proc

            def wait(description, read_value, limit=None, **_):
                for _ in range(2):
                    got = read_value()
                    if got:
                        return got
                    self.assertNotIn('root', stages, description)
                    self.assertNotIn('voting-shard', stages, description)
                self.fail(description)

            scope = {'rootEpoch': 2, 'shardEpoch': 1}
            with patch.multiple(validator, HOME=home, CONFIG=config, bootstrap=Mock(),
                                link_authority=Mock(), wait_for=Mock(side_effect=wait),
                                HTTPServer=Mock(side_effect=Served)), \
                 patch.object(validator, 'rpc', return_value='0x3'), \
                 patch.object(validator, 'ureth_command', return_value=['ureth']), \
                 patch.object(validator, 'root_command', return_value=['ubft', 'root-node']), \
                 patch.object(validator, 'root_status', return_value={'follower': True, 'signingStoreId': '3'*64}), \
                 patch.object(validator, 'serve_checkpoint_duty', return_value=(Mock(), Mock())), \
                 patch.object(validator, 'shard_command', side_effect=lambda n,p,k,checkpoint_voter=False:
                              ['voting-shard' if checkpoint_voter else 'follower-shard']), \
                 patch.object(validator.subprocess, 'Popen', side_effect=process), patch.object(validator.signal, 'signal'), \
                 patch.object(validator, 'checkpoint_scope', side_effect=[None, scope]), \
                 patch.object(validator, 'checkpoint_duty_status', return_value=scope), \
                 patch.object(validator, 'live_checkpoint_duty', return_value=scope), \
                 patch.object(validator, 'sync_checkpoint_authority', return_value={'retired': False}), \
                 patch.object(validator, 'require_checkpoint_signer_history', side_effect=[None, '3'*64]), \
                 patch.object(validator, 'checkpoint_initial_scope', return_value={'rootEpoch': 2, 'shardEpoch': 2}) as provision:
                with self.assertRaises(Served):
                    validator.node(SimpleNamespace(action='run', checkpoint_pin_checked=True), {'utb_genesis_id': 'g'})
            self.assertEqual(stages, ['python3', 'ureth', 'follower-shard', 'root', 'voting-shard', 'root'])
            self.assertEqual(validator.read(home/'authority-scope.json'), {'rootEpoch': 2, 'shardEpoch': 2})
            provision.assert_called_once_with(network)
            children[2].terminate.assert_called_once()


    def test_returning_checkpoint_run_waits_read_only_and_rechecks_admission_on_relaunch(self):
        class Served(Exception):
            pass

        with tempfile.TemporaryDirectory() as work:
            home = Path(work)
            config = home/'validator.json'
            config.write_text('{"id": 5}')
            (home/'network.json').write_text('{"rpc": "public"}')
            (home/'checkpoint-start.json').write_text(json.dumps({'genesis': 'g', 'pin': self.pin}))
            (home/'authority').mkdir()
            (home/'authority/fingerprint').touch()
            starts = []
            admission_checks = []

            def process(args, **_):
                starts.append(args)
                return Mock(poll=Mock(return_value=1 if '--install-handoff-epoch' in args else None))

            samples = 0

            def checkpoint_scope(_network):
                nonlocal samples
                samples += 1
                self.assertFalse(any(args[1:2] == ['root-node'] for args in starts))
                return None if samples < 3 else {'rootEpoch': 2, 'shardEpoch': 1}

            def admission():
                admission_checks.append(sum(args[1:2] == ['root-node'] for args in starts))
                return {'rootEpoch': 2, 'shardEpoch': 1}

            messages = []
            health = MagicMock()
            health.__enter__.return_value.handle_request.side_effect = [None, Served]

            def wait(message, probe, limit=None, **_):
                messages.append((message, limit))
                for _ in range(3):
                    try:
                        value = probe()
                    except OSError:
                        continue
                    if value:
                        return value
                self.fail(message)

            with patch.multiple(validator, HOME=home, CONFIG=config), \
                 patch.object(validator, 'bootstrap'), patch.object(validator, 'require_checkpoint_signer_history', return_value='3'*64), \
                 patch.object(validator, 'rpc', return_value='0x3'), patch.object(validator, 'ureth_command', return_value=['ureth']), \
                 patch.object(validator, 'root_command', return_value=['ubft', 'root-node']), \
                 patch.object(validator, 'shard_command', return_value=['shard']), patch.object(validator, 'link_authority'), \
                 patch.object(validator, 'checkpoint_scope', side_effect=checkpoint_scope), \
                 patch.object(validator, 'authority_status', side_effect=[OSError('starting'), {'rootEpoch': 2}]), \
                 patch.object(validator, 'checkpoint_duty_status', return_value={'rootEpoch': 2, 'shardEpoch': 1}), \
                 patch.object(validator, 'live_checkpoint_duty', side_effect=admission), \
                 patch.multiple(validator, provision_scope=unittest.mock.DEFAULT, advance=unittest.mock.DEFAULT,
                                sync_checkpoint_authority=unittest.mock.DEFAULT, HTTPServer=Mock(return_value=health),
                                follower_root_catchup_epoch=Mock(return_value=3)) as controls, \
                 patch.object(validator.subprocess, 'Popen', side_effect=process), patch.object(validator.signal, 'signal'), \
                 patch.object(validator, 'wait_for', side_effect=wait), patch.object(validator.threading, 'Thread'), \
                 patch.object(validator, 'serve_checkpoint_duty', return_value=(Mock(), Mock())):
                controls['sync_checkpoint_authority'].return_value = {'retired': False}
                with self.assertRaises(Served):
                    validator.node(SimpleNamespace(action='run', checkpoint_pin_checked=True), {'utb_genesis_id': 'g'})
            controls['provision_scope'].assert_not_called()
            controls['advance'].assert_not_called()
            self.assertEqual(samples, 3)
            self.assertIn(('the surviving checkpoint authority', None), messages)
            roots = [args for args in starts if args[1:2] == ['root-node']]
            self.assertEqual(admission_checks, [0, 1, 2])
            self.assertIn('--install-handoff-epoch', roots[1])
            self.assertNotIn('--install-handoff-epoch', roots[2])
            self.assertTrue(all(root[root.index('--retained-signing-store') + 1] == '3'*64 for root in roots))

    def test_seated_checkpoint_eligibility_requires_matching_live_client_and_enrollment(self):
        key = b'fixture signing key'
        fingerprint = hashlib.sha256(key).hexdigest()
        client = {'reachable': True, 'sessionIssued': True, 'generation': 7, 'rootEpoch': 3, 'shardEpoch': 2}
        scope = {'rootEpoch': 3, 'shardEpoch': 2, 'shardConfHash': 'c'*64, 'nodeId': 'node', 'member': True,
                 'sigKey': key.hex(), 'authorityClient': client}
        operator = {'faulted': False, 'keyLost': False, 'retired': False, 'rootEpoch': 3, 'shardEpoch': 2, 'nodeId': 'node',
                    'signingKeyFingerprint': fingerprint, 'generation': 7, 'shardConfHash': 'c'*64,
                    'enrollmentComplete': True, 'sessionIssued': True}
        with tempfile.TemporaryDirectory() as work, patch.object(validator, 'HOME', Path(work)), \
             patch.object(validator, 'checkpoint_scope', side_effect=lambda n: dict(scope)), \
             patch.object(validator, 'authority_status', side_effect=lambda d: operator):
            d = validator.auth_dir()
            d.mkdir()
            (d/'fingerprint').write_text(fingerprint)
            (d/'node-info.json').write_text('{"nodeId":"node"}')
            self.assertEqual(validator.checkpoint_duty_status({})['authorityGeneration'], 7)
            for field, value in [('reachable', False), ('sessionIssued', False), ('rootEpoch', 2),
                                 ('shardEpoch', 1), ('generation', 8)]:
                with self.subTest(field=field), patch.dict(client, {field: value}):
                    self.assertIsNone(validator.checkpoint_duty_status({}))
            with patch.dict(operator, {'shardConfHash': 'different'}):
                self.assertIsNone(validator.checkpoint_duty_status({}))
            with patch.dict(scope, {'member': False, 'authorityClient': None}), \
                 patch.dict(operator, {'shardEpoch': 3, 'sessionIssued': False, 'generation': 0, 'enrollmentComplete': False}):
                self.assertEqual(validator.checkpoint_duty_status({})['authorityGeneration'], 0)

    def test_checkpoint_join_refreshes_scope_when_funding_crosses_activation(self):
        with tempfile.TemporaryDirectory() as work:
            home = Path(work)
            config = home/'validator.json'
            (home/'network.json').write_text('{}')
            (home/'checkpoint-start.json').touch()
            (home/'checkpoint-root-signing-id').write_text('3'*64)
            config.write_text('{"payee":"payee","evmAuthority":{ "socket":"auth" }}')
            (home/'authority').mkdir()
            (home/'authority/fingerprint').write_text('fixture')
            (home/'authority/node-info.json').write_text('{"nodeId":"node","sigKey":"abcd"}')
            scope = {'rootEpoch': 2, 'shardEpoch': 1, 'member': False}
            status = {'rootEpoch': 2, 'shardEpoch': 2, 'lineageEpoch': 2, 'enrollmentComplete': False, 'retired': False,
                      'signingKeyFingerprint': 'fixture', 'faulted': False, 'keyLost': False}
            applied = RuntimeError('apply started')

            def fund(*args, **kwargs):
                if args[0].endswith('/checkpoint-installed-conf'):
                    self.assertEqual(args[2], {'epoch': 3})
                    return {'epoch': 2, 'validators': []}
                scope.update(rootEpoch=3, shardEpoch=2)
                return hex(101 * 10**18)

            def refresh(old, target, *, root):
                self.assertEqual((old['rootEpoch'], target, root), (2, 3, validator.SHARD))
                status.update(rootEpoch=3, shardEpoch=3, lineageEpoch=3)

            def apply(*args, **kwargs):
                self.assertEqual((status['rootEpoch'], status['shardEpoch']), (3, 3))
                self.assertEqual(args[:3], ('handoff-ubft', 'validator', 'apply'))
                raise applied

            with patch.multiple(validator, HOME=home, CONFIG=config), \
                 patch.object(validator, 'checkpoint_scope', side_effect=lambda n: scope), \
                 patch.object(validator, 'authority_status', side_effect=lambda: dict(status)), \
                 patch.object(validator, 'refresh_join_scope', side_effect=refresh) as refresh_call, \
                 patch.object(validator, 'live_checkpoint_duty', side_effect=lambda: scope if status['rootEpoch'] == scope['rootEpoch'] else None), \
                 patch.object(validator, 'root_status', return_value={'signingStoreId': '3'*64}), \
                 patch.object(validator, 'rpc', side_effect=fund), patch.object(validator, 'pos_policy_template', return_value={}), \
                 patch.object(validator, 'command', side_effect=apply), patch.object(validator.time, 'sleep'):
                with self.assertRaisesRegex(RuntimeError, 'apply started'):
                    validator.join(SimpleNamespace(yes=True), {})
            refresh_call.assert_called_once()

    def test_checkpoint_join_resumes_after_election_before_enrollment(self):
        with tempfile.TemporaryDirectory() as work:
            home = Path(work)
            config = home/'validator.json'
            config.write_text('{"id":5,"evmAuthority":{"socket":"auth"}}')
            (home/'network.json').write_text('{}')
            (home/'checkpoint-start.json').touch()
            (home/'join.json').write_text('{"phase":"electing","id":5}')
            (home/'authority').mkdir()
            (home/'authority/node-info.json').write_text('{"nodeId":"node","sigKey":"abcd"}')
            (home/'authority/fingerprint').write_text('fixture')
            status = {'rootEpoch': 2, 'shardEpoch': 2, 'lineageEpoch': 2, 'enrollmentComplete': False,
                      'retired': False, 'sessionIssued': False, 'signingKeyFingerprint': 'fixture', 'faulted': False, 'keyLost': False}
            calls = []

            def configuration(url, _, request, **kwargs):
                self.assertEqual(url, validator.SHARD + '/api/v1/checkpoint-installed-conf')
                self.assertEqual(request, {'epoch': 3})
                return {'epoch': 2, 'validators': [{'nodeId': 'node', 'sigKey': 'abcd'}]}

            def complete(*args, **kwargs):
                self.assertEqual(args[0], 'complete-enrollment')
                self.assertFalse(status['sessionIssued'])
                calls.append('complete')
                status['enrollmentComplete'] = True

            def advance(target, *, root, retired_ok):
                self.assertEqual((target, root, retired_ok), (3, validator.SHARD, True))
                self.assertTrue(status['enrollmentComplete'])
                calls.append('advance')
                status.update(rootEpoch=3, lineageEpoch=3, sessionIssued=True)
                validator.journal(validator.active_file(), 'activated', rootEpoch=3)

            with patch.multiple(validator, HOME=home, CONFIG=config), \
                 patch.object(validator, 'checkpoint_scope', return_value={'rootEpoch': 3, 'shardEpoch': 2, 'member': True}), \
                 patch.object(validator, 'authority_status', side_effect=lambda: dict(status)), \
                 patch.object(validator, 'live_checkpoint_duty', side_effect=lambda: status['sessionIssued']), \
                 patch.object(validator, 'rpc', side_effect=configuration), patch.object(validator, 'authority', side_effect=complete), \
                 patch.object(validator, 'advance', side_effect=advance), patch.object(validator, 'show_status'), \
                 patch.object(validator, 'local_status', return_value=SimpleNamespace(stdout='{"member":true}')):
                self.assertEqual(validator.join(SimpleNamespace(yes=True), {}), 0)
                self.assertEqual(validator.read(home/'join.json')['phase'], 'activated')
            self.assertEqual(calls, ['complete', 'advance'])

    def test_checkpoint_restart_enrolls_at_first_seat_in_installed_proof_order(self):
        identity = {'nodeId': 'node', 'sigKey': 'abcd'}
        for latest in (4, 5):
            with self.subTest(latest=latest), tempfile.TemporaryDirectory() as work:
                home = Path(work)
                config = home/'validator.json'
                config.write_text('{"id":5}')
                (home/'authority').mkdir()
                (home/'authority/fingerprint').write_text('fixture')
                (home/'authority/node-info.json').write_text(json.dumps(identity))
                status = {'rootEpoch': 2, 'shardEpoch': 2, 'lineageEpoch': 2, 'enrollmentComplete': False, 'retired': False,
                          'signingKeyFingerprint': 'fixture', 'faulted': False, 'keyLost': False, 'sessionIssued': False}
                seen = []

                def config_at(url, _, request, **kwargs):
                    self.assertEqual(url, validator.SHARD+'/api/v1/checkpoint-installed-conf')
                    epoch = request['epoch']
                    seen.append(('config', epoch))
                    return {'epoch': epoch - 1, 'validators': [identity] if epoch >= 4 else []}

                def refresh(old, epoch, *, root):
                    self.assertEqual((old['lineageEpoch'], epoch, root), (2, 3, validator.SHARD))
                    seen.append(('refresh', epoch))
                    status.update(rootEpoch=3, shardEpoch=3, lineageEpoch=3)

                def complete(action, _, file, **kwargs):
                    self.assertEqual(action, 'complete-enrollment')
                    self.assertEqual(validator.read(file), {'epoch': 3, 'validators': [identity]})
                    seen.append(('enroll', 3))
                    status['enrollmentComplete'] = True

                def advance(epoch, *, root, retired_ok):
                    self.assertEqual((epoch, root, retired_ok), (latest, validator.SHARD, True))
                    self.assertTrue(status['enrollmentComplete'])
                    seen.append(('advance', epoch))
                    status.update(rootEpoch=epoch, shardEpoch=epoch - 1, lineageEpoch=epoch, sessionIssued=True)

                with patch.multiple(validator, HOME=home, CONFIG=config), \
                     patch.object(validator, 'checkpoint_scope', return_value={'rootEpoch': latest, 'shardEpoch': latest - 1, 'member': True}), \
                     patch.object(validator, 'authority_status', side_effect=lambda: dict(status)), \
                     patch.object(validator, 'rpc', side_effect=config_at), patch.object(validator, 'refresh_join_scope', side_effect=refresh), \
                     patch.object(validator, 'authority', side_effect=complete), patch.object(validator, 'advance', side_effect=advance):
                    self.assertIsNone(validator.sync_checkpoint_authority({}))
                    self.assertTrue(validator.sync_checkpoint_authority({})['sessionIssued'])
                self.assertEqual(seen, [('config', 3), ('refresh', 3), ('config', 4), ('enroll', 3), ('advance', latest)])

    def test_first_use_refreshes_the_offer_after_activation_before_authority_start(self):
        with tempfile.TemporaryDirectory() as work, patch.object(validator, 'HOME', Path(work)):
            home = Path(work)
            (home/'checkpoint-start.json').touch()
            (home/'network.json').write_text('{}')
            offer = home/'authority-scope.json'
            offer.write_text('{"rootEpoch":2,"shardEpoch":2}')
            scope = {'rootEpoch': 3, 'shardEpoch': 2, 'tipRootEpoch': 3, 'inputShardEpoch': 2}
            reads = []

            def status(_directory):
                accepted = validator.read_initial_authority_scope()
                reads.append(accepted)
                if not accepted:
                    raise OSError('authority is waiting for the current offer')
                return accepted

            with patch.object(validator, 'checkpoint_scope', return_value=scope), \
                 patch.object(validator, 'root_status', return_value={'activeEpoch': 2, 'follower': True}) as stalled_root, \
                 patch.object(validator, 'authority_status', side_effect=status), \
                 patch.object(validator, 'stamp_authority'), patch.object(validator, 'read', wraps=validator.read) as read, \
                 patch.object(validator, 'CONFIG', home/'validator.json'), patch.object(validator.time, 'sleep'):
                (home/'validator.json').write_text('{"evmAuthority":{"socket":"existing"}}')
                validator.link_authority(limit=5, refresh_offer=lambda: validator.refresh_checkpoint_offer({}))
                read.assert_any_call(offer)
                stalled_root.assert_not_called()
            self.assertEqual(reads, [None, {'rootEpoch': 3, 'shardEpoch': 3}])

    def test_first_use_trust_comes_from_the_installed_checkpoint_shard(self):
        with tempfile.TemporaryDirectory() as work, patch.object(validator, 'rpc', side_effect=[{'epoch': 2}, {'epoch': 3}]) as rpc:
            out = Path(work)/'trust.json'
            self.assertFalse(validator.checkpoint_authority_trust(3, out))
            self.assertFalse(out.exists())
            self.assertTrue(validator.checkpoint_authority_trust(3, out))
            self.assertEqual(validator.read(out), {'epoch': 3})
            rpc.assert_called_with(validator.SHARD+'/api/v1/checkpoint-installed-trust', '', {'epoch': 3}, evm=False, timeout=5)

    def test_retired_checkpoint_restart_serves_safe_stop_with_a_fenced_root(self):
        with tempfile.TemporaryDirectory() as work:
            home = Path(work)
            config = home/'validator.json'
            config.write_text('{"id":5}')
            (home/'network.json').write_text('{"rpc":"public"}')
            (home/'checkpoint-start.json').write_text(json.dumps({'genesis': 'g', 'pin': self.pin}))
            (home/'authority').mkdir()
            (home/'authority/fingerprint').touch()
            starts = []
            children = []
            now = [0]
            scope = {'rootEpoch': 4, 'member': False}

            def process(args, **_):
                starts.append(args)
                child = Mock(poll=Mock(return_value=None))
                children.append(child)
                return child

            def serve(_network, procs, *, refresh_root):
                self.assertIn('root', procs)
                root, = [args for args in starts if args[1:2] == ['root-node']]
                self.assertIn('--checkpoint-stop-reader', root)
                self.assertIn('--retained-signing-store', root)
                self.assertNotIn('--vr-evm-authority-socket', root)
                validator.check_stop()
                original_root = procs['root']
                original_shard = procs['shard']
                scope.update(rootEpoch=5, member=True)
                now[0] = 31
                sync.return_value = {'retired': True}
                refresh_root()
                self.assertIs(procs['root'], original_root, 'do not refresh an unconfirmed departure')
                scope['member'] = False
                now[0] = 62
                refresh_root()
                original_root.terminate.assert_called_once()
                original_shard.terminate.assert_not_called()
                self.assertEqual(starts[-1][-2:], ['--install-handoff-epoch', '5'])
                self.assertIn('--checkpoint-stop-reader', starts[-1])
                self.assertNotIn('--vr-evm-authority-socket', starts[-1])
                self.assertIn('--retained-signing-store', starts[-1])
                procs['root'].poll.return_value = 1
                now[0] = 63
                refresh_root()
                self.assertNotIn('--install-handoff-epoch', starts[-1])
                self.assertIn('--checkpoint-stop-reader', starts[-1])
                original_shard.terminate.assert_not_called()
                now[0] = 124
                refresh_root()
                self.assertEqual(starts[-1][-2:], ['--install-handoff-epoch', '5'])
                stalled_reader = procs['root']
                now[0] = 245
                refresh_root()
                stalled_reader.terminate.assert_called_once()
                self.assertNotIn('--install-handoff-epoch', starts[-1])
                self.assertIn('--checkpoint-stop-reader', starts[-1])
                original_shard.terminate.assert_not_called()
                now[0], scope['member'] = 306, True
                sync.return_value = {'retired': False}
                with self.assertRaises(validator.ReturnedCheckpointAuthority):
                    refresh_root()
                procs['root'].poll.return_value = 7
                with self.assertRaisesRegex(RuntimeError, 'root exited with status 7'):
                    refresh_root()

            with patch.multiple(validator, HOME=home, CONFIG=config), \
                 patch.object(validator, 'bootstrap'), patch.object(validator, 'require_checkpoint_signer_history', return_value='3'*64), \
                 patch.object(validator, 'rpc', return_value='0x3'), patch.object(validator, 'ureth_command', return_value=['ureth']), \
                 patch.object(validator, 'root_command', return_value=['ubft', 'root-node']), \
                 patch.object(validator, 'shard_command', return_value=['follower-shard']) as shard, patch.object(validator, 'link_authority'), \
                 patch.object(validator, 'checkpoint_scope', side_effect=lambda n: dict(scope)), \
                 patch.object(validator, 'root_status', return_value={'activeEpoch': 4, 'follower': True}), \
                 patch.object(validator.time, 'monotonic', side_effect=lambda: now[0]), \
                 patch.object(validator, 'authority_status', return_value={'retired': True, 'lineageEpoch': 4,
                               'signingKeyFingerprint': '', 'faulted': False, 'keyLost': False}), \
                 patch.object(validator, 'sync_checkpoint_authority', return_value={'retired': True, 'lineageEpoch': 4}) as sync, \
                 patch.object(validator.subprocess, 'Popen', side_effect=process), patch.object(validator.signal, 'signal'), \
                 patch.object(validator, 'serve_checkpoint_follower', side_effect=serve), \
                 patch.object(validator, 'command', return_value=SimpleNamespace(returncode=0)) as stopped:
                validator.node(SimpleNamespace(action='run', checkpoint_pin_checked=True), {'utb_genesis_id': 'g'})
                self.assertEqual(list(stopped.call_args.args[:6]),
                                 ['handoff-ubft', 'validator', 'exit', '--check-stop', '--root-rpc', validator.ROOT])
                shard.assert_called_once_with({'rpc': 'public'}, {'utb_genesis_id': 'g'}, 1)

    def test_retired_reader_refresh_owns_root_supervision(self):
        root = Mock(poll=Mock(side_effect=[None, 1]))
        replacement = Mock(poll=Mock(return_value=None))
        shard = Mock(poll=Mock(return_value=None))
        procs = {'root': root, 'shard': shard}
        health = MagicMock()

        def refresh():
            if procs['root'].poll() is not None:
                procs['root'] = replacement

        def request():
            if procs['root'] is replacement:
                shard.poll.return_value = 2
                shard.returncode = 2

        health.__enter__.return_value.handle_request.side_effect = request
        with patch.object(validator, 'HTTPServer', return_value=health), \
             patch.object(validator, 'follow_progress', return_value=None):
            with self.assertRaisesRegex(RuntimeError, 'shard exited with status 2'):
                validator.serve_checkpoint_follower({}, procs, refresh_root=refresh)
        self.assertIs(procs['root'], replacement)
        self.assertEqual(root.poll.call_count, 2)

    def test_running_checkpoint_validator_restarts_after_confirmed_retirement(self):
        class Restarted(Exception):
            pass

        with tempfile.TemporaryDirectory() as work:
            home = Path(work)
            config = home/'validator.json'
            config.write_text('{"id":5}')
            (home/'network.json').write_text('{"rpc":"public"}')
            (home/'checkpoint-start.json').write_text(json.dumps({'genesis': 'g', 'pin': self.pin}))
            (home/'authority').mkdir()
            (home/'authority/fingerprint').touch()
            claim_log = home/'exit-logs/claim-test.log'
            claim_log.parent.mkdir()
            claim_log.write_text('claim in flight\n')
            claim_journal = home/'vr-transactions/test/claim.json'
            claim_journal.parent.mkdir(parents=True)
            claim_journal.write_text('pending transaction\n')
            children = []
            starts = []
            scope = {'rootEpoch': 2, 'shardEpoch': 1}

            def process(args, **_):
                starts.append(args)
                child = Mock(poll=Mock(return_value=None))
                children.append(child)
                return child

            def participant(*, target, args, kwargs, daemon):
                self.assertIs(target, validator.participate)
                self.assertIsNotNone(kwargs['retirement'])
                return Mock(start=Mock(side_effect=kwargs['retirement'].set))

            def restart_during_claim():
                # The claim can hold the transaction lock through its maturity
                # attempt. Retirement must not wait on it or discard its durable
                # recovery state while replacing the node's child services.
                with validator.lock('.tx.lock'):
                    with self.assertRaises(Restarted):
                        validator.run(SimpleNamespace(action='run', checkpoint_pin_checked=True), {'utb_genesis_id': 'g'})
                    with self.assertRaises(BlockingIOError), validator.lock('.tx.lock'):
                        self.fail('the in-flight claim lock was released')

            patches = [
                patch.multiple(validator, HOME=home, CONFIG=config),
                patch.object(validator, 'bootstrap'), patch.object(validator, 'require_checkpoint_signer_history', return_value='3'*64),
                patch.object(validator, 'rpc', return_value='0x3'), patch.object(validator, 'ureth_command', return_value=['ureth']),
                patch.object(validator, 'root_command', return_value=['ubft', 'root-node']),
                patch.object(validator, 'shard_command', side_effect=lambda n,p,k,checkpoint_voter=False:
                             ['voting-shard' if checkpoint_voter else 'follower-shard']),
                patch.object(validator, 'link_authority'), patch.object(validator, 'checkpoint_scope', return_value=scope),
                patch.object(validator, 'authority_status', return_value={'rootEpoch': 2}),
                patch.object(validator, 'sync_checkpoint_authority', return_value={'retired': False}),
                patch.object(validator, 'checkpoint_duty_status', return_value=scope),
                patch.object(validator, 'serve_checkpoint_duty', return_value=(Mock(), Mock())),
                patch.object(validator, 'HTTPServer', return_value=MagicMock()),
                patch.object(validator.threading, 'Thread', side_effect=participant),
                patch.object(validator.subprocess, 'Popen', side_effect=process), patch.object(validator.signal, 'signal'),
            ]
            with contextlib.ExitStack() as stack:
                for override in patches:
                    stack.enter_context(override)
                admitted = stack.enter_context(patch.object(validator, 'live_checkpoint_duty', return_value=scope))
                restart = stack.enter_context(patch.object(validator.os, 'execv', side_effect=Restarted))
                restart_during_claim()
                restart.assert_called_once_with(validator.sys.executable, [validator.sys.executable, *validator.sys.argv])
                admitted.assert_called_once()
                self.assertEqual(len([args for args in starts if args[1:2] == ['root-node']]), 1)
                for child in children:
                    child.terminate.assert_called_once()
                self.assertEqual(claim_log.read_text(), 'claim in flight\n')
                self.assertEqual(claim_journal.read_text(), 'pending transaction\n')

    def test_retirement_verified_during_root_admission_does_not_need_the_stopped_root(self):
        class Restarted(Exception):
            pass

        with tempfile.TemporaryDirectory() as work:
            home = Path(work)
            config = home/'validator.json'
            config.write_text('{"id":5}')
            (home/'network.json').write_text('{"rpc":"public"}')
            (home/'checkpoint-start.json').write_text(json.dumps({'genesis': 'g', 'pin': self.pin}))
            (home/'authority').mkdir()
            (home/'authority/fingerprint').touch()
            starts = []
            scope = {'rootEpoch': 2, 'shardEpoch': 1}

            def process(args, **_):
                child = Mock(poll=Mock(return_value=None))
                starts.append((args, child))
                return child

            def check_exclusion(*_, **__):
                roots = [(args, child) for args, child in starts if args[1:2] == ['root-node']]
                self.assertEqual(len(roots), 1)
                roots[0][1].terminate.assert_called_once()
                return SimpleNamespace(stdout='{"identity":"found","member":false,"rootEpoch":3}')

            patches = [
                patch.multiple(validator, HOME=home, CONFIG=config),
                patch.object(validator, 'bootstrap'), patch.object(validator, 'require_checkpoint_signer_history', return_value='3'*64),
                patch.object(validator, 'rpc', return_value='0x3'), patch.object(validator, 'ureth_command', return_value=['ureth']),
                patch.object(validator, 'root_command', return_value=['ubft', 'root-node']),
                patch.object(validator, 'shard_command', return_value=['shard']), patch.object(validator, 'link_authority'),
                patch.object(validator, 'checkpoint_scope', return_value=scope),
                patch.object(validator, 'authority_status', return_value={'rootEpoch': 2}),
                patch.object(validator, 'sync_checkpoint_authority', side_effect=[{'retired': False}, {'retired': True, 'lineageEpoch': 3}]),
                patch.object(validator, 'checkpoint_duty_status', return_value=scope),
                patch.object(validator, 'live_checkpoint_duty', side_effect=[scope, OSError('retired')]),
                patch.object(validator, 'local_status', side_effect=check_exclusion),
                patch.object(validator, 'follower_root_catchup_epoch', return_value=3),
                patch.object(validator, 'serve_checkpoint_duty', return_value=(Mock(), Mock())),
                patch.object(validator, 'HTTPServer', return_value=MagicMock()),
                patch.object(validator.threading, 'Thread'), patch.object(validator.signal, 'signal'),
                patch.object(validator.subprocess, 'Popen', side_effect=process),
            ]
            with validator.contextlib.ExitStack() as stack:
                for override in patches:
                    stack.enter_context(override)
                restart = stack.enter_context(patch.object(validator.os, 'execv', side_effect=Restarted))
                self.assertRaises(Restarted, validator.run, SimpleNamespace(action='run', checkpoint_pin_checked=True), {'utb_genesis_id': 'g'})
                restart.assert_called_once()


@unittest.skipUnless(Path('/proc/self/io').exists(), 'progress is read from /proc')
class SlowDisk(unittest.TestCase):
    """#1829: a step on a slow machine outlasts its limit for as long as it moves; one that does nothing is stopped. The stand-in processes
    write slowly (as a step on a slow disk does) or sleep."""

    SLOW = 'import time\nfor _ in range(30):\n    open("out", "ab").write(bytes(65536)); time.sleep(0.1)\nprint("done")'

    def quick(self, home):
        return patch.multiple(validator, HOME=Path(home), STALL=1, POLL=0.1, REPORT=1)

    def test_a_slow_command_outlasts_its_limit_and_reports(self):
        with tempfile.TemporaryDirectory() as home, self.quick(home), patch('sys.stderr', new_callable=io.StringIO) as said:
            done = validator.command(sys.executable, '-c', self.SLOW, output=True, timeout=1)
        self.assertEqual(done.stdout, 'done\n')
        self.assertRegex(said.getvalue(), r'still working after \d+ s: .*wrote')

    def test_a_command_that_does_nothing_is_stopped_at_its_limit(self):
        with tempfile.TemporaryDirectory() as home, self.quick(home), patch('sys.stderr', new_callable=io.StringIO):
            started = time.monotonic()
            with self.assertRaises(subprocess.TimeoutExpired):
                validator.command(sys.executable, '-c', 'import time; time.sleep(60)', timeout=1)
        self.assertLess(time.monotonic() - started, 10)

    def test_a_wait_lasts_while_the_service_works_and_ends_when_it_stops_or_exits(self):
        with tempfile.TemporaryDirectory() as home, self.quick(home), patch('sys.stderr', new_callable=io.StringIO):
            def service(code):
                return subprocess.Popen([sys.executable, '-c', code], cwd=home, stdout=subprocess.DEVNULL)

            def ready():
                path = Path(home)/'out'
                return path.exists() and path.stat().st_size >= 30 * 65536

            with service(self.SLOW) as slow:
                self.assertTrue(validator.wait_for('slow', ready, limit=1, progress=validator.Progress({'ureth': slow})))
            for code, message in (('import time; time.sleep(60)', 'nothing moved'), ('pass', 'ureth exited with status 0')):
                with service(code) as process:
                    with self.assertRaisesRegex(RuntimeError, message):
                        validator.wait_for('idle', lambda: None, limit=2, progress=validator.Progress({'ureth': process}))
                    process.kill()

    def test_a_poll_is_stopped_at_its_limit_although_it_works(self):
        with tempfile.TemporaryDirectory() as home, self.quick(home), patch('sys.stderr', new_callable=io.StringIO):
            with self.assertRaises(subprocess.TimeoutExpired):
                validator.command(sys.executable, '-c', self.SLOW, output=True, timeout=1, poll=True)

    def test_past_the_usual_time_the_wait_says_so(self):
        with patch.multiple(validator, REPORT=1), patch.object(validator.time, 'sleep'), \
                patch.object(validator.time, 'monotonic', side_effect=itertools.count(step=0.5)), \
                patch('sys.stderr', new_callable=io.StringIO) as said:
            answers = itertools.chain([None] * 8, itertools.repeat(True))
            validator.wait_for('the scope', lambda: next(answers), usual=2)
        first, *_, last = said.getvalue().splitlines()
        self.assertNotIn('longer than', first)
        self.assertIn('longer than the usual 2 s', last)

    def test_new_blocks_are_progress(self):
        with patch.multiple(validator, STALL=1), patch.object(validator.time, 'sleep'), patch.object(validator.time, 'monotonic') as clock, \
                patch('sys.stderr', new_callable=io.StringIO):
            clock.side_effect = itertools.count(step=0.25)
            heights = itertools.chain(range(40), itertools.repeat(39))
            seen = []
            with self.assertRaisesRegex(RuntimeError, 'nothing moved'):
                validator.wait_for('the head', lambda: seen.append(1), limit=1, progress=validator.Progress(values=lambda: next(heights)))
        self.assertGreaterEqual(len(seen), 40)


class SlowFirstStart(unittest.TestCase):
    """#1829 review: the waits of a slow first start still end when they cannot succeed any more."""

    def first_start(self, home=None, stored=None, checkpoint=False, **patches):
        with contextlib.ExitStack() as stack:
            if home is None:
                home = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            (home/'validator.json').write_text('{}')
            if not (home/'network.json').exists():
                (home/'network.json').write_text(json.dumps(stored or {'rpc': 'public', 'rootEpoch': 1}))
            children = {}

            def process(args, **_):
                proc = Mock()
                proc.poll.return_value, proc.returncode = None, 1
                children[args[0]] = proc
                return proc

            if checkpoint:
                (home/'checkpoint-start.json').write_text(json.dumps({'pin': 'p'}))
                stack.enter_context(patch.multiple(
                    validator, check_checkpoint_release=Mock(), require_checkpoint_signer_history=Mock(return_value='3'*64),
                    checkpoint_scope_or_none=Mock(return_value={'rootEpoch': 1}), shard_command=Mock(return_value=['shard']),
                    checkpoint_initial_scope=Mock(return_value={'rootEpoch': 1, 'shardEpoch': 1})))
            stack.enter_context(patch.multiple(validator, HOME=home, CONFIG=home/'validator.json', bootstrap=Mock(), REPORT=5, **{
                name: value(children) for name, value in patches.items()}))
            for target, replacement in (
                    ('rpc', Mock(return_value='0x3')), ('ureth_command', Mock(return_value=['ureth'])),
                    ('root_command', Mock(return_value=['root']))):
                stack.enter_context(patch.object(validator, target, replacement))
            stack.enter_context(patch.object(validator.time, 'sleep'))
            stack.enter_context(patch.object(validator.time, 'monotonic', side_effect=itertools.count(step=1.0).__next__))
            stack.enter_context(patch.object(validator.Progress, 'idle', return_value=10**6))
            stack.enter_context(patch.object(validator.subprocess, 'Popen', side_effect=process))
            stack.enter_context(patch.object(validator.signal, 'signal'))
            said = io.StringIO()
            stack.enter_context(contextlib.redirect_stdout(said))
            stack.enter_context(contextlib.redirect_stderr(said))
            try:
                validator.node(SimpleNamespace(action='run', checkpoint_pin_checked=True), {'utb_genesis_id': 'g'})
            finally:
                self.said = said.getvalue()
                self.network = json.loads((home/'network.json').read_text())

    @staticmethod
    def unanswering(calls=100):
        """An authority that does not answer, long enough for a wait to report, then ends the test."""
        def status(*_):
            if next(count) >= calls:
                raise RuntimeError('enough')
            raise OSError('no answer')
        count = itertools.count()
        return lambda _: Mock(side_effect=status)

    ROOT_AT_1 = {'root_status': lambda _: Mock(return_value={'activeEpoch': 1, 'follower': True}),
                 'provision_scope': lambda _: Mock(return_value={'rootEpoch': 1, 'shardEpoch': 1})}

    def test_a_service_that_exits_during_the_authority_wait_ends_it(self):
        def authority_status(children):
            def status(*_):
                children['root'].poll.return_value = 1
                raise OSError('no authority yet')
            return Mock(side_effect=status)
        with self.assertRaisesRegex(RuntimeError, 'root exited with status 1'):
            self.first_start(authority_status=authority_status,
                             root_status=lambda _: Mock(return_value={'activeEpoch': 1, 'follower': True}),
                             provision_scope=lambda _: Mock(return_value={'rootEpoch': 1, 'shardEpoch': 1}))

    def test_a_root_past_the_first_starts_epoch_ends_the_scope_wait(self):
        with self.assertRaisesRegex(RuntimeError, 'past the epoch 1 .*--root-epoch is dropped'):
            self.first_start(root_status=lambda _: Mock(return_value={'activeEpoch': 2, 'follower': True}))
        # the next start asks the registry instead of reading the same stale number again
        self.assertEqual({'rpc': 'public', 'rootEpoch': None}, self.network)

    def test_stored_numbers_the_chain_has_passed_do_not_reach_the_authority(self):
        chain = {'root_status': lambda _: Mock(return_value={'activeEpoch': 4, 'follower': True}),
                 'registry_root_epoch': lambda _: Mock(return_value=4),
                 'command': lambda _: Mock(return_value=SimpleNamespace(stdout='{"rootEpoch": 4, "shardEpoch": 6}'))}
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            with self.assertRaisesRegex(RuntimeError, 'past the epoch 2'):
                self.first_start(home, stored={'rpc': 'public', 'rootEpoch': 2, 'shardEpoch': 3}, **chain)
            with self.assertRaisesRegex(RuntimeError, 'linked'):
                self.first_start(home, link_authority=lambda _: Mock(side_effect=RuntimeError('linked')), **chain)
            self.assertEqual({'rootEpoch': 4, 'shardEpoch': 7}, json.loads((home/'authority-scope.json').read_text()))

    def test_the_first_starts_authority_wait_says_to_start_the_container(self):
        for checkpoint in (False, True):
            with self.subTest(checkpoint=checkpoint), self.assertRaisesRegex(RuntimeError, 'enough'):
                self.first_start(checkpoint=checkpoint, authority_status=self.unanswering(), **self.ROOT_AT_1)
            self.assertIn('the long-lived authority container (start the authority container if it is not running)', self.said)

    def test_no_wait_says_to_start_an_authority_whose_lifetime_started(self):
        # before the fingerprint was recorded (first start) and after it (restarts): a lost one must not be started again
        for checkpoint, linked in itertools.product((False, True), (False, True)):
            with self.subTest(checkpoint=checkpoint, linked=linked), tempfile.TemporaryDirectory() as d:
                home = Path(d)
                (home/'authority').mkdir()
                (home/'authority/lifetime').write_text('fail-stop')
                if linked:
                    (home/'authority/fingerprint').write_text('f')
                with self.assertRaisesRegex(RuntimeError, 'enough'):
                    # a restart that is not a checkpoint voter's outlives the authority wait and goes on to the shard node
                    shard = {} if checkpoint else {'shard_command': lambda _: Mock(side_effect=RuntimeError('enough'))}
                    self.first_start(home, checkpoint=checkpoint, authority_status=self.unanswering(), **shard, **self.ROOT_AT_1)
                self.assertIn('waiting for the ', self.said)
                self.assertNotIn('start the authority container', self.said)

    def test_a_missed_target_epoch_ends_the_wait_although_blocks_arrive(self):
        clock = itertools.count(step=1.0)
        with tempfile.TemporaryDirectory() as d, patch.object(validator, 'HOME', Path(d)), \
                patch.object(validator, 'checkpoint_start', return_value=Path(d)), patch.object(validator, 'read', return_value={}), \
                patch.object(validator, 'checkpoint_scope', return_value={'rootEpoch': 8}), \
                patch.object(validator, 'local_height', side_effect=itertools.count()), \
                patch.object(validator.time, 'sleep'), patch.object(validator.time, 'monotonic', side_effect=lambda: next(clock)), \
                patch('sys.stderr', new_callable=io.StringIO), self.assertRaisesRegex(RuntimeError, 'timed out waiting'):
            validator.advance(7)


class ValidatorContainer(unittest.TestCase):
    def test_cpu_checks_every_processor_and_allows_ivy_bridge(self):
        baseline = 'flags\t: cx16 lahf_lm popcnt pni ssse3 sse4_1 sse4_2'
        with patch.object(validator.os, 'uname', return_value=SimpleNamespace(machine='x86_64')), \
                patch.object(Path, 'read_text') as info:
            for extra in ('', ' avx', ' adx bmi2 avx2'):
                info.return_value = baseline + extra
                validator.check_cpu()
            for text, warning in (('', 'x86-64-v2'), (baseline + '\n' + baseline.replace('pni', ''), 'pni')):
                info.return_value = text
                with redirect_stderr(io.StringIO()) as err:
                    validator.check_cpu()
                self.assertRegex(err.getvalue(), 'warning: .*' + warning)
            info.return_value = baseline + '\nflags: adx'
            with self.assertRaisesRegex(ValueError, 'ADX without BMI2'):
                validator.check_cpu()

    def test_pinned_reth_still_checks_the_next_binary_against_the_release(self):
        with tempfile.TemporaryDirectory() as d:
            paths = {name: Path(d)/name for name in ('unicity-reth', 'ubft')}
            paths['unicity-reth'].write_bytes(b'local reth')
            paths['ubft'].write_bytes(b'changed ubft')
            entries = {name: validator.digest(name.encode()) for name in paths}
            env = {'VALIDATOR_UNICITY_RETH_SHA256': validator.digest(b'local reth')}
            with patch.dict(validator.os.environ, env, clear=True), patch.object(validator, 'BINARIES', paths), \
                    self.assertRaisesRegex(ValueError, 'ubft differs from the authenticated release'):
                validator.check_binaries(entries)

    def test_operator_pin_length_is_checked_before_hashing(self):
        with patch.dict(validator.os.environ, {'VALIDATOR_UBFT_SHA256': 'a'*63}, clear=True), \
                patch.object(validator, 'file_digest') as digest:
            with self.assertRaisesRegex(ValueError, 'VALIDATOR_UBFT_SHA256 must contain exactly 64 hexadecimal digits'):
                validator.check_binaries()
            digest.assert_not_called()

    def test_operator_builds_are_checked_and_reported_even_outside_bootstrap(self):
        for renewed in (False, True):
            with self.subTest(renewed=renewed):
                self.check_operator_builds(renewed)

    def check_operator_builds(self, renewed):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            paths = {name: home/name for name in validator.BINARIES}
            for name, path in paths.items():
                path.write_bytes(name.encode())
            hashes = {name: validator.file_digest(path) for name, path in paths.items()}
            env = {validator.BUILD_PINS[name]: sha.upper() for name, sha in hashes.items()}
            pins = {'utb_genesis_id': 'pin', 'release_url': 'release', 'rpc_url': 'rpc'}
            if renewed:
                pins['node_build'] = {'revision': 'a' * 40, 'sha256': validator.digest(b'packaged')}
            def binary_digest(path):
                if path == '/usr/local/bin/handoff-ubft':
                    return hashes['ubft']
                return validator.digest(Path(path).read_bytes())

            with patch.dict(validator.os.environ, env, clear=True), patch.object(validator, 'HOME', home), \
                    patch.object(validator, 'file_digest', side_effect=binary_digest), \
                    patch.object(validator, 'BINARIES', paths), patch.object(validator, 'read', return_value=pins), \
                    patch.object(validator.os, 'umask'), patch.object(validator, 'check_cpu') as cpu, \
                    patch.object(validator, 'run', return_value=0) as run, patch('sys.argv', ['validator', 'run']):
                err = io.StringIO()
                with redirect_stderr(err), self.assertRaises(SystemExit) as result:
                    validator.main()
                self.assertEqual(result.exception.code, 0)
                cpu.assert_called_once()
                run.assert_called_once()
                for name, sha in hashes.items():
                    self.assertIn(f'operator build of {name}', err.getvalue())
                    self.assertIn(sha, err.getvalue())
                validator.checkpoint_start().touch()
                out = io.StringIO()
                with patch('sys.argv', ['validator', 'status']), patch.object(validator, 'governed_generation_status', return_value=None), \
                        patch.object(validator, 'checkpoint_status', return_value={}), redirect_stdout(out), redirect_stderr(err), \
                        self.assertRaises(SystemExit):
                    validator.main()
                self.assertEqual(json.loads(out.getvalue())['operatorBuildsSha256'], hashes)
                for key in env:
                    for bad in ('', 'a'*63, 'b'*65, 'f'*64 + '\n', 'x'*64, '0'*64):
                        with self.subTest(key=key, bad=bad), patch.dict(validator.os.environ, {key:bad}), \
                                self.assertRaisesRegex(ValueError, key):
                            validator.check_binaries()

    def test_active_status_omits_the_follower_flag(self):
        self.assertEqual(validator.active_member_epoch({'activeEpoch':2}, 1), 2)
        self.assertIsNone(validator.active_member_epoch({'activeEpoch':2, 'follower':True}, 1))
        self.assertIsNone(validator.active_member_epoch({'activeEpoch':1}, 1))

    def test_authority_scope_uses_a_verified_uc_from_the_selected_epoch(self):
        with patch.object(validator, 'root_status', return_value={'activeEpoch':2, 'follower':True}), patch.object(
                validator, 'command', side_effect=[SimpleNamespace(stdout='{"rootEpoch":1,"shardEpoch":0}'),
                                                    SimpleNamespace(stdout='{"rootEpoch":2,"shardEpoch":1}')]):
            self.assertIsNone(validator.provision_scope({'shardEpoch':None}, 2))
            self.assertEqual(validator.provision_scope({'shardEpoch':None}, 2), {'rootEpoch':2, 'shardEpoch':2})

    def test_unpinned_release_checksum_stops_before_native_import(self):
        settings = SimpleNamespace(release_url='https://example.invalid/release')
        with patch.object(validator, 'download', return_value=b'changed'), patch.object(validator, 'ubft') as tool:
            with self.assertRaisesRegex(ValueError, 'authenticated image pin'):
                validator.bootstrap(settings, {'sha256sums':hashlib.sha256(b'expected').hexdigest()})
            tool.assert_not_called()

    def test_revision5_release_must_match_the_validator_image_lock(self):
        genesis, root = '0x' + 'ab'*32, '0x' + '12'*32
        config = utb_protocol.config_id(5, 3, root, 2, 4, 'D3-checkpoint-consent-v2')
        with tempfile.TemporaryDirectory() as tmp:
            release = Path(tmp)
            (release/'utb-genesis.id').write_text(genesis + '\n')
            (release/'manifest.json').write_text(json.dumps({'utb': {'genesis_id': genesis, 'protocol_config_id': config,
                'protocol_revision': 5}}))
            manifest = release/utb_protocol.MANIFEST
            derived = {'protocolRevision': 5, 'voteCodec': 4, 'signingScheme': 2, 'quorumProfile': 'D3-checkpoint-consent-v2',
                       'protocolConfigId': config, 'utbGenesisEntryId': genesis, 'rootGenesisId': root}
            manifest.write_text(json.dumps({'inputs': {'networkId': 3}, 'derived': derived}))
            pins = {'utb_genesis_id': genesis, 'utb_protocol_config_id': config}
            validator.check_release_pins(release, pins)
            with self.assertRaisesRegex(ValueError, 'UTB protocol config differs from the image pin'):
                validator.check_release_pins(release, {**pins, 'utb_protocol_config_id': genesis})
            manifest.write_text(json.dumps({'inputs': {'networkId': 3}, 'derived': {**derived, 'protocolRevision': 3}}))
            with self.assertRaisesRegex(ValueError, 'differs from the selected tuple'):
                validator.check_release_pins(release, pins)

    def test_root_launcher_refuses_swapped_binaries_and_reopens_a_pinned_store(self):
        class RootStarted(Exception):
            pass

        own = {'VALIDATOR_UNICITY_RETH_SHA256': validator.digest(b'local')}
        for generation, binary, restart, reth, env, error in (
                ('v1', 'v2', False, b'reth', {}, 'ubft differs from the authenticated release'),
                ('v2', 'v1', False, b'reth', {}, 'ubft differs from the authenticated release'),
                ('v2', 'v2', True, b'reth', {}, None),
                ('v2', 'v2', True, b'local', {}, 'unicity-reth differs from the authenticated release'),
                ('v2', 'v2', True, b'local', own, None),
                ('v2', 'v2', True, b'reth', own, 'VALIDATOR_UNICITY_RETH_SHA256'),
                ('v2', 'v1', True, b'local', own, 'ubft differs from the authenticated release'),
                ('v2', 'v1', True, b'reth', {'VALIDATOR_UBFT_SHA256': validator.digest(b'v1')}, None)):
            with self.subTest(binary=binary, reth=reth, env=env), tempfile.TemporaryDirectory() as d, \
                    patch.dict(validator.os.environ, env, clear=True):
                home = Path(d)
                release = home/'release'
                root = home/'root'
                root.mkdir()
                db = root/'rootchain.db'
                (home/'network.json').write_text(json.dumps({'rpc': 'http://127.0.0.1:8545',
                                                            'ports': [27652, 29252, 31452], 'announce': None}))
                ubft_path = home/'pinned-ubft'
                ubft_path.write_bytes(binary.encode())
                reth_path = home/'reth'
                reth_path.write_bytes(reth)
                files = {name: b'fixture' for name in validator.FILES}
                files.update({'manifest.json': b'{}', 'seed/manifest.json': b'{}', 'utb-genesis.id': b'0xpin\n'})
                sums = ''.join(f'{hashlib.sha256(data).hexdigest()}  {name}\n' for name, data in
                               sorted({**files, 'ubft': generation.encode(), 'unicity-reth': b'reth'}.items())).encode()
                pins = {'sha256sums': hashlib.sha256(sums).hexdigest(), 'utb_genesis_id': '0xpin'}
                if restart:
                    db.write_bytes(b'committed root store')
                    (home/'bootstrap.json').touch()
                    (home/'authority').mkdir()
                    (home/'authority/fingerprint').touch()
                    (release/'seed').mkdir(parents=True)
                    for name, data in files.items():
                        (release/name).write_bytes(data)

                with patch.object(validator, 'HOME', home), patch.object(validator, 'RELEASE', release), \
                        patch.object(validator, 'BINARIES', {'ubft': ubft_path, 'unicity-reth': reth_path}), \
                        patch.object(validator, 'download', return_value=sums), patch.object(validator, 'link_authority'), \
                        patch.object(validator, 'wait_for'), patch.object(validator.signal, 'signal'), \
                        patch.object(validator, 'shard_command', side_effect=RootStarted), \
                        patch.object(validator.subprocess, 'Popen') as launch:
                    settings = SimpleNamespace(release_url='https://example.invalid/release')
                    if error:
                        with self.assertRaisesRegex(ValueError, error):
                            validator.run(settings, pins)
                        launch.assert_not_called()
                        self.assertEqual(db.exists(), restart)
                    else:
                        with self.assertRaises(RootStarted):
                            validator.run(settings, pins)
                        self.assertEqual(launch.call_args.args[0][:5], [str(ubft_path), 'root-node', 'run', '--home', str(root)])
                        self.assertEqual(db.read_bytes(), b'committed root store')
                        if env:
                            for name in ('genesis.json', 'trust-base.json', 'seed/manifest.json'):
                                (release/name).write_bytes(b'changed')
                                with self.assertRaisesRegex(ValueError, 'cached release file differs: ' + name):
                                    validator.bootstrap(settings, pins)
                                (release/name).write_bytes(files[name])

    def test_pack_refuses_a_release_that_differs_from_the_image_lock(self):
        image = {'Os': 'linux', 'Architecture': 'amd64', 'Id': 'sha256:' + 'a'*64,
                 'Config': {'Labels': {'org.unicity.handoff-ubft.revision': 'b'*40,
                                       'org.unicity.handoff-ubft.sha256': hashlib.sha256(b'ubft').hexdigest()}}}
        tag = 'validator:current'
        lock = {'sha256sums': hashlib.sha256(b'pinned sums').hexdigest(), 'utb_genesis_id': '0xpinned'}
        with tempfile.TemporaryDirectory() as d:
            release = Path(d)
            bundle = release/'bundle'
            for name in ('root-peers.txt', 'shard-peers.txt'):
                (release/name).touch()
            for checksums, genesis in ((b'other sums', '0xpinned'), (b'pinned sums', '0xother')):
                with self.subTest(checksums=checksums, genesis=genesis):
                    (release/'SHA256SUMS').write_bytes(checksums)
                    (release/'utb-genesis.id').write_text(genesis + '\n')
                    stderr = io.StringIO()
                    with patch('sys.argv', ['pack.py', tag, d, d, str(bundle)]), redirect_stderr(stderr), \
                            patch.object(packer.subprocess, 'check_output', side_effect=[
                                json.dumps([image]).encode(), json.dumps(lock).encode()]) as docker, \
                            patch.object(packer.subprocess, 'run') as extract, \
                            patch.object(packer.subprocess, 'Popen') as export:
                        with self.assertRaises(SystemExit):
                            packer.main()
                        self.assertIn('release differs from the validator image lock', stderr.getvalue())
                        self.assertEqual(docker.call_args.args[0][-2:], [image['Id'], '/opt/validator/release-lock.json'])
                        extract.assert_not_called()
                        export.assert_not_called()
                        self.assertFalse(bundle.exists())

    def test_the_release_ships_the_retired_root_keys_to_the_home_apply_reads(self):
        """#1297/#1309: a release that lists retired-root-keys.json gets it into /data/release, where `ubft validator apply` and `rotate`
        read it by default (release/retired-root-keys.json under the validator home), as on a host install; a volume bootstrapped
        without it fetches the same authenticated file on its next start; a release without the list still bootstraps."""
        genesis = '0x' + 'ab' * 32
        root = '0x' + 'cd' * 32
        pin = utb_protocol.config_id(3, 3, root, 2, 4, None)

        def release(with_list):
            files = {name: f'{name} bytes'.encode() for name in validator.FILES}
            files['manifest.json'] = json.dumps({'utb': {'genesis_id': genesis, 'protocol_config_id': pin}}).encode()
            files[utb_protocol.MANIFEST] = json.dumps({'inputs': {'networkId': 3}, 'derived': {
                'rootGenesisId': root,
                'protocolRevision': 3, 'voteCodec': 4, 'signingScheme': 2,
                'protocolConfigId': pin,
                'utbGenesisEntryId': genesis}}).encode()
            files['seed/manifest.json'] = b'{}'
            if with_list:
                files['retired-root-keys.json'] = b'{"format":"unicity-retired-root-keys/1","keyHashes":[]}'
            files['utb-genesis.id'] = (genesis + '\n').encode()
            return files

        def run(files, home, bins):
            served = dict(files)
            sums = ''.join(f'{hashlib.sha256(data).hexdigest()}  {name}\n' for name, data in sorted({**served, **bins}.items())).encode()
            served['SHA256SUMS'] = sums

            def download(url, _limit):
                return served[url.split('/release/', 1)[1]]

            def tool(*args, **_):
                if args[:2] == ('seed', 'restore-pin'):
                    prefix = Path(args[args.index('--out') + 1])
                    for name in ('seed-pin.uc.cbor', 'seed-pin.tr.cbor'):
                        (prefix.parent/name).write_bytes(b'pin')
                    return SimpleNamespace(stdout='epoch=1 bodyID=0x' + 'ab'*32)
                return SimpleNamespace(stdout='')

            paths = {}
            for name, data in bins.items():
                paths[name] = home.parent/name
                paths[name].write_bytes(data)
            with patch.object(validator, 'HOME', home), patch.object(validator, 'RELEASE', home/'release'), \
                    patch.object(validator, 'BINARIES', {k: str(v) for k, v in paths.items()}), \
                    patch.object(validator, 'download', side_effect=download), patch.object(validator, 'ubft', side_effect=tool):
                validator.bootstrap(SimpleNamespace(release_url='http://127.0.0.1:1/release'),
                                    {'sha256sums': hashlib.sha256(sums).hexdigest(), 'utb_genesis_id': genesis, 'utb_protocol_config_id': pin})

        bins = {'ubft': b'ubft', 'unicity-reth': b'reth'}
        with tempfile.TemporaryDirectory() as path:
            home = Path(path)/'data'
            home.mkdir()
            files = release(True)
            run(files, home, bins)
            self.assertEqual((home/'release'/'retired-root-keys.json').read_bytes(), files['retired-root-keys.json'])
            (home/'release'/'retired-root-keys.json').unlink()   # a volume from an image that did not fetch it
            run(files, home, bins)
            self.assertEqual((home/'release'/'retired-root-keys.json').read_bytes(), files['retired-root-keys.json'])
        with tempfile.TemporaryDirectory() as path:
            home = Path(path)/'data'
            home.mkdir()
            run(release(False), home, bins)
            self.assertFalse((home/'release'/'retired-root-keys.json').exists())
            self.assertTrue((home/'bootstrap.json').exists())

    def test_lost_authority_lifetime_cannot_generate_a_replacement(self):
        with tempfile.TemporaryDirectory() as path:
            home = Path(path)
            auth = home/'authority'
            auth.mkdir()
            (auth/'lifetime').write_text('fail-stop\n')
            with patch.object(validator, 'HOME', home), patch.object(validator, 'ubft') as tool:
                with self.assertRaisesRegex(ValueError, 'Preserve the volume and fail-stop marker.*bonded.*recover --yes'):
                    validator.authority_process(None, None)
                tool.assert_not_called()
                self.assertEqual((auth/'lifetime').read_text(), 'fail-stop\n')

    # --- #1286: recover a bonded identity whose authority is lost --------------------------------------------------------------
    def volume(self, path, marker=True):
        home = Path(path)
        (home/'authority').mkdir()
        (home/'evm').mkdir()
        if marker:
            (home/'authority/lifetime').write_text('fail-stop\n')
        (home/'validator.json').write_text(json.dumps({'id':3, 'payee':'0x' + '11'*20,
            'evmAuthority':{'socket':'authority/operator.sock', 'credential':'authority/operator.cred', 'nodeInfo':'authority/node-info.json'}}))
        return home

    def patched(self, home, calls, **extra):
        def tool(*args, **_):
            calls.append([str(a) for a in args])
            if args[:2] == ('shard-node', 'init'):
                Path(args[3]).mkdir()
            return SimpleNamespace(stdout='{}', returncode=0)
        settings = dict(HOME=home, CONFIG=home/'validator.json', ubft=tool,
                        recovery_scope=lambda: {'rootEpoch':2, 'shardEpoch':2}, recovery_blocking_result=lambda *_, **__: None,
                        local_status=lambda *_: SimpleNamespace(stdout='{"member":true}'))
        settings.update(extra)
        return [patch.object(validator, k, v) for k, v in settings.items()]

    def run_patched(self, patches, fn, *args):
        for p in patches:
            p.start()
        try:
            return fn(*args)
        finally:
            for p in reversed(patches):
                p.stop()

    def settings(self):
        return SimpleNamespace(yes=True, release_url='https://example.invalid/release', shard_epoch=None)

    def test_recover_refuses_without_a_fail_stop_marker(self):
        with tempfile.TemporaryDirectory() as path:
            home, calls = self.volume(path, marker=False), []
            lost = patch.object(validator, 'authority_status', side_effect=OSError('no socket'))
            with self.assertRaisesRegex(ValueError, 'fail-stop marker'):
                self.run_patched([*self.patched(home, calls), lost], validator.recover, self.settings(), {'utb_genesis_id':'0x01'})
            self.assertEqual(calls, [])
            self.assertEqual(sorted(p.name for p in home.iterdir() if not p.name.startswith('.')), ['authority', 'evm', 'validator.json'])

    def test_recover_refuses_an_authority_that_still_holds_its_key(self):
        with tempfile.TemporaryDirectory() as path:
            home, calls = self.volume(path), []
            alive = patch.object(validator, 'authority_status', return_value={'keyLost':False, 'faulted':False})
            with self.assertRaisesRegex(ValueError, 'still answers and holds its key'):
                self.run_patched([*self.patched(home, calls), alive], validator.recover, self.settings(), {'utb_genesis_id':'0x01'})
            self.assertEqual(calls, [])

    def test_recover_prepares_nothing_while_a_removed_validator_waits(self):
        offer = {'removals': 1, 'eligibleProgress': '1000', 'eligibleTime': '2000'}
        for progress, uc_time, waits in ((999, 2000, True), (1000, 1999, True), (1000, 2000, False)):
            with self.subTest(progress=progress, uc_time=uc_time), tempfile.TemporaryDirectory() as path:
                home, calls = self.volume(path), []
                report = json.dumps({'progress': progress, 'ucTime': uc_time, 'quality': {'identityOffer': offer}})
                patches = [*self.patched(home, calls, local_status=lambda *_, report=report: SimpleNamespace(stdout=report)),
                           patch.object(validator, 'authority_status', side_effect=OSError('no socket'))]

                def run():
                    return self.run_patched(patches, validator.recover, self.settings(), {'utb_genesis_id':'0x01'})
                if waits:
                    with self.assertRaisesRegex(ValueError, 'from root progress 1000 and certified time 2000'):
                        run()
                    self.assertEqual(calls, [])
                else:
                    self.assertEqual(run(), 0)
                self.assertEqual((home/'recover.json').exists(), not waits)

    def test_recover_prepares_a_fresh_slot_and_keeps_the_marked_one(self):
        with tempfile.TemporaryDirectory() as path:
            home, calls = self.volume(path), []
            (home/'authority/fingerprint').write_text('old')
            before = sorted(p.name for p in (home/'authority').iterdir())
            lost = patch.object(validator, 'authority_status', side_effect=OSError('no socket'))
            patches = [*self.patched(home, calls), lost]
            self.assertEqual(self.run_patched(patches, validator.recover, self.settings(), {'utb_genesis_id':'0x01'}), 0)
            rec = json.loads((home/'recover.json').read_text())
            self.assertEqual((rec['phase'], rec['old'], rec['new'], rec['id']), ('authority', 1, 2, 3))
            self.assertEqual(rec['scope'], {'rootEpoch':2, 'shardEpoch':2})
            # a fresh shard node key in an empty shard home, its UTB store from the verified seed; nothing in the marked slot
            self.assertIn(['shard-node', 'init', '--home', str(home/'evm-2'), '--generate'], calls)
            seed, = [c for c in calls if c[:2] == ['seed', 'import']]
            self.assertEqual(seed[seed.index('--shard-utb-db') + 1], 'evm-2/shard-utb-entries.db')
            self.assertNotIn('--root-utb-db', seed)
            self.assertEqual((home/'authority/lifetime').read_text(), 'fail-stop\n')
            self.assertEqual(sorted(p.name for p in (home/'authority').iterdir()), before)
            self.assertFalse((home/'node-slot').exists())
            # the authority container now starts only in the fresh directory, once
            with patch.object(validator, 'HOME', home):
                k, d, pending = validator.authority_target()
                self.assertEqual((k, d.name, pending['new']), (2, 'authority-2', 2))
                self.assertNotEqual(d, home/'authority')
                (d).mkdir()
                (d/'lifetime').write_text('fail-stop\n')
                with self.assertRaisesRegex(ValueError, 'lifetime has already started'):
                    validator.authority_target()
            # a second loss before linking never reuses a marked slot
            patches = [*self.patched(home, calls), patch.object(validator, 'authority_status', side_effect=OSError('gone'))]
            self.run_patched(patches, validator.recover, self.settings(), {'utb_genesis_id':'0x01'})
            rec = json.loads((home/'recover.json').read_text())
            self.assertEqual((rec['old'], rec['new']), (1, 3))
            self.assertEqual((home/'authority-2/lifetime').read_text(), 'fail-stop\n')

    def test_recover_switches_the_node_to_the_fresh_authority(self):
        with tempfile.TemporaryDirectory() as path:
            home, calls = self.volume(path), []
            (home/'authority-2').mkdir()
            (home/'evm-2').mkdir()
            (home/'network.json').write_text(json.dumps({'ports':[1, 2, 3]}))
            (home/'recover.json').write_text(json.dumps({'phase':'authority', 'id':3, 'old':1, 'new':2,
                                                          'scope':{'rootEpoch':2, 'shardEpoch':2}}))
            info = {'nodeId':'16Uiu2new', 'sigKey':'0x02AB'}
            def tool(*args, **_):
                calls.append([str(a) for a in args])
                if 'node-info' in args:
                    with Path(args[args.index('--out') + 1]).open('x') as output:
                        json.dump(info, output)
                if args[:2] == ('q3', 'shard-conf'):
                    Path(args[args.index('--out') + 1]).write_text(json.dumps({'epoch':2, 'validators':[{'nodeId':'16Uiu2new', 'sigKey':'0x02ab'}]}))
                return SimpleNamespace(stdout='{}', returncode=0)
            def verified_cli(binary, *args, **options):
                self.assertEqual(binary, 'handoff-ubft')
                return tool(*args, **options)
            status = {'signingKeyFingerprint':'new', 'enrollmentComplete':False}
            advanced = []
            reads = iter([('transactions', 'old-result'), ('transactions', None), ('linking', 'old-result'), ('linking', None)])
            def blocking(ident, key, *, confirmed=False):
                phase, result = next(reads)
                self.assertEqual((ident, key), (3, info['sigKey']))
                self.assertEqual(confirmed, phase == 'linking')
                self.assertEqual(json.loads((home/'recover.json').read_text())['phase'], phase)
                self.assertFalse((home/'node-slot').exists())
                with validator.lock('.tx.lock'):
                    return result
            messages = []
            patches = [*self.patched(home, calls, recovery_blocking_result=blocking), patch.object(validator, 'ubft', tool),
                       patch.object(validator, 'command', verified_cli),
                       patch.object(validator.time, 'sleep'),
                       patch.object(validator, 'recovery_status', side_effect=messages.append),
                       patch.object(validator, 'RELEASE', home/'release'),
                       patch.object(validator, 'authority_status', return_value=status),
                       patch.object(validator, 'root_status', return_value={'activeEpoch':3}),
                       patch.object(validator, 'registry_root_epoch', return_value=3),
                       patch.object(validator, 'advance', side_effect=lambda target: advanced.append((target, validator.auth_dir().name))),
                       patch.object(validator, 'local_status', return_value=SimpleNamespace(stdout='{"member":true}')),
                       patch.object(validator, 'show_status')]
            (home/'release').mkdir()
            for name, doc in (('manifest.json', {'chain_id':7}), ('vr-deployment.json', {'networkWord':'0x' + '00'*32}),
                              ('deployment.json', {'election':'0x' + '22'*20})):
                (home/'release'/name).write_text(json.dumps(doc))
            self.assertEqual(self.run_patched(patches, validator.recover, self.settings(), {}), 0)
            self.assertEqual(list(reads), [])
            self.assertEqual(len(messages), 2)
            self.assertIn('must expire and be rejected', messages[0])
            order = [c[:2] for c in calls if c[0] == 'validator']
            self.assertEqual(order, [['validator', 'recover'], ['validator', 'init']])   # the transactions before the relink
            rec, = [c for c in calls if c[:2] == ['validator', 'recover']]
            self.assertEqual(rec[rec.index('--old-authority-home') + 1], 'authority')
            self.assertEqual(rec[rec.index('--new-evm-authority-socket') + 1], 'authority-2/operator.sock')
            # #1222: recover pins the fresh authority after VR's binding confirms; nothing pins it before
            template = Path(rec[rec.index('--pin-pos-policy') + 1])
            self.assertEqual(json.loads(template.read_text()), {'network':'0x' + '00'*32, 'chainId':7, 'election':'0x' + '22'*20})
            self.assertFalse(any(c[:2] == ['signing-authority', 'pos-policy'] for c in calls), 'recover pins the authority itself')
            init, = [c for c in calls if c[:2] == ['validator', 'init']]
            self.assertEqual(init[init.index('--evm-authority-socket') + 1], 'authority-2/operator.sock')
            self.assertEqual(init[init.index('--id') + 1], '3')
            self.assertIn(['signing-authority', 'complete-enrollment', '--shard-conf', str(home/'authority-2/activated-shard.json'),
                           '--operator-socket', str(home/'authority-2/operator.sock'), '--operator-credential', str(home/'authority-2/operator.cred')], calls)
            self.assertEqual(advanced, [(3, 'authority-2')])
            self.assertEqual((home/'authority-2/fingerprint').read_text(), 'new')
            self.assertEqual(json.loads((home/'recover.json').read_text())['phase'], 'activated')
            self.assertEqual((home/'authority/lifetime').read_text(), 'fail-stop\n')
            with patch.object(validator, 'HOME', home), patch.object(validator, 'RELEASE', home/'release'):
                self.assertEqual((validator.slot(), validator.auth_dir().name, validator.evm_dir().name, validator.ureth_dir().name,
                                  validator.active_file().name), (2, 'authority-2', 'evm-2', 'ureth-2', 'shard-active-2.json'))
                (home/'release/fee-collector.txt').write_text('0x' + '33'*20)
                (home/'bootstrap.json').write_text('{"body":"0x01"}')
                (home/'release/full-shard-conf.json').write_text('{"partitionParams":{"min_certified_block_interval":"1s"}}')
                with patch.object(validator, 'peers', return_value=['/ip4/1/tcp/1/p2p/a', '/ip4/1/tcp/2/p2p/b']), \
                        patch.object(validator, 'command', return_value=SimpleNamespace(stdout='--require-certified-block-interval-v1\n')):
                    shard = [str(x) for x in validator.shard_command({'ports':[1, 2, 3], 'announce':None}, {'utb_genesis_id':'0x01'}, 2)]
                self.assertEqual(shard[1:3], ['shard-node', 'restore'])   # the fresh node joins from the seed, staging-only
                self.assertIn('--require-certified-block-interval-v1', shard)
                self.assertEqual(shard[shard.index('--home') + 1], str(home/'evm-2'))
                self.assertEqual(shard[shard.index('--signing-authority-socket') + 1], str(home/'authority-2/client.sock'))
                self.assertEqual(shard[shard.index('--archive-store') + 1], str(home/'evm-2/archive'))

    def test_shard_run_and_restore_use_the_parsed_interval_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            release = home/'release'
            release.mkdir()
            conf = release/'full-shard-conf.json'
            (release/'manifest.json').write_text('{"evm_block":{"interval_ms":1000}}')
            (release/'fee-collector.txt').write_text('0x' + '33'*20)
            (home/'bootstrap.json').write_text('{"body":"0x01"}')
            flag = '--require-certified-block-interval-v1'
            query_args = ('shard-conf', 'certified-block-interval-flag', conf)
            old_release_error = subprocess.CalledProcessError(1, ['ubft', *query_args], stderr='unknown command')
            with patch.object(validator, 'HOME', home), patch.object(validator, 'RELEASE', release), \
                    patch.object(validator, 'peers', return_value=['/ip4/1/tcp/1/p2p/a', '/ip4/1/tcp/2/p2p/b']), \
                    patch.object(validator, 'ubft', side_effect=old_release_error):
                for interval, expected in (('0s', ''), ('0ms', ''), ('1s', flag)):
                    conf.write_text(json.dumps({'partitionParams': {'min_certified_block_interval': interval}}))
                    for mode in ('restore', 'run'):
                        with self.subTest(interval=interval, mode=mode), \
                                patch.object(validator, 'command', return_value=SimpleNamespace(stdout=expected)) as query:
                            if mode == 'run':
                                validator.active_file(2).touch()
                            else:
                                validator.active_file(2).unlink(missing_ok=True)
                            pins = {'utb_genesis_id':'0x01', 'utb_protocol_config_id':'0x' + 'ab'*32}
                            node = {'ports':[1, 2, 3], 'announce':None}
                            shard = validator.shard_command(node, pins, 2)
                            root = validator.root_command(node, pins, 2)
                            self.assertEqual(root[root.index('--evidence-journal') + 1], home/'root/evidence.db')
                            self.assertEqual(root[root.index('--evidence-journal-budget-bytes') + 1], '1073741824')
                            larger = validator.root_command(node, pins, 2, evidence_budget=6 << 30)
                            self.assertEqual(larger[larger.index('--evidence-journal-budget-bytes') + 1], '6442450944')
                            disabled = validator.root_command(node, pins, 2, evidence_journal=False)
                            self.assertNotIn('--evidence-journal', disabled)
                            self.assertNotIn('--evidence-journal-budget-bytes', disabled)
                            self.assertEqual(shard[:3], [validator.BINARIES['ubft'], 'shard-node', mode])
                            for entry in (shard, root):
                                start = entry.index(utb_protocol.NODE_FLAG)
                                self.assertEqual(entry[start + 1], pins['utb_protocol_config_id'])
                            self.assertEqual(shard[shard.index('--target-block-interval') + 1], '1000ms')
                            self.assertEqual(flag in shard, bool(expected))
                            query.assert_called_once_with('handoff-ubft', *query_args, output=True)

                validator.checkpoint_start().write_text('{"pin":{"bodyId":"0x01"}}')
                conf.write_text('{}')
                restore = validator.shard_command(node, pins, 2)
                self.assertEqual(restore[:3], ['handoff-ubft', 'shard-node', 'restore'])
                self.assertEqual(restore[restore.index('--checkpoint-seed') + 1], home/'checkpoint-seed')


    def test_root_command_carries_the_manifests_recovery_deadline_only_when_it_has_one(self):
        with tempfile.TemporaryDirectory() as path:
            release = Path(path)
            pins = {'utb_genesis_id':'0x01'}
            node = {'ports':[1, 2, 3], 'announce':None}
            with patch.object(validator, 'RELEASE', release), patch.object(validator, 'HOME', release), \
                    patch.object(validator, 'peers', return_value=['/ip4/1/tcp/1/p2p/a']):
                for manifest, expected in (({'vr_recovery_after':240}, [240]), ({'vr_recovery_after':0}, [0]), ({'evm_block':{}}, None)):
                    with self.subTest(manifest=manifest):
                        (release/'manifest.json').write_text(json.dumps(manifest))
                        root = validator.root_command(node, pins, 2)
                        if expected is None:
                            self.assertNotIn('--vr-recovery-after', root)
                        else:
                            self.assertEqual(root.count('--vr-recovery-after'), 1)
                            self.assertEqual([root[root.index('--vr-recovery-after') + 1]], expected)
                for bad in (True, '240', -1):
                    (release/'manifest.json').write_text(json.dumps({'vr_recovery_after':bad}))
                    with self.subTest(bad=bad), self.assertRaises(ValueError):
                        validator.root_command(node, pins, 2)

    def test_recover_resumes_an_older_journal_at_the_transactions_phase(self):
        """sol's review of #1328: a journal that reached `transactions` under the pin-first container (pos-policy.json, no template)
        resumes: the template is written at the transactions entry and passed to recover."""
        with tempfile.TemporaryDirectory() as path:
            home, calls = self.volume(path), []
            (home/'authority-2').mkdir()
            (home/'evm-2').mkdir()
            (home/'network.json').write_text(json.dumps({'ports':[1, 2, 3]}))
            (home/'authority-2/pos-policy.json').write_text(json.dumps({'ids':[3]}))
            (home/'authority-2/fingerprint').write_text('new')   # the authority phase stamped it
            (home/'authority-2/node-info.json').write_text(json.dumps({'nodeId':'16Uiu2new', 'sigKey':'0x02AB'}))
            (home/'recover.json').write_text(json.dumps({'phase':'transactions', 'id':3, 'old':1, 'new':2,
                                                          'scope':{'rootEpoch':2, 'shardEpoch':2}}))
            info = {'nodeId':'16Uiu2new', 'sigKey':'0x02AB'}
            def tool(*args, **_):
                calls.append([str(a) for a in args])
                if 'node-info' in args:
                    with Path(args[args.index('--out') + 1]).open('x') as output:
                        json.dump(info, output)
                if args[:2] == ('q3', 'shard-conf'):
                    Path(args[args.index('--out') + 1]).write_text(json.dumps({'epoch':2, 'validators':[{'nodeId':'16Uiu2new', 'sigKey':'0x02ab'}]}))
                return SimpleNamespace(stdout='{}', returncode=0)
            def verified_cli(binary, *args, **options):
                self.assertEqual(binary, 'handoff-ubft')
                return tool(*args, **options)
            status = {'signingKeyFingerprint':'new', 'enrollmentComplete':False}
            advanced = []
            patches = [*self.patched(home, calls), patch.object(validator, 'ubft', tool),
                       patch.object(validator, 'command', verified_cli),
                       patch.object(validator, 'RELEASE', home/'release'),
                       patch.object(validator, 'authority_status', return_value=status),
                       patch.object(validator, 'root_status', return_value={'activeEpoch':3}),
                       patch.object(validator, 'registry_root_epoch', return_value=3),
                       patch.object(validator, 'advance', side_effect=lambda target: advanced.append((target, validator.auth_dir().name))),
                       patch.object(validator, 'local_status', return_value=SimpleNamespace(stdout='{"member":true}')),
                       patch.object(validator, 'show_status')]
            (home/'release').mkdir()
            for name, doc in (('manifest.json', {'chain_id':7}), ('vr-deployment.json', {'networkWord':'0x' + '00'*32}),
                              ('deployment.json', {'election':'0x' + '22'*20})):
                (home/'release'/name).write_text(json.dumps(doc))
            self.assertEqual(self.run_patched(patches, validator.recover, self.settings(), {}), 0)
            order = [c[:2] for c in calls if c[0] == 'validator']
            self.assertEqual(order, [['validator', 'recover'], ['validator', 'init']])   # the transactions before the relink
            rec, = [c for c in calls if c[:2] == ['validator', 'recover']]
            self.assertEqual(rec[rec.index('--old-authority-home') + 1], 'authority')
            self.assertEqual(rec[rec.index('--new-evm-authority-socket') + 1], 'authority-2/operator.sock')
            # #1222: recover pins the fresh authority after VR's binding confirms; nothing pins it before
            template = Path(rec[rec.index('--pin-pos-policy') + 1])
            self.assertEqual(json.loads(template.read_text()), {'network':'0x' + '00'*32, 'chainId':7, 'election':'0x' + '22'*20})
            self.assertFalse(any(c[:2] == ['signing-authority', 'pos-policy'] for c in calls), 'recover pins the authority itself')
            init, = [c for c in calls if c[:2] == ['validator', 'init']]
            self.assertEqual(init[init.index('--evm-authority-socket') + 1], 'authority-2/operator.sock')
            self.assertEqual(init[init.index('--id') + 1], '3')
            self.assertIn(['signing-authority', 'complete-enrollment', '--shard-conf', str(home/'authority-2/activated-shard.json'),
                           '--operator-socket', str(home/'authority-2/operator.sock'), '--operator-credential', str(home/'authority-2/operator.cred')], calls)
            self.assertEqual(advanced, [(3, 'authority-2')])
            self.assertEqual((home/'authority-2/fingerprint').read_text(), 'new')
            self.assertEqual(json.loads((home/'recover.json').read_text())['phase'], 'activated')
            self.assertEqual((home/'authority/lifetime').read_text(), 'fail-stop\n')
            with patch.object(validator, 'HOME', home), patch.object(validator, 'RELEASE', home/'release'):
                self.assertEqual((validator.slot(), validator.auth_dir().name, validator.evm_dir().name, validator.ureth_dir().name,
                                  validator.active_file().name), (2, 'authority-2', 'evm-2', 'ureth-2', 'shard-active-2.json'))
                (home/'release/fee-collector.txt').write_text('0x' + '33'*20)
                (home/'bootstrap.json').write_text('{"body":"0x01"}')
                with patch.object(validator, 'peers', return_value=['/ip4/1/tcp/1/p2p/a', '/ip4/1/tcp/2/p2p/b']):
                    shard = [str(x) for x in validator.shard_command({'ports':[1, 2, 3], 'announce':None}, {'utb_genesis_id':'0x01'}, 2)]
                self.assertEqual(shard[1:3], ['shard-node', 'restore'])   # the fresh node joins from the seed, staging-only
                self.assertEqual(shard[shard.index('--home') + 1], str(home/'evm-2'))
                self.assertEqual(shard[shard.index('--signing-authority-socket') + 1], str(home/'authority-2/client.sock'))
                self.assertEqual(shard[shard.index('--archive-store') + 1], str(home/'evm-2/archive'))
    def test_relink_refuses_node_info_from_another_authority(self):
        with tempfile.TemporaryDirectory() as path:
            home = Path(path)
            d = home/'authority-2'
            d.mkdir()
            saved = d/'node-info.json'
            saved.write_text('{"nodeId":"16Uiu2new","sigKey":"0x02ab"}')

            def observe(*args, home):
                self.assertEqual(home, d)
                with Path(args[args.index('--out') + 1]).open('x') as output:
                    json.dump({'nodeId':'16Uiu2new', 'sigKey':'0x02cd'}, output)

            with patch.object(validator, 'HOME', home), patch.object(validator, 'authority', observe), \
                 patch.object(validator, 'ubft') as init:
                with self.assertRaisesRegex(ValueError, 'differs from the live authority'):
                    validator.configure_authority(2)
                init.assert_not_called()
            self.assertEqual(json.loads(saved.read_text())['sigKey'], '0x02ab')
            self.assertEqual(list(d.iterdir()), [saved])

    def test_an_activation_that_does_not_name_the_fresh_key_is_refused(self):
        info = {'nodeId':'16Uiu2new', 'sigKey':'0x02ab'}
        validator.check_activated_conf({'validators':[{'nodeId':'16Uiu2new', 'sigKey':'0x02AB'}]}, info)
        for conf in ({'validators':[{'nodeId':'16Uiu2old', 'sigKey':'0x02ab'}]}, {'validators':[{'nodeId':'16Uiu2new', 'sigKey':'0x03ab'}]}):
            with self.assertRaisesRegex(ValueError, 'another election activated first'):
                validator.check_activated_conf(conf, info)

    def test_recover_refuses_a_scope_consumed_during_finalized_delegation_wait(self):
        with tempfile.TemporaryDirectory() as path:
            home, calls = self.volume(path), []
            authority = home/'authority-2'
            authority.mkdir()
            info = {'nodeId':'16Uiu2new', 'sigKey':'0x02ab'}
            (authority/'node-info.json').write_text(json.dumps(info))
            journal = home/'recover.json'
            journal.write_text(json.dumps({'phase':'linking', 'id':3, 'old':1, 'new':2,
                                           'scope':{'rootEpoch':2, 'shardEpoch':2}}))
            current = {'activeEpoch':2}
            reads = []

            def blocker(ident, key, *, confirmed):
                self.assertEqual((ident, key, confirmed), (3, info['sigKey'], True))
                reads.append(current['activeEpoch'])
                if current['activeEpoch'] == 2:
                    current.update(activeEpoch=3, follower=True)
                    return recovery_election.AWAIT_DELEGATION
                return None

            def installed(*args, **_):
                self.assertEqual(args[:2], ('q3', 'shard-conf'))
                self.assertEqual(args[args.index('--epoch') + 1], 2)
                Path(args[args.index('--out') + 1]).write_text(json.dumps({
                    'epoch':2, 'validators':[{'nodeId':'16Uiu2other', 'sigKey':'0x03cd'}]}))
                return SimpleNamespace(returncode=0)

            patches = [*self.patched(home, calls, recovery_blocking_result=blocker, ubft=installed,
                                     root_status=lambda: current, registry_root_epoch=lambda: current['activeEpoch']),
                       patch.object(validator.time, 'sleep'), patch.object(validator, 'configure_authority')]
            with self.assertRaisesRegex(recovery_election.ScopeConsumed, 'shard epoch 2.*another election activated first'):
                self.run_patched(patches, validator.recover, self.settings(), {})
            self.assertEqual(reads, [2, 3])
            self.assertEqual(json.loads(journal.read_text())['phase'], 'linking')
            self.assertFalse((home/'node-slot').exists())

    def test_recover_resumes_the_membership_wait_after_activation(self):
        with tempfile.TemporaryDirectory() as path:
            home, calls = self.volume(path), []
            authority = home/'authority-2'
            authority.mkdir()
            info = {'nodeId':'16Uiu2new', 'sigKey':'0x02ab'}
            (authority/'node-info.json').write_text(json.dumps(info))
            (authority/'lifetime').write_text('fail-stop\n')
            (home/'node-slot').write_text('2\n')
            journal = home/'recover.json'
            rec = {'id':3, 'old':1, 'new':2, 'scope':{'rootEpoch':2, 'shardEpoch':2}, 'target':3}
            journal.write_text(json.dumps({'phase':'activation', **rec}))

            def shard_conf(*args, **_):
                calls.append(args[:2])
                self.assertEqual(args[:2], ('q3', 'shard-conf'))
                Path(args[args.index('--out') + 1]).write_text(json.dumps({'epoch':2, 'validators':[info]}))

            def wait(description, read_value, limit=None, **_):
                self.assertEqual(description, 'committee membership after recovery activated')
                self.assertEqual(limit, recovery_election.WAIT_SECONDS)
                self.assertEqual(json.loads(journal.read_text()), {'phase':'activated', **rec})
                if not read_value():
                    raise RuntimeError(f'timed out waiting for {description}')

            report = Mock(side_effect=[SimpleNamespace(stdout='{"member":false}'), SimpleNamespace(stdout='{"member":true}')])
            advance, status, prepare = Mock(), Mock(), Mock()
            patches = self.patched(home, calls, ubft=shard_conf, wait_for=wait, local_status=report, advance=advance,
                                   authority_status=Mock(return_value={'enrollmentComplete':True}),
                                   show_status=status, prepare_recovery=prepare)
            with self.assertRaisesRegex(RuntimeError, 'timed out waiting for committee membership after recovery activated'):
                self.run_patched(patches, validator.recover, self.settings(), {})
            status.assert_not_called()
            self.assertEqual(self.run_patched(patches, validator.recover, self.settings(), {}), 0)
            status.assert_called_once()
            advance.assert_called_once_with(3)
            prepare.assert_not_called()
            self.assertEqual(calls, [('q3', 'shard-conf')])

    def test_compose_publishes_only_the_announced_p2p_ports(self):
        images = {role:'sha256:' + '0'*64 for role in ('node', 'rpc', 'signer', 'guard')}
        ids = {'root':['r']*4, 'evm':['s']*4}
        address = '192.0.2.10'
        options = dict(vr_pos=True, port_offset=1000, public_p2p_ip=address)
        boot = generate.topology(Path('test'), 4, ids, images, '', **options)
        final = generate.topology(Path('test'), 4, ids, images, '', ureth_flags=['--final'], **options)
        generate.check_authorities_unchanged(boot, final, 4)
        self.assertTrue(final['networks']['validators']['internal'])
        for compose in (boot, final):
            services = compose['services']
            self.assertEqual({name:svc['ports'] for name, svc in services.items() if 'ports' in svc}, {
                'rpc':['127.0.0.1:9545:8545'],
                'faucet':['127.0.0.1:9088:8080'],
                'prometheus':['127.0.0.1:10090:9090'],
                **{f'pod{i}':[f'{address}:{27661+i}:8000/tcp', f'{address}:{29110+i}:9000/tcp']
                   for i in range(1,5)},
            })
            for i in range(1,5):
                self.assertEqual(services[f'authority{i}']['restart'], 'no')
                self.assertEqual(services[f'authority{i}']['network_mode'], f'service:pod{i}')
                self.assertIn('127.0.0.1', services[f'ureth{i}']['entrypoint'])
                for role, port in (('root',27661+i), ('shard',29110+i)):
                    args = services[f'{role}{i}']['entrypoint']
                    bind = args[args.index('--rpc-server-address')+1]
                    self.assertTrue(bind.startswith('127.0.0.1:'))
                    binding = [{'HostIp':address, 'HostPort':str(port)}]
                    self.assertEqual(vr_release.published_peer(args, binding), f'/ip4/{address}/tcp/{port}')
                    with self.assertRaisesRegex(ValueError, 'differs'):
                        vr_release.published_peer(args, [{'HostIp':'0.0.0.0', 'HostPort':str(port)}])
        private = generate.topology(Path('test'), 4, ids, images, '', vr_pos=True)
        self.assertNotIn('p2p', private['networks'])
        self.assertNotIn('ports', private['services']['pod1'])
        self.assertNotIn('--announce-addresses', private['services']['root1']['entrypoint'])
        with self.assertRaisesRegex(RuntimeError, 'owns the authority namespace'):
            generate.check_authorities_unchanged(private, final, 4)

    def test_loader_resolves_the_verified_image_on_both_docker_stores(self):
        def payload(value):
            return json.dumps(value).encode()

        def descriptor(data):
            return {'digest':'sha256:' + hashlib.sha256(data).hexdigest(), 'size':len(data)}

        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp)
            config = payload({'os':'linux', 'architecture':'amd64'})
            cfg = descriptor(config)
            image = payload({'config':cfg, 'layers':[]})
            entry = {**descriptor(image), 'mediaType':loader.IMAGE_MANIFEST}
            config_name = loader.blob_path(cfg['digest'])
            archive_path = bundle/loader.ARCHIVE
            with tarfile.open(archive_path, 'w:gz') as archive:
                for name, data in {
                    'index.json':payload({'manifests':[entry]}),
                    loader.blob_path(entry['digest']):image,
                    config_name:config,
                    'manifest.json':payload([{'Config':config_name, 'Layers':[]}]),
                }.items():
                    member = tarfile.TarInfo(name)
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))
            archive_digest = loader.digest(archive_path)

            def pin(image_id):
                manifest = bundle/'manifest.json'
                manifest.write_bytes(payload({'imageId':image_id, 'platform':'linux/amd64',
                                              'archive':loader.ARCHIVE, 'archiveSha256':archive_digest}))
                sums = bundle/'SHA256SUMS'
                sums.write_text(f'{loader.digest(manifest)}  manifest.json\n{archive_digest}  {loader.ARCHIVE}\n')
                return loader.digest(sums)

            with patch.object(loader.subprocess, 'run') as docker:
                with self.assertRaisesRegex(ValueError, 'does not match the pinned image ID'):
                    loader.load_bundle(bundle, pin('sha256:' + '0'*64))
                docker.assert_not_called()
            manifest_id, config_id = entry['digest'], cfg['digest']
            checksums = pin(manifest_id)
            for local_id, inspections in ((manifest_id, [manifest_id]), (config_id, [manifest_id, config_id]), (None, [manifest_id, config_id])):
                def run(cmd, **_):
                    if cmd[1] == 'load':
                        return SimpleNamespace(returncode=0)
                    if cmd[-1] == local_id:
                        return SimpleNamespace(returncode=0, stdout=local_id + '\n')
                    return SimpleNamespace(returncode=1, stdout='')

                with self.subTest(local_id=local_id), patch.object(loader.subprocess, 'run', side_effect=run) as docker:
                    if local_id:
                        self.assertEqual(loader.load_bundle(bundle, checksums), local_id)
                    else:
                        with self.assertRaisesRegex(ValueError, 'cannot resolve its verified'):
                            loader.load_bundle(bundle, checksums)
                    self.assertEqual(docker.call_args_list[0].args[0], ['docker', 'load', '-i', str(archive_path)])
                    self.assertEqual([call.args[0][-1] for call in docker.call_args_list[1:]], inspections)


class VRRecoverStage(unittest.TestCase):
    """vr-pos-recover (#1286): the fresh node slot of a recovered Compose entity."""

    def compose(self):
        images = {role:'sha256:' + '0'*64 for role in ('node', 'rpc', 'signer', 'guard')}
        ids = {'root':[f'16Uiu2root{i}' for i in range(1, 5)], 'evm':[f'16Uiu2evm{i}' for i in range(1, 5)]}
        return generate.topology(Path('test'), 4, ids, images, '', vr_pos=True, vr_authority_follow='http://127.0.0.1:8002')

    def test_acknowledgement_uses_committed_freeze_parent_and_is_empty(self):
        parent = '0x' + 'ab' * 32
        # The beginning of the canonical CBOR OldCommitProof: the two field maps
        # carry the epoch, H round, successor boundary and the committed Freeze parent.
        proof = ('8602a36545706f6368026c4f726465726564526f756e6418646f41637469766174696f6e526f756e64186e'
                 'a36545706f63680265506861736569636f6d6d6974746564'
                 '6c46726f7a656e506172656e745820' + parent[2:] + 'f6f6f6')
        activation = {'epoch': 3, 'commit': {'proof': proof}}
        self.assertEqual(vr_recover.certified_freeze_parent(activation, 3), parent)
        self.assertEqual(vr_recover.certified_handoff(activation, 3),
                         (parent, {'Epoch': 2, 'OrderedRound': 100, 'ActivationRound': 110}))
        endorsed_proof = '87' + proof[2:] + '80'
        endorsed = {'epoch': 3, 'commit': {'proof': endorsed_proof}}
        self.assertEqual(vr_recover.certified_freeze_parent(endorsed, 3), parent)
        with self.assertRaisesRegex(ValueError, 'lacks a committed Freeze parent'):
            vr_recover.certified_freeze_parent(activation, 4)

        def expect(condition, message, _):
            self.assertTrue(condition, message)

        frozen = {'number': '0x10', 'hash': parent}
        ack = {'number': '0x11', 'hash': 'ack', 'parentHash': parent, 'transactions': []}
        vr_recover.assert_ack_child(expect, ack, frozen)
        for changes, message in (({'parentHash': 'another'}, 'directly extends'),
                                 ({'number': '0x12'}, 'directly extends'),
                                 ({'transactions': ['tx']}, 'has no transactions')):
            with self.subTest(changes=changes), self.assertRaisesRegex(AssertionError, message):
                vr_recover.assert_ack_child(expect, ack | changes, frozen)

    def test_acknowledgement_selects_the_exact_child_when_a_later_block_is_certified(self):
        frozen = {'number':'0x10', 'hash':'0x' + 'ab'*32}
        block = {'number':'0x11', 'hash':'0x' + 'bc'*32, 'parentHash':frozen['hash'], 'transactions':[]}
        uc = {'rootEpoch':3, 'shardEpoch':2, 'blockHash':block['hash']}
        later = uc | {'blockHash':'0x' + 'cd'*32}
        rec = object.__new__(vr_recover.Recovery)
        rec.r = SimpleNamespace(ureth=Mock(return_value=block))
        rec.root_rpc = 'http://root'

        def execute(*args, **_):
            result = uc if args[-2:] == ('--block-hash', block['hash']) else later
            return SimpleNamespace(returncode=0, stdout=json.dumps(result))

        rec.exec = Mock(side_effect=execute)
        self.assertEqual(rec.newest_uc(1, 3), later)
        self.assertEqual(rec.acknowledgement(1, 3, 2, frozen), uc | {'block':block})
        rec.r.ureth.assert_called_once_with(1, 'eth_getBlockByNumber', ['0x11', False])
        self.assertEqual(rec.exec.call_args.args[-4:], ('--epoch', '3', '--block-hash', block['hash']))

    def test_compose_recovery_activation_checks_the_held_scope(self):
        rec = object.__new__(vr_recover.Recovery)
        rec.root_rpc = 'http://root'
        scope = {'rootEpoch':2, 'shardEpoch':2}
        info = {'nodeId':'16Uiu2fresh', 'sigKey':'0x02ab'}
        rec.root_view = Mock(side_effect=[{'activeEpoch':2}, {'activeEpoch':3}, {'activeEpoch':3}])
        rec.fetch = Mock(side_effect=[json.dumps({'epoch':2, 'validators':[info]}), json.dumps({'epoch':2, 'validators':[]})])
        self.assertEqual(rec.recovery_epoch(1, scope, info), 2)
        rec.fetch.assert_not_called()
        self.assertEqual(rec.recovery_epoch(1, scope, info), 3)
        with self.assertRaisesRegex(recovery_election.ScopeConsumed, 'another election activated first'):
            rec.recovery_epoch(1, scope, info)

    def test_compose_recovery_pins_the_scope_activation_when_live_root_has_advanced(self):
        rec = object.__new__(vr_recover.Recovery)
        rec.root_rpc = 'http://root'
        scope = {'rootEpoch':2, 'shardEpoch':2}
        info = {'nodeId':'16Uiu2fresh', 'sigKey':'0x02ab'}
        joining = {'activeEpoch':2}
        rec.root_view = lambda pod: {'activeEpoch':4} if pod == 1 else joining
        configurations = {2: {'epoch':2, 'epochStart':300, 'validators':[info]},
                          3: {'epoch':3, 'epochStart':400, 'validators':[info]}}
        activations = {3: {'epoch':3, 'activationRound':300}, 4: {'epoch':4, 'activationRound':400}}

        def fetch(service, *args):
            action, epoch = args[:2], int(args[-1])
            if action == ('q3', 'proof-envelope'):
                self.assertEqual(service, 'root4')
                return f'proof-{epoch}'.encode()
            if service == 'root4':
                self.assertIn((action, epoch), ((('root', 'handoff'), 4), (('q3', 'shard-conf'), 3)))
            else:
                self.assertEqual(service, 'root1')
            source = configurations if args[0:2] == ('q3', 'shard-conf') else activations
            return json.dumps(source[epoch])

        rec.fetch = Mock(side_effect=fetch)
        self.assertIsNone(rec.recovery_epoch(1, scope, info, joining=4))
        joining['activeEpoch'] = 3
        self.assertEqual(rec.recovery_epoch(1, scope, info, joining=4), 3)
        joining['activeEpoch'] = 4
        historical = rec.recovery_epoch(1, scope, info, joining=4)
        self.assertEqual(historical, 3)
        self.assertEqual(rec.fetch.call_args.args[-4:], ('--root-rpc', 'http://root', '--epoch', '3'))

        def wait(description, probe, _seconds):
            for _ in range(4):
                result = probe()
                if result:
                    return result
            self.fail(description)

        rec.r = SimpleNamespace(wait=wait, expect=lambda ok, message, _: self.assertTrue(ok, message))
        advanced = {'rootEpoch':4, 'lineageEpoch':4, 'shardEpoch':3, 'retired':False}
        with tempfile.TemporaryDirectory() as temp, patch.object(vr_recover, 'chown'):
            rec.ev = Path(temp)

            def execute(service, *args):
                self.assertEqual(service, 'authority4')
                self.assertEqual(args[:3], ('ubft', 'signing-authority', 'advance-with-proof'))
                proofs = [rec.ev / p.removeprefix('/authority/') for p in args[args.index('--proof') + 1::2]]
                self.assertEqual([p.read_bytes() for p in proofs], [b'proof-2', b'proof-3', b'proof-4'])
                return SimpleNamespace(stdout=json.dumps(advanced))

            rec.exec = Mock(side_effect=execute)
            signing_scope = rec.advance_live_authority(4, rec.ev, historical, info)
            self.assertEqual(signing_scope, (4, 3))
            self.assertEqual(rec.fetch.call_args_list[-5].args,
                             ('root4', 'root', 'handoff', 'q3-activation', '--root-rpc', 'http://root', '--epoch', '4'))

            at_four = advanced | {'sessionIssued':True, 'reservedRound':20, 'responseRetained':True, 'signingKeyFingerprint':'fresh'}
            rising = at_four | {'reservedRound':21}
            rec.auth_status = Mock(side_effect=[at_four, rising | {'rootEpoch':3, 'shardEpoch':2},
                                               rising | {'sessionIssued':False}, rising | {'responseRetained':False}, rising])
            uc = {'rootEpoch':4, 'shardEpoch':3, 'signer':'root4', 'rootRound':402, 'shardRound':21}
            rec.verified_uc = Mock(return_value=uc)
            self.assertEqual(rec.observe_live_signing(4, 'root4', *signing_scope), (rising, uc))
            rec.verified_uc.assert_called_once_with(4, epoch=4, signer='root4')
            self.assertEqual(rec.auth_status.call_count, 5)

            rec.auth_status.side_effect = [at_four, rising]
            rec.verified_uc.return_value = uc | {'rootEpoch':3, 'shardEpoch':2}
            with self.assertRaisesRegex(AssertionError, 'live signing scope'):
                rec.observe_live_signing(4, 'root4', *signing_scope)

            configurations[3]['validators'] = []
            with self.assertRaisesRegex(AssertionError, 'shard configuration 3 names the replacement node and key'):
                rec.advance_live_authority(4, rec.ev, historical, info)

            switching = {'follower':False, 'switch':{'phase':'switching', 'epoch':3, 'target':4}, 'activeEpoch':3}
            joining.update(switching)
            self.assertIsNone(rec.recovery_epoch(1, scope, info, joining=4))
            joining.update(follower=True, switch={'phase':'following', 'epoch':4, 'target':4}, activeEpoch=4)
            historical = rec.recovery_epoch(1, scope, info, joining=4)
            self.assertEqual(historical, 3, 'the follower still holds the activation that installed shard epoch 2')
            advanced.update(rootEpoch=3, shardEpoch=2, retired=True)
            rec.fetch.reset_mock()
            rec.exec.reset_mock()
            rec.root_view = Mock(side_effect=[switching, joining])
            with self.assertRaisesRegex(ValueError, 'replacement authority .* was retired .* root epoch 4'):
                rec.advance_live_authority(4, rec.ev, historical, info)
            self.assertEqual(json.loads((rec.ev / 'authority-advanced.json').read_text()), advanced)
            self.assertEqual(rec.root_view.call_args_list, [unittest.mock.call(4), unittest.mock.call(4)])
            self.assertEqual([(call.args[0], call.args[1:3], call.args[-1]) for call in rec.fetch.call_args_list],
                             [('root4', ('root', 'handoff'), '4'),
                              *[('root4', ('q3', 'proof-envelope'), str(e)) for e in range(2, 5)]])
            rec.exec.assert_called_once()

    def test_recovery_reads_the_frozen_binding_at_one_finalized_block(self):
        make_words = lambda *words: b''.join(v.to_bytes(32, 'big') if isinstance(v, int) else v for v in words)
        block = '0x' + '11' * 32
        result = '0x' + '22' * 32
        frozen, newer = bytes.fromhex('33' * 32), bytes.fromhex('44' * 32)
        fresh = bytes.fromhex('02' + 'aa' * 32)
        member_binding = frozen
        delegated_key = fresh
        members = [9]

        def rpc(method, params):
            if method == 'eth_getBlockByNumber':
                self.assertEqual(params, ['finalized', False])
                return {'hash': block}
            self.assertEqual(params[1], {'blockHash': block, 'requireCanonical': True})
            data = params[0]['data']
            if data == ('openResult()',):
                return result
            if data == ('frozenMembers(bytes32)', result):
                return '0x' + make_words(32, 1, members[0], 7, 1, 1, frozen).hex()
            if data == ('positions(uint64)', '9'):
                self.assertEqual(params[0]['to'], 'custody')
                return '0x' + make_words(0, 0, 0, 0, 7, 0, 1, 1, 0).hex()
            self.assertEqual(data, ('delegation(uint64,uint64)', '9', '7'))
            return '0x' + (make_words(96, member_binding, 1, 0, 160, 0, 192, 0, 0, len(delegated_key)) + delegated_key.ljust(64, b'\0')).hex()

        read = lambda key, **kw: recovery_election.blocking_result(rpc, lambda *args: args, 'election', 9, key, **kw)
        self.assertEqual(read(None), result)
        self.assertEqual(read('0x' + '03' + 'aa' * 32), result)
        self.assertIsNone(read('0x' + fresh.hex()))
        member_binding = newer
        self.assertEqual(read('0x' + fresh.hex()), result, 'the new delegation does not change an already frozen old binding')
        members[0] = 10
        self.assertIsNone(read(None), 'an output omitting the recovering identity can proceed')
        result = '0x' + '00' * 32
        delegated_key = bytes.fromhex('03' + 'aa' * 32)
        self.assertEqual(read('0x' + fresh.hex(), custody='custody'), recovery_election.AWAIT_DELEGATION,
                         'a finalized zero open result can predate both the old-key election and the new delegation')
        delegated_key = fresh
        self.assertIsNone(read('0x' + fresh.hex(), custody='custody'))

    def test_recovery_retries_a_fence_that_appeared_during_the_cli(self):
        reads = iter([None, 'old-result', None])
        refused = SimpleNamespace(returncode=1, stderr="the open result froze identity 9's staged binding")
        done = SimpleNamespace(returncode=0, stderr='')
        run = Mock(side_effect=[refused, done])
        messages = []

        def wait(_, ready, limit):
            self.assertGreater(limit, 0)
            for _ in range(3):
                if ready():
                    return
            self.fail('election did not clear')

        with patch.object(recovery_election.time, 'sleep'):
            self.assertIs(recovery_election.recover_when_clear(lambda: next(reads), run, wait, messages.append), done)
        self.assertEqual(run.call_count, 2)
        self.assertEqual(len(messages), 1)
        self.assertIn('old-result', messages[0])

    def test_the_recovered_entity_runs_on_a_fresh_slot_only(self):
        compose = self.compose()
        services = vr_recover.recover_services(compose, 4, 2, '16Uiu2fresh', 2, 3, '/authority/current-trust.json', '0x' + 'ab'*32)
        self.assertEqual(sorted(services), ['authority4', 'root4', 'shard4', 'ureth4'])
        self.assertIn('./validator4/recover-2/ureth:/state', services['ureth4']['volumes'])
        entry = services['authority4']['entrypoint']
        value = lambda flag: entry[entry.index(flag) + 1]
        self.assertEqual((value('--node-id'), value('--root-epoch'), value('--shard-epoch'), value('--trust-base')),
                         ('16Uiu2fresh', '2', '3', '/authority/current-trust.json'))
        self.assertEqual(value('--registration-policy'), '/authority/registration.json')
        self.assertEqual(value('--execution-genesis-hash'), '0x' + 'ab'*32)
        for gone in ('--fence-provision-file', '--follow-root-activations', '--follow-client-credential'):
            self.assertNotIn(gone, entry)
        self.assertIn('--require-pos-policy', entry)
        self.assertEqual(services['authority4']['restart'], 'no')
        self.assertEqual(services['authority4']['network_mode'], 'service:pod4')
        self.assertIn('./validator4/recover-2/auth:/authority', services['authority4']['volumes'])
        self.assertIn('./validator4/recover-2/auth/pop:/pop:ro', services['root4']['volumes'])
        shard = services['shard4']
        self.assertEqual({v.split(':')[1]: v.split(':')[0] for v in shard['volumes']}['/state'], './validator4/recover-2/evm')
        self.assertIn('./validator4/recover-2/auth/client:/authority/client', shard['volumes'], 'the client endpoint only (#1554 review)')
        self.assertIn('./validator4/recover-2/auth/pop:/authority/pop', shard['volumes'], 'the note that it can vote, where the root reads it')
        self.assertNotIn('/authority', [v.split(':')[1] for v in shard['volumes']])
        self.assertIn('./validator4/recover-2/archive:/archive', shard['volumes'])
        follow = shard['entrypoint'][shard['entrypoint'].index('--follow-source') + 1].split(',')
        self.assertEqual(follow, [f'/dns4/shard{j}/tcp/9000/p2p/16Uiu2evm{j}' for j in (1, 2, 3)])
        # nothing of the old slot is mounted any more, and the other entities are untouched
        for svc in services.values():
            for volume in svc['volumes']:
                self.assertFalse(volume.startswith(('./validator4/auth', './validator4/evm', './validator4/archive', './validator4/ureth:')), volume)
        self.assertEqual(compose['services']['authority4']['volumes'][0], './validator4/auth:/authority')

    def test_the_override_is_part_of_every_compose_operation(self):
        compose = self.compose()
        with tempfile.TemporaryDirectory() as path:
            compose['name'] = 'tn-vc'
            gen = Path(path).resolve()/'tn-vc'; gen.mkdir()
            (gen/'compose.yaml').write_text(json.dumps(compose))
            self.assertEqual(vr_recover.authority_dir(gen, handoff_ops.load_compose(gen), 4), (gen/'validator4/auth').resolve())
            services = vr_recover.recover_services(compose, 4, 2, '16Uiu2fresh', 2, 3, '/network/trust-base.json', '0x00')
            (gen/handoff_ops.RECOVER_OVERRIDE).write_text(json.dumps({'services':services}))
            self.assertEqual(handoff_ops.compose_files(gen)[-2:], ['-f', str((gen/handoff_ops.RECOVER_OVERRIDE).resolve())])
            loaded = handoff_ops.load_compose(gen)
            self.assertEqual(vr_recover.authority_dir(gen, loaded, 4), (gen/'validator4/recover-2/auth').resolve())
            self.assertEqual(vr_recover.authority_dir(gen, loaded, 3), (gen/'validator3/auth').resolve())
            (gen/'validator4/recover-2').mkdir(parents=True)
            self.assertEqual(vr_recover.next_slot(gen, 4), 3)

    def test_genesis_identity_and_owner_key(self):
        import base64
        with tempfile.TemporaryDirectory() as path:
            gen = Path(path)
            (gen/'validator2/root').mkdir(parents=True)
            (gen/'network').mkdir()
            (gen/'vr-owner-keys').mkdir()
            (gen/'validator2/root/node-info.json').write_text(json.dumps({'nodeId':'16Uiu2root2'}))
            payee = bytes.fromhex('11'*20)
            rows = [{'stakingId':base64.b64encode((n).to_bytes(8, 'big')).decode(), 'rootNodeId':f'16Uiu2root{n}', 'evmNodeId':f'16Uiu2evm{n}',
                     'operatorPayee':base64.b64encode(payee if n == 2 else bytes(20)).decode()} for n in (1, 2)]
            (gen/'network/genesis-identities.json').write_text(json.dumps(rows))
            (gen/'vr-owner-keys/keys.json').write_text(json.dumps({'owners':[{'address':'0x' + '11'*20, 'privateKey':'0xkey'}]}))
            self.assertEqual(vr_recover.genesis_identity(gen, 2), (2, '0x' + '11'*20, '16Uiu2root2', '16Uiu2evm2'))
            self.assertEqual(vr_recover.owner_key(gen, {'pos':{'owner_keys':'vr-owner-keys'}}, '0x' + '11'*20), '0xkey')

    def test_the_stage_runs_after_vr_pos_advance(self):
        import rehearse
        names = [n for n, _ in rehearse.VR_STAGES]
        self.assertEqual(names[:3], ['vr-pos-publish', 'vr-pos-advance', 'vr-pos-recover'])
        self.assertTrue(hasattr(rehearse.Rehearsal, 'vr_pos_recover'))

    def test_the_late_joiner_runs_after_two_handoffs_with_the_containers_shard_command(self):
        """#1309: vr-late-joiner follows vr-pos-recover (root epoch 3) and starts the joiner as the validator container does: `restore` from
        the pin, without --follow-source and without a paired root."""
        import rehearse
        import vr_late_joiner
        names = [n for n, _ in rehearse.VR_STAGES]
        self.assertEqual(names[names.index('vr-pos-recover') + 1], 'vr-late-joiner')
        self.assertTrue(hasattr(rehearse.Rehearsal, 'vr_late_joiner'))
        entry = ['ubft', 'shard-node', 'run', '--home', '/state', '--follow-source', '/dns4/shard1/tcp/9000/p2p/x',
                 '--paired-activation-rpc', 'http://127.0.0.1:1', '--q3-lane']
        out = vr_late_joiner.restore_entry(entry, '0x' + 'ab'*32)
        self.assertEqual(out[:3], ['ubft', 'shard-node', 'restore'])
        self.assertNotIn('--follow-source', out)
        self.assertNotIn('--paired-activation-rpc', out)
        self.assertEqual(out[-6:], ['--tip-uc', '/state/tip.uc.cbor', '--tip-tr', '/state/tip.tr.cbor', '--trust-body-id', '0x' + 'ab'*32])
        self.assertIn('--q3-lane', out)
        self.assertEqual(entry[2], 'run', 'the cloned entry is not changed in place')

    def test_the_late_joiner_runs_the_release_ureth_vector_and_its_exit_follows(self):
        """#1321/#1316: the joiner's execution client is the container's (its own arguments, then ureth-flags.txt unchanged), and vr-joiner-exit
        follows vr-late-joiner."""
        import rehearse
        import vr_late_joiner
        names = [n for n, _ in rehearse.VR_STAGES]
        self.assertEqual(names[names.index('vr-late-joiner') + 1], 'vr-joiner-exit')
        self.assertTrue(hasattr(rehearse.Rehearsal, 'vr_joiner_exit'))
        clone = ['/bin/sh', '-c', 'x', 'ureth', 'unicity-reth', 'node', '--datadir', '/state', '--log.file.max-files', '0',
                 '--engine.persistence-threshold', '64', '--builder.gaslimit', '30000000', '--unicity.fee-collector', '0xfe', '--unicity.max-gas=9']
        shipped = ['--unicity.max-gas=9', '--unicity.fee-collector=0xfe']
        self.assertEqual(vr_late_joiner.release_ureth_entry(clone, shipped), clone[:10] + shipped,
                         'a release without the builder gas limit makes the joiner run without it, as the container would')
        self.assertEqual(vr_late_joiner.max_gap({10: 100, 11: 110, 12: 150, 13: 160}), (40, 11))
        self.assertEqual(vr_late_joiner.max_gap({10: 100}), (0, None))


    def test_the_finalizer_stage_follows_the_join_and_counts_the_race(self):
        """#1323: vr-finalizer runs after the joiner's stages; its summary counts each kind, the reverts and the gas of every transaction but
        the first successful one of its kind."""
        import rehearse
        import vr_late_joiner
        names = [n for n, _ in rehearse.VR_STAGES]
        self.assertEqual(names[names.index('vr-joiner-exit') + 1], 'vr-finalizer')
        self.assertTrue(hasattr(rehearse.Rehearsal, 'vr_finalizer'))
        tx = lambda kind, status, gas: {'result': '0xr', 'kind': kind, 'status': status, 'gasUsed': gas}
        out = vr_late_joiner.publication_summary([tx('finalizeCandidate', '0x1', 100), tx('finalizeCandidate', '0x0', 30),
                                                  tx('finalizeCandidate', '0x0', 31), tx('VR.publish', '0x1', 900), tx('VR.publish', '0x1', 890)])
        self.assertEqual(out['0xr'], {'finalizeCandidate': 3, 'finalizeReverted': 2, 'VR.publish': 2, 'publishReverted': 0,
                                      'gas': 1951, 'wastedGas': 951})

    def test_finalizer_after_run_ignores_previous_result_transactions(self):
        import vr_late_joiner
        old = {'result': '0xold', 'kind': 'VR.publish', 'status': '0x0', 'gasUsed': 80}
        fresh = {'result': '0xnew', 'kind': 'VR.publish', 'status': '0x1', 'gasUsed': 100}
        summary = vr_late_joiner.publication_summary([old, fresh], exclude={'0xold'})
        self.assertEqual(set(summary), {'0xnew'})
        self.assertEqual(summary['0xnew']['wastedGas'], 0)

# The execution client's arguments that are the node's own: its data directory, key, JWT and listeners, and the local RPC surface. Every
# other argument binds it to the chain and must be the genesis ureths' (#1321).
LOCAL_URETH_FLAGS = frozenset({'--chain', '--datadir', '--p2p-secret-key', '--authrpc.jwtsecret', '--authrpc.addr', '--authrpc.port',
                               '--http.addr', '--http.port', '--http.api', '--addr', '--port', '--trusted-peers'})
URETH_SWITCHES = frozenset({'--http', '--ipcdisable', '--disable-discovery', '--unicity.archive-state-proofs', '--unicity.no-proof-source'})


def ureth_flags(entry):
    """{flag: value} of a `unicity-reth node ...` argument vector in either spelling (a switch maps to None)."""
    args = [str(x) for x in entry]
    args = args[args.index('node') + 1:]
    out, i = {}, 0
    while i < len(args):
        name, eq, value = args[i].partition('=')
        if not name.startswith('--'):
            raise ValueError(f'stray ureth argument {args[i]!r}')
        if name in out:
            raise ValueError(f'ureth {name} given twice')
        if eq or name in URETH_SWITCHES:
            out[name] = value if eq else None
        else:
            out[name], i = args[i + 1], i + 1
        i += 1
    return out


class JoinerUrethFlags(unittest.TestCase):
    """#1321: the validator container's ureth runs the genesis ureths' vector, from the same source (vr_genesis.ureth_runtime_flags)."""
    PROFILE = ['--unicity.network-id=3', '--unicity.chain-id=496562270', '--unicity.max-gas=180944254', '--txpool.max-tx-gas=60000000',
               '--unicity.genesis-commitment=0x' + '4e'*32]
    MAX_GAS = 180944254

    def joiner_and_genesis(self, shipped):
        import vr_genesis
        images = {role:'sha256:' + '0'*64 for role in ('node', 'rpc', 'signer', 'guard')}
        compose = generate.topology(Path('test'), 4, {'root':['r']*4, 'evm':['s']*4}, images, '', ureth_flags=self.PROFILE,
                                    max_gas=self.MAX_GAS, vr_pos=True)
        with tempfile.TemporaryDirectory() as d:
            release = Path(d)
            (release/'ureth-flags.txt').write_text(shipped(vr_genesis) + '\n')
            with patch.object(validator, 'RELEASE', release), patch.object(validator, 'HOME', Path('/data')):
                joiner = validator.ureth_command({'ports':[27652, 29252, 31452]}, 1)
                self.assertEqual(joiner[0], validator.BINARIES['unicity-reth'])
        return ureth_flags(joiner), {i: ureth_flags(compose['services'][f'ureth{i}']['entrypoint']) for i in range(1, 5)}

    def test_the_joiner_runs_the_genesis_ureth_vector(self):
        joiner, genesis = self.joiner_and_genesis(lambda g: ' '.join(g.ureth_runtime_flags(self.PROFILE, self.MAX_GAS)))
        self.assertEqual(joiner['--builder.gaslimit'], str(self.MAX_GAS))
        for i, flags in genesis.items():
            self.assertEqual({k: v for k, v in joiner.items() if k not in LOCAL_URETH_FLAGS},
                             {k: v for k, v in flags.items() if k not in LOCAL_URETH_FLAGS}, f'ureth{i}')
            self.assertEqual(flags['--builder.gaslimit'], str(self.MAX_GAS))

    def test_a_release_without_the_builder_gas_limit_differs(self):
        """The release of tn-public-20261127b: the certified vector and the fee collector only. The comparison names the missing flags."""
        joiner, genesis = self.joiner_and_genesis(lambda g: ' '.join(self.PROFILE) + f' --unicity.fee-collector={g.FEE_COLLECTOR}')
        missing = {k for k in genesis[1].keys() - joiner.keys() if k not in LOCAL_URETH_FLAGS}
        self.assertEqual(missing, {'--builder.gaslimit', '--engine.persistence-threshold'})

    def test_the_joiner_runs_the_generation_s_proof_window(self):
        """#1321/#1322: the bounded retention is one value. The container restates it (vr_genesis is not shipped with the image), so the two are
        held equal here, and a joiner runs the window and the pruning distances of the ureths it replaces."""
        import vr_genesis
        self.assertEqual(validator.PROOF_WINDOW, vr_genesis.EVM_PROOF_WINDOW)
        joiner, genesis = self.joiner_and_genesis(lambda g: ' '.join(g.ureth_runtime_flags(self.PROFILE, self.MAX_GAS)))
        self.assertEqual(joiner['--rpc.eth-proof-window'], genesis[1]['--rpc.eth-proof-window'])
        for flag in ('--prune.account-history.distance', '--prune.storage-history.distance'):
            self.assertEqual(joiner[flag], genesis[1][flag], flag)
        self.assertNotIn('--unicity.archive-state-proofs', joiner, 'the old flag keeps state forever and refuses any pruning')

    def test_the_generator_refuses_a_compose_that_does_not_run_the_shipped_vector(self):
        import vr_genesis
        images = {role:'sha256:' + '0'*64 for role in ('node', 'rpc', 'signer', 'guard')}
        compose = generate.topology(Path('test'), 4, {'root':['r']*4, 'evm':['s']*4}, images, '', ureth_flags=self.PROFILE,
                                    max_gas=self.MAX_GAS, vr_pos=True)
        with tempfile.TemporaryDirectory() as d:
            shipped = Path(d)/'ureth-flags.txt'
            shipped.write_text(' '.join(vr_genesis.ureth_runtime_flags(self.PROFILE, self.MAX_GAS)) + '\n')
            generate.check_shipped_ureth_flags(compose, shipped, 4)
            shipped.write_text(' '.join(vr_genesis.ureth_runtime_flags(self.PROFILE, self.MAX_GAS + 1)) + '\n')
            with self.assertRaisesRegex(RuntimeError, 'does not run the shipped ureth-flags.txt vector'):
                generate.check_shipped_ureth_flags(compose, shipped, 4)


class LeavingValidator(unittest.TestCase):
    """#1316: once the identity left, the node container sends no election transactions and stops advancing its retired authority."""

    def run_participate(self, *, status, publish_out, rounds=3, member=False, advance_retired=None, retirement=None):
        halted = SimpleNamespace(n=0)

        def wait(_):
            halted.n += 1
            return halted.n > rounds
        calls = []

        def command(*args, **kw):
            calls.append(args)
            return SimpleNamespace(returncode=0, stdout=publish_out, stderr='')

        def rpc(url, method, params, evm=True):
            if method == 'eth_getBlockByNumber':
                return {'hash': '0xgen' if params[0] == '0x0' else '0xfin'}
            if method == 'eth_call':
                return '0x' + '11'*32
            return {'activeEpoch': 5, 'switch': None}
        with tempfile.TemporaryDirectory() as d, patch.object(validator, 'HOME', Path(d)), \
                patch.object(validator, 'RELEASE', Path(d)), patch.object(validator, 'command', command), \
                patch.object(validator, 'rpc', rpc), patch.object(validator, 'authority_status', return_value=status), \
                patch.object(validator, 'advance', return_value=advance_retired) as advance, \
                patch.object(validator, 'local_status', return_value=SimpleNamespace(stdout=json.dumps({
                    'rootEpoch': 5, 'identity': 'found', 'member': member,
                }))), patch('builtins.print') as printed:
            (Path(d)/'deployment.json').write_text(json.dumps({'election': '0xe1'}))
            (Path(d)/'manifest.json').write_text(json.dumps({'genesis_hash': '0xgen'}))
            (Path(d)/'join.json').write_text(json.dumps({'phase': 'activated'}))
            (Path(d)/'shard-active.json').write_text(json.dumps({'rootEpoch': 4}))
            validator.participate(SimpleNamespace(wait=wait), retirement=retirement)
        return calls, advance, [c.args[0] for c in printed.call_args_list if c.args]

    def test_a_retired_authority_is_not_advanced_again_and_said_once(self):
        retired = {'retired': True, 'lineageEpoch': 5, 'rootEpoch': 4, 'sessionIssued': False}
        gate = 'no election transactions: identity 5 requested retirement: it leaves at the next election'
        calls, advance, said = self.run_participate(status=retired, publish_out=gate + '\n')
        advance.assert_not_called()
        self.assertEqual(len(calls), 3, 'pos-publish still runs each round (the gate is the chain state, read at the certified block)')
        self.assertEqual(said.count(gate), 1, 'an unchanged gate is reported once')
        self.assertEqual(sum('retired this authority' in s for s in said), 1, said)

    def test_an_intended_member_retirement_is_reported_as_an_error_once(self):
        retired = {'retired': True, 'lineageEpoch': 5, 'rootEpoch': 4, 'sessionIssued': False}
        _, advance, said = self.run_participate(status=retired, publish_out='', member=True)
        advance.assert_not_called()
        self.assertEqual(sum(s.startswith('ERROR:') and 'unexpectedly retired' in s for s in said), 1, said)

    def test_retirement_is_checked_on_the_poll_that_advances(self):
        active = {'retired': False, 'lineageEpoch': 4, 'rootEpoch': 4, 'sessionIssued': True}
        _, advance, said = self.run_participate(status=active, publish_out='', rounds=1, member=True, advance_retired=5)
        advance.assert_called_once()
        self.assertTrue(any(s.startswith('ERROR:') and 'identity remains in the committee' in s for s in said), said)

    def test_an_unconfirmed_departure_is_reported_loudly(self):
        retired = {'retired': True, 'lineageEpoch': 5, 'rootEpoch': 4, 'sessionIssued': False}
        _, _, said = self.run_participate(status=retired, publish_out='', member=None)
        self.assertEqual(sum(s.startswith('ERROR:') and 'could not confirm' in s for s in said), 1, said)

    def test_only_confirmed_exclusion_requests_the_retired_reader(self):
        retired = {'retired': True, 'lineageEpoch': 5, 'rootEpoch': 4, 'sessionIssued': False}
        for member in (False, True, None):
            with self.subTest(member=member):
                retirement = validator.threading.Event()
                self.run_participate(status=retired, publish_out='', member=member, retirement=retirement)
                self.assertEqual(retirement.is_set(), member is False)

        active = {'retired': False, 'lineageEpoch': 4, 'rootEpoch': 4, 'sessionIssued': True}
        retirement = validator.threading.Event()
        self.run_participate(status=active, publish_out='', rounds=1, member=False, advance_retired=5, retirement=retirement)
        self.assertTrue(retirement.is_set())

    def test_a_new_epoch_is_verified_once_more(self):
        calls, advance, _ = self.run_participate(status={'retired': True, 'lineageEpoch': 4, 'rootEpoch': 4, 'sessionIssued': False},
                                                 publish_out='', rounds=1)
        advance.assert_called_once_with(5, root=validator.ROOT, member=None, retired_ok=True)

    def test_a_member_still_advances(self):
        calls, advance, _ = self.run_participate(status={'retired': False, 'lineageEpoch': 4, 'rootEpoch': 4, 'sessionIssued': True},
                                                 publish_out='', rounds=1)
        advance.assert_called_once()

    def test_the_claim_waits_for_the_election_lock_keeps_its_log_and_says_the_containers_can_stop(self):
        locks = []

        @validator.contextlib.contextmanager
        def lock(name, wait=False, waiting=None):
            locks.append((name, wait, bool(waiting)))
            yield

        def stream(args, path, timeout):
            Path(path).write_text(f'attempt rc {rc}\nrc={rc}\n')
            return rc
        for rc in (0, 1, 'timeout'):
            with tempfile.TemporaryDirectory() as d, patch.object(validator, 'HOME', Path(d)), patch.object(validator, 'lock', lock), \
                    patch.object(validator, 'stream', side_effect=stream) as streamed, patch('builtins.print') as printed, \
                    patch.object(validator, 'command', return_value=SimpleNamespace(returncode=0)):
                a = SimpleNamespace(yes=True, claim=True, check_stop=False)
                if rc:
                    with self.assertRaises(RuntimeError) as raised:
                        validator.leave(a, {})
                    self.assertIn('exit-logs', str(raised.exception), 'a failed or timed-out claim names its log')
                    if rc == 'timeout':
                        self.assertIn('timed out', str(raised.exception))
                else:
                    validator.leave(a, {})
                self.assertEqual(streamed.call_args.args[0], [validator.BINARIES['ubft'], 'validator', 'claim'])
                logs = list((Path(d)/'exit-logs').iterdir())
                self.assertEqual(len(logs), 1)
                stop = any(validator.STOP_CONTAINERS in str(c.args[0]) for c in printed.call_args_list if c.args)
                self.assertEqual(stop, rc == 0, 'only a successful claim says the containers can be stopped')
        self.assertIn(('.tx.lock', True, True), locks, 'the claim waits for an election transaction in flight, and says so')

    def test_the_containers_can_stop_only_when_the_check_succeeds(self):
        """#1493: after the claim and on its own; a failed check says to keep them running, and the claim itself stands."""
        @validator.contextlib.contextmanager
        def lock(name, wait=False, waiting=None):
            yield
        for claim in (True, False):
            for rc in (0, 1):
                with self.subTest(claim=claim, rc=rc), tempfile.TemporaryDirectory() as d, patch.object(validator, 'HOME', Path(d)), \
                        patch.object(validator, 'lock', lock), patch.object(validator, 'stream', return_value=0) as streamed, \
                        patch.object(validator, 'command', return_value=SimpleNamespace(returncode=rc)) as run, patch('builtins.print') as printed:
                    a = SimpleNamespace(yes=claim, claim=claim, check_stop=not claim)
                    if rc:
                        with self.assertRaisesRegex(RuntimeError, 'keep the node and authority containers running'):
                            validator.leave(a, {})
                    else:
                        validator.leave(a, {})
                    self.assertEqual(list(run.call_args.args), [validator.BINARIES['ubft'], 'validator', 'exit', '--check-stop', '--root-rpc',
                                                                validator.ROOT, '--execution', validator.EXECUTION, '--trust-base',
                                                                validator.RELEASE/'trust-base.json'])
                    self.assertEqual(streamed.called, claim, 'the check alone sends no transaction')
                    stop = any(validator.STOP_CONTAINERS in str(c.args[0]) for c in printed.call_args_list if c.args)
                    self.assertEqual(stop, rc == 0)

    def test_the_claim_output_streams_into_its_log_and_a_timeout_is_logged(self):
        """#1323: each line is printed and logged as it comes; a timeout kills the run and still leaves the log, ending rc=timeout."""
        with tempfile.TemporaryDirectory() as d, patch.object(validator, 'HOME', Path(d)), patch('builtins.print') as printed:
            log = Path(d)/'claim.log'
            self.assertEqual(validator.stream(['sh', '-c', 'echo previewing; echo claimed 100 UCT >&2; exit 0'], log, timeout=30), 0)
            self.assertEqual(log.read_text(), 'previewing\nclaimed 100 UCT\nrc=0\n')
            self.assertEqual([c.args[0] for c in printed.call_args_list], ['previewing\n', 'claimed 100 UCT\n'])
            self.assertEqual(validator.stream(['sh', '-c', 'exit 3'], log, timeout=30), 3)
            self.assertEqual(log.read_text(), 'rc=3\n')
            self.assertEqual(validator.stream(['sh', '-c', 'echo waiting for maturity; exec sleep 30'], log, timeout=0.5), 'timeout')
            self.assertEqual(log.read_text(), 'waiting for maturity\nrc=timeout\n')

    def test_a_claim_holding_the_lock_is_reported_once_not_as_errno_11(self):
        """#1323: while `exit --claim` holds .tx.lock the participation loop skips the election step quietly (one line), and still advances."""
        @validator.contextlib.contextmanager
        def held(name, wait=False, waiting=None):
            raise BlockingIOError(11, 'Resource temporarily unavailable')
            yield
        with patch.object(validator, 'lock', held):
            calls, advance, said = self.run_participate(status={'retired': False, 'lineageEpoch': 4, 'rootEpoch': 4, 'sessionIssued': True},
                                                        publish_out='', rounds=4)
        self.assertEqual(calls, [], 'nothing is sent while the claim holds the lock')
        self.assertFalse(any('Errno' in s for s in said), said)
        self.assertEqual(sum('holds the transaction lock' in s for s in said), 1, said)
        self.assertEqual(advance.call_count, 4, 'the authority is still advanced')

    def test_an_unchanged_finalizer_turn_is_reported_once(self):
        turn = 'result 11 is ready: identity 3 is finalizer rank 2 and finalizes from chain time 2026-11-27T10:00:00Z if no lower rank has by then'
        _, _, said = self.run_participate(status={'retired': False, 'lineageEpoch': 5, 'rootEpoch': 5, 'sessionIssued': True},
                                          publish_out=turn + '\n', rounds=4)
        self.assertEqual(said.count(turn), 1, said)


class JoinInOneRun(unittest.TestCase):
    """Join applies once and refreshes a pending authority if an earlier result excluded it."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        d = Path(self.dir.name)
        self.patches = [patch.object(validator, 'HOME', d), patch.object(validator, 'RELEASE', d/'release'),
                        patch.object(validator, 'CONFIG', d/'validator.json')]
        for x in self.patches:
            x.start()
        (d/'release').mkdir()
        (d/'release'/'vr-deployment.json').write_text(json.dumps({'networkWord': '0x' + 'aa'*32}))
        (d/'release'/'manifest.json').write_text(json.dumps({'chain_id': 3}))
        (d/'release'/'deployment.json').write_text(json.dumps({'election': '0xe1'}))
        (d/'authority').mkdir()
        (d/'authority'/'node-info.json').write_text(json.dumps({'nodeId': 'evm-node', 'sigKey': '0xab'}))
        (d/'node-slot').write_text('1\n')
        (d/'validator.json').write_text(json.dumps({'evmAuthority': {'socket': 'x'}, 'payee': '0xpay'}))
        (d/'authority-scope.json').write_text(json.dumps({'rootEpoch': 3, 'shardEpoch': 4}))
        (d/'join.json').write_text(json.dumps({'phase': 'applying'}))
        self.home = d

    def tearDown(self):
        for x in self.patches:
            x.stop()
        self.dir.cleanup()

    def test_apply_runs_once_with_the_pin_template(self):
        calls = []

        def command(binary, *args, **kw):
            self.assertEqual(binary, 'handoff-ubft')
            calls.append(args)
            if args[:2] == ('validator', 'apply'):
                template = json.loads(Path(args[args.index('--pin-pos-policy') + 1]).read_text())
                self.assertEqual(template, {'network': '0x' + 'aa'*32, 'chainId': 3, 'election': '0xe1'}, 'the template names no id')
                cfg = json.loads((self.home/'validator.json').read_text())
                (self.home/'validator.json').write_text(json.dumps({**cfg, 'id': 5}))
            return SimpleNamespace(returncode=0, stdout='', stderr='')

        class Stop(Exception):
            pass
        with patch.object(validator, 'command', command), patch.object(validator, 'authority_status', return_value={'enrollmentComplete': False}), \
                patch.object(validator, 'wait_for', side_effect=Stop):
            with self.assertRaises(Stop):
                validator.join(SimpleNamespace(yes=True), {})
        applies = [c for c in calls if c[:2] == ('validator', 'apply')]
        self.assertEqual(len(applies), 1, 'register, bond and delegation in one run')
        self.assertEqual(json.loads((self.home/'join.json').read_text()), {'phase': 'electing', 'id': 5})
        self.assertFalse(any(c[:2] == ('signing-authority', 'pos-policy') for c in calls), 'apply pins the policy itself')

    def test_the_bond_is_one_unit_unless_chosen_and_survives_a_rerun(self):
        class Stop(Exception):
            pass
        for given, recorded, amount in ((None, None, None), (300, None, 300), (None, 300, 300), (200, 300, 200)):
            with self.subTest(given=given, recorded=recorded):
                calls, balances = [], [((amount or 100) + 1) * 10**18 - 1, ((amount or 100) + 1) * 10**18]
                (self.home/'join.json').write_text(json.dumps({'phase': 'waiting-funding', **({'bond': recorded} if recorded else {})}))

                def command(*args, **kw):
                    calls.append(args)
                    self.assertEqual(json.loads((self.home/'join.json').read_text()), {'phase': 'applying', **({'bond': amount} if amount else {})})
                    raise Stop

                def wait_for(_description, value, limit=None):
                    self.assertFalse(value(), 'bond and gas are not covered yet')
                    self.assertTrue(value())
                with patch.object(validator, 'command', command), patch.object(validator, 'wait_for', wait_for), \
                        patch.object(validator, 'rpc', side_effect=lambda *_: hex(balances.pop(0))):
                    with self.assertRaises(Stop):
                        validator.join(SimpleNamespace(yes=True, bond=given), {})
                (args,) = calls
                self.assertEqual(args[args.index('--bond') + 1] if '--bond' in args else None, amount and amount * 10**18)

    def test_a_chosen_bond_follows_the_generations_vote_unit_and_minimum(self):
        class Stop(Exception):
            pass
        release = self.home/'plan-release'
        release.mkdir()
        governed = {'pos': {'bondUnit': str(10 * 10**18), 'minBond': str(100 * 10**18)}}
        for plan, bond, accepted in ((governed, 110, True), (governed, 105, False), (governed, 90, False),
                                     (None, 200, True), (None, 110, False)):
            with self.subTest(plan=bool(plan), bond=bond), patch.object(validator, 'RELEASE', release), \
                    patch.object(validator, 'wait_for', side_effect=Stop):
                (release/'vr-input.json').unlink(missing_ok=True)
                if plan:
                    (release/'vr-input.json').write_text(json.dumps(plan))
                (self.home/'join.json').unlink(missing_ok=True)
                with self.assertRaisesRegex(*((Stop, '') if accepted else (ValueError, '--bond is at least'))):
                    validator.join(SimpleNamespace(yes=True, bond=bond), {})
                self.assertEqual((self.home/'join.json').exists(), accepted, 'a refused bond records nothing')

    def test_a_plan_without_a_minimum_and_stake_above_the_voting_ceiling(self):
        class Stop(Exception):
            pass
        release = self.home/'plan-release'
        release.mkdir()
        unit_only = {'qualityProfile': 1, 'pos': {'bondUnit': str(10 * 10**18), 'maxVotingStake': str(200 * 10**18)}}
        for bond, noted in ((10, False), (200, False), (210, True)):
            with self.subTest(bond=bond), patch.object(validator, 'RELEASE', release), patch.object(validator, 'wait_for', side_effect=Stop), \
                    patch('builtins.print') as said:
                (release/'vr-input.json').write_text(json.dumps(unit_only))
                (self.home/'join.json').unlink(missing_ok=True)
                with self.assertRaises(Stop):   # accepted: one unit is the minimum
                    validator.join(SimpleNamespace(yes=True, bond=bond), {})
                self.assertEqual(any('does not count for voting' in str(c) for c in said.call_args_list), noted)

    def test_governed_join_reads_the_live_stake_values(self):
        release = self.home/'plan-release'
        release.mkdir()
        (release/'deployment.json').write_text(json.dumps({'registry': '0x1234', 'qualityProfile': 1}))
        (release/'vr-input.json').write_text(json.dumps({'qualityProfile': 1, 'pos': {
            'bondUnit': str(10 * 10**18), 'minBond': str(100 * 10**18), 'maxVotingStake': str(200 * 10**18)}}))
        (self.home/'join.json').unlink()
        policy = [0] * 38
        policy[18:21] = [v * 10**18 for v in (10, 120, 150)]
        raw = '0x' + ''.join(f'{word:064x}' for word in policy)
        with patch.object(validator, 'RELEASE', release), patch.object(validator, 'rpc', return_value=raw) as rpc:
            self.assertEqual(validator.bond_terms(), (10, 120, 150))
            rpc.assert_called_once_with(validator.RPC, 'eth_call', [{'to': '0x1234', 'data': '0x42e822d4'}, 'latest'])
            with self.assertRaisesRegex(ValueError, 'at least 120'):
                validator.join(SimpleNamespace(yes=True, bond=110), {})
            with patch.object(validator, 'wait_for', side_effect=RuntimeError), self.assertRaises(RuntimeError):
                validator.join(SimpleNamespace(yes=True, bond=None), {})
            self.assertEqual(json.loads((self.home/'join.json').read_text())['bond'], 120)
            rpc.return_value = '0x'
            with self.assertRaisesRegex(ValueError, 'quality policy'):
                validator.bond_terms()

    def test_join_checks_the_minimum_again_before_applying(self):
        for phase in ('waiting-funding', 'applying'):
            with self.subTest(phase=phase):
                progress = self.home/'join.json'
                progress.write_text(json.dumps({'phase': phase, 'bond': 100}))
                terms = (10, 100, 200) if phase == 'waiting-funding' else (10, 120, 200)

                def funded(description, check):
                    self.assertEqual(description, 'funding')
                    self.assertTrue(check())
                    policy.return_value = (10, 120, 200)

                with patch.object(validator, 'bond_terms', return_value=terms) as policy, \
                        patch.object(validator, 'wait_for', side_effect=funded), \
                        patch.object(validator, 'rpc', return_value=hex(101 * 10**18)), \
                        patch.object(validator, 'command') as command:
                    with self.assertRaisesRegex(ValueError, '100 UCT.*current minimum of 120 UCT'):
                        validator.join(SimpleNamespace(yes=True), {})
                    command.assert_not_called()
                self.assertEqual(json.loads(progress.read_text())['phase'], phase)

    def test_the_bond_of_a_started_join_is_fixed(self):
        for phase in ('applying', 'electing', 'activation', 'activated'):
            for recorded in (None, 300):
                (self.home/'join.json').write_text(json.dumps({'phase': phase, **({'bond': recorded} if recorded else {})}))
                with self.subTest(phase=phase, recorded=recorded), patch.object(validator, 'command') as command:
                    with self.assertRaisesRegex(ValueError, f'already bonds {recorded or 100} UCT'):
                        validator.join(SimpleNamespace(yes=True, bond=200), {})
                    command.assert_not_called()

    def test_the_chosen_bond_stays_recorded_after_applying(self):
        class Stop(Exception):
            pass
        (self.home/'join.json').write_text(json.dumps({'phase': 'applying', 'bond': 300}))
        cfg = json.loads((self.home/'validator.json').read_text())
        (self.home/'validator.json').write_text(json.dumps({**cfg, 'id': 5}))
        with patch.object(validator, 'command'), patch.object(validator, 'wait_for', side_effect=Stop), self.assertRaises(Stop):
            validator.join(SimpleNamespace(yes=True, bond=300), {})
        self.assertEqual(json.loads((self.home/'join.json').read_text()), {'phase': 'electing', 'id': 5, 'bond': 300})

    def rejoin(self, *, status, returncode=0, certified=False, waits=(), stop=False, interrupt=False, **options):
        """join on a volume that was a validator before. `status` is what `validator status` answers first, `waits` the states (overrides of a
        validator that signs) before it signs; with stop the operator ends the command after them, with interrupt right after apply is done."""
        (self.home/'shard-active.json').write_text('{"rootEpoch":4}')
        (self.home/'authority.json').unlink(missing_ok=True)
        (self.home/'network.json').write_text('{}')
        (self.home/'checkpoint-root-signing-id').write_text('store\n')
        if certified:
            (self.home/'checkpoint-start.json').write_text('{}')
        signing = {'authority': {'retired': False, 'sessionIssued': True, 'rootEpoch': 5}, 'member': True, 'duty': {'ready': True},
                   'root': {'activeEpoch': 5, 'signingStoreId': 'store'}}
        reports, calls, seen = [status], [], []
        now = {**signing}

        def command(*args, **kw):
            calls.append(args)
            if interrupt:
                raise KeyboardInterrupt
            return SimpleNamespace(returncode=returncode)

        def wait_for(_description, value, limit=None):
            for state in waits:
                now.update({**signing, **state})
                self.assertFalse(value(), state)
                seen.append(state)
            if stop:
                raise KeyboardInterrupt
            now.update(signing)
            self.assertTrue(value())
            seen.append(signing)
        with patch.object(validator, 'active_file', return_value=self.home/'shard-active.json'), patch.object(validator, 'command', command), \
                patch.object(validator, 'local_status', side_effect=lambda *_: SimpleNamespace(stdout=json.dumps(
                    reports.pop(0) if reports else {'member': now['member']}))), \
                patch.object(validator, 'authority_status', side_effect=lambda *_: now['authority']), \
                patch.object(validator, 'sync_checkpoint_authority', side_effect=lambda *_: now['authority']), \
                patch.object(validator, 'live_checkpoint_duty', side_effect=lambda: now['duty']), \
                patch.object(validator, 'root_status', side_effect=lambda: now['root']), \
                patch.object(validator, 'wait_for', wait_for), patch.object(validator, 'show_status') as shown:
            validator.join(SimpleNamespace(yes=True, **options), {})
        shown.assert_called_once()
        self.waited = seen
        return calls

    def test_join_brings_a_removed_validator_back(self):
        removed = {'member': False, 'nextStep': 'it can apply again now'}
        (args,) = self.rejoin(status=removed)
        self.assertEqual(args[:4], ('handoff-ubft', 'validator', 'apply', '--pin-pos-policy'))
        self.assertEqual(args[5:], ('--root-rpc', validator.ROOT))
        (args,) = self.rejoin(status=removed, resume_paused=True)
        self.assertEqual(args[5:], ('--root-rpc', validator.ROOT, '--resume-paused'))
        (args,) = self.rejoin(status=removed, certified=True)
        self.assertEqual(args[5:], ('--root-rpc', validator.ROOT, '--follower-until-elected'))
        with self.assertRaisesRegex(RuntimeError, 'did not apply again'):
            self.rejoin(status=removed, returncode=1)

    def test_a_return_is_complete_only_when_the_validator_can_sign(self):
        removed = {'member': False, 'nextStep': 'it can apply again now'}
        still = {'activeEpoch': 5, 'signingStoreId': 'store', 'follower': True}
        waits = [{'authority': {'retired': True, 'sessionIssued': False, 'rootEpoch': 4}}, {'member': False}, {'root': None}, {'root': still},
                 {'root': {'activeEpoch': 6, 'signingStoreId': 'store'}}]
        self.rejoin(status=removed, waits=waits)
        self.assertEqual(len(self.waited), len(waits) + 1)
        # a checkpoint volume is a follower until the node restarted it as a voter on its own store
        self.rejoin(status=removed, certified=True, waits=[*waits, {'duty': None}, {'root': {'activeEpoch': 5, 'signingStoreId': 'other'}}])
        self.assertEqual(len(self.waited), len(waits) + 3)

    def test_a_stopped_join_goes_on_waiting_for_the_return(self):
        with self.assertRaises(KeyboardInterrupt):
            self.rejoin(status={'member': False, 'nextStep': 'it can apply again now'}, waits=[{'member': False}], stop=True)
        applied = {'member': False}     # both transactions are mined: there is no next step
        self.assertEqual(self.rejoin(status=applied, waits=[{'member': False}]), [])
        self.assertEqual(len(self.waited), 2)
        self.assertEqual(self.rejoin(status={'member': True}), [])
        self.assertEqual(self.waited, [], 'the return is complete')

    def test_a_join_interrupted_around_apply_goes_on_waiting(self):
        # the application is mined, and join ended before it saw apply succeed: there is no next step, and the authority is still retired
        retired = {'authority': {'retired': True, 'sessionIssued': False, 'rootEpoch': 4}, 'member': False}
        for ended, how in ((KeyboardInterrupt, {'interrupt': True}), (RuntimeError, {'returncode': 1})):
            with self.subTest(ended=ended):
                with self.assertRaises(ended):
                    self.rejoin(status={'member': False, 'nextStep': 'it can apply again now'}, **how)
                self.assertEqual(self.rejoin(status={'member': False}, waits=[retired]), [], 'nothing is sent again')
                self.assertEqual(len(self.waited), 2)
                self.assertFalse((self.home/'returning').exists())

    def test_an_existing_identity_takes_no_bond(self):
        with self.assertRaisesRegex(ValueError, 'keeps the stake it has'):
            self.rejoin(status={'member': False, 'nextStep': 'it can apply again now'}, bond=300)

    def test_join_sends_nothing_for_a_serving_validator(self):
        self.assertEqual(self.rejoin(status={'member': True}), [])

    def test_the_bond_unit_is_the_generations(self):
        import vr_genesis
        self.assertEqual(validator.BOND_UNIT * 10**18, vr_genesis.POS_BOND_UNIT)

    def test_a_lagging_joiner_follower_installs_one_epoch_at_a_time(self):
        (self.home/'join.json').write_text(json.dumps({'phase': 'electing', 'id': 5}))
        with patch.object(validator, 'root_status') as root, patch.object(validator, 'registry_root_epoch') as registry:
            root.return_value = {'activeEpoch': 3, 'follower': True}
            registry.return_value = 5
            self.assertEqual(validator.follower_root_catchup_epoch(False), 4)
            registry.return_value = 3
            self.assertIsNone(validator.follower_root_catchup_epoch(False))
            registry.reset_mock()
            root.return_value = {'activeEpoch': 3, 'follower': False}
            self.assertIsNone(validator.follower_root_catchup_epoch(False))
            registry.assert_not_called()
            root.side_effect = [{'activeEpoch': 3, 'follower': True}, {'activeEpoch': 4, 'follower': False}]
            registry.return_value = 4
            self.assertIsNone(validator.follower_root_catchup_epoch(False))

    def test_a_departed_root_can_catch_up_after_its_own_validator_was_enrolled(self):
        (self.home/'join.json').write_text(json.dumps({'phase': 'active', 'id': 5}))
        with patch.object(validator, 'root_status') as root, patch.object(validator, 'registry_root_epoch', return_value=6):
            root.return_value = {'activeEpoch': 4, 'follower': True}
            self.assertEqual(validator.follower_root_catchup_epoch(True), 5)
            root.return_value = {'activeEpoch': 4}
            self.assertIsNone(validator.follower_root_catchup_epoch(True))

    def test_unavailable_hinted_activation_backs_off_without_stopping_other_services(self):
        self.check_hinted_activation_exit(delay_exit=False)

    def test_hinted_root_exits_between_former_recovery_and_child_exit_polls(self):
        self.check_hinted_activation_exit(delay_exit=True)

    def test_the_supervisor_installs_a_missed_epoch_for_a_departed_root(self):
        self.check_hinted_activation_exit(delay_exit=False, enrolled=True)

    def check_hinted_activation_exit(self, *, delay_exit, enrolled=False):
        (self.home/'network.json').write_text(json.dumps({'rpc': 'http://127.0.0.1:8545'}))
        (self.home/'authority/fingerprint').touch()
        if enrolled:
            (self.home/'shard-active.json').write_text('{}')
        launched = []
        now = [0]
        recovery_time = 2 if delay_exit else 1
        root_args = ['ubft', 'root-node', 'run', '--home', str(self.home/'root')]

        class EndOfTest(Exception):
            pass

        def popen(args, **kwargs):
            proc = Mock()
            proc.poll.return_value = None
            proc.returncode = None
            launched.append((args, proc))
            return proc

        def check_running():
            for index in (0, 1, 3):  # RPC, execution and shard
                launched[index][1].terminate.assert_not_called()

        def root_exit(proc):
            proc.returncode = 1
            return proc.returncode

        def health_request():
            if now[0] == 0:
                self.assertEqual(launched[-1][0][-2:], ['--install-handoff-epoch', '4'])
                proc = launched[-1][1]
                if delay_exit:
                    # The first observation sees a live root. The next poll finds it has exited.
                    def poll():
                        proc.poll.side_effect = lambda: root_exit(proc)
                        return None
                    proc.poll.side_effect = poll
                else:
                    proc.poll.return_value = root_exit(proc)
                now[0] = 1
            elif now[0] < recovery_time:
                self.assertEqual(len(launched), 5)
                check_running()
                now[0] = recovery_time
            elif now[0] == recovery_time:
                self.assertEqual(launched[-1][0], launched[2][0], 'reopen the same root home without the install flag')
                check_running()
                now[0] = recovery_time + 59
            elif now[0] == recovery_time + 59:
                self.assertEqual(len(launched), 6, 'no retry during the backoff')
                check_running()
                now[0] = recovery_time + 60
            else:
                self.assertEqual(launched[-1][0][-2:], ['--install-handoff-epoch', '4'])
                self.assertEqual(len(launched), 7)
                check_running()
                raise EndOfTest

        health = Mock()
        health.__enter__ = Mock(return_value=health)
        health.__exit__ = Mock(return_value=False)
        health.handle_request.side_effect = health_request
        with patch.object(validator, 'bootstrap'), patch.object(validator, 'link_authority'), \
                patch.object(validator, 'wait_for'), patch.object(validator, 'root_command', return_value=root_args), \
                patch.object(validator, 'shard_command', return_value=['ubft', 'shard']), \
                patch.object(validator, 'ureth_command', return_value=['ureth']), patch.object(validator, 'HTTPServer', return_value=health), \
                patch.object(validator.threading, 'Thread'), patch.object(validator.signal, 'signal'), \
                patch.object(validator.time, 'monotonic', side_effect=lambda: now[0]), \
                patch.object(validator.subprocess, 'Popen', side_effect=popen), \
                patch.object(validator, 'follower_root_catchup_epoch', return_value=4) as catchup:
            with self.assertRaises(EndOfTest):
                validator.node(None, {})
        catchup.assert_called_with(enrolled)

    def test_handbook_enrolls_at_root_epoch_two(self):
        handbook = (Path(__file__).resolve().parents[2]/'docs/operations/validator-handbook.md').read_text()
        refresh = re.search(r'^advance_authority_from_local_root\(\) \(.*?^\)', handbook, re.M | re.S).group()
        enroll = re.search(r'^install_authority_scope\(\) \(.*?^\)', handbook, re.M | re.S).group()
        shell = r"""
set -e
ACTIVATED_ROOT_EPOCH=2
ACTIVATED_SHARD_EPOCH=1
HANDOFF_MODE=enroll
HANDOFF_UBFT=handoff_ubft
AUTH=()
ubft() {
  if [[ "$1 $2" == "q3 proof-envelope" ]]; then
    [[ "$6" == 2 ]] || return 1
    echo "proof $6"
  else
    printf '{"epoch":1}\n' >"${@: -1}"
  fi
}
handoff_ubft() {
  case "$2" in
    status) printf '{"lineageEpoch":1}\n' ;;
    complete-enrollment) echo complete ;;
    advance-with-proof) echo advance ;;
    *) return 1 ;;
  esac
}
"""
        # A stub jq keeps the doctest independent of system package installation.
        shell += '\njq() { local text; if [[ "${@: -1}" == *.json ]]; then test -s "${@: -1}"; else cat >/dev/null; echo 1; fi; }\n'
        with tempfile.TemporaryDirectory() as d:
            done = subprocess.run(['bash', '-c', f'UBFT_HOME="$1"\n{shell}\n{refresh}\n{enroll}\ninstall_authority_scope',
                                   'handbook', d], text=True, capture_output=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.splitlines(), ['complete', 'proof 2', 'advance'])

    def test_join_refreshes_the_same_authority_after_a_missed_activation(self):
        path = self.home/'join.json'
        path.write_text(json.dumps({'phase': 'electing', 'id': 5}))
        config = self.home/'validator.json'
        config.write_text(json.dumps({**json.loads(config.read_text()), 'id': 5}))
        state = {'rootEpoch': 3, 'shardEpoch': 4, 'lineageEpoch': 3, 'enrollmentComplete': False}
        calls = []

        def ubft(*args, **kw):
            calls.append(args)
            out = Path(args[args.index('--out') + 1])
            epoch = args[args.index('--epoch') + 1]
            if args[:2] == ('q3', 'proof-envelope'):
                self.assertEqual(epoch, 4)
                out.write_bytes(b'activation four')
            else:
                names = [{'nodeId': 'other', 'sigKey': '0xcd'}]
                if epoch == 5:
                    names.append({'nodeId': 'evm-node', 'sigKey': '0xAB'})
                out.write_text(json.dumps({'epoch': epoch, 'validators': names}))
            return SimpleNamespace(returncode=0, stdout='', stderr='')

        def authority(*args, **kw):
            calls.append(args)
            if args[0] == 'advance-with-proof':
                self.assertEqual(kw['binary'], 'handoff-ubft')
                self.assertEqual(args[1:3], ('--scope-only', '--proof'))
                self.assertEqual(args[3].read_bytes(), b'activation four')
                state.update(rootEpoch=4, shardEpoch=5, lineageEpoch=4)
                return SimpleNamespace(returncode=0, stdout=json.dumps(state), stderr='')
            self.assertEqual(args[0], 'complete-enrollment')
            self.assertEqual(json.loads(args[2].read_text())['epoch'], 5)
            state['enrollmentComplete'] = True

        def wait_for(description, probe, **kw):
            if description == 'activated root epoch naming this authority':
                self.assertIsNone(probe(), 'the previously expected shard epoch names only incumbents')
                return probe()
            self.assertEqual(description, 'committee membership')
            return probe()

        with patch.object(validator, 'ubft', ubft), patch.object(validator, 'authority', authority), \
                patch.object(validator, 'authority_status', side_effect=lambda: dict(state)), \
                patch.object(validator, 'root_status', side_effect=[{'activeEpoch': 4, 'follower': True},
                                                                    {'activeEpoch': 5, 'follower': False}]), \
                patch.object(validator, 'wait_for', wait_for), patch.object(validator, 'advance') as advance, \
                patch.object(validator, 'local_status', return_value=SimpleNamespace(stdout='{"member":true}')), \
                patch.object(validator, 'show_status'):
            self.assertEqual(validator.join(SimpleNamespace(yes=True), {}), 0)
        advance.assert_called_once_with(5)
        self.assertEqual(json.loads(path.read_text()), {'phase': 'activated', 'id': 5, 'rootEpoch': 5})
        self.assertEqual([c[0] for c in calls], ['q3', 'q3', 'advance-with-proof', 'q3', 'complete-enrollment'])
