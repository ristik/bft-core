"""Tests of the VR generation tooling's dev path (VT-14): the shared dev-key generator, vr_genesis.py --dev-fund's argument rules, and the
paired devnet's VR_LANE guard (which must refuse before setup touches test-nodes)."""
import itertools
from contextlib import redirect_stderr
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
import vr_dev_keys  # noqa: E402
import vr_genesis  # noqa: E402


class GovernedInputs(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("QUALITY_LAYOUT_CONTRACTS"), "needs the pinned Foundry checkout")
    def test_quality_storage_matches_compiler(self):
        import quality_layout

        contracts = Path(os.environ["QUALITY_LAYOUT_CONTRACTS"])
        quality_layout.check(contracts)
        # Even a new zero field that leaves all populated slots unchanged
        # must force review of the complete compiler layout.
        entries = list(quality_layout.generate(contracts))
        name, fields = entries[-1]
        entries[-1] = (name, fields + "Quality.State.future 56:0 uint64 8\n")
        with patch.object(quality_layout, "generate", return_value=entries):
            with self.assertRaisesRegex(ValueError, "quality-layout.txt"):
                quality_layout.check(contracts)

    def test_repin_checks_and_hashes_both_pending_issuer_scopes(self):
        import hashlib
        import repin_governed as repin

        old = json.loads((HERE/'pins.json').read_bytes())['ureth']
        new = 'a' * 40
        data = {'commits': {'ureth': new}, 'sha256': {}}
        changes = {}
        for name in repin.CALIBRATIONS:
            with self.assertRaisesRegex(ValueError, 'stale issuer'):
                repin.check_calibrations(data, changes)
            path = HERE/name
            changes[path] = path.read_text().replace(old, new)
        repin.check_calibrations(data, changes)
        self.assertEqual(data['sha256'], {str(path.relative_to(REPO)): hashlib.sha256(text.encode()).hexdigest()
                                          for path, text in changes.items()})

    def test_evidence_rehashes_package_inputs(self):
        import governed_artifacts as evidence
        import repin_governed as repin

        inputs = json.loads((HERE/'governed-inputs.json').read_bytes())
        pins = json.loads((HERE/'pins.json').read_bytes())
        self.assertEqual(inputs, evidence.checked_inputs(pins))
        with tempfile.TemporaryDirectory() as tmp:
            package = Path(tmp)/'deploy/testnet'
            for path in [*repin.package_inputs(), HERE/'governed-inputs.json']:
                copy = package/path.relative_to(HERE)
                copy.parent.mkdir(parents=True, exist_ok=True)
                copy.write_bytes(path.read_bytes())
            with patch.object(repin, 'HERE', package), patch.object(repin, 'REPO', Path(tmp)), \
                    patch.object(evidence, 'HERE', package):
                measurement = package/'measurements/vr-hook-pos16-standing-independent.json'
                original = measurement.read_bytes()
                measurement.write_bytes(original + b'\n')
                with self.assertRaisesRegex(ValueError, 'stale'):
                    evidence.checked_inputs(pins)
                measurement.write_bytes(original)
                extra = measurement.with_name('extra.json')
                extra.write_bytes(original)
                with self.assertRaisesRegex(ValueError, 'stale'):
                    evidence.checked_inputs(pins)
                extra.unlink()
                measurement.unlink()
                with self.assertRaisesRegex(ValueError, 'stale'):
                    evidence.checked_inputs(pins)


class PinnedFixtureTable(unittest.TestCase):
    def setUp(self):
        import repin_governed as repin

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        package = root/'deploy/testnet'
        self.bft, contracts, host = (root/name for name in ('bft', 'contracts', 'ureth'))
        self.current = root/'xrepo/fixtures.json'
        self.table = self.bft/'xrepo/fixtures.json'
        self.manifest = package/'governed-inputs.json'

        def write(path, text='fixture'):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)

        execution = host/'crates/unicity/execution/testdata'
        for name in repin.CORPUS:
            write(self.bft/'core/continuity/testdata/validator_quality'/name)
            write(execution/'validator_quality'/name)
        for name in repin.VR_FIXTURES:
            write(execution/name)
            write(contracts/'test/vr/fixtures'/name)
        for path in (contracts/'artifacts/seal-registry.json', self.bft/'evm/registry/artifact/quality-seal-registry.json',
                     execution/'quality-seal-registry.json', execution/'quality-hook.json', execution/'pair-binding-vectors.json',
                     host/'Cargo.lock', contracts/'shared', self.bft/'copy', package/'vr-hook-measurement.json'):
            write(path)
        contract = self.commit(contracts)
        write(package/'bridge/pins.json', json.dumps({'contracts': contract}))
        ureth = self.commit(host)
        table = {'contracts': {'commit': contract}, 'fixtures': [{'contracts': 'shared', 'bftCore': ['copy']}]}
        write(self.table, json.dumps(table))
        write(self.current, json.dumps(table))
        write(package/'pins.json', json.dumps({'ureth': ureth}))
        for name in repin.CALIBRATIONS:
            write(package/name, json.dumps({'scope': {'ureth': ureth, 'contracts': contract}}))
        self.commit(self.bft)
        script = package/'repin_governed.py'
        write(script, Path(repin.__file__).read_text())
        self.argv = [sys.executable, str(script), '--bft', str(self.bft), '--contracts', str(contracts), '--ureth', str(host)]
        subprocess.run(self.argv, check=True)

    @staticmethod
    def commit(repo):
        import repin_governed as repin

        repin.git(repo, 'init', '-q')
        repin.git(repo, 'add', '.')
        repin.git(repo, '-c', 'user.name=Test', '-c', 'user.email=test@example.org', 'commit', '-qm', 'fixture')
        return repin.head(repo)

    def test_development_can_move_independently(self):
        current = json.dumps({'contracts': {'commit': 'a'*40}, 'fixtures': []})
        self.current.write_text(current)
        subprocess.run(self.argv + ['--check'], check=True)
        subprocess.run(self.argv, check=True)
        self.assertEqual(self.current.read_text(), current)
        self.assertIn('copy', json.loads(self.manifest.read_text())['sha256'])

    def test_new_ureth_commit_with_the_same_tree(self):
        host = Path(self.argv[-1])
        package = self.manifest.parent
        old = json.loads((package/'pins.json').read_text())['ureth']
        admitted = [package/name for name in ('bridge_receipts.py', 'vr_genesis.py')]
        for path in admitted:
            path.write_text(f"URETH = '{old}'\n")
        (host/'notes').write_text('not part of the host')
        new = self.commit(host)
        self.assertNotEqual(new, old)
        self.assertNotEqual(subprocess.run(self.argv + ['--check'], capture_output=True).returncode, 0)
        subprocess.run(self.argv, check=True)
        subprocess.run(self.argv + ['--check'], check=True)
        self.assertEqual(json.loads((package/'pins.json').read_text())['ureth'], new)
        for path in admitted:
            self.assertEqual(path.read_text(), f"URETH = '{new}'\n")

        # a file that no longer names the old commit, then a changed host: refuse and write nothing
        (host/'notes').write_text('again')
        self.commit(host)
        admitted[0].write_text('')
        result = subprocess.run(self.argv, text=True, capture_output=True)
        self.assertIn('check host admission in', result.stderr)
        admitted[0].write_text(f"URETH = '{new}'\n")
        (host/'Cargo.lock').write_text('another host')
        self.commit(host)
        result = subprocess.run(self.argv, text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('ureth Cargo.lock changed', result.stderr)
        self.assertEqual(json.loads((package/'pins.json').read_text())['ureth'], new)

    def test_issuer_repin_requires_unchanged_bridge_sources(self):
        import repin_governed

        contracts = Path(self.argv[-3])
        package = self.manifest.parent
        bridge = package/'bridge/pins.json'
        source = contracts/'src/nb2/Vault.sol'
        source.parent.mkdir(parents=True)
        source.write_text('reviewed bridge')
        new = self.commit(contracts)
        bridge.write_text(json.dumps({'contracts': new}))
        table = json.loads(self.table.read_text())
        table['contracts']['commit'] = new
        self.table.write_text(json.dumps(table))
        self.commit(self.bft)
        result = subprocess.run(self.argv, text=True, capture_output=True)
        self.assertIn('requires a new bridge measurement', result.stderr)
        source.unlink()
        (contracts/'test/nb2').mkdir(parents=True)
        (contracts/'test/nb2/Gas.t.sol').write_text('test only')
        new = self.commit(contracts)
        bridge.write_text(json.dumps({'contracts': new}))
        table['contracts']['commit'] = new
        self.table.write_text(json.dumps(table))
        self.commit(self.bft)
        subprocess.run(self.argv, check=True)
        subprocess.run(self.argv + ['--check'], check=True)
        for name in repin_governed.CALIBRATIONS:
            self.assertEqual(json.loads((package/name).read_text())['scope']['contracts'], new)

    def test_wrong_contract_in_pinned_table(self):
        table = json.loads(self.table.read_text())
        table['contracts']['commit'] = 'b'*40
        self.table.write_text(json.dumps(table))
        self.commit(self.bft)
        for args in ([], ['--check']):
            result = subprocess.run(self.argv + args, text=True, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('vr-contracts', result.stderr)

    def test_changed_shared_file(self):
        (self.bft/'copy').write_text('different')
        self.commit(self.bft)
        result = subprocess.run(self.argv + ['--check'], text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('fixture mismatch', result.stderr)

    def test_stale_fixture_hash(self):
        data = json.loads(self.manifest.read_text())
        data['sha256']['copy'] = '0'*64
        self.manifest.write_text(json.dumps(data, sort_keys=True, indent=2) + '\n')
        result = subprocess.run(self.argv + ['--check'], text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('stale package input', result.stderr)

    def test_missing_pinned_checkout(self):
        self.bft.rename(self.bft.with_name('offline'))
        result = subprocess.run(self.argv + ['--check'], text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('cannot read', result.stderr)
        self.assertIn(str(self.bft), result.stderr)


class QualityRequired(unittest.TestCase):
    def test_refuse_before_output_or_tool_invocation(self):
        import utb_protocol

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'tn-test'
            flags = ['--out', str(out), '--captcha-sitekey', 'x', '--captcha-secret-file', '/absent', '--vr-pos']
            tools = ['--ubft', '/absent', '--keygen', '/absent', '--b1genesis', '/absent']
            contracts = Path(tmp) / 'contracts'
            (contracts / 'src/vr').mkdir(parents=True)
            (contracts / 'src/vr/QualityGateFacet.sol').touch()
            for name, args in (
                ('generate.py', flags),
                ('generate.py', flags + ['--successor-derivation']),
                ('generate.py', flags + ['--governed-genesis']),
                ('validate-generation.py', tools + ['--pos-contracts', str(contracts), '--vr-fresh-measurement', '/absent']),
                ('vr_genesis.py', ['--contracts', str(contracts), '--out', str(out), '--pos', '--ureth', '/absent']),
            ):
                with self.subTest(name=name, args=args):
                    result = subprocess.run([sys.executable, str(HERE/name), *args], text=True, capture_output=True)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn(utb_protocol.QUALITY_REQUIRED, result.stderr)
                    self.assertFalse(out.exists())

    def test_check_existing_package_before_using_its_binary(self):
        import utb_protocol

        with tempfile.TemporaryDirectory() as tmp:
            generation = Path(tmp)
            net = generation / 'network'
            net.mkdir()
            utb = {'protocol_revision': 5, 'protocol_config_id': '0x' + '11' * 32}
            (generation / 'manifest.json').write_text(json.dumps({'utb': utb}))
            (net / 'deployment.json').write_text(json.dumps({'qualityProfile': 1, 'qualityFacet0': '0x01'}))
            plan = net / 'vr-input.json'
            plan.write_text('{}')
            result = subprocess.run([sys.executable, str(HERE/'validate-generation.py'), '--generation', tmp,
                                     '--ubft', '/absent', '--keygen', '/absent', '--b1genesis', '/absent'],
                                    text=True, capture_output=True)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn(utb_protocol.QUALITY_REQUIRED, result.stderr)
            utb['quorum_profile'] = utb_protocol.PROFILES[utb_protocol.GOVERNED_GENESIS]
            with self.assertRaisesRegex(ValueError, 'require governed genesis'):
                utb_protocol.check_vr_quality(net, utb)
            plan.write_text('{"qualityProfile": 1}')
            utb_protocol.check_vr_quality(net, utb)
            plan.write_text('{"qualityProfile": 2}')
            with self.assertRaisesRegex(ValueError, 'require governed genesis'):
                utb_protocol.check_vr_quality(net, utb)
            (net / 'deployment.json').write_text('{"qualityProfile": 2}')
            utb_protocol.check_vr_quality(net, utb)


class ElectionClocks(unittest.TestCase):
    def test_testnet_and_weekly_pair(self):
        import generate

        self.assertEqual((generate.VR_POS_CADENCE_ROUNDS, generate.VR_POS_CADENCE_SECONDS), (600, 1200))
        for rounds, seconds in [(600, 1200), (302400, 604800), (150, 301)]:
            vr_genesis.check_election_cadence(rounds, seconds)

    def test_reject_before_setup(self):
        import generate

        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / 'package'
            for rounds, seconds in [(601, 1200), (302401, 604800), (0, 1200), (600, 0), (2**63, 2**64 - 1), (600, 2**64)]:
                with self.subTest(rounds=rounds, seconds=seconds):
                    argv = ['generate.py', '--vr-pos', '--out', str(out), '--captcha-sitekey', 'x',
                            '--governed-genesis', '--quality-profile', '1',
                            '--captcha-secret-file', str(Path(d) / 'absent'), '--block-interval-ms', '10000',
                            '--pos-cadence-rounds', str(rounds), '--pos-cadence-seconds', str(seconds)]
                    stderr = io.StringIO()
                    with patch.object(sys, 'argv', argv), redirect_stderr(stderr), self.assertRaises(SystemExit):
                        generate.main()
                    self.assertIn('election cadence', stderr.getvalue())
                    self.assertFalse(out.exists())


class CertifiedBlockInterval(unittest.TestCase):
    def test_new_binary_defaults_to_one_second_and_accepts_explicit_values(self):
        flag = '--min-certified-block-interval'
        help_text = f'{flag} certified-block-interval-flag {vr_genesis.REQUIRE_CERTIFIED_BLOCK_INTERVAL}'
        with patch.object(vr_genesis, 'run', return_value=help_text):
            self.assertEqual(vr_genesis.certified_block_interval_flags('ubft', None), [flag, '1000ms'])
            self.assertEqual(vr_genesis.certified_block_interval_flags('ubft', 1500), [flag, '1500ms'])
            self.assertEqual(vr_genesis.certified_block_interval_flags('ubft', 0), [])

    def test_governed_profile_pacing_and_independent_registry_clocks(self):
        import generate

        parser = generate.build_parser(require_all=False)
        flag = '--min-certified-block-interval'
        help_text = f'{flag} certified-block-interval-flag {vr_genesis.REQUIRE_CERTIFIED_BLOCK_INTERVAL}'
        certification_ms = 1100  # measured in the five-validator private run
        with patch.object(vr_genesis, 'run', return_value=help_text):
            for profile, target, t2, clocks in [(1, 1000, 5000, (600, 1200)), (2, 8000, 18000, (302400, 604800))]:
                with self.subTest(profile=profile):
                    args = ['--vr-pos', '--governed-genesis', '--quality-profile', str(profile)]
                    a = parser.parse_args(args)
                    generate.apply_timing_defaults(a)
                    self.assertEqual(a.block_interval_ms, target)
                    flags, timeout = generate.certified_pacing(
                        'ubft', a.block_interval_ms, a.min_certified_block_interval_ms, utb_rule=a.utb_rule)
                    self.assertEqual((flags, timeout), ([flag, f'{target}ms'], t2))
                    minimum = int(flags[1].removesuffix('ms'))
                    self.assertLess(minimum + certification_ms, 10000)
                    self.assertEqual((a.pos_cadence_rounds, a.pos_cadence_seconds), clocks)
                    fast = parser.parse_args(args + ['--block-interval-ms', '0'])
                    generate.apply_timing_defaults(fast)
                    self.assertEqual(fast.block_interval_ms, 0)
                    self.assertEqual((fast.pos_cadence_rounds, fast.pos_cadence_seconds), clocks)
        legacy = parser.parse_args([])
        generate.apply_timing_defaults(legacy)
        self.assertEqual(legacy.block_interval_ms, 10000)

    def test_package_defaults_the_certified_minimum_by_protocol(self):
        import generate
        import utb_protocol

        flag = '--min-certified-block-interval'
        help_text = f'{flag} certified-block-interval-flag {vr_genesis.REQUIRE_CERTIFIED_BLOCK_INTERVAL}'
        with patch.object(vr_genesis, 'run', return_value=help_text):
            revision5 = utb_protocol.SUCCESSOR_DERIVATION
            for rule, minimum in ((None, '1000ms'), (utb_protocol.FINAL_HANDOFF, '1000ms'), (revision5, '10000ms')):
                with self.subTest(rule=rule):
                    flags, t2 = generate.certified_pacing('ubft', generate.BLOCK_INTERVAL_MS, None, utb_rule=rule)
                    self.assertEqual((flags, t2), ([flag, minimum], 20000))
                    self.assertEqual(generate.nb2_spacing(None, flags), 11)
            for target_ms in (0, 500, 1000):
                self.assertEqual(generate.certified_pacing('ubft', target_ms, None, utb_rule=revision5), ([flag, '1000ms'], 5000))
            self.assertEqual(generate.certified_pacing('ubft', 10000, 0, utb_rule=revision5), ([], 20000))
            flags, t2 = generate.certified_pacing('ubft', 1000, 40000, utb_rule=revision5)
            self.assertEqual(flags, [flag, '40000ms'])
            self.assertEqual(t2, generate.t2_for_block_interval(40000))

    def test_older_pin_keeps_the_interval_off_and_refuses_an_explicit_minimum(self):
        # Older binaries lack the launcher query even if they support the v1 run and restore flag.
        help_text = f'--min-certified-block-interval {vr_genesis.REQUIRE_CERTIFIED_BLOCK_INTERVAL}'
        with patch.object(vr_genesis, 'run', return_value=help_text), redirect_stderr(io.StringIO()) as stderr:
            self.assertEqual(vr_genesis.certified_block_interval_flags('ubft', None), [])
            self.assertIn('signing interval off', stderr.getvalue())
            with self.assertRaisesRegex(vr_genesis.VRGenesisError, 'cannot enforce'):
                vr_genesis.certified_block_interval_flags('ubft', 1000)


def fake_keys():
    counter = itertools.count(1)
    return lambda: (lambda i: {'address': '0x%040x' % (0x1000 - i), 'privateKey': '0x%064x' % i})(next(counter))


class DevKeys(unittest.TestCase):
    def test_public_governor_is_required_before_setup(self):
        import generate

        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / 'tn-public-next'
            argv = ['generate.py', '--vr-pos', '--governed-genesis', '--quality-profile', '1',
                    '--captcha-sitekey', 'fixture', '--captcha-secret-file', str(Path(d) / 'absent')]
            for args in (['--out', str(target), '--public-project-name'],
                         ['--out', str(Path(d) / 'tn-prepass'), '--prepare-only', '--prepare-for', str(target)]):
                stderr = io.StringIO()
                with patch.object(sys, 'argv', argv + args), redirect_stderr(stderr), self.assertRaises(SystemExit):
                    generate.main()
                self.assertIn('public --vr-pos requires --governor-signers', stderr.getvalue())
                self.assertFalse(target.exists())

    def test_governor_file_and_fixed_threshold(self):
        name = 'tn-public-next'
        addresses = ['0x%040x' % i for i in range(1, 6)]
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'addresses'
            path.write_text('\n'.join(reversed(addresses)))
            self.assertEqual(vr_genesis.governor_addresses(path, 3, name, public=True), addresses)
            with self.assertRaisesRegex(ValueError, '3 of 5'):
                vr_genesis.governor_addresses(path, 2, name, public=True)
            for invalid in (addresses[:4], addresses[:4] + [addresses[0]], addresses[:4] + ['0x' + '0'*40],
                            addresses + ['unexpected'], vr_genesis.dev_signers(name)):
                path.write_text(','.join(invalid))
                with self.assertRaises(ValueError):
                    vr_genesis.governor_addresses(path, 3, name, public=True)
            self.assertIsNone(vr_genesis.governor_addresses(None, 3, name, public=False))

    def test_supplied_governor_reaches_the_plan_without_generating_signers(self):
        addresses = ['0x%040x' % i for i in range(1, 6)]
        args = argparse.Namespace(validators=4, quality_principals=[100]*4, vr_weighted_rehearsal=False,
                                  governor_signers=addresses, pos_cadence_rounds=600, pos_cadence_seconds=120,
                                  empty_reward_rehearsal=False)
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            with patch.object(vr_dev_keys, 'write_exclusive'), patch.object(vr_genesis, 'dev_keys',
                    side_effect=lambda out, n, **kw: vr_dev_keys.write(out / 'dev-keys', n, new_key=fake_keys(), **kw)) as keys, \
                    patch.object(vr_genesis, 'run', side_effect=RuntimeError('stop at plan')) as run:
                with self.assertRaisesRegex(RuntimeError, 'stop at plan'):
                    vr_genesis.compose_pos_genesis(args, ubft='ubft', home=home, network=home,
                        generation='tn-public-next', roots=list('abcd'), evms=list('efgh'),
                        root_genesis='fixture', funded={'alloc': {}}, flags=[], standing={'deployment': 'fixture'})
                self.assertEqual(keys.call_args.kwargs['governor_signers'], addresses)
                plan = run.call_args.args
                self.assertEqual(plan[plan.index('--governor-signers') + 1], ','.join(addresses))
                balances = json.loads((home / 'funded-accounts.json').read_text())
                self.assertEqual(len(balances), 9)
                self.assertTrue(set(addresses) <= balances.keys())

    def test_the_keys_are_written_atomically_private_and_in_the_plans_shapes(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / 'dev-keys'
            keys = vr_dev_keys.write(out, 4, new_key=fake_keys())
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((out / 'keys.json').stat().st_mode), 0o600)
            self.assertEqual(json.loads((out / 'keys.json').read_text()), keys)
            owners = json.loads((out / 'owners.json').read_text())
            self.assertEqual(owners, [{'owner': k['address'], 'payee': k['address']} for k in keys['owners']])
            signers = (out / 'signers.txt').read_text().strip().split(',')
            self.assertEqual(len(signers), 5)
            self.assertEqual(signers, sorted(signers), 'the multisig takes its signers ascending')
            self.assertNotIn('privateKey', (out / 'owners.json').read_text() + (out / 'signers.txt').read_text())

    def test_an_existing_directory_or_key_file_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / 'dev-keys'
            vr_dev_keys.write(out, 1, new_key=fake_keys())
            with self.assertRaises(FileExistsError):
                vr_dev_keys.write(out, 1, new_key=fake_keys())
            with self.assertRaises(FileExistsError):
                vr_dev_keys.write_exclusive(out / 'keys.json', 'x', 0o600)

    def test_a_repeated_address_is_refused(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(ValueError):
            vr_dev_keys.write(Path(d) / 'k', 2, new_key=lambda: {'address': '0x' + '11' * 20, 'privateKey': '0x01'})


class DevFundArguments(unittest.TestCase):
    def run_tool(self, *args):
        return subprocess.run([sys.executable, str(HERE / 'vr_genesis.py'), '--contracts', '/nonexistent', '--measurement', '/nonexistent',
                               '--out', '/nonexistent/out', *args], text=True, capture_output=True)

    def test_dev_fund_excludes_the_choices_it_makes_itself(self):
        for extra in (['--network-word', '0x' + '11' * 32], ['--owners', 'o.json'], ['--governor-signers', 'a,b,c,d,e']):
            done = self.run_tool('--fresh-measurement', '/x', '--dev-fund', *extra)
            self.assertEqual(done.returncode, 2, done.stderr)
            self.assertIn('--dev-fund generates the owners and signers', done.stderr)

    def test_the_fresh_measurement_is_exactly_one_explicit_source(self):
        for extra in ([], ['--ureth', '/u', '--fresh-measurement', '/x']):
            done = self.run_tool(*extra)
            self.assertEqual(done.returncode, 2, done.stderr)
            self.assertIn('the fresh measurement is a generation step', done.stderr)


class VRLaneGuard(unittest.TestCase):
    """VR_LANE=1 refuses every lane and probe whose steps would not run on a VR generation, before setup-evm-nodes.sh wipes test-nodes."""

    def lane(self, **env):
        with tempfile.TemporaryDirectory() as d:
            e = dict(os.environ, VR_LANE='1', Q3_B1='1', M2_PROFILE2='1', M2_RUN_LOG_DIR=d, VR_CONTRACTS=d, VR_FRESH_MEASUREMENT='/nonexistent', **env)
            marker = REPO / 'test-nodes' / 'vr-guard-marker'
            existed = marker.parent.exists()
            if existed:
                marker.write_text('x')
            done = subprocess.run(['bash', 'scripts/reth-paired-devnet.sh', '4', '1'], cwd=REPO, env=e, text=True, capture_output=True, timeout=60)
            if existed:
                self.assertTrue(marker.exists(), 'the guard ran after test-nodes was touched')
                marker.unlink()
            else:
                self.assertFalse((REPO / 'test-nodes').exists(), 'the guard ran after test-nodes was created')
            return done

    def test_every_conflicting_lane_is_refused_before_setup(self):
        for flag in ('P85_LANE', 'P85_SHADOW', 'Q4_LIVE_LANE', 'H3_ASSIGNMENT_LANE', 'Q3_WEIGHT_LANE', 'H6_ABORT_LANE', 'F8_MIXED_LANE', 'ANYAGE_LANE',
                     'UTB_LANE', 'D2C_RESTART_PROBE', 'H4_RESTORE_PROBE', 'M2A_FINAL_RESTORE', 'FAUCET_PROBE', 'POST_M2A_SKIP_HANDOFF'):
            with self.subTest(flag=flag):
                done = self.lane(**{flag: '1'})
                self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
                self.assertTrue('VR_LANE=1 refuses' in done.stderr or 'requires' in done.stderr, done.stderr)

    def test_the_manifest_genesis_modes_are_refused(self):
        for mode in ('t1', 't4', 't6', 'f7'):
            with self.subTest(mode=mode):
                done = self.lane(POST_M2A_MODE=mode)
                self.assertEqual(done.returncode, 2, done.stdout + done.stderr)

    def test_the_inputs_are_checked_before_setup(self):
        done = self.lane()
        self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
        self.assertIn('vr:', done.stderr)


class PublicExecutionFixture(unittest.TestCase):
    def test_only_checked_public_files_and_no_partial_export(self):
        import governed_artifacts as ga

        with tempfile.TemporaryDirectory() as work:
            out = Path(work) / 'tn-private'
            net = out / 'network'
            net.mkdir(parents=True)
            for name in ga.EXECUTION_FILES:
                (net / name).write_bytes(b'--unicity.chain-id=23' if name.endswith('.txt') else b'{}')
            (net / 'jwt.hex').write_bytes(b'ignored')
            checksums = {name: ga.digest((net / name).read_bytes()) for name in ga.EXECUTION_FILES}
            dest = out.with_name(out.name + '-execution')
            check = net / ga.FILE
            check.write_text('{"privateKey":"unexpected"}')
            with self.assertRaisesRegex(ValueError, 'changed public'):
                ga.export_execution(out, checksums)
            with self.assertRaisesRegex(ValueError, 'sensitive'):
                ga.export_execution(out, dict(checksums, **{ga.FILE: ga.digest(check.read_bytes())}))
            check.unlink()
            check.symlink_to(net / 'genesis.json')
            with self.assertRaisesRegex(ValueError, 'regular'):
                ga.export_execution(out, checksums)
            self.assertFalse(dest.exists())
            check.unlink()
            check.write_text('{}')
            self.assertEqual(ga.export_execution(out, checksums), dest)
            self.assertEqual(sorted(p.name for p in dest.iterdir()), sorted(ga.EXECUTION_FILES))
            self.assertEqual(len(list(dest.iterdir())), 7)
            self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o700)
            with self.assertRaises(FileExistsError):
                ga.export_execution(out, checksums)


if __name__ == '__main__':
    unittest.main()


class FreezeCommitExpiryGate(unittest.TestCase):
    """astra review of bft-core#1398: the genesis opt-in is refused unless the pinned ureth knows freeze-commit-expiry-v1-n24."""

    MEASUREMENT = {'registry': '0xff00000000000000000000000000000000000003', 'registryCodeHash': '0x' + '19' * 32}
    DIGEST = '0x' + 'cd' * 32

    def setUp(self):
        import vr_genesis
        self.vg = vr_genesis

    def test_the_package_pin_enables_the_opt_in(self):
        pin = json.loads((HERE / 'pins.json').read_text())['ureth']
        self.assertIn(pin, self.vg.URETH_FREEZE_COMMIT_EXPIRY)
        params = self.vg.partition_params(3, self.MEASUREMENT, self.DIGEST)
        self.assertIn(f'genesis_freeze_commit_expiry_release_digest={self.DIGEST}', params.split(','))
        params = self.vg.partition_params(3, self.MEASUREMENT)
        self.assertNotIn('genesis_freeze_commit_expiry_release_digest', params)

    def test_the_default_digest_is_of_the_ubft_binary(self):
        with tempfile.TemporaryDirectory() as d:
            ubft = Path(d) / 'ubft'
            ubft.write_bytes(b'a release')
            digest = self.vg.freeze_commit_release_digest(ubft)
        self.assertEqual(digest, '0x' + hashlib.sha256(b'a release').hexdigest())
        self.assertIn(f'genesis_freeze_commit_expiry_release_digest={digest}', self.vg.partition_params(3, self.MEASUREMENT, digest).split(','))

    def test_a_governed_genesis_is_refused_on_a_ureth_without_the_rule(self):
        import generate

        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / 'package'
            argv = [str(HERE / 'generate.py'), '--out', str(out), '--captcha-sitekey', 'x',
                    '--captcha-secret-file', str(Path(d) / 'absent'), '--vr-pos',
                    '--governed-genesis', '--quality-profile', '1']
            stderr = io.StringIO()
            with patch.dict(generate.PINS, {'ureth': 'b' * 40}), patch.object(sys, 'argv', argv):
                with redirect_stderr(stderr), self.assertRaises(SystemExit) as refused:
                    generate.main()
            self.assertEqual(refused.exception.code, 2, stderr.getvalue())
            self.assertIn('needs a ureth that knows freeze-commit-expiry-v1-n24', stderr.getvalue())
            self.assertFalse(out.exists())

    def test_an_existing_governed_package_must_carry_the_rule(self):
        import utb_protocol

        governed = {'protocol_revision': 5, 'protocol_config_id': '0x' + '11' * 32,
                    'quorum_profile': utb_protocol.PROFILES[utb_protocol.GOVERNED_GENESIS]}
        rule = {'genesis_freeze_commit_expiry_release_digest': self.DIGEST}
        for name, utb, params, refused in (('with the rule', governed, rule, False),
                                           ('without the rule', governed, {}, True),
                                           ('ungoverned, without the rule', {}, {}, False)):
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                generation = Path(tmp)
                (generation / 'network').mkdir()
                (generation / 'manifest.json').write_text(json.dumps({'utb': utb}))
                (generation / 'network/full-shard-conf.json').write_text(json.dumps({'partitionParams': params}))
                # the package holds nothing else: one that passes the check stops at the next file it reads
                result = subprocess.run([sys.executable, str(HERE / 'validate-generation.py'), '--generation', tmp,
                                         '--ubft', '/absent', '--keygen', '/absent', '--b1genesis', '/absent'],
                                        text=True, capture_output=True)
                if refused:
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn('lacks the rule freeze-commit-expiry-v1-n24', result.stderr)
                else:
                    self.assertNotIn('freeze-commit-expiry', result.stderr)
                    self.assertIn('network.json', result.stderr)

    def test_generate_gives_a_governed_genesis_the_default_digest(self):
        import generate
        import governed_artifacts
        import utb_protocol

        class Stop(Exception):
            pass

        seen = []

        def stop(args, _error):
            seen.append(args.vr_freeze_commit_release_digest)
            raise Stop

        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            ubft = d / 'ubft'
            ubft.write_text('#!/bin/sh\necho \'{"votes":[1,1,1,1]}\'\n')
            ubft.chmod(0o700)
            for name in ('captcha', 'fresh.json'):
                (d / name).write_text('{}')
            argv = [str(HERE / 'generate.py'), '--out', str(d / 'tn-test'), '--ubft', str(ubft), '--keygen', str(ubft),
                    '--b1genesis', str(ubft), '--offline-validation', '--first-generation', '--captcha-sitekey', 'x',
                    '--captcha-secret-file', str(d / 'captcha'), '--vr-pos', '--governed-genesis', '--quality-profile', '1',
                    '--no-bridge-receipt-rule', '--pos-contracts', str(d), '--vr-fresh-measurement', str(d / 'fresh.json')]
            with patch.object(sys, 'argv', argv), patch.object(generate.vr_genesis, 'git_commit', return_value=generate.PINS['vr-contracts']), \
                    patch.object(generate, 'require_pinned_bft_tools'), patch.object(utb_protocol, 'require_binary'), \
                    patch.object(governed_artifacts, 'checked_inputs'), patch.object(generate, 'load_image_records', stop), \
                    self.assertRaises(Stop):
                generate.main()
            self.assertEqual(seen, [self.vg.freeze_commit_release_digest(ubft)])

    def test_vr_genesis_gives_its_genesis_the_default_digest(self):
        class Stop(Exception):
            pass

        seen = []

        def run(*args):
            if args[1:3] == ('shard-conf', 'generate'):
                seen.extend(args[args.index('--partition-params') + 1].split(','))
                raise Stop
            return 'node'

        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / 'ubft').write_bytes(b'a release')
            (d / 'measurement.json').write_text(json.dumps(dict(self.MEASUREMENT, registry=self.vg.VR)))
            (d / 'script').mkdir()
            (d / 'script/vr-genesis.sh').touch()
            args = argparse.Namespace(out=d / 'generation', ubft=d / 'ubft', contracts=d, freeze_commit_release_digest=None,
                                      min_certified_block_interval_ms=0, ureth=None, pos=False, measurement=d / 'measurement.json',
                                      generation=None, validators=1, chain_id=3)
            with patch.object(self.vg, 'run', run), patch.object(self.vg, 'certified_block_interval_flags', return_value=[]), \
                    self.assertRaises(Stop):
                self.vg.plan(args, 5)
            digest = self.vg.freeze_commit_release_digest(d / 'ubft')
        self.assertIn(f'genesis_freeze_commit_expiry_release_digest={digest}', seen)

    def test_a_recognizing_ureth_enables_the_opt_in(self):
        known = 'a' * 40
        saved = self.vg.URETH_FREEZE_COMMIT_EXPIRY
        self.vg.URETH_FREEZE_COMMIT_EXPIRY = frozenset({known})
        try:
            params = self.vg.partition_params(3, self.MEASUREMENT, self.DIGEST, ureth_pin=known)
            self.assertIn('genesis_freeze_commit_expiry_release_digest=0x' + 'cd' * 32, params)
            with self.assertRaises(self.vg.VRGenesisError):
                self.vg.partition_params(3, self.MEASUREMENT, self.DIGEST, ureth_pin='b' * 40)
        finally:
            self.vg.URETH_FREEZE_COMMIT_EXPIRY = saved

    def test_the_package_generator_refuses_before_any_setup(self):
        import generate

        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / 'package'
            argv = [str(HERE / 'generate.py'), '--out', str(out), '--captcha-sitekey', 'x',
                    '--captcha-secret-file', str(Path(d) / 'absent'), '--vr-pos',
                    '--governed-genesis', '--quality-profile', '1',
                    '--vr-freeze-commit-release-digest', self.DIGEST]
            stderr = io.StringIO()
            with patch.dict(generate.PINS, {'ureth': 'b' * 40}), patch.object(sys, 'argv', argv):
                with redirect_stderr(stderr), self.assertRaises(SystemExit) as refused:
                    generate.main()
            self.assertEqual(refused.exception.code, 2, stderr.getvalue())
            self.assertIn('needs a ureth that knows freeze-commit-expiry-v1-n24', stderr.getvalue())
            self.assertFalse(out.exists())
        source = (HERE / 'generate.py').read_text()
        self.assertIn("vr_genesis.check_freeze_commit_ureth(PINS['ureth'])", source)
        self.assertLess(source.index("vr_genesis.check_freeze_commit_ureth(PINS['ureth'])"), source.index('if not 0.25 <= a.root_cpus'),
                        'the gate runs with the argument checks, before anything is generated')
