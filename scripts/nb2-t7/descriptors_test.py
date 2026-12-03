#!/usr/bin/env python3
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from descriptors import generate, verify


class DescriptorPinsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.ureth = self.root / 'ureth'
        self.source = self.root / 'source'
        for checkout in (self.ureth, self.source):
            checkout.mkdir()
            self.git(checkout, 'init', '-q')
        (self.ureth / 'rule.rs').write_text('rule')
        self.ureth_pin = self.commit(self.ureth)
        (self.source / 'wallet').mkdir()
        (self.source / 'wallet/send.ts').write_text('send')
        (self.source / 'package-lock.json').write_text('{}')
        self.historical_wallet = self.commit(self.source)
        (self.source / 'wallet/send.ts').write_text('send with campaign policy')
        self.wallet_pin = self.commit(self.source)
        self.git(self.root, 'init', '-q')
        (self.root / 'spec.md').write_text('wire profile base')
        wire_profile_source = self.commit(self.root, 'spec.md')
        wire_spec_sha = verify.digest(self.root / 'spec.md')
        (self.root / 'spec.md').write_text('amended specification')
        self.pins = self.root / 'run-pins.json'
        verify.write(self.pins, {'plugin': self.wallet_pin, 'ureth': self.ureth_pin,
                                 'wireProfileSource': wire_profile_source})
        historical = self.root / 'scripts/nb2-t7/qualification-pins.json'
        historical.parent.mkdir(parents=True)
        verify.write(historical, {'plugin': self.historical_wallet, 'ureth': 'historical'})

        self.plugin = self.root / 'build'
        self.plugin.mkdir()
        archive = subprocess.check_output(['git', '-C', str(self.source), 'archive', self.wallet_pin])
        subprocess.run(['tar', '-x', '-C', str(self.plugin)], input=archive, check=True)
        self.js = self.plugin / 'packages/native-bridge-plugin/lib/index.js'
        self.js.parent.mkdir(parents=True)
        self.js.write_text('compiled sdk')
        self.index = self.root / 'plugin-lib.sha256'
        self.index.write_text(f'{verify.digest(self.js)}  {self.js.relative_to(self.plugin)}\n')
        self.binary = self.root / 'unicity-reth'
        self.set_binary_revision(self.ureth_pin)

        package = self.root / 'deploy/testnet/bridge/nb2'
        package.mkdir(parents=True)
        for name in ('cert-batch-v2', 'rsmt-member-v1', 'execution'):
            verify.write(package / f'{name}-tip.json', {'sources': {'rule.rs': ''}, 'ureth': 'template'})
        for name in ('primitive-vectors', 'semantic-profile-sources'):
            verify.write(package / f'{name}-tip.json', {})
        self.registry_name = 'b1registry/seal-registry.json'
        self.registry_artifact = self.root / 'evm/registry/artifact/seal-registry.json'
        self.registry_artifact.parent.mkdir(parents=True)
        self.registry_artifact.write_text('{}')
        self.registry_sources = {self.registry_name: verify.digest(self.registry_artifact)}
        verify.write(package / 'registry-layout-tip.json', {'sources': self.registry_sources})
        self.profile_file = package / 'semantic-profile-tip.json'
        verify.write(self.profile_file, {'specification': {'spec.md': wire_spec_sha}})
        self.output = self.root / 'descriptors'

    def git(self, checkout, *args):
        return subprocess.check_output(['git', '-C', str(checkout), *args], text=True).strip()

    def commit(self, checkout, path='.'):
        self.git(checkout, 'add', path)
        self.git(checkout, '-c', 'user.name=Test', '-c', 'user.email=test@example.com',
                 'commit', '-qm', 'Fixture')
        return self.git(checkout, 'rev-parse', 'HEAD')

    def set_binary_revision(self, revision):
        self.binary.write_text(f'#!/bin/sh\necho "Commit SHA: {revision}"\n')
        self.binary.chmod(0o755)

    def generate(self):
        generate(self.root, self.ureth, self.plugin, self.binary, self.output, self.index, self.pins, self.source)

    def test_selected_pins_reach_build_and_execution_descriptors(self):
        self.generate()
        build = json.loads((self.output / 'build-index.json').read_text())
        execution = json.loads((self.output / 'execution.json').read_text())
        self.assertEqual(build['wallet']['revision'], self.wallet_pin)
        self.assertEqual(build['ureth'], self.ureth_pin)
        self.assertEqual(execution['ureth'], self.ureth_pin)
        self.assertEqual(execution['sources']['rule.rs'], verify.digest(self.ureth / 'rule.rs'))
        self.assertEqual((self.output / 'semantic-profile.json').read_bytes(), self.profile_file.read_bytes())
        registry = verify.read(self.output / 'registry-layout.json')
        self.assertEqual(registry['sources'], self.registry_sources)
        verify.source_map(registry['sources'], self.root)

    def test_rejects_stale_legacy_source_when_relocated_file_is_missing(self):
        stale = self.root / self.registry_name
        stale.parent.mkdir()
        self.registry_artifact.rename(stale)

        with self.assertRaises(FileNotFoundError) as generate_error:
            self.generate()
        self.assertEqual(Path(generate_error.exception.filename), self.registry_artifact)

        with self.assertRaises(FileNotFoundError) as verify_error:
            verify.source_map(self.registry_sources, self.root)
        self.assertEqual(Path(verify_error.exception.filename), self.registry_artifact)

    def test_refuses_wrong_wire_profile_source(self):
        pins = verify.read(self.pins)
        del pins['wireProfileSource']
        verify.write(self.pins, pins)
        with self.assertRaisesRegex(SystemExit, 'spec.md'):
            self.generate()
        self.assertFalse(self.output.exists())

    def test_accepts_historical_wire_profile_source_field(self):
        pins = verify.read(self.pins)
        pins['bftRelease'] = pins.pop('wireProfileSource')
        verify.write(self.pins, pins)
        self.generate()
        self.assertEqual((self.output / 'semantic-profile.json').read_bytes(), self.profile_file.read_bytes())

    def test_rejects_mismatched_execution_binary(self):
        self.set_binary_revision('historical')
        with self.assertRaisesRegex(SystemExit, 'Ureth binary revision'):
            self.generate()
        self.assertFalse(self.output.exists())

    def test_rejects_mismatched_wallet_archive(self):
        (self.plugin / 'wallet/send.ts').write_text('send')
        with self.assertRaisesRegex(SystemExit, 'wallet/send.ts'):
            self.generate()
        self.assertFalse(self.output.exists())

    def test_rejects_sdk_bytes_mismatched_with_the_index(self):
        self.js.write_text('other compiled sdk')
        with self.assertRaisesRegex(SystemExit, 'compiled SDK index'):
            self.generate()
        self.assertFalse(self.output.exists())


if __name__ == '__main__':
    unittest.main()
