#!/usr/bin/env python3
"""Derive fresh T7 release descriptors from the selected source and build."""
import argparse
from importlib import import_module
from pathlib import Path
import re
import subprocess

verify = import_module('check-qualification')


def check_source(checkout, revision, component):
    git = ['git', '-C', str(checkout)]
    verify.require(subprocess.check_output([*git, 'rev-parse', 'HEAD'], text=True).strip(),
                   revision, f'{component} checkout')
    verify.require(subprocess.check_output([*git, 'status', '--porcelain', '-uno'], text=True),
                   '', f'{component} tracked changes')


def generate(repo, ureth, plugin, binary, output, wallet_index, pins, plugin_source):
    pins = verify.read(pins)
    check_source(ureth, pins['ureth'], 'Ureth')
    version = subprocess.check_output([str(binary.resolve()), '--version'], text=True, timeout=15)
    verify.require(re.findall(r'^\s*Commit SHA:\s*(\S+)', version, re.MULTILINE), [pins['ureth']],
                   'Ureth binary revision')
    check_source(plugin_source, pins['plugin'], 'plug-ins')
    tracked = subprocess.check_output(['git', '-C', str(plugin_source), 'ls-tree', '-r',
                                       '--name-only', pins['plugin'], '--', 'wallet'], text=True).splitlines()
    wallet_sources = {str(path.relative_to(plugin)): verify.digest(path)
                      for path in sorted((plugin / 'wallet').glob('*.ts'))
                      if not path.name.endswith('.test.ts')}
    verify.require(sorted(wallet_sources),
                   sorted(name for name in tracked if Path(name).parent == Path('wallet')
                          and name.endswith('.ts') and not name.endswith('.test.ts')), 'wallet source paths')
    lock_digest = verify.digest(plugin / 'package-lock.json')
    verify.source_map({**wallet_sources, 'package-lock.json': lock_digest}, plugin_source, pins['plugin'])
    sdk_files = sorted((path for path in (plugin / 'packages/native-bridge-plugin/lib').rglob('*') if path.is_file()),
                       key=Path.as_posix)
    if not sdk_files:
        raise SystemExit('T7 needs the compiled plug-in SDK')
    index = ''.join(f'{verify.digest(path)}  {path.relative_to(plugin).as_posix()}\n'
                    for path in sdk_files).encode()
    verify.require(verify.digest(wallet_index), verify.sha(index), 'compiled SDK index')
    fixtures = repo / 'testvectors/nb2-continuation-v1.1-supplement/descriptors'
    package = repo / 'deploy/testnet/bridge/nb2'
    profile_file = package / 'semantic-profile-tip.json'
    verify.source_map(verify.read(profile_file)['specification'], repo, verify.wire_profile_source(pins))
    output.mkdir()
    for name in ('cert-batch-v2', 'rsmt-member-v1', 'registry-layout', 'execution', 'primitive-vectors'):
        template = package / f'{name}-tip.json'
        if not template.is_file():
            template = fixtures / f'{name}.json'
        record = verify.read(template)
        if 'ureth' in record:
            record['ureth'] = pins['ureth']
        for key in ('rules', 'native', 'sources', 'artifacts', 'specification'):
            if key in record:
                native = name in ('cert-batch-v2', 'rsmt-member-v1', 'execution') or key == 'native'
                record[key] = {path: verify.sha(verify.source_file(ureth, pins['ureth'], path))
                               if native else verify.digest(verify.bft_descriptor_path(repo, path))
                               for path in record[key]}
        verify.write(output / f'{name}.json', record)
    # The wallet pins these exact profile bytes. Bind the amended text through
    # the release's build descriptor while preserving that profile identity.
    (output / 'semantic-profile.json').write_bytes(profile_file.read_bytes())
    specification = {path: digest for path, digest in verify.read(package / 'semantic-profile-sources-tip.json').items()
                     if path.startswith(('docs/design/nb2-continuation-v1.1', 'docs/design/nb2-fresh-seals'))}
    verify.source_map(specification, repo)
    verify.write(output / 'build-index.json', {
        'ureth': pins['ureth'],
        'binaries': {'unicity-reth': verify.digest(binary)},
        'specification': specification,
        'wallet': {
            'revision': pins['plugin'],
            'lockSha256': lock_digest,
            'compiledSdkIndexSha256': verify.digest(wallet_index),
            'sources': wallet_sources,
        },
    })


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('repo', 'ureth', 'plugin', 'binary', 'output', 'wallet_index'):
        parser.add_argument(name, type=Path)
    parser.add_argument('--pins', required=True, type=Path, help='the launcher-verified per-run pins.json')
    parser.add_argument('--plugin-source', required=True, type=Path, help='clean checkout used for the SDK build')
    generate(**vars(parser.parse_args()))
