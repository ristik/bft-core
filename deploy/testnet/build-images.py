#!/usr/bin/env python3
"""Verify source/build provenance before creating immutable local image IDs."""
import argparse
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile

from imagetag import build   # noqa: E402  per-pin immutable tags (bft-core#1092)

HERE = pathlib.Path(__file__).resolve().parent
PINS = json.loads((HERE / 'pins.json').read_text())

def run(*args):
    return subprocess.check_output(args, text=True).strip()


def main():
    p = argparse.ArgumentParser()
    for name in ('bft', 'ureth', 'aggregator-go'):
        p.add_argument('--' + name + '-source', required=True, type=pathlib.Path)
    p.add_argument('--aggregator-variant', choices=('integration', 'upstream'), default='integration',
                   help='which aggregator the aggregator-go source must be: the integration aggregator (pin aggregator-go) or the upstream-facing one (pin aggregator-go-upstream: Mongo trust-base history, UTB_BUNDLE_FILE)')
    p.add_argument('--certified-tip', action='store_true', help='also build the NB2 testnet certified-tip service')
    a = p.parse_args()
    sources = dict(PINS)
    if a.aggregator_variant == 'upstream':
        sources['aggregator-go'] = PINS['aggregator-go-upstream']
    artifacts = HERE / 'artifacts'
    artifacts.mkdir(exist_ok=True)
    records = {}
    for name, binary in (('bft', 'ubft'), ('ureth', 'unicity-reth'), ('aggregator-go', 'aggregator')):
        src = getattr(a, name.replace('-', '_') + '_source').resolve()
        if run('git', '-C', str(src), 'rev-parse', 'HEAD') != sources[name]:
            raise SystemExit(name + ' source pin mismatch')
        if run('git', '-C', str(src), 'status', '--porcelain', '--untracked-files=no'):
            raise SystemExit(name + ' dirty source')
        # Build here rather than accepting a binary with unverifiable provenance.
        if name == 'bft':
            subprocess.run(['make', 'build'], cwd=src, check=True)
            path = src / 'build/ubft'
        elif name == 'aggregator-go':
            # cgo for secp256k1; no rocksdb tag: the package runs the memory SMT backend, its state in MongoDB (as scripts/lib/utb-lib.sh builds it)
            path = src / 'build/aggregator'
            subprocess.run(['go', 'build', '-trimpath', '-o', str(path), './cmd/aggregator'], cwd=src, check=True, env={**os.environ, 'CGO_ENABLED': '1'})
        else:
            subprocess.run(['cargo', 'build', '--locked', '--release', '-p', 'unicity-reth'], cwd=src, check=True)
            path = src / 'target/release' / binary
        with path.open('rb') as stream:
            if stream.read(4) != b'\x7fELF':
                raise SystemExit('build on Linux for the server, not macOS')
        shutil.copy2(path, artifacts / binary)
        records[binary] = hashlib.sha256(path.read_bytes()).hexdigest()
    shutil.copy2(HERE / 'Dockerfile.node', artifacts / 'Dockerfile')
    pin = sources['bft'][:12]
    images, tags = {}, {}
    images['node'], tags['node'] = build('node', pin, str(artifacts))
    for binary in ('ubft', 'unicity-reth'):
        subprocess.run(['docker', 'run', '--rm', '--entrypoint', binary, images['node'], '--help'], check=True, stdout=subprocess.DEVNULL)
    # aggregator-go has no --help: it reads its environment and starts; ldd shows its cgo libraries resolve in the image
    subprocess.run(['docker', 'run', '--rm', '--entrypoint', 'ldd', images['node'], '/usr/local/bin/aggregator'], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(['docker', 'pull', PINS['mongo']], check=True, stdout=subprocess.DEVNULL)
    for kind, dockerfile in (('guard', 'Dockerfile.gateway'), ('signer', 'Dockerfile.backend')):
        images[kind], tags[kind] = build(kind, pin, '-f', str(HERE / 'faucet' / dockerfile), str(HERE / 'faucet'))
    images['rpc'], tags['rpc'] = build('rpc', pin, '-f', str(HERE / 'Dockerfile.rpc'), str(HERE))
    if a.certified_tip:
        go_image = json.loads((HERE / 'bridge/pins.json').read_text())['go']
        # Build the package signer against the same tracked BFT source as the
        # node image, including its NB2 verifier and UTB history store.
        with tempfile.TemporaryDirectory(prefix='tn-certified-tip-') as tmp, tempfile.TemporaryFile() as archive:
            subprocess.run(['git', '-C', str(a.bft_source.resolve()), 'archive', sources['bft']],
                           stdout=archive, check=True)
            archive.seek(0)
            subprocess.run(['tar', '-x', '-C', tmp], stdin=archive, check=True)
            signer = pathlib.Path(tmp) / 'deploy/testnet/certified-tip'
            signer.mkdir(parents=True, exist_ok=True)
            for name in ('Dockerfile', 'main.go', 'trust.go'):
                shutil.copyfile(HERE / 'certified-tip' / name, signer / name)
            images['certified-tip'], tags['certified-tip'] = build(
                'certified-tip', pin, '-f', str(signer / 'Dockerfile'), '--build-arg', 'GO_IMAGE=' + go_image, tmp)
    (artifacts / 'images.json').write_text(json.dumps({'sources': sources, 'binary_sha256': records, 'images': images, 'tags': tags}, indent=2) + '\n')
    print(artifacts / 'images.json')

if __name__ == '__main__':
    main()
