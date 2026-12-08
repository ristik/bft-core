#!/usr/bin/env python3
"""Verify source/build provenance before creating immutable local image IDs."""
import argparse
import hashlib
import json
import os
import pathlib
import shutil
import subprocess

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
    a = p.parse_args()
    sources = dict(PINS)
    if a.aggregator_variant == 'upstream':
        sources['aggregator-go'] = PINS['aggregator-go-upstream']
    artifacts = HERE / 'artifacts'
    artifacts.mkdir(exist_ok=True)
    records = {}
    toolchains = json.loads((HERE.parents[1] / 'scripts/ci/lane-pins.json').read_text())['toolchains']
    go_env = {**os.environ, 'GOTOOLCHAIN': 'go' + toolchains['go']}
    for name, binary in (('bft', 'ubft'), ('ureth', 'unicity-reth'), ('aggregator-go', 'aggregator')):
        src = getattr(a, name.replace('-', '_') + '_source').resolve()
        if run('git', '-C', str(src), 'rev-parse', 'HEAD') != sources[name]:
            raise SystemExit(name + ' source pin mismatch')
        if run('git', '-C', str(src), 'status', '--porcelain', '--untracked-files=no'):
            raise SystemExit(name + ' dirty source')
        # Build here rather than accepting a binary with unverifiable provenance.
        if name == 'bft':
            subprocess.run(['make', 'build'], cwd=src, check=True, env=go_env)
            path = src / 'build/ubft'
        elif name == 'aggregator-go':
            # cgo for secp256k1; no rocksdb tag: the package runs the memory SMT backend, its state in MongoDB (as scripts/lib/utb-lib.sh builds it)
            path = src / 'build/aggregator'
            subprocess.run(['go', 'build', '-trimpath', '-o', str(path), './cmd/aggregator'], cwd=src, check=True, env={**go_env, 'CGO_ENABLED': '1'})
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
        context = HERE if kind == 'guard' else HERE / 'faucet'
        images[kind], tags[kind] = build(kind, pin, '-f', str(HERE / 'faucet' / dockerfile), str(context))
    images['rpc'], tags['rpc'] = build('rpc', pin, '-f', str(HERE / 'Dockerfile.rpc'), str(HERE))
    (artifacts / 'images.json').write_text(json.dumps({'sources': sources, 'binary_sha256': records, 'images': images, 'tags': tags}, indent=2) + '\n')
    print(artifacts / 'images.json')

if __name__ == '__main__':
    main()
