#!/usr/bin/env python3
"""Verify source/build provenance before creating immutable local image IDs."""
import argparse
import hashlib
import json
import pathlib
import re
import shutil
import subprocess

from ci_images import pull_pinned_image
from release_cpu import build_env, check_blst
from imagetag import build   # noqa: E402  per-pin immutable tags (bft-core#1092)

HERE = pathlib.Path(__file__).resolve().parent
PINS = json.loads((HERE / 'pins.json').read_text())

# The one linker-set value CheckpointVotingGenerations() reads (core/rootchain/consensus/checkpoint_custody.go). The build
# records the list here and the binary reports it back through `ubft build-info`, so neither an ignored flag nor a foreign
# allowlist can ship unnoticed. A bare build leaves it empty: production permits no checkpoint-started voter.
CHECKPOINT_VOTING_VARIABLE = 'github.com/unicitynetwork/bft-core/core/rootchain/consensus.checkpointVotingGenerations'


def checkpoint_voting_generations(values):
    """Validate a requested allowlist: canonical 0x-prefixed lowercase hex, each generation once, in the given order."""
    for generation in values:
        if not re.fullmatch(r'0x[0-9a-f]{64}', generation):
            raise SystemExit('--checkpoint-voting-generation must be 0x followed by 64 lowercase hex digits: ' + generation)
    if len(set(values)) != len(values):
        raise SystemExit('--checkpoint-voting-generation repeats a generation')
    return list(values)


def checkpoint_voting_ldflags(values):
    """The -ldflags value that makes a ubft admit checkpoint-started voting in exactly these generations ('' for none)."""
    generations = checkpoint_voting_generations(values)
    if not generations:
        return ''
    return '-X ' + CHECKPOINT_VOTING_VARIABLE + '=' + ','.join(generation[2:] for generation in generations)


def require_reported_allowlist(reported, requested, what):
    """SystemExit unless the build-info report of a binary is exactly the allowlist that was asked for."""
    if reported != requested:
        raise SystemExit(f'{what} reports checkpoint-voting generations {reported}, not {requested}')


def reported_allowlist(*command):
    """The checkpointVotingGenerations a `ubft build-info --json` command prints (a binary path, or a docker run of the image)."""
    return json.loads(run(*command, 'build-info', '--json'))['checkpointVotingGenerations']


def require_revision(expected, *command):
    report = json.loads(run(*command, 'build-info', '--json'))
    if report['revision'] != expected or report['modified']:
        raise SystemExit('ubft must report the clean pinned revision')


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def main():
    p = argparse.ArgumentParser()
    for name in ('bft', 'ureth', 'aggregator-go'):
        p.add_argument('--' + name + '-source', required=True, type=pathlib.Path)
    p.add_argument('--checkpoint-voting-generation', action='append', default=[], metavar='0xUTBGENESIS',
                   help='allow checkpoint-started voting in this UTB genesis entry ID in the ubft this build produces (repeatable). '
                        'The testnet package build passes the generation it is built for; a production build passes nothing and '
                        'the allowlist stays empty. Every requested ID must be 0x followed by 64 lowercase hex digits, and the '
                        'built binary must report exactly this list back (build-info)')
    a = p.parse_args()
    ubft_ldflags = checkpoint_voting_ldflags(a.checkpoint_voting_generation)
    sources = dict(PINS)
    artifacts = HERE / 'artifacts'
    artifacts.mkdir(exist_ok=True)
    records = {}
    toolchains = json.loads((HERE.parents[1] / 'scripts/ci/lane-pins.json').read_text())['toolchains']
    env = build_env(toolchains['go'])
    for name, binary in (('bft', 'ubft'), ('ureth', 'unicity-reth'), ('aggregator-go', 'aggregator')):
        src = getattr(a, name.replace('-', '_') + '_source').resolve()
        if run('git', '-C', str(src), 'rev-parse', 'HEAD') != sources[name]:
            raise SystemExit(name + ' source pin mismatch')
        if run('git', '-C', str(src), 'status', '--porcelain', '--untracked-files=no'):
            raise SystemExit(name + ' dirty source')
        # Build here rather than accepting a binary with unverifiable provenance.
        if name == 'bft':
            subprocess.run(['make', 'build'], cwd=src, check=True, env={**env, 'UBFT_LDFLAGS': ubft_ldflags})
            path = src / 'build/ubft'
            # The package carries this allowlist into the node image and the validator release. Read it back from the
            # binary: a build that ignores the flag would otherwise ship an empty allowlist unnoticed.
            require_reported_allowlist(reported_allowlist(str(path)), a.checkpoint_voting_generation, 'ubft')
        elif name == 'aggregator-go':
            # cgo for secp256k1; no rocksdb tag: the package runs the memory SMT backend, its state in MongoDB
            path = src / 'build/aggregator'
            subprocess.run(['go', 'build', '-trimpath', '-o', str(path), './cmd/aggregator'], cwd=src, check=True, env=env)
        else:
            subprocess.run(['cargo', 'build', '--locked', '--release', '-p', 'unicity-reth'], cwd=src, check=True, env=env)
            check_blst(src, env)
            path = src / 'target/release' / binary
        with path.open('rb') as stream:
            if stream.read(4) != b'\x7fELF':
                raise SystemExit('build on Linux for the server, not macOS')
        shutil.copy2(path, artifacts / binary)
        records[binary] = hashlib.sha256(path.read_bytes()).hexdigest()
    shutil.copy2(HERE / 'Dockerfile.node', artifacts / 'Dockerfile')
    pin = sources['bft'][:12]
    images, tags = {}, {}
    # The aggregator starts its server even with --version. Record the revision of the
    # binary built above from the verified checkout on the immutable node image.
    images['node'], tags['node'] = build('node', pin, '--label',
                                        'org.unicity.aggregator-go.revision=' + sources['aggregator-go'], str(artifacts))
    for binary in ('ubft', 'unicity-reth'):
        subprocess.run(['docker', 'run', '--rm', '--entrypoint', binary, images['node'], '--help'], check=True, stdout=subprocess.DEVNULL)
    # the binary inside the image is the one that ships: it must report the requested allowlist too
    require_reported_allowlist(reported_allowlist('docker', 'run', '--rm', '--network', 'none', images['node']),
                               a.checkpoint_voting_generation, 'the node image\'s ubft')
    require_revision(sources['bft'], 'docker', 'run', '--rm', '--network', 'none', images['node'])
    # aggregator-go has no --help: it reads its environment and starts; ldd shows its cgo libraries resolve in the image
    subprocess.run(['docker', 'run', '--rm', '--entrypoint', 'ldd', images['node'], '/usr/local/bin/aggregator'], check=True, stdout=subprocess.DEVNULL)
    images['mongo'] = pull_pinned_image(PINS['mongo'])
    for kind, dockerfile in (('guard', 'Dockerfile.gateway'), ('signer', 'Dockerfile.backend')):
        context = HERE if kind == 'guard' else HERE / 'faucet'
        images[kind], tags[kind] = build(kind, pin, '-f', str(HERE / 'faucet' / dockerfile), str(context))
    images['rpc'], tags['rpc'] = build('rpc', pin, '-f', str(HERE / 'Dockerfile.rpc'), str(HERE))
    (artifacts / 'images.json').write_text(json.dumps({'sources': sources, 'binary_sha256': records, 'images': images, 'tags': tags,
                                                      'checkpoint_voting_generations': a.checkpoint_voting_generation}, indent=2) + '\n')
    print(artifacts / 'images.json')

if __name__ == '__main__':
    main()
