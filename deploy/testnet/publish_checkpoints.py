#!/usr/bin/env python3
"""Publish certified execution checkpoints from a dedicated following replica."""
import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
from pathlib import Path

import compose_guard
import public_routes
import utb_protocol
import ureth_key
from vr_genesis import EVM_PROOF_WINDOW


def release_pins(release, expected_sha256, *, replica=False):
    with public_routes.release_file(release, 'SHA256SUMS') as file:
        sums = file.read()
    if hashlib.sha256(sums).hexdigest() != expected_sha256:
        raise ValueError('SHA256SUMS differs from the release digest')
    entries = dict(public_routes.checksum_entries(sums))

    def checked_file(name):
        with public_routes.release_file(release, name) as file:
            if hashlib.file_digest(file, 'sha256').hexdigest() != entries.get(name):
                raise ValueError(f'{name} differs from SHA256SUMS')
            file.seek(0)
            return file.read() if name in ('manifest.json', 'utb-genesis.id') else None

    for name in ('trust-base.json', 'full-shard-conf.json', 'genesis.json'):
        checked_file(name)
    utb = json.loads(checked_file('manifest.json'))['utb']
    genesis = checked_file('utb-genesis.id').decode('ascii').strip()
    if not re.fullmatch(r'0x[0-9a-f]{64}', genesis) or genesis != utb['genesis_id']:
        raise ValueError('utb-genesis.id differs from the release manifest or is invalid')
    checked_file(utb_protocol.MANIFEST)
    if replica:
        for name in ('utb-genesis.cbor', 'shard-peers.txt', 'b1-profile.json', 'ureth-flags.txt',
                     'fee-collector.txt', 'genesis-identities.json'):
            checked_file(name)
    return genesis, utb_protocol.generation_pin(release, utb)


SNAPSHOT_SERVICES = ('snapshot-pod', 'snapshot-execution', 'snapshot-shard', 'snapshot-publisher', 'snapshot-observer')
SOURCE = 'http://127.0.0.1:29352'
EXECUTION = 'http://127.0.0.1:18552'
ENGINE = 'http://127.0.0.1:18553'
UID = 10001


def snapshot_services(manifest, release, state, genesis, protocol, budget, interval):
    """Use only the replica's namespace, state and public release. No validator homes or sockets."""
    image = manifest['artifacts']['images']['node']
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', image):
        raise ValueError('the replica needs the generation’s immutable node image')
    peers = (release / 'shard-peers.txt').read_text().splitlines()
    if len(peers) != manifest['validators'] or len(peers) < 2:
        raise ValueError('the release needs the generation’s shard peers')
    if any(not re.fullmatch(r'.+/p2p/[A-Za-z0-9]+', peer) for peer in peers):
        raise ValueError('invalid shard peer in release')
    # The release lists the genesis peers in validator order. Use the same
    # identities on the internal network, including on a host with public P2P.
    sources = [f'/dns4/shard{i}/tcp/9000/p2p/{peer.rsplit("/", 1)[-1]}' for i, peer in enumerate(peers, 1)]
    common = ['--utb-genesis-id', genesis, *utb_protocol.flag(protocol),
              '--trust-base', '/release/trust-base.json', '--full-shard-conf', '/release/full-shard-conf.json']
    inputs = [f'{release}:/release:ro']
    catalog = release / 'checkpoints'

    def service(command, volumes, memory, cpu):
        return dict(image=image, entrypoint=command, volumes=volumes, restart='unless-stopped',
                    network_mode='service:snapshot-pod', user=f'{UID}:{UID}', read_only=True, init=True,
                    cap_drop=['ALL'], security_opt=['no-new-privileges:true'], tmpfs=['/tmp:size=64m,mode=1777'],
                    environment={'HOME': '/tmp'}, mem_limit=memory, cpus=cpu, pids_limit=128,
                    stop_grace_period='60s', logging={'driver': 'json-file', 'options': {'max-size': '10m', 'max-file': '3'}})

    pod = service(['sleep', 'infinity'], [], '16m', 0.05)
    del pod['network_mode']
    pod['networks'] = ['validators']
    execution = ['unicity-reth', 'node', '--chain', '/release/genesis.json', '--datadir', '/execution',
                 '--p2p-secret-key', ureth_key.PATH, '--disable-discovery', '--addr', '127.0.0.1', '--ipcdisable',
                 '--http', '--http.addr', '127.0.0.1', '--http.port', '18552', '--http.api', 'eth,net,debug',
                 '--rpc.eth-proof-window', str(EVM_PROOF_WINDOW), '--prune.account-history.distance', str(EVM_PROOF_WINDOW),
                 '--prune.storage-history.distance', str(EVM_PROOF_WINDOW),
                 '--authrpc.addr', '127.0.0.1', '--authrpc.port', '18553', '--authrpc.jwtsecret', '/jwt/jwt.hex',
                 '--log.file.max-files', '0', *(release / 'ureth-flags.txt').read_text().split()]
    jwt = f'{state}/jwt:/jwt:ro'
    shard = ['ubft', 'shard-node', 'run', '--home', '/state', '--address', '/ip4/0.0.0.0/tcp/9000',
             '--bootnodes', ','.join(sources), '--follow-source', ','.join(sources),
             '--executor', 'engine-api', '--genesis', '/release/genesis.json', '--b1-profile', '/release/b1-profile.json',
             '--engine-url', ENGINE, '--eth-url', EXECUTION, '--jwt-secret', '/jwt/jwt.hex',
             '--engine-fee-collector', (release / 'fee-collector.txt').read_text().strip(),
             '--execution-journal', '/state/execution-journal.db', '--archive-store', '/archive', '--archive-prune',
             '--q3-lane', '--trust-history-profile-2', '--snapshot-source', '--rpc-server-address', '127.0.0.1:29352',
             '--utb-genesis', '/release/utb-genesis.cbor', *common]
    if manifest['evm_block']['interval_ms'] and not manifest.get('timing'):  # a registry with a timing record sets the interval
        shard += ['--target-block-interval', f"{manifest['evm_block']['interval_ms']}ms"]
    params = json.loads((release / 'full-shard-conf.json').read_text()).get('partitionParams') or {}
    if params.get('validator_quality_profile'):
        shard += ['--quality-genesis-identities', '/release/genesis-identities.json']
    if 'min_certified_block_interval' in params:
        shard.append('--require-certified-block-interval-v1')
    publish = ['nice', '-n', '10', 'ubft', 'seed', 'publish', '--watch', '--interval', f'{interval}s',
               '--lag-blocks', '70', '--max-checkpoint-bytes', str(budget), '--out', '/catalog',
               '--archive', '/archive', '--eth-rpc', EXECUTION, '--datadir', '/execution', '--chain', '/release/genesis.json',
               '--bundle-url', SOURCE, '--activation-rpc', SOURCE, *common]
    return {
        'snapshot-pod': pod,
        'snapshot-execution': service(ureth_key.entrypoint(execution),
                                      [*inputs, jwt, f'{state}/execution:/execution', f'{state}/ureth-key:/ureth-key:ro'],
                                      '1536m', 1.0),
        'snapshot-shard': service(['/bin/sh', '-ec', 'test -f /state/node-info.json || ubft shard-node init --home /state --generate; exec "$@"',
                                  'sh', *shard], [*inputs, jwt, f'{state}/shard:/state', f'{state}/archive:/archive'], '2048m', 1.5),
        'snapshot-publisher': service(publish, [*inputs, f'{state}/archive:/archive:ro', f'{state}/execution:/execution',
                                                f'{catalog}:/catalog'], '2048m', 1.0),
        'snapshot-observer': service(['python3', '-B', '/observe.py', '--catalog-only', '--checkpoint-catalog', '/catalog'],
                                     [f'{state}/observe.py:/observe.py:ro', f'{catalog}:/catalog:ro'], '64m', 0.1),
    }


def start_snapshot(args):
    generation = args.generation.resolve()
    name = compose_guard.project_of(generation, public=args.public, require_root=True)
    state = generation / 'snapshot-replica'
    if state.is_symlink():
        raise ValueError('the replica needs its own state directory')
    overlay = state / 'compose.json'
    options = dict(public=args.public, require_root=True, extra_files=[overlay], timeout=180)
    if args.stop:
        compose_guard.run(generation, 'stop', *reversed(SNAPSHOT_SERVICES), **options)
        return
    release = args.release.resolve()
    genesis, protocol = release_pins(release, args.release_sha256, replica=True)
    manifest = json.loads((release / 'manifest.json').read_text())
    if manifest['generation'] != name or manifest != json.loads((generation / 'manifest.json').read_text()):
        raise ValueError('the release does not match the running generation')
    if manifest.get('offline_validation_only') or not protocol:
        raise ValueError('a running generation with pinned UTB history is required')
    if compose_guard.load(generation / 'compose.yaml')['services']['shard1']['image'] != manifest['artifacts']['images']['node']:
        raise ValueError('the node image differs from the generation manifest')
    services = snapshot_services(manifest, release, state, genesis, protocol, args.max_checkpoint_bytes, args.interval)
    config = json.dumps({'services': services}, indent=2) + '\n'
    state.mkdir(mode=0o700, exist_ok=True)
    if overlay.exists() and overlay.read_text() != config:
        raise ValueError('this replica is already configured for different inputs')
    for path in (state/'execution', state/'archive', state/'shard', state/'jwt', release/'checkpoints'):
        if path.is_symlink():
            raise ValueError(f'{path} must be a real directory')
        if not path.exists():
            path.mkdir(mode=0o755 if path.name == 'checkpoints' else 0o700)
            path.chmod(0o755 if path.name == 'checkpoints' else 0o700)
            os.chown(path, UID, UID)
    if not (state/'ureth-key').exists():
        ureth_key.create(state/'ureth-key', uid=UID)
    jwt = state/'jwt/jwt.hex'
    if not jwt.exists():
        with jwt.open('x') as file:
            os.fchmod(file.fileno(), 0o600)
            os.fchown(file.fileno(), UID, UID)
            file.write(secrets.token_hex(32) + '\n')
    observer = state/'observe.py'
    if not observer.exists():
        shutil.copyfile(Path(__file__).with_name('observe.py'), observer)
        observer.chmod(0o644)
    if not overlay.exists():
        overlay.write_text(config)
    compose_guard.run(generation, 'up', '-d', '--no-deps', '--no-recreate', *SNAPSHOT_SERVICES, **options)
    print(f'{name} snapshot services started. Catalog {release / "checkpoints"}')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--generation', type=Path, help='start the generation’s dedicated replica and publisher')
    parser.add_argument('--public', action='store_true', help='explicitly select a public generation')
    parser.add_argument('--stop', action='store_true', help='stop just the snapshot services of this generation')
    parser.add_argument('--interval', type=int, default=21600, help='publication interval in seconds for --generation')
    parser.add_argument('--release', type=Path, help='served release directory')
    parser.add_argument('--release-sha256', help='independently obtained SHA-256 of SHA256SUMS')
    parser.add_argument('--archive', help='full-history shard archive of the replica')
    activations = parser.add_mutually_exclusive_group()
    activations.add_argument('--activation-dir', help='offline Q3 journal exports named activation-N.cbor')
    activations.add_argument('--activation-rpc', help='loopback root operator RPC for missing Q3 activations')
    parser.add_argument('--eth-rpc', help='execution RPC of the same replica')
    parser.add_argument('--datadir', help='execution datadir of the same replica')
    history = parser.add_mutually_exclusive_group()
    history.add_argument('--bundle-url', help='base URL of an existing read-only UTB bundle listener')
    history.add_argument('--utb-bundle', help='local signed UTB history, including genesis')
    parser.add_argument('--ubft', default='ubft', help='compatible ubft binary')
    parser.add_argument('--ureth', default='unicity-reth', help='compatible execution checkpoint exporter')
    parser.add_argument('--max-checkpoint-bytes', type=int, help='per-export budget in bytes')
    parser.add_argument('--watch', action='store_true', help='repeat every six hours (default: one attempt)')
    args = parser.parse_args(argv)
    if args.stop and not args.generation:
        parser.error('--stop requires --generation')
    if not args.stop and not (args.release and args.release_sha256 and args.max_checkpoint_bytes):
        parser.error('supply --release, --release-sha256 and --max-checkpoint-bytes')
    if not args.stop and not 0 < args.max_checkpoint_bytes < 2**63:
        parser.error('--max-checkpoint-bytes must be a positive signed 64-bit integer')
    if args.interval <= 0:
        parser.error('--interval must be positive')
    try:
        if args.generation:
            if any((args.archive, args.datadir, args.eth_rpc, args.activation_dir, args.activation_rpc,
                    args.bundle_url, args.utb_bundle)):
                parser.error('--generation uses its own replica and history sources')
            return start_snapshot(args)
        if args.public or not (args.archive and args.datadir and args.eth_rpc and (args.bundle_url or args.utb_bundle)):
            parser.error('standalone publication needs --archive, --eth-rpc, --datadir and one signed history source')
        release = args.release.absolute()
        genesis, protocol = release_pins(release, args.release_sha256)
        history_args = ['--bundle-url', args.bundle_url] if args.bundle_url is not None else ['--utb-bundle', args.utb_bundle]
        command = [
            'nice', '-n', '10', args.ubft, 'seed', 'publish',
            '--utb-genesis-id', genesis, *utb_protocol.flag(protocol), *history_args,
            '--trust-base', str(release / 'trust-base.json'),
            '--full-shard-conf', str(release / 'full-shard-conf.json'),
            '--chain', str(release / 'genesis.json'),
            '--archive', args.archive, '--eth-rpc', args.eth_rpc, '--datadir', args.datadir,
            '--ureth', args.ureth, '--out', str(release / 'checkpoints'),
            '--max-checkpoint-bytes', str(args.max_checkpoint_bytes),
        ]
        if args.activation_dir:
            command.extend(['--activation-dir', args.activation_dir])
        if args.activation_rpc:
            command.extend(['--activation-rpc', args.activation_rpc])
        if args.watch:
            command.append('--watch')
        os.execvp(command[0], command)
    except (OSError, ValueError, KeyError, TypeError, compose_guard.Refused, subprocess.SubprocessError) as error:
        parser.error(str(error))


if __name__ == '__main__':
    main()
