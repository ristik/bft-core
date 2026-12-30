#!/usr/bin/env python3
"""Export the public validator release and authenticated sync seed of a running VR generation."""
import compose_guard
import argparse
import ctypes
import os
import sys
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import uuid

from bridge_receipts import ISSUER_INITCODE_FILES, require_wallet_release
from evm_keys import keccak256
import handoff_ops
import generate
import root_keys
import operator_rpc
from public_routes import BUNDLE_DIR, BUNDLE_FILES, checksum_entries, release_file
import utb_protocol

NETWORK_FILES = (
    'deployment.json', 'vr-deployment.json', 'genesis.json', 'genesis-identities.json',
    'full-shard-conf.json', 'b1-profile.json', 'trust-base.json', 'utb-genesis.cbor',
    'utb-genesis.id', 'ureth-flags.txt', 'fee-collector.txt', 'aggregator-conf.json',
)
# Additional public inputs to vr_genesis.verify_compose_pos, plus the release evidence.
GOVERNED_FILES = ('vr-input.json', 'vr-hook-measurement-fresh.json', 'funded-accounts.json', 'governed-genesis.json')
VALIDATOR_TOOLS = Path(__file__).resolve().with_name('validator-container')


def checked(*args):
    # Compose's -T disables its TTY but still attaches caller stdin by default.
    return subprocess.check_output(args, stdin=subprocess.DEVNULL, text=True).strip()


def digest(file):
    with file.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def copy_regular(source, name, destination):
    with release_file(source, name) as src, destination.open('xb') as dst:
        shutil.copyfileobj(src, dst)


def stage_wallet_files(source, stage, manifest):
    for name in ('nb2-release.json', 'trust-base.bundle.cbor', 'trust-base.genesis.entryid'):
        copy_regular(source, name, stage / name)
    section = require_wallet_release(stage, manifest, json.loads((stage / 'nb2-release.json').read_bytes()))
    profiles = [source / name for name in ('issuer-network.json', 'issuer-network-batches.json')]
    profiles = [profile for profile in profiles if profile.exists() or profile.is_symlink()]
    if not profiles:
        return
    for profile in profiles:
        copy_regular(source, profile.name, stage / profile.name)
        network = json.loads((stage / profile.name).read_bytes())
        if (network.get('schema') != 'unicity-nb2-issuer-network-v1' or network.get('realValueAuthorized') is not False or
                network.get('executionGenesis') != manifest['genesis_hash'] or network.get('chainId') != str(manifest['chain_id']) or
                network.get('factory') != section['erc20']['factory'] or network.get('emitterDigest') != section['pins']['digest'] or
                network.get('blockProfileSha256') != digest(stage / 'b1-profile.json')):
            raise ValueError(f'{profile.name} differs from this release')
    for filename, (_, pin) in ISSUER_INITCODE_FILES.items():
        target = stage / filename
        copy_regular(source, filename, target)
        raw = target.read_text().strip()
        if not re.fullmatch(r'0x(?:[0-9a-fA-F]{2})+', raw) or '0x' + keccak256(bytes.fromhex(raw[2:])).hex() != network.get(pin):
            raise ValueError(f'{filename} differs from the issuer network profile')


def stage_network_files(source, stage, manifest):
    utb = manifest['utb']
    utb_protocol.generation_pin(source, utb)
    config_digests = manifest.get('config_sha256', {})
    missing = [name for name in ('ureth-flags.txt', 'fee-collector.txt') if not config_digests.get(name)]
    if missing:
        raise ValueError(
            f"generation manifest is missing startup-file digests for {', '.join(missing)}. "
            "Keep the already-verified static release. Re-export starts with the next generation, "
            "whose manifest must pin both files."
        )
    # Older generations have neither a pinned participant helper nor a pinned retired-key list.
    optional = tuple(name for name in ('vr-participant.py', root_keys.FILE) if config_digests.get(name))
    if utb_protocol.generation_rule(utb) == utb_protocol.GOVERNED_GENESIS:
        optional += GOVERNED_FILES
    # Archived deployments also need their checked manifest at restoration.
    optional += (utb_protocol.MANIFEST,)
    for name in NETWORK_FILES + optional:
        target = stage / name
        copy_regular(source, name, target)
        if name == 'utb-genesis.id':
            matches = target.read_text().strip() == utb['genesis_id']
        else:
            expected = utb['genesis_sha256'] if name == 'utb-genesis.cbor' else config_digests.get(name)
            matches = digest(target) == expected
        if not matches:
            raise ValueError(f'{name}: differs from the generation manifest')
    if manifest.get('aggregator_proof'):
        generate.aggregator_proof_mode(stage, manifest)
    utb_protocol.generation_pin(stage, utb)


def copy_bootstrap_seed(source, seed):
    seed.mkdir()
    copy_regular(source, 'manifest.json', seed / 'manifest.json')
    info = json.loads((seed / 'manifest.json').read_text())
    for file in info['files']:
        name = file['name']
        if not re.fullmatch(r'[a-z0-9][a-z0-9.-]*', name) or name == 'manifest.json':
            raise ValueError('bootstrap seed has an invalid member name')
        copy_regular(source, name, seed / name)


def published_peer(entrypoint, bindings):
    if '--announce-addresses' not in entrypoint or not bindings or len(bindings) != 1:
        raise ValueError('expected one running Docker P2P binding with a matching announce address')
    binding, = bindings
    address = f"/ip4/{binding['HostIp']}/tcp/{binding['HostPort']}"
    if address != entrypoint[entrypoint.index('--announce-addresses') + 1]:
        raise ValueError('Docker P2P binding differs from the configured announce address')
    return address


def build_validator_bundle(stage, manifest, release_url, foundry):
    revision = manifest['artifacts']['sources']['bft']
    if not re.fullmatch(r'[0-9a-f]{40}', revision):
        raise ValueError('expected a full BFT release revision for the validator bundle')
    image = f'unicity-validator:release-{digest(stage / "SHA256SUMS")[:16]}'
    commands = (
        (VALIDATOR_TOOLS/'build.py', stage, '--foundry-archive', foundry, '--handoff-revision', revision,
         '--tag', image, '--release-url', release_url),
        (VALIDATOR_TOOLS/'pack.py', image, stage, stage, stage/'validator-container'),
    )
    for path, *args in commands:
        subprocess.run(['python3', '-B', str(path), *map(str, args)], check=True, stdin=subprocess.DEVNULL)


def export_release(generation, out, ubft, ureth, wallet_dir=None, bootstrap_seed=None,
                   validator_bundle_url=None, validator_foundry_archive=None, *, public=False):
    with release_file(generation, 'manifest.json') as file:
        manifest_bytes = file.read()
    manifest = json.loads(manifest_bytes)
    if manifest.get('offline_validation_only') or (manifest.get('pos') or {}).get('profile') != 'vr-pos16':
        raise ValueError('a running VR/P85 generation is required')
    compose = handoff_ops.load_compose(generation)
    net = generation / 'network'
    utb_protocol.check_vr_quality(net, manifest['utb'])
    protocol_pin = utb_protocol.generation_pin(net, manifest['utb'])
    utb_protocol.check_compose(compose, protocol_pin, manifest['validators'])
    transport = handoff_ops.DockerTransport(generation)
    def cmd(*args):
        """This generation's Compose as a ready-to-run call: `(argv, env)` from compose_guard (the project pinned, the environment cleared)."""
        return compose_guard.command(generation, *args, extra_files=handoff_ops.overrides(generation),
                                     public=public, require_root=public)

    def checked_dc(*args):
        argv_, child_env = cmd(*args)
        return subprocess.check_output(argv_, stdin=subprocess.DEVNULL, text=True, env=child_env).strip()
    pin = manifest['utb']['genesis_id']
    with tempfile.TemporaryDirectory(prefix='.vr-release-', dir=out.parent) as tmp:
        stage = Path(tmp) / 'release'
        stage.mkdir()
        stage_network_files(net, stage, manifest)
        (stage / 'manifest.json').write_bytes(manifest_bytes)
        for name, source in (('ubft', ubft), ('unicity-reth', ureth)):
            artifact = stage / name
            shutil.copyfile(source, artifact)
            if digest(artifact) != manifest['artifacts']['binary_sha256'][name]:
                raise ValueError(f'{name}: differs from the deployed binary digest')
        if protocol_pin is not None:
            utb_protocol.check_manifest(ubft, stage)
        root_peers, shard_peers = [], []
        for i in range(1, manifest['validators'] + 1):
            holder = transport.holder(i, public=public)
            services = compose['services']
            if services[f'pod{i}'].get('ports'):
                ports = json.loads(checked('docker', 'inspect', '--format={{json .NetworkSettings.Ports}}', holder))
                root_address = published_peer(services[f'root{i}']['entrypoint'], ports.get('8000/tcp'))
                shard_address = published_peer(services[f'shard{i}']['entrypoint'], ports.get('9000/tcp'))
            else:
                networks = json.loads(checked('docker', 'inspect', '--format={{json .NetworkSettings.Networks}}', holder))
                address = ipaddress.IPv4Address(networks[f"{compose['name']}_validators"]['IPAddress'])
                if not address.is_private:
                    raise ValueError('Compose validator peer must have a private address')
                root_address = f'/ip4/{address}/tcp/8000'
                shard_address = f'/ip4/{address}/tcp/9000'
            root = checked_dc('exec', '-T', f'root{i}', 'ubft', 'node-id', '--home', '/state').splitlines()[-1]
            shard = checked_dc('exec', '-T', f'shard{i}', 'ubft', 'node-id', '--home', '/state').splitlines()[-1]
            root_peers.append(f'{root_address}/p2p/{root}\n')
            shard_peers.append(f'{shard_address}/p2p/{shard}\n')
        (stage / 'root-peers.txt').write_text(''.join(root_peers))
        (stage / 'shard-peers.txt').write_text(''.join(shard_peers))
        if wallet_dir:
            stage_wallet_files(wallet_dir, stage, manifest)
        # The shard shares the root's network namespace and already has the
        # certified archive mounted. Only the exported public seed leaves it.
        container_out = '/tmp/public-seed-' + uuid.uuid4().hex
        shard_rpc = operator_rpc.common_urls(compose)[1]
        if bootstrap_seed:
            copy_bootstrap_seed(bootstrap_seed, stage / 'seed')
        else:
            try:
                print(checked_dc('exec', '-T', 'shard1', 'ubft', 'seed', 'export',
                    '--bundle-url', 'http://127.0.0.1:8011', '--utb-genesis-id', pin, '--archive', '/archive',
                    '--shard-status', shard_rpc, '--eth-rpc', 'http://127.0.0.1:8545', '--out', container_out))
                with tempfile.TemporaryFile() as archive:
                    argv_, child_env = cmd('exec', '-T', 'shard1', 'tar', '-C', container_out, '-cf', '-', '.')
                    subprocess.run(argv_, check=True, stdout=archive, stdin=subprocess.DEVNULL, env=child_env)
                    archive.seek(0)
                    with tarfile.open(fileobj=archive) as exported:
                        if any(not (file.isfile() or file.isdir()) for file in exported.getmembers()):
                            raise ValueError('seed export includes a non-regular file')
                        exported.extractall(stage / 'seed', filter='data')
            finally:
                argv_, child_env = cmd('exec', '-T', 'shard1', 'rm', '-rf', '--', container_out)
                subprocess.run(argv_, check=True, stdin=subprocess.DEVNULL, env=child_env)
        checkpoint = json.loads((stage / 'seed/manifest.json').read_text())['checkpoint']
        if checkpoint['rootEpoch'] != 1:
            raise ValueError('the release requires an epoch-one seed; pass the verified --bootstrap-seed for later exports')
        subprocess.run([str(ubft), 'seed', 'restore-pin', '--dir', str(stage / 'seed'), '--utb-genesis-id', pin,
            *utb_protocol.flag(protocol_pin),
            '--full-shard-conf', str(stage / 'full-shard-conf.json'), '--trust-base', str(stage / 'trust-base.json'),
            '--out', str(Path(tmp) / 'restore-pin')], check=True)
        files = sorted(file for file in stage.rglob('*') if file.is_file())
        sums = ''.join(f'{digest(file)}  {file.relative_to(stage).as_posix()}\n' for file in files)
        (stage / 'SHA256SUMS').write_text(sums)
        # The image embeds the core release checksum. Seal the sibling bundle separately.
        if validator_bundle_url:
            build_validator_bundle(stage, manifest, validator_bundle_url, validator_foundry_archive)
        if out.exists():
            raise FileExistsError(out)
        stage.rename(out)
    print(json.dumps({'release': str(out), 'sha256sums': digest(out / 'SHA256SUMS'), 'utb_genesis_id': pin}))


def verify_inventory(directory, expected, *, bundle=False):
    """Authenticate every regular file before building or changing the served directory."""
    with release_file(directory, 'SHA256SUMS') as stream:
        raw = stream.read()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError('inventory differs from the independently supplied digest')
    entries = dict(checksum_entries(raw))
    if bundle and entries.keys() != BUNDLE_FILES:
        raise ValueError('unexpected validator bundle files')
    for name, value in entries.items():
        if name.split('/')[0] == BUNDLE_DIR:
            raise ValueError('the release inventory must exclude the validator bundle')
        with release_file(directory, name) as stream:
            if hashlib.file_digest(stream, 'sha256').hexdigest() != value:
                raise ValueError(f'{name}: checksum mismatch')
    return json.loads((directory / 'manifest.json').read_bytes())


def announcement(manifest, checksum):
    fields = ('imageId', 'handoffUbftRevision', 'sourceReleaseSha256', 'chainId', 'genesisHash', 'utbGenesisId')
    return {'bundleSha256': checksum, **{key: manifest[key] for key in fields}}


def verify_bundle(directory, checksum, release, release_digest):
    manifest = verify_inventory(directory, checksum, bundle=True)
    if (manifest['sourceReleaseSha256'], manifest['chainId'], manifest['genesisHash'], manifest['utbGenesisId']) != (
            release_digest, release['chain_id'], release['genesis_hash'], release['utb']['genesis_id']):
        raise ValueError('bundle belongs to a different release')
    with release_file(directory, 'announcement.json') as stream:
        if json.load(stream) != announcement(manifest, checksum):
            raise ValueError('announcement differs from the checked bundle')
    if set(p.name for p in directory.iterdir()) != BUNDLE_FILES | {'SHA256SUMS', 'announcement.json'}:
        raise ValueError('unexpected files in the staged bundle')
    checked(sys.executable, '-B', VALIDATOR_TOOLS / 'load.py', directory, checksum, '--verify-only')
    return manifest


def renew_bundle(args):
    release = args.release.resolve()
    manifest = verify_inventory(release, args.release_sha256)
    if args.out.exists():
        raise FileExistsError(args.out)
    command = [sys.executable, '-B', VALIDATOR_TOOLS / 'build.py', release, '--foundry-archive', args.foundry_archive,
               '--handoff-revision', args.handoff_revision, '--checkpoint-voting-tooling', '--renew-node',
               '--release-sha256', args.release_sha256, '--tag', args.tag, '--public-peers', release]
    command.extend(['--rehearsal-lock', args.rehearsal_lock] if args.rehearsal_lock else ['--release-url', args.release_url])
    subprocess.run(command, check=True, stdin=subprocess.DEVNULL)
    with tempfile.TemporaryDirectory(dir=args.out.parent, prefix='.validator-renew-') as tmp:
        stage = Path(tmp) / BUNDLE_DIR
        checked(sys.executable, '-B', VALIDATOR_TOOLS / 'pack.py', args.tag, release, release, stage)
        checksum = digest(stage / 'SHA256SUMS')
        packed = json.loads((stage / 'manifest.json').read_bytes())
        notice = announcement(packed, checksum)
        (stage / 'announcement.json').write_text(json.dumps(notice, indent=2) + '\n')
        (stage / 'announcement.json').chmod(0o644)
        verify_bundle(stage, checksum, manifest, args.release_sha256)
        stage.rename(args.out)
    print(json.dumps(notice))


def swap_bundle(args):
    """Exchange two verified directories on Linux. A second exchange restores the earlier digest."""
    release = args.release.resolve()
    manifest = verify_inventory(release, args.release_sha256)
    live = release / BUNDLE_DIR
    staged = release / f'{BUNDLE_DIR}-{args.new_digest}'
    previous = release / f'{BUNDLE_DIR}-{args.old_digest}'
    if previous.exists() or previous.is_symlink() or args.old_digest == args.new_digest:
        raise ValueError('previous bundle path is occupied or digests are identical')
    for path, checksum in ((live, args.old_digest), (staged, args.new_digest)):
        if path.is_symlink() or not path.is_dir():
            raise ValueError(f'{path}: expected a real bundle directory')
        verify_bundle(path, checksum, manifest, args.release_sha256)
    # RENAME_EXCHANGE keeps the public path continuously available. The old directory
    # remains at the staged path even if the subsequent retention rename is interrupted.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.renameat2(-100, os.fsencode(live), -100, os.fsencode(staged), 2):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    staged.rename(previous)
    print(json.dumps({'bundleSha256': args.new_digest, 'previous': str(previous)}))


def bundle_command(argv):
    parser = argparse.ArgumentParser(description='Renew or exchange only the validator bundle', allow_abbrev=False)
    parser.add_argument('release', type=Path)
    parser.add_argument('--release-sha256', required=True)
    if argv[0] == 'renew':
        parser.add_argument('--out', required=True, type=Path)
        parser.add_argument('--foundry-archive', required=True, type=Path)
        parser.add_argument('--handoff-revision', required=True)
        parser.add_argument('--tag', required=True)
        lock = parser.add_mutually_exclusive_group(required=True)
        lock.add_argument('--release-url')
        lock.add_argument('--rehearsal-lock', type=Path)
    else:
        parser.add_argument('--old-digest', required=True)
        parser.add_argument('--new-digest', required=True)
    args = parser.parse_args(argv[1:])
    for value in (args.release_sha256, getattr(args, 'old_digest', args.release_sha256),
                  getattr(args, 'new_digest', args.release_sha256)):
        if not re.fullmatch(r'[0-9a-f]{64}', value):
            parser.error('expected a full SHA-256 digest')
    try:
        (renew_bundle if argv[0] == 'renew' else swap_bundle)(args)
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
        parser.error(str(error))


def main():
    if sys.argv[1:2] in (['renew'], ['swap']):
        return bundle_command(sys.argv[1:])
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument('generation', type=Path)
    p.add_argument('--public', action='store_true', help='export a public project under the generations root')
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--ubft', type=Path, required=True)
    p.add_argument('--ureth', type=Path, required=True)
    p.add_argument('--wallet-dir', type=Path, help='public files from the NB2 deployment')
    p.add_argument('--bootstrap-seed', type=Path, help='reuse the previously verified epoch-one seed for a later release update')
    p.add_argument('--validator-bundle-url', help='build the public validator bundle for this served /release URL')
    p.add_argument('--validator-foundry-archive', type=Path, help='CI-pinned Linux Foundry archive for the validator bundle')
    a = p.parse_args()
    if bool(a.validator_bundle_url) != bool(a.validator_foundry_archive):
        p.error('supply both --validator-bundle-url and --validator-foundry-archive')
    export_release(a.generation.resolve(), a.out.absolute(), a.ubft.resolve(), a.ureth.resolve(), a.wallet_dir, a.bootstrap_seed,
                   a.validator_bundle_url, a.validator_foundry_archive, public=a.public)


if __name__ == '__main__':
    main()
