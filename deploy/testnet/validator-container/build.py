#!/usr/bin/env python3
"""Build a validator image from independently pinned release bytes and the CI Foundry archive."""
import argparse
import hashlib
import importlib.util
from ipaddress import IPv4Address
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import utb_protocol  # noqa: E402
from release_cpu import build_env  # noqa: E402

_spec = importlib.util.spec_from_file_location('build_images', HERE.parent/'build-images.py')
build_images = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(build_images)

REPO = HERE.parents[2]
PUBLIC = {
    'release_url': 'https://pos.staging.unicity.network/release',
    'rpc_url': 'https://pos.staging.unicity.network/rpc',
    'utb_genesis_id': '0xad5246c7ccdee1786417ab5e6e854578bd9450a1163528f9ddc4055ef611dc92',
    'sha256sums': '9e3c82c0c93a99c219c3a9ab5e32c36bf6c912e5dbf2269fca7bbf20668467cf',
}
REHEARSAL_LOCK_FIELDS = ('release_url', 'rpc_url', 'utb_genesis_id', 'sha256sums')


def load_rehearsal_lock(path):
    metadata = json.loads(path.read_text())
    if not isinstance(metadata, dict) or any(not isinstance(metadata.get(key), str) for key in REHEARSAL_LOCK_FIELDS):
        raise ValueError('the rehearsal lock must provide string values for ' + ', '.join(REHEARSAL_LOCK_FIELDS))
    lock = {key: metadata[key] for key in REHEARSAL_LOCK_FIELDS}
    if 'utb_protocol_config_id' in metadata:
        lock['utb_protocol_config_id'] = metadata['utb_protocol_config_id']
    for key in ('release_url', 'rpc_url'):
        try:
            endpoint = urlsplit(lock[key])
            address = IPv4Address(endpoint.hostname)
        except ValueError:
            raise ValueError('private rehearsal endpoints must use private IPv4 addresses') from None
        if endpoint.username is not None:
            raise ValueError(f'{key} must not contain URL user information')
        if not address.is_private:
            raise ValueError('private rehearsal endpoints must use private IPv4 addresses')
    lock['private_rehearsal'] = True
    return lock


def publication_lock(release, url):
    endpoint = urlsplit(url)
    if (endpoint.path.rstrip('/') != '/release' or endpoint.query or endpoint.fragment or
            endpoint.username is not None or not endpoint.hostname or endpoint.scheme not in ('http', 'https')):
        raise ValueError('validator release URL must name an HTTP(S) /release endpoint')
    if endpoint.scheme == 'http' and not IPv4Address(endpoint.hostname).is_private:
        raise ValueError('plain HTTP is restricted to private validator rehearsals')
    manifest = json.loads((release/'manifest.json').read_bytes())
    chain = manifest['chain_id']
    origin = f'{endpoint.scheme}://{endpoint.netloc}'
    rpc = manifest.get('rpc_url') or origin + '/rpc'
    if rpc not in (origin + '/rpc', f'{origin}/rpc/{chain}'):
        raise ValueError('release RPC URL differs from the publication origin or chain')
    lock = {'release_url': url.rstrip('/'), 'rpc_url': rpc,
            'utb_genesis_id': manifest['utb']['genesis_id'], 'sha256sums': sha(release/'SHA256SUMS')}
    pin = utb_protocol.generation_pin(release, manifest['utb'])
    if pin is not None:
        lock['utb_protocol_config_id'] = pin
    if endpoint.scheme == 'http':
        lock['private_rehearsal'] = True
    return lock


def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def checkout_revision(revision, source):
    """Export tracked files from the reviewed commit, independent of the builder's working tree."""
    if not re.fullmatch(r'[0-9a-f]{40}', revision):
        raise ValueError('--handoff-revision must be the full reviewed commit SHA')
    if subprocess.check_output(['git', '-C', str(REPO), 'rev-parse', '--verify', revision + '^{commit}'],
                               text=True).strip() != revision:
        raise ValueError('--handoff-revision must name a commit')
    with subprocess.Popen(['git', '-C', str(REPO), 'archive', revision], stdout=subprocess.PIPE) as git:
        with tarfile.open(fileobj=git.stdout, mode='r|') as tar:
            tar.extractall(source, filter='data')
        if git.wait():
            raise RuntimeError('git archive failed')


def verify_build(revision, generation, *command):
    report = json.loads(subprocess.check_output([*command, 'build-info', '--json'], timeout=30))
    if report['revision'] != revision or report['modified'] or report['checkpointVotingGenerations'] != [generation]:
        raise ValueError('validator build must report the clean reviewed revision and the single network voting pin')


def build_handoff(source, out, generation=None, revision=None):
    # A root started from a checkpoint runs as handoff-ubft, so it needs the same voting allowlist as ubft.
    generations = [generation] if generation else []
    voting = build_images.checkpoint_voting_ldflags(generations)
    toolchain = json.loads((source/'scripts/ci/lane-pins.json').read_text())['toolchains']['go']
    # bft-go-base needs libsecp256k1 through CGO. Link the Linux build statically
    # so the executable runs both on the host and on the image's Debian runtime.
    subprocess.run(['go', 'build', '-mod=readonly', '-trimpath', '-buildvcs=' + ('true' if revision else 'false'),
                    '-tags', 'netgo,osusergo', '-ldflags', ' '.join(filter(None, ('-linkmode external -extldflags -static', voting))),
                    '-o', str(out), './cli/ubft'],
                   cwd=source, check=True, env=build_env(toolchain))
    if revision:
        verify_build(revision, generation, str(out))
    elif generations:
        build_images.require_reported_allowlist(build_images.reported_allowlist(str(out)), generations, 'handoff-ubft')


def public_peer_digests(release, peers, entries, count):
    if type(count) is not int or count < 1:
        raise ValueError('invalid validator count in the release manifest')

    def identities(raw):
        result = []
        for line in raw.decode('ascii').splitlines():
            prefix, sep, node = line.rpartition('/p2p/')
            if not prefix or not sep or not node.isalnum():
                raise ValueError('invalid public peer address')
            result.append(node)
        return result

    digests = {}
    for name in ('root-peers.txt', 'shard-peers.txt'):
        original = (release/name).read_bytes()
        if hashlib.sha256(original).hexdigest() != entries.get(name):
            raise ValueError(f'{name}: release peers differ from their checksum')
        public = (peers/name).read_bytes()
        expected = identities(original)
        if len(expected) != count or len(set(expected)) != count or identities(public) != expected:
            raise ValueError(f'{name}: public addresses must preserve the verified release peer identities')
        digests[name] = hashlib.sha256(public).hexdigest()
    return digests


def main():
    cli = argparse.ArgumentParser(description=__doc__,
                                  epilog='Build on Linux amd64 with Go and a C toolchain supporting static linking.')
    cli.add_argument('verified_release', type=Path)
    cli.add_argument('--foundry-archive', required=True, type=Path)
    cli.add_argument('--handoff-revision', required=True, help='full reviewed commit SHA from which to build the signing and join CLI')
    cli.add_argument('--checkpoint-voting-tooling', action='store_true',
                     help='build the reviewed validator tooling for an unchanged network release, verifying its pinned UTB manifest with the new binary')
    cli.add_argument('--renew-node', action='store_true', help='use the reviewed handoff build for both node executables')
    cli.add_argument('--release-sha256', help='independent digest of the original release inventory')
    cli.add_argument('--tag', required=True)
    locks = cli.add_mutually_exclusive_group()
    locks.add_argument('--rehearsal-lock', type=Path, help='independent pins for a private loopback release')
    locks.add_argument('--release-url', help='derive the image lock from the staged generation release')
    cli.add_argument('--public-peers', type=Path, help='directory of the verified public peer lists for this release')
    a = cli.parse_args()
    release = a.verified_release
    if a.renew_node and (not a.checkpoint_voting_tooling or not a.release_sha256):
        cli.error('renewal requires --checkpoint-voting-tooling and --release-sha256')
    try:
        if a.release_url:
            lock = publication_lock(release, a.release_url)
        else:
            lock = load_rehearsal_lock(a.rehearsal_lock) if a.rehearsal_lock else PUBLIC.copy()
    except (KeyError, OSError, ValueError) as err:
        cli.error(str(err))
    checksums = (release/'SHA256SUMS').read_bytes()
    if a.release_sha256 and hashlib.sha256(checksums).hexdigest() != a.release_sha256:
        cli.error('release differs from the original inventory')
    if hashlib.sha256(checksums).hexdigest() != lock['sha256sums']:
        cli.error('release checksums differ from the independent pin')
    entries = {name: digest for digest, name in (line.split('  ',1) for line in checksums.decode('ascii').splitlines())}
    pin_path = release/'utb-genesis.id'
    if sha(pin_path) != entries['utb-genesis.id'] or pin_path.read_text().strip() != lock['utb_genesis_id']:
        cli.error('release UTB pin differs')
    try:
        network = release/'manifest.json'
        if sha(network) != entries['manifest.json']:
            raise ValueError('release manifest differs from its checksum')
        manifest = json.loads(network.read_bytes())
        pin = utb_protocol.generation_pin(release, manifest.get('utb'))
        if pin != lock.get('utb_protocol_config_id'):
            raise ValueError('release UTB protocol pin differs from the image lock')
        if pin is not None and sha(release/utb_protocol.MANIFEST) != entries[utb_protocol.MANIFEST]:
            raise ValueError('release UTB manifest differs from its checksum')
        if a.checkpoint_voting_tooling and pin is None:
            raise ValueError('checkpoint voting tooling requires a pinned UTB protocol')
        if a.checkpoint_voting_tooling and manifest.get('checkpoint_voting_generation') != lock['utb_genesis_id']:
            raise ValueError('checkpoint voting tooling requires checkpoint_voting_generation to match the pinned UTB genesis ID')
        if pin is not None and a.handoff_revision != manifest['artifacts']['sources']['bft'] and not a.checkpoint_voting_tooling:
            raise ValueError('final-handoff UTB requires the release BFT revision for handoff-ubft')
    except (KeyError, OSError, ValueError) as err:
        cli.error(str(err))
    peers = a.public_peers or (release if a.release_url else None)
    if peers:
        try:
            lock['public_peers'] = public_peer_digests(release, peers, entries, manifest['validators'])
        except (KeyError, OSError, ValueError) as err:
            cli.error(str(err))
    elif not a.rehearsal_lock:
        cli.error('the public image requires both verified public peer lists')
    foundry = json.loads((HERE.parents[2]/'scripts/ci/lane-pins.json').read_text())['toolchains']['foundry']
    if sha(a.foundry_archive) != foundry['sha256']:
        cli.error('Foundry archive differs from the CI pin')
    status = json.loads(subprocess.check_output(['docker', 'info', '--format', '{{json .DriverStatus}}']))
    if dict(status or []).get('driver-type') != 'io.containerd.snapshotter.v1':
        cli.error('building a validator bundle requires the Docker containerd image store')
    with tempfile.TemporaryDirectory(prefix='validator-image-') as temp:
        source, context = Path(temp)/'source', Path(temp)/'context'
        context.mkdir()
        if a.renew_node:
            # Go needs a clean Git checkout for its native vcs.revision build report.
            if not re.fullmatch(r'[0-9a-f]{40}', a.handoff_revision):
                cli.error('expected a full reviewed node revision')
            subprocess.run(['git', 'clone', '--local', '--quiet', '--no-checkout', str(REPO), str(source)], check=True)
            subprocess.run(['git', '-C', str(source), 'checkout', '--quiet', '--detach', a.handoff_revision], check=True)
        else:
            checkout_revision(a.handoff_revision, source)
        handoff = context/'handoff-ubft'
        build_handoff(source, handoff, manifest.get('checkpoint_voting_generation'),
                      a.handoff_revision if a.renew_node else None)
        if a.checkpoint_voting_tooling:
            subprocess.run([handoff, 'trust-base', 'utb-manifest', '--check', release.resolve()/utb_protocol.MANIFEST],
                           cwd=release, check=True, timeout=30)
        # A final-handoff release needs the packaging that understands its lock, including in a private rehearsal.
        # The handoff executable still comes from the independently pinned source above.
        package = HERE if a.release_url or pin is not None else source/'deploy/testnet/validator-container'
        for name in ('ubft','unicity-reth'):
            shutil.copyfile(release/name, context/name)
            if sha(context/name) != entries[name]:
                cli.error(f'{name} differs from the pinned release')
        if a.renew_node:
            shutil.copyfile(handoff, context/'ubft')
            lock['node_build'] = {'revision': a.handoff_revision, 'sha256': sha(handoff)}
        for path in (package/'Dockerfile', package/'debian-packages.txt', package/'validator.py', package.parent/'validator_rpc.py',
                     package.parent/'gateway.py', package.parent/'public_relay.py', package.parent/'evm_keys.py',
                     package.parent/'recovery_election.py', package.parent/'ureth_key.py'):
            shutil.copyfile(path, context/path.name)
        if (package.parent/'utb_protocol.py').is_file():
            shutil.copyfile(package.parent/'utb_protocol.py', context/'utb_protocol.py')
        elif pin is not None:
            cli.error('validator packaging revision cannot configure final-handoff UTB')
        (context/'faucet').mkdir()
        shutil.copyfile(package.parent/'faucet/gateway.py', context/'faucet/gateway.py')
        with tarfile.open(a.foundry_archive) as archive:
            member = archive.getmember('cast') if 'cast' in archive.getnames() else archive.getmember('./cast')
            if not member.isfile():
                cli.error('the pinned cast member is not a regular file')
            with archive.extractfile(member) as src, (context/'cast').open('wb') as dst:
                shutil.copyfileobj(src, dst)
        (context/'release-lock.json').write_text(json.dumps(lock, sort_keys=True)+'\n')
        subprocess.run(['docker','build','--platform','linux/amd64','--provenance=false','--build-arg','SOURCE_DATE_EPOCH=0',
                        '--label', 'org.unicity.handoff-ubft.revision=' + a.handoff_revision,
                        '--label', 'org.unicity.handoff-ubft.sha256=' + sha(context/'handoff-ubft'),
                        '--tag',a.tag,str(context)], check=True)
        if a.renew_node:
            for binary in ('ubft', 'handoff-ubft'):
                command = ('docker', 'run', '--rm', '--network', 'none', '--entrypoint', binary, a.tag)
                verify_build(a.handoff_revision, lock['utb_genesis_id'], *command)


if __name__ == '__main__':
    main()
