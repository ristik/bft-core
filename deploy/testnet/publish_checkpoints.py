#!/usr/bin/env python3
"""Publish certified execution checkpoints from a dedicated following replica."""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path

import public_routes
import utb_protocol


def release_pins(release, expected_sha256):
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
    return genesis, utb_protocol.generation_pin(release, utb)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release', type=Path, required=True, help='served release directory')
    parser.add_argument('--release-sha256', required=True, help='independently obtained SHA-256 of SHA256SUMS')
    parser.add_argument('--archive', required=True, help='full-history shard archive of the replica')
    activations = parser.add_mutually_exclusive_group()
    activations.add_argument('--activation-dir', help='offline Q3 journal exports named activation-N.cbor')
    activations.add_argument('--activation-rpc', help='loopback root operator RPC for missing Q3 activations')
    parser.add_argument('--eth-rpc', required=True, help='execution RPC of the same replica')
    parser.add_argument('--datadir', required=True, help='execution datadir of the same replica')
    history = parser.add_mutually_exclusive_group(required=True)
    history.add_argument('--bundle-url', help='base URL of an existing read-only UTB bundle listener')
    history.add_argument('--utb-bundle', help='local signed UTB history, including genesis')
    parser.add_argument('--ubft', default='ubft', help='compatible ubft binary')
    parser.add_argument('--ureth', default='unicity-reth', help='compatible execution checkpoint exporter')
    parser.add_argument('--max-checkpoint-bytes', required=True, type=int, help='per-export budget in bytes')
    parser.add_argument('--watch', action='store_true', help='repeat every six hours (default: one attempt)')
    args = parser.parse_args(argv)
    if not 0 < args.max_checkpoint_bytes < 2**63:
        parser.error('--max-checkpoint-bytes must be a positive signed 64-bit integer')
    release = args.release.absolute()
    try:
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
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.error(str(error))


if __name__ == '__main__':
    main()
