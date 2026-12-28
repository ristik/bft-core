#!/usr/bin/env python3
"""Start a freshly generated network, preserving the live signing authorities."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import time

import compose_guard

MAX_CLOCK_SKEW_SECONDS = 5  # consensus.MaxClockSkew; test_start_generation.py compares the two


def check_start(gen):
    manifest = json.loads((gen / 'manifest.json').read_text())
    if manifest['offline_validation_only']:
        raise ValueError('offline validation generation cannot start')
    start = json.loads((gen / 'network/b1-profile.json').read_text())['genesisUcTime']
    if type(start) is not int or start != manifest.get('genesis_uc_time'):
        raise ValueError('manifest genesis_uc_time differs from the B1 profile')
    now = int(time.time())
    if start > now + MAX_CLOCK_SKEW_SECONDS:
        raise ValueError(f'certified genesis start {start} is more than {MAX_CLOCK_SKEW_SECONDS}s ahead of host time {now} '
                         "(Unix seconds): check the genesis generator clock and this host's clock")


def check_congestion_control(gen, *, public=False):
    """Warn if the validators send with another TCP congestion control than BBR. Never refuses: not every host has it."""
    try:
        found = compose_guard.output(gen, 'exec', '-T', 'pod1', 'cat', '/proc/sys/net/ipv4/tcp_congestion_control',
                                     public=public, require_root=public, timeout=30).strip()
    except (OSError, subprocess.SubprocessError, compose_guard.Refused) as error:
        print(f'WARNING: cannot read the TCP congestion control in validator 1: {error}', file=sys.stderr)
        return
    if found != 'bbr':
        print(f'WARNING: the validators use the TCP congestion control {found!r}, not bbr: large messages are slow on links with '
              'packet loss. Set bbr on the host before generate.py (deploy/testnet/README.md, "Host network setting"). '
              'The network namespaces of a running generation keep the value they were created with.', file=sys.stderr)


def start_generation(gen, *, public=False, skip_signer=False):
    check_start(gen)
    services = compose_guard.output(gen, 'config', '--services', public=public, require_root=public).split()
    # The public faucet signer is enabled separately after checking the new chain.
    start = [s for s in services if not s.startswith('authority') and not ((public or skip_signer) and s == 'signer')]
    if not start:
        raise ValueError('no services to start')
    compose_guard.run(gen, 'up', '-d', '--no-deps', *start, capture_output=False, public=public, require_root=public)
    check_congestion_control(gen, public=public)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('generation', type=Path)
    parser.add_argument('--public', action='store_true', help='start a public project under the generations root')
    try:
        args = parser.parse_args()
        start_generation(args.generation.resolve(), public=args.public)
    except (ValueError, KeyError, OSError, compose_guard.Refused) as exc:
        parser.error(str(exc))
