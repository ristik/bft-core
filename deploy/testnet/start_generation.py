#!/usr/bin/env python3
"""Start a freshly generated network, preserving the live signing authorities."""
import argparse
import json
from pathlib import Path
import time

import compose_guard


def check_start(gen):
    manifest = json.loads((gen / 'manifest.json').read_text())
    if manifest['offline_validation_only']:
        raise ValueError('offline validation generation cannot start')
    start = json.loads((gen / 'network/b1-profile.json').read_text())['genesisUcTime']
    if type(start) is not int or start != manifest.get('genesis_uc_time'):
        raise ValueError('manifest genesis_uc_time differs from the B1 profile')
    now = int(time.time())
    if start > now + 30:  # consensus.MaxClockSkew
        raise ValueError(f'certified genesis start {start} is more than 30s ahead of host time {now} '
                         "(Unix seconds): check the genesis generator clock and this host's clock")


def start_generation(gen):
    check_start(gen)
    services = compose_guard.output(gen, 'config', '--services').split()
    start = [s for s in services if not s.startswith('authority')]
    if not start:
        raise ValueError('no services to start')
    compose_guard.run(gen, 'up', '-d', '--no-deps', *start, capture_output=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('generation', type=Path)
    try:
        start_generation(parser.parse_args().generation.resolve())
    except (ValueError, KeyError, OSError) as exc:
        parser.error(str(exc))
