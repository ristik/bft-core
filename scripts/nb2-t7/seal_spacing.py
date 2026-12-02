#!/usr/bin/env python3
"""Print the NB2 seal spacing a lane deploys with: 11 blocks when the EVM shard configuration enforces a certified block interval of at
least 1 s (bft-core#1421, the generator's default), otherwise 0."""
import json
import re
import sys
from decimal import Decimal

SPACING, MINIMUM_MS = 11, 1000
UNITS = {'ns': Decimal('0.000001'), 'us': Decimal('0.001'), 'µs': Decimal('0.001'),
         'ms': 1, 's': 1000, 'm': 60_000, 'h': 3_600_000}


def duration_ms(text):
    """A Go time.Duration string in milliseconds."""
    parts = re.findall(r'(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)', text)
    if not parts or ''.join(n + u for n, u in parts) != text:
        raise ValueError(f'not a duration: {text!r}')
    return sum(Decimal(n) * UNITS[u] for n, u in parts)


def spacing(conf):
    interval = (conf.get('partitionParams') or {}).get('min_certified_block_interval')
    return SPACING if interval is not None and duration_ms(interval) >= MINIMUM_MS else 0


if __name__ == '__main__':
    with open(sys.argv[1]) as f:
        print(spacing(json.load(f)))
