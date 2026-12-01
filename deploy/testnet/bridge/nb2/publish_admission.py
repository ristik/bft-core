#!/usr/bin/env python3
"""Attach reviewed B1 envelopes to an already verified deployment release."""

import argparse
import hashlib
import json
from pathlib import Path
import sys

from release_nb2 import TESTNET, admission_envelopes

sys.path.insert(0, str(TESTNET))


def publish(gen, release, qualification):
    package = json.loads((gen / 'manifest.json').read_text())
    profile = '0x' + hashlib.sha256((gen / 'network/b1-profile.json').read_bytes()).hexdigest()
    fee, peak = release.get('feeEnvelope') or {}, release.get('peakWindowEnvelope') or {}
    old_binding = fee.get('binding')
    if (release.get('schema') != 'unicity-nb2-release' or release['package']['genesisHash'] != package['genesis_hash'] or
            not old_binding or old_binding != peak.get('binding') or old_binding['blockPolicySha256'] != profile):
        raise SystemExit('input must be a B1 release for the exact generation')
    ranges, ordinary = qualification.get('ranges'), qualification.get('ordinaryRanges')
    fee, peak = admission_envelopes(package, release['deployment'], release['bridge']['sources'], profile, old_binding['ingress'],
                                   ranges, ordinary, qualification, peak.get('measurements'))
    if any(v != old_binding.get(k) for k, v in fee['binding'].items() if k != 'calibrationSha256'):
        raise SystemExit('qualification changed the installed release identity')
    return {**release, 'realValueAuthorized': False, 'feeEnvelope': fee, 'peakWindowEnvelope': peak,
            'recovery': {**release['recovery'], 'ranges': ranges, 'ordinaryRanges': ordinary}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('generation', type=Path)
    parser.add_argument('release', type=Path)
    parser.add_argument('qualification', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    release = json.loads(args.release.read_text())
    qualified = publish(args.generation, release, json.loads(args.qualification.read_text()))
    with args.output.open('x') as out:
        out.write(json.dumps(qualified, sort_keys=True, indent=2) + '\n')


if __name__ == '__main__':
    main()
