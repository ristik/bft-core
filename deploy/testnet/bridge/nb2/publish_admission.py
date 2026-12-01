#!/usr/bin/env python3
"""Attach reviewed B1 envelopes to an already verified deployment release."""

import argparse
import hashlib
import json
import re
from pathlib import Path
import sys

from release_nb2 import TESTNET, admission_envelopes, active_services, is_vr_package, peer_signed_limit
from admission_envelopes import MAX_FRAME, release_specifications, word

sys.path.insert(0, str(TESTNET))


def erc20_candidate(gen, native, evidence_bytes, evidence_sha256, token, wallet_revision):
    """Use #1410's checksummed finalized output, the planned CREATE2 graph and the native release."""
    from bridge_receipts import digest as emitter_digest
    if hashlib.sha256(evidence_bytes).hexdigest() != evidence_sha256:
        raise SystemExit('ERC20 deployment evidence digest differs')
    evidence = json.loads(evidence_bytes)
    package = json.loads((gen / 'manifest.json').read_text())
    rule = package['bridge_receipts']
    planned = rule['erc20']
    entries = [(row['address'], row['role']) for row in rule['emitters']]
    result = evidence['assets'].get(token)
    if (evidence['fundingQualified'] is not False or native['realValueAuthorized'] is not False or not result or
            evidence['factory'] != planned['factory'] or evidence['chainId'] != package['chain_id'] or
            evidence['executionGenesis'] != package['genesis_hash'] or native['package']['genesisHash'] != package['genesis_hash'] or
            evidence['rootPin'] != native['trust']['genesisEntryId'] or
            evidence['emitterDigest'] != rule['pins']['digest'] or emitter_digest(entries) != evidence['emitterDigest'] or
            evidence['readbackCheckpoints'] != native['deployment']['readbackCheckpoints']):
        raise SystemExit('ERC20 deployment evidence differs from the verified generation')
    checkpoints = evidence['readbackCheckpoints']
    if ({row['validator'] for row in checkpoints} != set(range(1, package['validators']+1)) or
            any(not word(row['blockHash']) or row['blockNumber'] < result['block'] for row in checkpoints)):
        raise SystemExit('incomplete finalized ERC20 readback')
    nodes = evidence['nodes']
    if (any(result[role] != planned['children'][token][role] for role in ('vault', 'recovery')) or
            nodes['ERC20BridgeFactory']['runtimeCodeHash'] != evidence['factoryRuntimeHash'] or nodes[token]['address'] != token or
            not all(word(result[k]) for k in ('vaultRuntimeHash', 'recoveryRuntimeHash', 'activationTx', 'blockHash'))):
        raise SystemExit('ERC20 activation differs from verified emitters and runtimes')
    gamma = bytes.fromhex(result['gamma'][2:])
    expected_tail = bytes.fromhex('54' + token[2:] + '5820' + evidence['generation'][2:] + '5820')
    if '0x' + hashlib.sha256(gamma).hexdigest() != result['domain'] or gamma[:-32][-len(expected_tail):] != expected_tail:
        raise SystemExit('ERC20 Gamma does not bind the token and generation')
    pins = '0x' + gamma[-32:].hex()
    hashes = planned['plan']['artifactKeccak']
    if nodes[token]['runtimeCodeHash'] != hashes['WUCT'][1]:
        raise SystemExit('ERC20 token is outside the pinned WUCT runtime')
    activation = {
        'factory': evidence['factory'], 'factoryRuntimeHash': evidence['factoryRuntimeHash'],
        'vaultInitcodeHash': hashes['ERC20BridgeVault'][0], 'recoveryInitcodeHash': hashes['ERC20BridgeRecovery'][0],
        'activationTx': result['activationTx'], 'fundingQualified': False, 'payoutLogs': [{'topics': 3, 'dataLength': 32}],
    }
    graph = {'build': native['deployment']['build'], 'trustPin': evidence['rootPin'], 'readbackCheckpoints': checkpoints, 'gamma': result['gamma'], 'domain': result['domain'], 'pins': pins,
             'salt': evidence['generation'], 'descriptors': {**native['deployment']['descriptors'], 'semantic-profile': evidence['semanticProfile']},
             'erc20': {'factory': activation['factory'], 'token': token, 'tokenRuntime': nodes[token]['runtimeCodeHash'],
                       'activationPins': activation, 'deploymentEvidenceSha256': evidence_sha256},
             'contracts': {'ordinary': nodes['ERC20BridgeVerifier'], **{role: {'address': result[role], 'block': result['block'],
                'runtimeCodeHash': result[f'{role}RuntimeHash']} for role in ('vault', 'recovery')}}}
    profile = '0x' + hashlib.sha256((gen / 'network/b1-profile.json').read_bytes()).hexdigest()
    if profile != '0x' + native['profile']['b1ProfileSha256']:
        raise SystemExit('ERC20 block profile differs from the verified native release')
    source = {**native['bridge']['sources'], 'native-bridge-plugins': wallet_revision}
    peer = peer_signed_limit(gen, package, active_services(gen, vr_pos=is_vr_package(package)))
    signed = min(native['pins']['maxEncodedTxBytes'], peer)
    ingress = {'gas': int(native['pins']['userGasLimit']), 'calldataBytes': native['limits']['calldataBytes']['value'],
               'signedBytes': signed, 'peerSignedBytes': peer, 'frameBytes': MAX_FRAME}
    fee, peak = admission_envelopes(package, graph, source, profile, ingress, [], [])
    return {**native, 'deployment': graph, 'bridge': {**native['bridge'], 'sources': source},
            'profile': {**native['profile'], 'semanticProfileHash': evidence['semanticProfile'], 'specification': fee['binding']['specification']},
            'pins': {**native['pins'], 'gamma': result['gamma'], 'vaultRuntimeCodeHash': result['vaultRuntimeHash'],
                     'deploymentBlock': result['block'], 'maxEncodedTxBytes': signed, 'erc20': activation},
            'recovery': {**native['recovery'], 'salt': graph['salt'], 'address': result['recovery'], 'runtimeHash': result['recoveryRuntimeHash'],
                         'pins': pins, 'ranges': [], 'ordinaryRanges': []}, 'feeEnvelope': fee, 'peakWindowEnvelope': peak}


def publish(gen, release, qualification):
    package = json.loads((gen / 'manifest.json').read_text())
    profile = '0x' + hashlib.sha256((gen / 'network/b1-profile.json').read_bytes()).hexdigest()
    fee, peak = release.get('feeEnvelope') or {}, release.get('peakWindowEnvelope') or {}
    old_binding = fee.get('binding')
    if (release.get('schema') != 'unicity-nb2-release' or release['package']['genesisHash'] != package['genesis_hash'] or
            not old_binding or old_binding != peak.get('binding') or old_binding['blockPolicySha256'] != profile or
            old_binding.get('specification') != release_specifications() or
            release.get('profile', {}).get('specification') != old_binding['specification']):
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
    parser.add_argument('qualification', type=Path, help='review JSON, or checksummed #1410 evidence with --erc20-token')
    parser.add_argument('--erc20-token')
    parser.add_argument('--evidence-sha256')
    parser.add_argument('--wallet-revision')
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    release = json.loads(args.release.read_text())
    if args.erc20_token:
        if not args.evidence_sha256 or not args.wallet_revision or not re.fullmatch(r'[0-9a-f]{40}', args.wallet_revision):
            parser.error('ERC20 generation requires --evidence-sha256 and --wallet-revision')
        qualified = erc20_candidate(args.generation, release, args.qualification.read_bytes(), args.evidence_sha256,
                                    args.erc20_token.lower(), args.wallet_revision)
    else:
        qualified = publish(args.generation, release, json.loads(args.qualification.read_text()))
    with args.output.open('x') as out:
        out.write(json.dumps(qualified, sort_keys=True, indent=2) + '\n')


if __name__ == '__main__':
    main()
