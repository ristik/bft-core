#!/usr/bin/env python3
"""Attach a reviewed B1 admission envelope to an already verified deployment release."""

import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import sys

from release_nb2 import (TESTNET, active_services, admission_envelope, deployment_spacing,
                         is_vr_package, peer_signed_limit, vault_deployment_pins)
from admission_envelopes import (MAX_FRAME, RETIRED_FIELDS, SCHEMA, digest, funding_disabled,
                                 release_specifications, valid_bounds, valid_ingress, verify_block_profile, word)

sys.path.insert(0, str(TESTNET))

DESCRIPTORS = ('cert-batch-v2', 'rsmt-member-v1', 'registry-layout', 'execution', 'build-index', 'primitive-vectors')


def build_index_digest(index):
    return '0x' + hashlib.sha256((json.dumps(index, sort_keys=True) + '\n').encode()).hexdigest()


def verify_asset_indices(package, graph, indices):
    from evm_keys import keccak256
    raw = lambda value: bytes.fromhex(value.removeprefix('0x'))
    label = lambda name, *parts: keccak256(keccak256(('UNICITY/NB2/CONT/1.1/' + name).encode()) + b''.join(parts))
    native, asset = indices['native'], indices['erc20']
    descriptors = graph['descriptors']
    artifacts = package['artifacts']
    if (asset['nativeBuildIndex'] != build_index_digest(native) or
            asset['artifactKeccak'] != package['bridge_receipts']['erc20']['plan']['artifactKeccak'] or
            build_index_digest(asset) != descriptors['build-index'] or
            any(native[k] != artifacts[v] for k, v in
                (('sources', 'sources'), ('binarySha256', 'binary_sha256'), ('nodeImages', 'images')))):
        raise SystemExit('ERC20 build index or referenced native build index differs from deployment evidence')
    nodes = graph['contracts']
    registry = label('REGISTRY', raw(nodes['registry']['runtimeCodeHash']), raw(descriptors['registry-layout']))
    records = [(1, raw(nodes['ordinary']['address']), raw(nodes['ordinary']['runtimeCodeHash'])),
               (2, raw(nodes['receipts']['address']), raw(nodes['receipts']['runtimeCodeHash'])),
               (3, (0x100).to_bytes(20, 'big'), raw(descriptors['cert-batch-v2'])),
               (4, (0x102).to_bytes(20, 'big'), raw(descriptors['rsmt-member-v1'])),
               (5, raw(nodes['registry']['address']), registry),
               (256, raw(nodes['lineage']['address']), raw(nodes['lineage']['runtimeCodeHash']))]
    release = label('RELEASE', *(raw(descriptors[name]) for name in DESCRIPTORS))
    pins = label('PINS', release, b'\x00\x06', *(role.to_bytes(2, 'big') + addr + digest for role, addr, digest in records))
    gamma = raw(graph['gamma'])
    if raw(graph['pins']) != pins or gamma[-32:] != pins or hashlib.sha256(gamma).digest() != raw(graph['domain']):
        raise SystemExit('ERC20 build descriptors do not open the deployed Gamma pins')
    return all(native['semanticProfileSources'].get(path) == digest for path, digest in release_specifications().items())


def erc20_candidate(gen, native, evidence_bytes, evidence_sha256, token, wallet_revision):
    """Use #1410's checksummed finalized output, the planned CREATE2 graph and the native release."""
    from bridge_receipts import CHILD_ROLES, digest as emitter_digest, factory_pair, rule_id
    require_release(native)
    if hashlib.sha256(evidence_bytes).hexdigest() != evidence_sha256:
        raise SystemExit('ERC20 deployment evidence digest differs')
    evidence = json.loads(evidence_bytes)
    if not isinstance(evidence, dict) or evidence.get('fundingQualified') is not False or not funding_disabled(evidence):
        raise SystemExit('ERC20 deployment evidence must have funding disabled')
    package = json.loads((gen / 'manifest.json').read_text())
    rule = package['bridge_receipts']
    planned = rule['erc20']
    entries = [(row['address'], row['role']) for row in rule['emitters']]
    result = evidence['assets'].get(token)
    if (native['realValueAuthorized'] is not False or not result or rule.get('ruleId') != rule_id() or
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
    pair = factory_pair(planned, token)
    if (any(result[role] != address for role, address in pair.items()) or result.get('childRoles') != CHILD_ROLES or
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
    if 'seal_spacing_blocks' in (package.get('nb2') or {}) and 'sealSpacing' not in evidence:
        raise SystemExit('ERC20 deployment evidence lacks finalized factory seal spacing')
    activation = {
        'factory': evidence['factory'], 'factoryRuntimeHash': evidence['factoryRuntimeHash'],
        'vaultInitcodeHash': hashes['ERC20BridgeVault'][0], 'recoveryInitcodeHash': hashes['ERC20BridgeRecovery'][0],
        'activationTx': result['activationTx'], 'fundingQualified': False, 'payoutLogs': [{'topics': 3, 'dataLength': 32}],
        'sealSpacing': evidence.get('sealSpacing', 0),
    }
    native_release = native['deployment']
    native_descriptors = native_release['descriptors']
    sources = json.loads(Path(__file__).with_name('semantic-profile-sources-tip.json').read_bytes())
    artifacts = package['artifacts']
    native_index = {'sources': artifacts['sources'], 'binarySha256': artifacts['binary_sha256'],
                    'nodeImages': artifacts['images'], 'bridgeImage': native['bridge']['image'], 'semanticProfileSources': sources}
    if build_index_digest(native_index) != native_descriptors['build-index']:
        raise SystemExit('native build index does not match the deployed descriptor')
    erc20_index = {'nativeBuildIndex': native_descriptors['build-index'], 'artifactKeccak': hashes,
                   'wallet': native['bridge']['sources']['native-bridge-plugins']}
    graph = {'build': native['deployment']['build'], 'trustPin': evidence['rootPin'], 'readbackCheckpoints': checkpoints,
             'certifiedBlockInterval': evidence.get('certifiedBlockInterval'), 'gamma': result['gamma'], 'domain': result['domain'], 'pins': pins,
             'salt': evidence['generation'], 'descriptors': {**native_descriptors, 'semantic-profile': evidence['semanticProfile'],
                                                            'build-index': build_index_digest(erc20_index)},
             'buildIndices': {'native': native_index, 'erc20': erc20_index},
             'erc20': {'factory': activation['factory'], 'token': token, 'tokenRuntime': nodes[token]['runtimeCodeHash'],
                       'childRoles': result['childRoles'],
                       'activationPins': activation, 'deploymentEvidenceSha256': evidence_sha256},
             'contracts': {'ordinary': nodes['ERC20BridgeVerifier'], 'lineage': nodes['ERC20FlatLineage'],
                           **{role: native_release['contracts'][role] for role in ('receipts', 'registry')},
                           **{role: {'address': result[role], 'block': result['block'],
                'runtimeCodeHash': result[f'{role}RuntimeHash']} for role in ('vault', 'recovery')}}}
    adopted = verify_asset_indices(package, graph, graph['buildIndices'])
    profile = '0x' + hashlib.sha256((gen / 'network/b1-profile.json').read_bytes()).hexdigest()
    if profile != '0x' + native['profile']['b1ProfileSha256']:
        raise SystemExit('ERC20 block profile differs from the verified native release')
    if not adopted or wallet_revision != erc20_index['wallet']:
        raise SystemExit('B1 deployment does not bind the holder commitment and selected wallet revision')
    source = native['bridge']['sources']
    peer = peer_signed_limit(gen, package, active_services(gen, vr_pos=is_vr_package(package)))
    signed = min(native['pins']['maxEncodedTxBytes'], peer)
    ingress = {'gas': int(native['pins']['userGasLimit']), 'calldataBytes': native['limits']['calldataBytes']['value'],
               'signedBytes': signed, 'peerSignedBytes': peer, 'frameBytes': MAX_FRAME}
    spacing = deployment_spacing(package, graph)
    envelope = admission_envelope(package, graph, source, profile, ingress, [], [], seal_spacing_blocks=spacing)
    recovery = {k: v for k, v in native['recovery'].items() if k not in ('backlog', 'signingWindows')}
    return {**native, 'deployment': graph,
            'profile': {**native['profile'], 'semanticProfileHash': evidence['semanticProfile'],
                        'specification': release_specifications()},
            'pins': {**native['pins'], **vault_deployment_pins(package, graph, spacing),
                     'gamma': result['gamma'], 'deploymentBlock': result['block'], 'maxEncodedTxBytes': signed, 'erc20': activation},
            'recovery': {**recovery, 'salt': graph['salt'], 'address': result['recovery'], 'runtimeHash': result['recoveryRuntimeHash'],
                         'pins': pins, 'ranges': [], 'ordinaryRanges': []},
            'admissionEnvelope': envelope}


def verified_native_vault(gen, package, graph):
    """Use the generation's finalized deployment record, independently of the submitted release."""
    path = gen / 'bridge/nb2/deployment.json'
    if not path.is_file():
        raise SystemExit("native qualification requires the generation's finalized vault deployment record")
    record = json.loads(path.read_bytes())
    vault = record['contracts']['vault']
    checkpoints = record.get('readbackCheckpoints', [])
    verified = {k: v for k, v in record.items() if k != 'erc20'}
    if (verified != graph or
            {row['validator'] for row in checkpoints} != set(range(1, package['validators']+1)) or
            any(not word(row['blockHash']) or row['blockNumber'] < vault['block'] for row in checkpoints)):
        raise SystemExit("native vault differs from the generation's finalized deployment record")
    return verified


def require_release(release):
    envelope = release.get('admissionEnvelope')
    if (release.get('schema') != 'unicity-nb2-release' or release.get('realValueAuthorized') is not False or
            not funding_disabled(release) or RETIRED_FIELDS.intersection(release) or not isinstance(envelope, dict) or
            set(envelope) != {'schema', 'qualification', 'binding', 'bounds'} or envelope['schema'] != SCHEMA or
            not isinstance(envelope['binding'], dict) or
            envelope['binding'].get('admissionBoundsSha256') != digest(envelope['bounds'])):
        raise SystemExit('input must be a funding-disabled v2 admission release')
    return envelope


def publish(gen, release, qualification, *, erc20_evidence=None, native_release=None):
    envelope = require_release(release)
    old_binding, old_bounds = envelope['binding'], envelope['bounds']
    package = json.loads((gen / 'manifest.json').read_text())
    profile_bytes = (gen / 'network/b1-profile.json').read_bytes()
    profile = '0x' + hashlib.sha256(profile_bytes).hexdigest()
    verify_block_profile(profile_bytes, '0x' + package.get('config_sha256', {}).get('b1-profile.json', ''))
    graph = release['deployment']
    erc20 = graph.get('erc20')
    if erc20:
        indices = graph.get('buildIndices')
        if (not indices or not verify_asset_indices(package, graph, indices) or
                release['bridge']['sources'].get('native-bridge-plugins') != indices['erc20']['wallet']):
            raise SystemExit('deployed ERC20 build index did not adopt the holder commitment')
        if erc20_evidence is None or native_release is None:
            raise SystemExit('ERC20 qualification requires the independently pinned deployment evidence and native release')
        evidence_bytes, evidence_sha256 = erc20_evidence
        checked = erc20_candidate(gen, native_release, evidence_bytes, evidence_sha256,
                                  erc20['token'], indices['erc20']['wallet'])
        if (checked['deployment'] != graph or checked['pins'] != release['pins'] or
                checked['admissionEnvelope']['binding']['ingress'] != old_binding.get('ingress')):
            raise SystemExit('ERC20 release differs from the independently pinned deployment, wallet pins or ingress')
    else:
        verified_native_vault(gen, package, graph)
        checked = release
        if (release['pins'].get('gamma') != graph['gamma'] or 'erc20' in release['pins'] or
                release['bridge']['sources'].get('native-bridge-plugins') != graph.get('walletRevision')):
            raise SystemExit('native release wallet pins differ from the finalized deployment')
    spacing = deployment_spacing(package, graph)
    vault_pins = vault_deployment_pins(package, graph, spacing)
    if (release['package']['genesisHash'] != package['genesis_hash'] or
            release['profile'].get('b1ProfileSha256') != profile[2:] or
            release['profile'].get('semanticProfileHash') != graph['descriptors']['semantic-profile'] or
            any(digest(release['pins'].get(k)) != digest(value) for k, value in vault_pins.items())):
        raise SystemExit('input must be a B1 release for the exact generation')
    ingress = old_binding.get('ingress')
    if (not valid_ingress(ingress) or release['pins'].get('userGasLimit') != str(ingress['gas']) or
            release['pins'].get('maxEncodedTxBytes') != ingress['signedBytes'] or
            (release['limits'].get('calldataBytes') or {}).get('value') != ingress['calldataBytes']):
        raise SystemExit('release pins and admission ingress differ')
    if not isinstance(qualification, dict):
        raise SystemExit('missing reviewed B1 qualification')
    if ((envelope['qualification'] != 'qualified' or not valid_bounds(old_bounds, bool(erc20))) and
            (envelope['qualification'] != 'unqualified' or old_bounds is not None)):
        raise SystemExit('invalid installed B1 admission envelope')
    specification = release_specifications()
    if release['profile'].get('specification') != (
            specification if erc20 or envelope['qualification'] == 'qualified' else None):
        raise SystemExit('release profile must bind the v1.2 holder terms for qualified admission')
    sources = checked['bridge']['sources']
    recovery = release['recovery']
    installed = admission_envelope(package, graph, sources, profile, ingress, recovery['ranges'],
                                   recovery['ordinaryRanges'], seal_spacing_blocks=spacing)['binding']
    if digest(old_binding) != digest({**installed, 'admissionBoundsSha256': digest(old_bounds)}):
        raise SystemExit('input must bind the installed B1 deployment and calibration')
    ranges, ordinary = qualification.get('ranges'), qualification.get('ordinaryRanges')
    qualified = admission_envelope(package, graph, sources, profile, ingress, ranges, ordinary,
                                   qualification, seal_spacing_blocks=spacing)
    return {**checked, 'realValueAuthorized': False, 'admissionEnvelope': qualified,
            'profile': {**checked['profile'], 'specification': specification},
            'recovery': {**{k: v for k, v in checked['recovery'].items() if k not in ('backlog', 'signingWindows')},
                         'ranges': ranges, 'ordinaryRanges': ordinary}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('generation', type=Path)
    parser.add_argument('release', type=Path)
    parser.add_argument('qualification', type=Path, help='review JSON, or checksummed #1410 evidence with --erc20-token')
    parser.add_argument('--erc20-token')
    parser.add_argument('--evidence-sha256')
    parser.add_argument('--wallet-revision')
    parser.add_argument('--erc20-evidence', type=Path, help='independently pinned deployment evidence for ERC20 qualification')
    parser.add_argument('--native-release', type=Path, help='verified native release for ERC20 qualification')
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    release = json.loads(args.release.read_text())
    if args.erc20_token:
        require_release(release)
        if not args.evidence_sha256 or not args.wallet_revision or not re.fullmatch(r'[0-9a-f]{40}', args.wallet_revision):
            parser.error('ERC20 generation requires --evidence-sha256 and --wallet-revision')
        qualified = erc20_candidate(args.generation, release, args.qualification.read_bytes(), args.evidence_sha256,
                                    args.erc20_token.lower(), args.wallet_revision)
    else:
        if args.erc20_evidence and (not args.evidence_sha256 or not args.native_release):
            parser.error('--erc20-evidence requires --evidence-sha256 and --native-release')
        qualified = publish(args.generation, release, json.loads(args.qualification.read_text()),
                            erc20_evidence=(args.erc20_evidence.read_bytes(), args.evidence_sha256) if args.erc20_evidence else None,
                            native_release=json.loads(args.native_release.read_bytes()) if args.native_release else None)
    with os.fdopen(os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as out:
        out.write(json.dumps(qualified, sort_keys=True, indent=2) + '\n')


if __name__ == '__main__':
    main()
