#!/usr/bin/env python3
"""Publish admission for an already verified NB2 deployment release."""

import argparse
import hashlib
import http.client
import json
import os
import re
from pathlib import Path
import sys

from release_nb2 import (TESTNET, PROVISIONAL, PACED_NATIVE_TEST, OBSERVATION_LAG_BLOCKS, active_services,
                         admission_envelopes, bind_settlement, block_rate, is_vr_package, peer_signed_limit,
                         seal_spacing, vault_deployment_pins)
from admission_envelopes import HOLDER_SPEC, MAX_FRAME, digest, release_specifications, word

sys.path.insert(0, str(TESTNET))
from public_routes import HOSTNAME, TIP_ROUTE, certified_tip_health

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
    from bridge_receipts import digest as emitter_digest
    if 'admissionMode' in native:
        raise SystemExit('ERC20 publication requires a native deployment release')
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
        native_index['semanticProfileSources'] = {path: digest for path, digest in sources.items() if path != HOLDER_SPEC}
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
                       'activationPins': activation, 'deploymentEvidenceSha256': evidence_sha256},
             'contracts': {'ordinary': nodes['ERC20BridgeVerifier'], 'lineage': nodes['ERC20FlatLineage'],
                           **{role: native_release['contracts'][role] for role in ('receipts', 'registry')},
                           **{role: {'address': result[role], 'block': result['block'],
                'runtimeCodeHash': result[f'{role}RuntimeHash']} for role in ('vault', 'recovery')}}}
    adopted = verify_asset_indices(package, graph, graph['buildIndices'])
    profile = '0x' + hashlib.sha256((gen / 'network/b1-profile.json').read_bytes()).hexdigest()
    if profile != '0x' + native['profile']['b1ProfileSha256']:
        raise SystemExit('ERC20 block profile differs from the verified native release')
    if adopted and wallet_revision != erc20_index['wallet']:
        raise SystemExit('B1 wallet revision differs from the deployed ERC20 build index')
    source = native['bridge']['sources']
    peer = peer_signed_limit(gen, package, active_services(gen, vr_pos=is_vr_package(package)))
    signed = min(native['pins']['maxEncodedTxBytes'], peer)
    ingress = {'gas': int(native['pins']['userGasLimit']), 'calldataBytes': native['limits']['calldataBytes']['value'],
               'signedBytes': signed, 'peerSignedBytes': peer, 'frameBytes': MAX_FRAME}
    rate = block_rate(gen, package, graph)
    fee, peak = (admission_envelopes(package, graph, source, profile, ingress, [], [],
                                    seal_spacing_blocks=rate['sealSpacingBlocks']) if adopted else (None, None))
    return {**native, 'deployment': graph, 'bridge': {**native['bridge'], 'sources': source},
            'profile': {**{k: v for k, v in native['profile'].items() if k != 'specification'}, 'semanticProfileHash': evidence['semanticProfile'],
                        **({'specification': release_specifications()} if adopted else {})},
            'pins': {**native['pins'], **vault_deployment_pins(package, graph, rate['sealSpacingBlocks']),
                     'gamma': result['gamma'], 'deploymentBlock': result['block'], 'maxEncodedTxBytes': signed, 'erc20': activation},
            'recovery': {**native['recovery'], 'salt': graph['salt'], 'address': result['recovery'], 'runtimeHash': result['recoveryRuntimeHash'],
                         'pins': pins, 'ranges': [], 'ordinaryRanges': []},
            'feeEnvelope': fee, 'peakWindowEnvelope': peak, 'blockRate': rate}


def verified_native_vault(gen, package, graph, *, paced_native_test=False):
    """Use the generation's finalized deployment record, independently of the submitted release."""
    path = gen / 'bridge/nb2/deployment.json'
    if not path.is_file() and seal_spacing(package) == 0 and 'sealSpacing' not in graph:
        return graph
    if not path.is_file():
        raise SystemExit("native qualification requires the generation's finalized vault deployment record")
    record = json.loads(path.read_bytes())
    if paced_native_test and not test_value_flags(record):
        raise SystemExit('paced native test admission requires all deployment funding flags false')
    vault = record['contracts']['vault']
    checkpoints = record.get('readbackCheckpoints', [])
    if (vault != graph['contracts']['vault'] or checkpoints != graph.get('readbackCheckpoints') or
            {row['validator'] for row in checkpoints} != set(range(1, package['validators']+1)) or
            any(not word(row['blockHash']) or row['blockNumber'] < vault['block'] for row in checkpoints)):
        raise SystemExit("native vault differs from the generation's finalized deployment record")
    return {k: v for k, v in record.items() if k != 'erc20'}


def test_value_flags(value):
    """Every funding authorization appearing in the input must be JSON false."""
    if isinstance(value, dict):
        return all(item is False if name in ('realValueAuthorized', 'fundingQualified') else test_value_flags(item)
                   for name, item in value.items())
    return not isinstance(value, list) or all(map(test_value_flags, value))


def publish_paced_native_test(gen, release_bytes, hostname, settlement_evidence):
    release = json.loads(release_bytes)
    if (release.get('schema') != 'unicity-nb2-release' or release.get('version') != '1.1' or
            release.get('status') != PROVISIONAL or 'admissionMode' in release or 'certifiedTip' in release or
            release.get('realValueAuthorized') is not False or not test_value_flags(release)):
        raise SystemExit('paced native test admission requires a provisional release with all funding flags false')
    if not HOSTNAME.fullmatch(hostname) or settlement_evidence is None:
        raise SystemExit('paced native test admission requires a public tip hostname and reviewed settlement policy')
    graph, pins, network = (release.get(name) for name in ('deployment', 'pins', 'package'))
    if not all(isinstance(item, dict) for item in (graph, pins, network)):
        raise SystemExit('paced native test admission requires the native deployment and wallet pins')
    if any('erc20' in item for item in (release, graph, pins)):
        raise SystemExit('paced native test admission refuses ERC20/WUCT')
    for name in ('feeEnvelope', 'peakWindowEnvelope'):
        envelope = release.get(name)
        if not isinstance(envelope, dict) or envelope.get('status', PROVISIONAL) != PROVISIONAL or not (
                envelope.get('qualification') == 'unqualified' and 'bounds' in envelope and envelope['bounds'] is None or
                'qualification' not in envelope and envelope.get('status') == PROVISIONAL and 'bounds' not in envelope):
            raise SystemExit('paced native test admission requires both envelopes to be unqualified')
        binding = envelope.get('binding')
        if binding is not None and (not isinstance(binding, dict) or any(binding.get(k) is not None for k in ('token', 'tokenRuntime'))):
            raise SystemExit('paced native test admission refuses ERC20/WUCT bindings')

    package = json.loads((gen / 'manifest.json').read_text())
    if package.get('offline_validation_only') is not False:
        raise SystemExit('paced native test admission requires a live generation')
    if not test_value_flags(package):
        raise SystemExit('paced native test admission requires all generation funding flags false')
    if not seal_spacing(package):
        raise SystemExit('paced native test admission requires positive deployed seal spacing')
    verified = verified_native_vault(gen, package, graph, paced_native_test=True)
    base_rate = block_rate(gen, package, verified)
    if not base_rate['certifiedBlockInterval'] or verified.get('certifiedBlockInterval') != base_rate['certifiedBlockInterval']:
        raise SystemExit('paced native test admission requires the verified certified block interval')

    spacing = base_rate['sealSpacingBlocks']
    vault_pins = vault_deployment_pins(package, verified, spacing)
    genesis, chain_id = package['genesis_hash'], package['chain_id']
    trust_pin = verified.get('trustPin')
    if (type(chain_id) is not int or not 0 < chain_id < 2 ** 53 or
            digest(network.get('chainId')) != digest(chain_id) or network.get('genesisHash') != genesis or
            graph.get('executionGenesis') != genesis or not word(genesis) or
            not word(trust_pin) or (release.get('trust') or {}).get('genesisEntryId') != trust_pin or
            digest(graph) != digest(verified) or digest(release.get('blockRate')) != digest(base_rate) or
            any(digest(pins.get(k)) != digest(value) for k, value in vault_pins.items()) or
            not re.fullmatch(r'0x[0-9a-f]{40}', str(vault_pins['vaultAddress'])) or
            not word(vault_pins['vaultRuntimeCodeHash']) or pins.get('gamma') != verified.get('gamma') or
            pins.get('build') not in ('production', 'test') or pins.get('build') != verified.get('build') or
            pins.get('deploymentBlock') != verified['contracts']['vault']['block']):
        raise SystemExit('paced native test release differs from the verified deployment')

    sources = (release.get('bridge') or {}).get('sources') or {}
    rate = block_rate(gen, package, verified, sources, settlement_evidence, paced_native_test=True)
    final = rate['finalSettlement']
    target = package['evm_block'].get('interval_ms')
    maximum = final['maxCertifiedBlockIntervalMs']
    if (type(target) is not int or target < 0 or maximum < target or (spacing + 2) * maximum >= 2 ** 53 or
            rate['observationFreshness']['maxTipLagBlocks'] != OBSERVATION_LAG_BLOCKS):
        raise SystemExit('paced native test policy must cover the block target and reserve one block of tip-source lag')

    try:
        installed_digest = (gen / 'bridge/nb2/deployment-release.sha256').read_text().strip()
    except OSError:
        raise SystemExit('paced native test admission requires the installed deployment release digest') from None
    if hashlib.sha256(release_bytes).hexdigest() != installed_digest:
        raise SystemExit('paced native test input differs from the installed deployment release digest')

    from handoff_ops import load_compose
    compose = load_compose(gen)
    service = compose['services'].get('certified-tip', {})
    utb_pin = (package.get('utb') or {}).get('genesis_id')
    if (not service or not service.get('image') or service['image'] != package['artifacts']['images'].get('certified-tip') or
            not isinstance(utb_pin, str) or '0x' + utb_pin.removeprefix('0x') != trust_pin or
            service.get('environment') != {'EXECUTION_GENESIS': genesis, 'VALIDATORS': str(package['validators']),
                                           'UTB_GENESIS_ID': utb_pin}):
        raise SystemExit('paced native test admission requires the packaged certified-tip service')
    try:
        tip = certified_tip_health(compose)
    except (OSError, ValueError, KeyError, SystemExit, http.client.HTTPException):
        raise SystemExit('packaged certified-tip service is unavailable') from None
    public_key = tip['publicKey']
    if (tip['genesis'] != genesis or
            digest({'publicKey': public_key}) != rate['observationFreshness']['tipSourcePolicySha256']):
        raise SystemExit('live certified tip public identity differs from the reviewed policy')
    return {**release, 'admissionMode': PACED_NATIVE_TEST, 'blockRate': rate,
            'certifiedTip': {'url': f'https://{hostname}{TIP_ROUTE}', 'publicKey': public_key}}


def publish(gen, release, qualification, *, erc20_evidence=None, native_release=None, settlement_evidence=None):
    if 'admissionMode' in release:
        raise SystemExit('qualification requires a deployment release')
    package = json.loads((gen / 'manifest.json').read_text())
    profile_bytes = (gen / 'network/b1-profile.json').read_bytes()
    profile = '0x' + hashlib.sha256(profile_bytes).hexdigest()
    fee, peak = release.get('feeEnvelope') or {}, release.get('peakWindowEnvelope') or {}
    old_binding = fee.get('binding')
    graph = release['deployment']
    erc20 = graph.get('erc20') or release['pins'].get('erc20')
    if erc20:
        indices = graph.get('buildIndices')
        if (not indices or not verify_asset_indices(package, graph, indices) or
                release['bridge']['sources'].get('native-bridge-plugins') != indices['erc20']['wallet']):
            raise SystemExit('deployed ERC20 build index did not adopt the holder commitment')
        if erc20_evidence is None or native_release is None:
            raise SystemExit('ERC20 qualification requires the independently pinned deployment evidence and native release')
        evidence_bytes, evidence_sha256 = erc20_evidence
        checked = erc20_candidate(gen, native_release, evidence_bytes, evidence_sha256,
                                  graph['erc20']['token'], indices['erc20']['wallet'])
        if (checked['deployment'] != graph or
                checked['feeEnvelope']['binding']['ingress'] != (old_binding or {}).get('ingress')):
            raise SystemExit('ERC20 release differs from the independently pinned deployment, wallet pins or ingress')
        verified = checked['deployment']
    else:
        checked = release
        verified = verified_native_vault(gen, package, graph)
        if (release['pins'].get('vaultRuntimeCodeHash') != graph['contracts']['vault']['runtimeCodeHash'] or
                release['pins'].get('gamma') != graph['gamma']):
            raise SystemExit('native release wallet pins differ from the finalized vault')
    if (release.get('schema') != 'unicity-nb2-release' or release['package']['genesisHash'] != package['genesis_hash'] or
            not old_binding or digest(old_binding) != digest(peak.get('binding')) or old_binding['blockPolicySha256'] != profile or
            old_binding.get('specification') != release_specifications() or
            release.get('profile', {}).get('specification') != old_binding['specification']):
        raise SystemExit('input must be a B1 release for the exact generation')
    sources = checked['bridge']['sources']
    unqualified_rate = block_rate(gen, package, verified)
    rate = block_rate(gen, package, verified, sources, settlement_evidence) if settlement_evidence else unqualified_rate
    submitted_rate = release.get('blockRate')
    historical = submitted_rate is None and rate['sealSpacingBlocks'] == 0
    if (digest(release['pins'].get('sealSpacingBlocks', 0)) != digest(rate['sealSpacingBlocks']) or
            (not historical and digest(submitted_rate) not in (digest(unqualified_rate), digest(rate)))):
        raise SystemExit('release block rate differs from the verified deployment')
    vault_pins = vault_deployment_pins(package, verified, unqualified_rate['sealSpacingBlocks'])
    pins = {**vault_pins, **release['pins']}
    if (any(pins[k] != expected for k, expected in vault_pins.items()) or (erc20 and checked['pins'] != pins)):
        raise SystemExit('release differs from the verified deployment, wallet pins or ingress')
    ranges, ordinary = qualification.get('ranges'), qualification.get('ordinaryRanges')
    fee, peak = admission_envelopes(package, checked['deployment'], checked['bridge']['sources'], profile, old_binding['ingress'],
                                   ranges, ordinary, qualification, (checked.get('peakWindowEnvelope') or {}).get('measurements'),
                                   seal_spacing_blocks=unqualified_rate['sealSpacingBlocks'])
    # Older provisional releases can acquire the spacing pin from finalized evidence and a matching new review.
    installed_binding = {'sealSpacingBlocks': unqualified_rate['sealSpacingBlocks'], **old_binding}
    if any(digest(v) != digest(installed_binding.get(k)) for k, v in fee['binding'].items()
           if k not in ('calibrationSha256', 'admissionBoundsSha256')):
        raise SystemExit('qualification changed the installed release identity')
    bind_settlement(fee, peak, rate, package, profile_bytes)
    if old_binding.get('blockRateSha256', fee['binding']['blockRateSha256']) != fee['binding']['blockRateSha256']:
        raise SystemExit('qualification changed the installed settlement policy')
    return {**checked, 'pins': pins, 'realValueAuthorized': False, 'feeEnvelope': fee, 'peakWindowEnvelope': peak, 'blockRate': rate,
            'recovery': {**checked['recovery'], 'ranges': ranges, 'ordinaryRanges': ordinary}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('generation', type=Path)
    parser.add_argument('release', type=Path)
    parser.add_argument('qualification', type=Path, nargs='?', help='review JSON, or checksummed #1410 evidence with --erc20-token')
    parser.add_argument('--paced-native-test', action='store_true', help='publish paced test-only native UCT admission')
    parser.add_argument('--tip-hostname', help='public hostname used by public_routes.py for the packaged tip route')
    parser.add_argument('--erc20-token')
    parser.add_argument('--evidence-sha256')
    parser.add_argument('--wallet-revision')
    parser.add_argument('--erc20-evidence', type=Path, help='independently pinned deployment evidence for ERC20 qualification')
    parser.add_argument('--native-release', type=Path, help='verified native release for ERC20 qualification')
    parser.add_argument('--settlement-policy', type=Path, help='private reviewed tip-source, wallet and final-settlement evidence')
    parser.add_argument('--settlement-policy-sha256', help='independently verified 0x-prefixed SHA-256 of the settlement policy')
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    if bool(args.settlement_policy) != bool(args.settlement_policy_sha256):
        parser.error('--settlement-policy and --settlement-policy-sha256 must be supplied together')
    release_bytes = args.release.read_bytes()
    release = json.loads(release_bytes)
    if args.paced_native_test:
        if (not args.tip_hostname or not args.settlement_policy or args.qualification or
                any((args.erc20_token, args.erc20_evidence, args.native_release, args.wallet_revision, args.evidence_sha256))):
            parser.error('--paced-native-test requires --tip-hostname and --settlement-policy, and excludes qualification and ERC20 inputs')
        qualified = publish_paced_native_test(args.generation, release_bytes, args.tip_hostname,
                                             (args.settlement_policy.read_bytes(), args.settlement_policy_sha256))
    elif args.qualification is None or args.tip_hostname or 'admissionMode' in release:
        parser.error('qualification requires a review JSON for a deployment release')
    elif args.erc20_token:
        if not args.evidence_sha256 or not args.wallet_revision or not re.fullmatch(r'[0-9a-f]{40}', args.wallet_revision):
            parser.error('ERC20 generation requires --evidence-sha256 and --wallet-revision')
        qualified = erc20_candidate(args.generation, release, args.qualification.read_bytes(), args.evidence_sha256,
                                    args.erc20_token.lower(), args.wallet_revision)
    else:
        if args.erc20_evidence and (not args.evidence_sha256 or not args.native_release):
            parser.error('--erc20-evidence requires --evidence-sha256 and --native-release')
        qualified = publish(args.generation, release, json.loads(args.qualification.read_text()),
                            erc20_evidence=(args.erc20_evidence.read_bytes(), args.evidence_sha256) if args.erc20_evidence else None,
                            native_release=json.loads(args.native_release.read_bytes()) if args.native_release else None,
                            settlement_evidence=(args.settlement_policy.read_bytes(), args.settlement_policy_sha256)
                            if args.settlement_policy else None)
    with os.fdopen(os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as out:
        out.write(json.dumps(qualified, sort_keys=True, indent=2) + '\n')


if __name__ == '__main__':
    main()
