#!/usr/bin/env python3
"""Publish native B1 admission or an issuer network profile for a verified deployment."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

from release_nb2 import (TESTNET, active_services, admission_envelope, deployment_spacing,
                         is_vr_package, peer_signed_limit, seal_spacing, vault_deployment_pins)
from admission_envelopes import (MAX_FRAME, RETIRED_FIELDS, SCHEMA, checked_execution, checked_ordinary, checked_ranges,
                                 covers_required_shapes, digest, funding_disabled, integer,
                                 release_specifications, valid_bounds, valid_ingress, verify_block_profile, word)

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))
import compose_guard
from bridge_receipts import require_wallet_release

ISSUER_TEMPLATES = ('FixedSupplyToken', 'CappedMintToken')
ISSUER_SCHEMA = 'unicity-nb2-issuer-network-v1'
CALIBRATION_SCHEMA = 'unicity-nb2-issuer-calibration-v1'
ISSUER_PLANNER = '3444c89fc0039115bbc335ff4dfc07c439dbba2d'
ISSUER_BATCH_PLANNER = '80bcb180cfe310050246f84a076b44f38b52769b'
ISSUER_WIDE_PLANNER = '46c9f924cf0b133ae230dbcccfd5380e7152ddb4'
ISSUER_CONTRACTS = 'edc51f19be6b8ccd86b2e3d69e67e90f559447af'


def verify_issuer_measurements(calibration, scope, ingress):
    """Check a digested calibration for this execution and factory build."""
    if (not isinstance(calibration, dict) or set(calibration) != {'schema', 'scope', 'measurements'} or
            calibration['schema'] != CALIBRATION_SCHEMA or calibration['scope'] != scope or
            not isinstance(calibration['measurements'], dict) or
            set(calibration['measurements']) != set(ISSUER_TEMPLATES)):
        raise SystemExit('issuer calibration must cover both templates and match the pinned rule, build and seal spacing')
    planner = scope.get('planner')
    if planner not in (ISSUER_PLANNER, ISSUER_BATCH_PLANNER, ISSUER_WIDE_PLANNER):
        raise SystemExit('unsupported issuer recovery planner')
    measurements = {}
    for template in ISSUER_TEMPLATES:
        measured = calibration['measurements'][template]
        required = {'bounds', 'ranges', 'payoutLogs', 'runAndGapWork'}
        if not isinstance(measured, dict) or set(measured) not in (required, required | {'ordinaryRanges', 'ordinaryWork'}):
            raise SystemExit(f'invalid issuer calibration entry for {template}')
        bounds, ranges = measured['bounds'], measured['ranges']
        ordinary = measured.get('ordinaryRanges', [])
        if (not valid_bounds(bounds, True) or
                (planner != ISSUER_WIDE_PLANNER and bounds['advanceBatch'] != 3) or
                not checked_ranges(ranges, ingress) or
                not covers_required_shapes(ranges, bounds['advanceBatch']) or
                not checked_ordinary(ordinary, ingress) or
                not checked_execution(ordinary, measured.get('ordinaryWork', [])) or
                bool(bounds['ordinaryAttempts']) != bool(ordinary) or
                (ordinary and planner == ISSUER_PLANNER) or
                not checked_execution(ranges, measured['runAndGapWork']) or
                bounds['maxRunCalls'] < 3 or
                bounds['maxCalls'] < bounds['maxRunCalls'] + (bounds['reserveSegments'] + bounds['advanceBatch'] - 1) // bounds['advanceBatch']
                + 1 + bounds['settlementRetries'] + bounds['ordinaryAttempts'] or
                measured['payoutLogs'] != [{'topics': 3, 'dataLength': 32}]):
            raise SystemExit(f'incomplete issuer calibration or payout policy for {template}')
        batch_rows = [row for row in ranges if row['max']['entry'] == 'run' and row['max']['operations'] > 1]
        if (planner == ISSUER_PLANNER and batch_rows or
                planner != ISSUER_PLANNER and not any(
                    row['minReceiptBytes'] == 1 and row['max']['receiptBytes'] == 26489 for row in batch_rows)):
            raise SystemExit(f'issuer calibration packet widths do not match the planner for {template}')
        for row in ranges:
            shape = row['max']
            reserve = 500_000 if shape['entry'] == 'redeemRecovered' else 0
            gas = 21_000 + 16 * shape['calldataBytes'] + (6 * int(row['execution']) + 4) // 5 + reserve
            if int(row['maxGas']) < gas or row['maxSignedBytes'] < signed_call_bytes(shape['calldataBytes'], row['maxGas']):
                raise SystemExit(f'issuer calibration caps are smaller than the full signed call for {template}')
        measurements[template] = {key: measured[key] for key in ('bounds', 'ranges', 'payoutLogs')}
        if ordinary:
            for row in ordinary:
                # The issuer vault uses K=64. An empty history has no start head.
                gaps = int(row['maxGaps'])
                history = 32 + 257 * gaps if gaps else 0
                calldata = 196 + 32 * ((row['maxEvidenceBytes'] + 31) // 32 + (history + 31) // 32)
                gas = 21_000 + 16 * calldata + (6 * int(row['execution']) + 4) // 5 + 500_000
                if (row['maxOperations'] < 2 or calldata > ingress['calldataBytes'] or
                        not gas <= int(row['maxGas']) <= 16_777_216 or
                        row['maxSignedBytes'] < signed_call_bytes(calldata, row['maxGas'])):
                    raise SystemExit(f'ordinary payout outside the issuer limits for {template}')
            measurements[template]['ordinaryRanges'] = ordinary
    return measurements


def signed_call_bytes(calldata, gas):
    # Type 2 at full chain ID, nonce and fee widths, with zero value and an empty access list.
    def prefix(length):
        return 1 if length <= 55 else 1 + (length.bit_length() + 7) // 8
    width = 9 + 9 + 33 + 33 + 1 + (int(gas).bit_length() + 7) // 8 + 21 + 1 + 1 + 1 + 33 + 33
    body = width + calldata + prefix(calldata)
    return 1 + prefix(body) + body


def issuer_network(gen, native, calibration_bytes, calibration_sha256):
    from bridge_receipts import ERC20_BUILD, RULE_URETH_RELEASES, digest as emitter_digest, emitters, factory_plan, native_plan, release_digest, rule_id

    envelope = require_release(native)
    if hashlib.sha256(calibration_bytes).hexdigest() != calibration_sha256:
        raise SystemExit('issuer calibration digest differs')
    package = json.loads((gen / 'manifest.json').read_bytes())
    require_wallet_release(gen / 'network', package, native)
    graph = native['deployment']
    verified_native_vault(gen, package, graph)
    record = json.loads((gen / 'bridge/nb2/deployment.json').read_bytes())
    factory = record.get('erc20')
    rule = package.get('bridge_receipts')
    if not isinstance(factory, dict) or not isinstance(rule, dict) or not funding_disabled(record):
        raise SystemExit('issuer network requires finalized receipt-rule-v2 factory evidence with funding disabled')
    build = json.loads(ERC20_BUILD.read_bytes())
    plan = factory_plan(build, graph['deployer'])
    native_genesis_plan = native_plan(graph['deployer'])
    expected_roles = emitters(native_genesis_plan, plan)
    emitter = emitter_digest(expected_roles)
    ureth = package['artifacts']['sources']['ureth']
    if (rule.get('ruleId') != rule_id() or ureth not in RULE_URETH_RELEASES or
            rule.get('native') != native_genesis_plan or rule.get('erc20') != plan or
            rule.get('pins', {}).get('digest') != emitter or rule['pins'].get('release') != release_digest(ureth) or rule['pins'].get('notBeforeUcTime') != 0 or
            envelope['binding'].get('emitterDigest') != emitter or envelope['binding'].get('receiptRule') != rule['pins']['release'] or
            [(e['address'], e['role']) for e in rule['emitters']] != expected_roles or
            graph['contracts']['vault']['address'] != native_genesis_plan['addresses']['NativeBridgeVault11'] or
            graph['contracts']['recovery']['address'] != native_genesis_plan['addresses']['NativeBridgeRecovery11']):
        raise SystemExit('issuer network factory or emitters differ from the v2 genesis plan')
    node = factory.get('nodes', {}).get('ERC20BridgeFactory', {})
    checkpoints = graph['readbackCheckpoints']
    spacing = seal_spacing(package)
    genesis = package['genesis_hash']
    root = graph['trustPin']
    if (not word(genesis) or record.get('executionGenesis') != genesis or native['package']['genesisHash'] != genesis or
            package['chain_id'] != native['package']['chainId'] or not integer(package['chain_id'], 1, 2**64 - 1) or
            not word(root) or native['trust']['genesisEntryId'] != root or
            package.get('utb', {}).get('genesis_id', '').removeprefix('0x') != root[2:] or
            factory.get('factory') != plan['factory'] or node.get('address') != plan['factory'] or
            not word(node.get('runtimeCodeHash')) or node['runtimeCodeHash'] != factory.get('factoryRuntimeHash') or
            not word(node.get('blockHash')) or not word(node.get('transaction')) or
            not integer(node.get('block'), 1) or any(row['blockNumber'] < node['block'] for row in checkpoints) or
            type(factory.get('sealSpacing')) is not int or factory['sealSpacing'] != spacing or
            not word(factory.get('semanticProfile'))):
        raise SystemExit('issuer profile does not match the finalized factory, genesis or seal spacing')
    profile_bytes = (gen / 'network/b1-profile.json').read_bytes()
    profile_digest = hashlib.sha256(profile_bytes).hexdigest()
    verify_block_profile(profile_bytes, '0x' + package.get('config_sha256', {}).get('b1-profile.json', ''))
    ingress = envelope['binding'].get('ingress')
    peer = peer_signed_limit(gen, package, active_services(gen, vr_pos=is_vr_package(package)))
    if (not valid_ingress(ingress) or ingress['peerSignedBytes'] != peer or ingress['frameBytes'] != MAX_FRAME or
            ingress['signedBytes'] > ingress['frameBytes'] or native['profile'].get('b1ProfileSha256') != profile_digest or
            native['pins'].get('userGasLimit') != str(ingress['gas']) or
            native['pins'].get('maxEncodedTxBytes') != ingress['signedBytes'] or
            native['limits']['calldataBytes']['value'] != ingress['calldataBytes']):
        raise SystemExit('issuer network ingress or B1 block profile differs from the verified release')
    if native['bridge']['sources']['contracts'] != ISSUER_CONTRACTS:
        raise SystemExit('issuer network uses an unmeasured factory source')
    calibration = json.loads(calibration_bytes)
    measured_scope = calibration.get('scope') if isinstance(calibration, dict) else None
    planner = measured_scope.get('planner') if isinstance(measured_scope, dict) else None
    scope = {'planner': planner, 'contracts': ISSUER_CONTRACTS, 'ureth': ureth,
             'bridgeBuildSha256': digest(build), 'semanticProfileHash': factory['semanticProfile'],
             'receiptRule': rule_id(), 'sealSpacingBlocks': spacing}
    measurements = verify_issuer_measurements(calibration, scope, ingress)
    hashes = build['artifactKeccak']
    return {'schema': ISSUER_SCHEMA, 'realValueAuthorized': False,
            'chainId': str(package['chain_id']), 'executionGenesis': genesis, 'rootGenesis': root,
            'semanticProfileHash': factory['semanticProfile'], 'receiptRule': rule_id(), 'emitterDigest': emitter,
            'factory': plan['factory'], 'factoryRuntimeHash': node['runtimeCodeHash'], 'factoryBlock': str(node['block']),
            'vaultInitcodeHash': hashes['ERC20BridgeVault'][0], 'recoveryInitcodeHash': hashes['ERC20BridgeRecovery'][0],
            'sealSpacingBlocks': spacing, 'blockProfileSha256': profile_digest, 'ingress': ingress,
            'planner': planner, 'measurements': measurements}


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


def publish(gen, release, qualification):
    envelope = require_release(release)
    old_binding, old_bounds = envelope['binding'], envelope['bounds']
    package = json.loads((gen / 'manifest.json').read_text())
    profile_bytes = (gen / 'network/b1-profile.json').read_bytes()
    profile = '0x' + hashlib.sha256(profile_bytes).hexdigest()
    verify_block_profile(profile_bytes, '0x' + package.get('config_sha256', {}).get('b1-profile.json', ''))
    require_wallet_release(gen / 'network', package, release)
    graph = release['deployment']
    if graph.get('erc20') or 'erc20' in release['pins']:
        raise SystemExit('publish an issuer network profile for ERC20 deployments')
    verified_native_vault(gen, package, graph)
    if (release['pins'].get('gamma') != graph['gamma'] or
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
    if ((envelope['qualification'] != 'qualified' or not valid_bounds(old_bounds, False)) and
            (envelope['qualification'] != 'unqualified' or old_bounds is not None)):
        raise SystemExit('invalid installed B1 admission envelope')
    specification = release_specifications()
    if release['profile'].get('specification') != (
            specification if envelope['qualification'] == 'qualified' else None):
        raise SystemExit('release profile must bind the v1.2 holder terms for qualified admission')
    sources = release['bridge']['sources']
    recovery = release['recovery']
    installed = admission_envelope(package, graph, sources, profile, ingress, recovery['ranges'],
                                   recovery['ordinaryRanges'], seal_spacing_blocks=spacing)['binding']
    if digest(old_binding) != digest({**installed, 'admissionBoundsSha256': digest(old_bounds)}):
        raise SystemExit('input must bind the installed B1 deployment and calibration')
    ranges, ordinary = qualification.get('ranges'), qualification.get('ordinaryRanges')
    qualified = admission_envelope(package, graph, sources, profile, ingress, ranges, ordinary,
                                   qualification, seal_spacing_blocks=spacing)
    return {**release, 'realValueAuthorized': False, 'admissionEnvelope': qualified,
            'profile': {**release['profile'], 'specification': specification},
            'recovery': {**{k: v for k, v in release['recovery'].items() if k not in ('backlog', 'signingWindows')},
                         'ranges': ranges, 'ordinaryRanges': ordinary}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('generation', type=Path)
    parser.add_argument('release', type=Path)
    parser.add_argument('qualification', type=Path, help='reviewed native admission or issuer template calibration')
    parser.add_argument('output', type=Path)
    parser.add_argument('--public', action='store_true', help='publish for a public generation under the generations root')
    parser.add_argument('--issuer-network', action='store_true', help='publish one reusable profile for the v2 network')
    parser.add_argument('--calibration-sha256', help='independently verified issuer calibration SHA-256')
    args = parser.parse_args()
    try:
        compose_guard.project_of(args.generation, public=args.public, require_root=args.public)
    except compose_guard.Refused as error:
        parser.error(str(error))
    release = json.loads(args.release.read_bytes())
    if args.issuer_network != (args.calibration_sha256 is not None):
        parser.error('use --issuer-network and --calibration-sha256 together')
    if args.issuer_network:
        qualified = issuer_network(args.generation, release, args.qualification.read_bytes(), args.calibration_sha256)
    else:
        qualified = publish(args.generation, release, json.loads(args.qualification.read_bytes()))
    with os.fdopen(os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as out:
        out.write(json.dumps(qualified, sort_keys=True, indent=2) + '\n')


if __name__ == '__main__':
    main()
