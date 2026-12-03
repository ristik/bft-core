#!/usr/bin/env python3
"""Index public test evidence and rederive the generation bindings independently of the driver."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import subprocess

DESCRIPTORS = ('cert-batch-v2', 'rsmt-member-v1', 'registry-layout', 'execution', 'build-index', 'primitive-vectors')
# These names are part of the serialized release descriptors. Resolve moved
# sources without changing the names or the digest of the evidence.
BFT_DESCRIPTOR_PATHS = {
    'b1ref/testdata/b1-vectors-anyage.json': 'reference/sealregistry/testdata/b1-vectors-anyage.json',
    'b1registry/seal-registry.json': 'evm/registry/artifact/seal-registry.json',
    'b1state/storage_spec.go': 'evm/registry/projection/storage_spec.go',
}
CASES = {
    'transfer-600': (44, 390_000_000),
    'transfer-600-split-1': (46, 395_000_000),
    'split-20': (8, 50_000_000),
}
CONTRACTS = {
    'FlatReceipts': 'receipts', 'FlatLineage': 'lineage', 'NativeBridgeVerifier11': 'ordinary',
    'NativeBridgeRecovery11': 'recovery', 'NativeBridgeVault11': 'vault',
}


def read(path):
    return json.loads(path.read_bytes())


def write(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(path):
    return sha(path.read_bytes())


def keccak(data):
    return bytes.fromhex(subprocess.check_output(['cast', 'keccak', '0x' + data.hex()], text=True).strip()[2:])


def labelled(label, *pieces):
    return keccak(keccak(('UNICITY/NB2/CONT/1.1/' + label).encode()) + b''.join(pieces))


def raw(value):
    return bytes.fromhex(value.removeprefix('0x'))


def hex_digest(value):
    return '0x' + value.hex()


def require(actual, expected, label):
    if actual != expected:
        raise SystemExit(f'{label}: expected {expected}, got {actual}')


def source_file(checkout, revision, filename):
    return subprocess.check_output(['git', '-C', str(checkout), 'show', f'{revision}:{filename}'])


def bft_descriptor_path(checkout, name):
    return checkout / BFT_DESCRIPTOR_PATHS.get(name, name)


def source_map(values, checkout, revision=None):
    for name, expected in values.items():
        content = bft_descriptor_path(checkout, name).read_bytes() if revision is None else source_file(checkout, revision, name)
        require(sha(content), expected, name)


def wire_profile_source(pins):
    return pins.get('wireProfileSource') or pins.get('bftRelease')


def inspect_graph(run, repo, ureth, artifacts, plugin, ureth_bin):
    g, pins = (read(run / name) for name in ('deployment.json', 'pins.json'))
    descriptor_dir = run / 'descriptors'
    desc = {name: digest(descriptor_dir / f'{name}.json') for name in (*DESCRIPTORS, 'semantic-profile')}
    for name in ('cert-batch-v2', 'rsmt-member-v1', 'execution'):
        record = read(descriptor_dir / f'{name}.json')
        require(record['ureth'], pins['ureth'], f'{name} source revision')
        source_map(record.get('sources', record.get('rules')), ureth, pins['ureth'])
    build_index = read(descriptor_dir / 'build-index.json')
    if 'wallet' in build_index:
        if plugin is None or ureth_bin is None:
            raise SystemExit('imported-tip evidence requires --plugin and --ureth-bin')
        wallet = build_index['wallet']
        require(build_index['ureth'], pins['ureth'], 'execution build revision')
        require(digest(ureth_bin), build_index['binaries']['unicity-reth'], 'execution binary')
        require(wallet['revision'], pins['plugin'], 'wallet revision')
        require(sha(source_file(plugin, pins['plugin'], 'package-lock.json')), wallet['lockSha256'], 'wallet lockfile')
        require(digest(run / 'plugin-lib.sha256'), wallet['compiledSdkIndexSha256'], 'compiled SDK index')
        source_map(wallet['sources'], plugin, pins['plugin'])
        source_map(build_index['specification'], repo)
        require((descriptor_dir / 'semantic-profile.json').read_bytes(),
                (repo / 'deploy/testnet/bridge/nb2/semantic-profile-tip.json').read_bytes(), 'wallet profile bytes')
    registry = read(descriptor_dir / 'registry-layout.json')
    source_map(registry['sources'], repo)
    source_map(registry['native'], ureth, pins['ureth'])
    source_map(read(descriptor_dir / 'primitive-vectors.json')['artifacts'], repo)
    source_map(read(descriptor_dir / 'semantic-profile.json')['specification'], repo, wire_profile_source(pins))
    require('0x' + desc['semantic-profile'], g['profile'], 'semantic profile')
    gamma = (run / 'gamma.bin').read_bytes()
    require('0x' + sha(gamma), g['domain'], 'Gamma domain')
    release = labelled('RELEASE', *(bytes.fromhex(desc[name]) for name in DESCRIPTORS))
    require(hex_digest(release), g['release'], 'release digest')
    registry_digest = labelled('REGISTRY', raw(g['runtimeHashes']['registry']), bytes.fromhex(desc['registry-layout']))
    require(g['runtimeHashes']['registry'], pins['registryRuntimeKeccak'], 'registry runtime')
    records = b''.join(role.to_bytes(2, 'big') + raw(address) + raw(d) for role, address, d in [
        (1, g['ordinary'], g['runtimeHashes']['ordinary']),
        (2, g['receipts'], g['runtimeHashes']['receipts']),
        (3, '00' * 18 + '0100', desc['cert-batch-v2']),
        (4, '00' * 18 + '0102', desc['rsmt-member-v1']),
        (5, g['registry'], registry_digest.hex()),
        (256, g['lineage'], g['runtimeHashes']['lineage']),
    ])
    require(records, (run / 'pin-records.bin').read_bytes(), 'ordered pin records')
    require(hex_digest(labelled('PINS', release, b'\x00\x06', records)), g['pins'], 'pin digest')

    runtime_path = run / 'validator-graph.json'
    if runtime_path.exists():
        for gateway in read(runtime_path):
            require(gateway['runtimeHashes'], g['runtimeHashes'], 'validator runtime hashes')
            require(gateway['executionGenesis'], g['executionGenesis'], 'validator genesis')
            require(int(gateway['chainId']), int(g['chainId']), 'validator chain id')
    for name in CONTRACTS:
        artifact = read(artifacts / f'{name}.sol' / f'{name}.json')
        creation, deployed = (raw(artifact[key]['object']) for key in ('bytecode', 'deployedBytecode'))
        require([hex_digest(keccak(code)) for code in (creation, deployed)], pins['artifactKeccak'][name], name)
        initcode = (run / f'{name}.initcode').read_bytes()
        if not initcode.startswith(creation):
            raise SystemExit(f'{name} live initcode does not start with the pinned creation bytes')
        require(read(run / f'{name}.receipt.json')['contractAddress'].lower(), g[CONTRACTS[name]], name)
    return {'deployment': g, 'sourcePins': pins, 'descriptorSha256': desc, 'buildIndex': build_index}


def percentile(values, percent):
    return sorted(values)[math.ceil(len(values) * percent / 100) - 1]


def workload(directory, tx_limit, gas_limit):
    result = directory / 'result.json'
    if not result.exists():
        error = directory / 'error.json'
        costs = [read(path) for path in directory.glob('run-*.cost.json')]
        return {'status': 'incomplete', 'txTarget': tx_limit, 'gasTarget': gas_limit,
                'includedBeforeFailure': len(costs), 'gasBeforeFailure': sum(int(row['gas']) for row in costs),
                'failure': read(error) if error.exists() else None}
    names = [*(path.name.removesuffix('.cost.json') for path in directory.glob('run-*.cost.json')), 'recovered']
    cost = [read(directory / f'{n}.cost.json') for n in names]
    locators = [read(directory / f'{n}.locator.json') for n in names]
    waits = [measure['inclusionMs'] + locator['acquisitionMs'] for measure, locator in zip(cost, locators)]
    gas = sum(int(row['gas']) for row in cost)
    peak = max(int(row['gas']) for row in cost)
    shape = [read(directory / f'{n}.shape.json') for n in names if n != 'recovered']
    observed_bids = []
    for name, row in zip(names, cost):
        data = (directory / f'{name}.calldata').read_bytes()
        intrinsic = 21_000 + sum(4 if value == 0 else 16 for value in data)
        execution = int(row['gas']) - intrinsic
        # The floor plus observed execution and 20% margin is an observed
        # lower bound on the release quote. It does not bound larger witnesses.
        observed_bids.append(21_000 + 16 * len(data) + (6 * execution + 4) // 5 +
                             (500_000 if name == 'recovered' else 0))
    return {'status': 'pass' if len(cost) <= tx_limit and gas <= gas_limit else 'fail',
            'transactions': len(cost), 'txTarget': tx_limit, 'txDelta': len(cost) - tx_limit,
            'gas': gas, 'gasTarget': gas_limit, 'gasDelta': gas - gas_limit, 'maxIncludedGas': peak,
            'receiptMs': {str(p): percentile(waits, p) for p in (50, 95, 99)},
            'maxSignedBytes': max(int(row['signedBytes']) for row in cost),
            'maxObservedRunShape': {k: max(row[k] for row in shape)
                                    for k in ('operations', 'calldataBytes', 'pages', 'receiptBytes', 'openingBytes')},
            'actualFeeWei': str(sum(int(row['paidFee']) for row in cost)),
            'largestObservedGasQuoteFloor': max(observed_bids),
            'receiptRetryPolls': sum(row.get('attempts', 1) - 1 for row in locators),
            'custody': read(result), 'lineage': read(directory / 'workload.json')}


def public_files(run):
    allowed = {'.json', '.txt', '.pin', '.cbor', '.bin', '.initcode', '.sha256', '.calldata', '.state'}
    for path in run.rglob('*'):
        parts = path.relative_to(run).parts
        if (path.is_file() and path.suffix in allowed and
                not any(part.startswith('.') or '.private.' in part or part in ('mongo', 'paired') for part in parts)):
            yield str(Path(*parts)), digest(path)


def sealing_sample(windows, loaded):
    if not loaded:
        return None
    seals = [row['observedMs'] for row in windows]
    window_ms = 30_000
    peak_count = max(sum(start <= seal < start + window_ms for seal in seals) for start in seals)
    q = min(row['verifiedGaps'] for row in loaded)
    p99 = percentile([row['proofMs'] for row in loaded], 99)
    return {
        'scope': 'finite test load sample',
        'peakWindowMs': window_ms, 'peakSeals': peak_count,
        'firstToLastSealMs': seals[-1] - seals[0], 'sealedSegments': len(seals),
        'observations': len(loaded), 'gapsPerCall': q,
        'proofMs': {str(p): percentile([row['proofMs'] for row in loaded], p) for p in (50, 95, 99)},
        'twiceObservedPeakMet': q * window_ms >= 2 * peak_count * p99,
        'observedPeakRateRatio': q * window_ms / (peak_count * p99) if peak_count and p99 else None,
        'allObservedBacklogsShrank': all(int(row['afterBacklog']) < int(row['beforeBacklog']) for row in loaded),
        'advancesWithArrivals': sum(int(row['arrivedDuringCall']) > 0 for row in loaded),
    }


def checked_admission_binding(envelope, identity, *, block_profile=None):
    from sys import path
    path.insert(0, str(Path(__file__).resolve().parents[2] / 'deploy/testnet/bridge/nb2'))
    from admission_envelopes import (BINDING_FIELDS, SCHEMA, digest as binding_digest, release_specifications, valid_bounds,
                                     valid_ingress, verify_block_profile, word)

    if (not isinstance(envelope, dict) or set(envelope) != {'schema', 'qualification', 'binding', 'bounds'} or
            envelope['schema'] != SCHEMA or envelope['qualification'] != 'qualified'):
        raise SystemExit('admission release must carry a qualified v2 envelope')
    binding, bounds = envelope['binding'], envelope['bounds']
    if not isinstance(binding, dict) or binding.keys() != BINDING_FIELDS:
        raise SystemExit('invalid v2 admission binding fields')
    if binding_digest(identity) != binding_digest(binding):
        raise SystemExit('admission release differs from the independently verified full campaign identity')
    if binding.get('specification') != release_specifications():
        raise SystemExit('v2 admission requires the v1.2 holder terms')
    if (not valid_bounds(bounds, binding.get('token') is not None) or not valid_ingress(binding.get('ingress')) or
            binding.get('admissionBoundsSha256') != binding_digest(bounds)):
        raise SystemExit('invalid B1 admission bounds in the verified release')
    profile_digest = binding.get('blockPolicySha256')
    if not word(profile_digest):
        raise SystemExit('B1 admission envelope lacks a pinned block profile digest')
    if block_profile is None:
        raise SystemExit('B1 admission requires --admission-block-profile')
    verify_block_profile(block_profile, profile_digest)
    return binding


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--repo', type=Path, default=Path('.'))
    p.add_argument('--ureth', type=Path, required=True)
    p.add_argument('--artifacts', type=Path, required=True)
    p.add_argument('--plugin', type=Path)
    p.add_argument('--ureth-bin', type=Path)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--admission-identity', type=Path, help='independently verified campaign admission binding')
    p.add_argument('--admission-release', type=Path, help='attach a published admission envelope for an exact campaign graph')
    p.add_argument('--admission-block-profile', type=Path, help='exact generation network/b1-profile.json for B1 admission')
    p.add_argument('runs', type=Path, nargs='+')
    args = p.parse_args()
    report = {'schema': 'nb2-t7-test-qualification-evidence', 'version': 1, 'status': 'qualification-incomplete',
              'realValueAuthorized': False,
              'admissionEnvelope': None, 'generations': {},
              'corporaSha256': {name: digest(args.repo / 'testvectors' / name / 'MANIFEST') for name in
                                ('nb2-continuation-v1.1', 'nb2-continuation-v1.1/transcripts', 'nb2-continuation-v1.1-supplement')}}
    for run in args.runs:
        graph = inspect_graph(run, args.repo, args.ureth, args.artifacts, args.plugin, args.ureth_bin)
        graph['costs'] = {name: workload(run / name, *limits) for name, limits in CASES.items()
                          if (run / name).is_dir() and not (run / name / 'offline-checkpoint.json').exists()}
        offline = list(run.glob('*/offline-result.json'))
        if offline:
            graph['offline'] = read(offline[0])
        if (run / 'offline-load/custody-result.json').exists():
            graph['offlineSettlementLoad'] = read(run / 'offline-load/custody-result.json')
        archive = run / 'offline-load/archive-result.json'
        if archive.exists():
            graph['offlineSettlementLoad'] = read(archive)
            rows = [read(path) for path in archive.parent.glob('load-*.cost.json')]
            graph['offlineSettlementLoad']['actualFeesWei'] = str(sum(int(row['paidFee']) for row in rows))
            if 'offline' in graph:
                graph['offlineSealingSample'] = sealing_sample(
                    graph['offlineSettlementLoad']['windows'], graph['offline'].get('advanceCalls', []))
        if (run / 'custody-result.json').exists():
            graph['custody'] = read(run / 'custody-result.json')
            loaded = [row for row in graph['custody'].get('catchUpMeasurements', [])
                      if row['calls'].startswith('loaded-')]
            graph['sealingSample'] = sealing_sample(graph['custody']['windows'], loaded)
        for name in ('race', 'same-evidence-comparison', 'same-eta-sessions', 'authority-open-tip'):
            if (run / (name + '.json')).exists():
                graph[name] = read(run / (name + '.json'))
        for file in ('validator-graph.json', 'public-relay-check.json', 'gateway-checks.json'):
            if (run / file).exists():
                graph[file.removesuffix('.json')] = read(run / file)
        graph['buildEvidence'] = (run / 'builds.txt').read_text().splitlines()[:7]
        graph['evidenceSha256'] = dict(public_files(run))
        report['generations'][run.name] = graph
    if args.admission_release:
        release = read(args.admission_release)
        envelope = release.get('admissionEnvelope')
        binding = checked_admission_binding(envelope, read(args.admission_identity) if args.admission_identity else None,
                                            block_profile=args.admission_block_profile.read_bytes() if args.admission_block_profile else None)
        from admission_envelopes import RETIRED_FIELDS, digest as binding_digest, funding_disabled, integer, release_specifications
        if (release.get('schema') != 'unicity-nb2-release' or release.get('realValueAuthorized') is not False or
                not funding_disabled(release) or RETIRED_FIELDS.intersection(release)):
            raise SystemExit('input must be a funding-disabled v2 admission release')
        recovery = release['recovery']
        require(binding['calibrationSha256'], binding_digest({'ranges': recovery['ranges'], 'ordinaryRanges': recovery['ordinaryRanges']}),
                'admission calibration digest')
        spacing = release['pins'].get('sealSpacingBlocks')
        if not integer(spacing, 0) or binding.get('sealSpacingBlocks') != spacing:
            raise SystemExit('admission envelope does not bind vault seal spacing')
        specification = release_specifications()
        source_map(specification, args.repo)
        require(binding.get('specification'), specification, 'admission specification')
        require(release.get('profile', {}).get('specification'), specification, 'release profile specification')
        for graph in report['generations'].values():
            deployment = graph['deployment']
            if (binding['genesis'] == deployment['executionGenesis'] and binding['gammaSha256'] == deployment['domain'] and
                    binding['vaultRuntime'] == deployment['runtimeHashes']['vault'] and
                    binding['verifierRuntime'] == deployment['runtimeHashes']['ordinary'] and
                    binding['recoveryRuntime'] == deployment['runtimeHashes']['recovery'] and binding['recoveryPins'] == deployment['pins'] and
                    binding['walletRevision'] == graph['sourcePins']['plugin']):
                break
        else:
            raise SystemExit('admission release does not match a verified campaign generation')
        report['admissionEnvelope'] = envelope
    write(args.output, report)


if __name__ == '__main__':
    main()
