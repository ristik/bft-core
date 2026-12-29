#!/usr/bin/env python3
"""Verify a governed generation against its genesis and Compose inputs."""
import json
from pathlib import Path
import tempfile
import vr_genesis
import utb_protocol


def validate(generation, ubft, keygen):
    manifest = json.loads((generation / 'manifest.json').read_text())
    if (manifest.get('pos') or {}).get('profile') != 'vr-pos16':
        raise ValueError('expected a governed generation')
    return validate_vr(generation, ubft, manifest)


def validate_vr(generation, ubft, manifest):
    net = generation / 'network'
    utb_protocol.check_vr_quality(net, manifest.get('utb'))
    with tempfile.TemporaryDirectory(prefix='tnops-vr-verify-') as tmp:
        output = Path(tmp) / 'vr-deployment.json'
        vr_genesis.verify_compose_pos(ubft, net, manifest['generation'], output=output)
        assert output.read_bytes() == (net / 'vr-deployment.json').read_bytes(), 'the root deployment differs from verified genesis'
    plan = json.loads((net / 'vr-input.json').read_text())
    limits = tuple(manifest['pos']['committee_limits'])
    if plan.get('qualityProfile'):
        assert 4 <= manifest['validators'] <= 16
        assert limits == (4, manifest['validators'], 16) or (
            limits == vr_genesis.WEIGHTED_REHEARSAL_LIMITS and manifest['validators'] == 4
            and vr_genesis.weighted_rehearsal_name(generation.name)
        )
        assert tuple(plan['pos']['emergency' + k] for k in ('Rounds', 'Seconds')) == tuple(
            plan['pos']['cadence' + k] for k in ('Rounds', 'Seconds'))
    else:
        assert manifest['validators'] == 4
        assert limits == vr_genesis.COMPOSE_POS_LIMITS or (
            limits == vr_genesis.WEIGHTED_REHEARSAL_LIMITS and not generation.name.startswith('tn-public')
        )
    assert tuple(plan['limits'][k] for k in ('nMin', 'nTarget', 'nMax')) == limits
    assert len(plan['identities']) == manifest['validators']
    assert plan['pos']['assignmentId'] == manifest['pos']['genesis_assignment']
    conf = json.loads((net / 'full-shard-conf.json').read_text())
    evm = manifest['evm_block']
    assert conf['t2timeout'] == evm['t2_ms'] * 1_000_000
    assert manifest['timing'] == plan['timing'] and plan['timing']['t2'] == evm['t2_ms']
    assert (generation / 'vr-owner-keys/keys.json').stat().st_mode & 0o077 == 0
    compose = json.loads((generation / 'compose.yaml').read_text())
    for i in range(1, manifest['validators'] + 1):
        services = compose['services']
        root, shard, authority = (services[f'{role}{i}'] for role in ('root', 'shard', 'authority'))
        assert root['network_mode'] == shard['network_mode'] == f'service:pod{i}'
        for service in (root, shard):
            entry = service['entrypoint']
            assert entry[entry.index('--rpc-server-address') + 1].startswith('127.')
        assert '--target-block-interval' not in shard['entrypoint'], 'the timing record sets the interval'
        assert '--vr-deployment' in root['entrypoint'] and '--pos-deployment' not in root['entrypoint']
        assert f'./validator{i}/auth/pop:/pop:ro' in root['volumes']
        assert not any(':/authority' in item for item in root['volumes'])
        assert '--fence-provision-file' in authority['entrypoint'] and authority['restart'] == 'no'
        ureth = services[f'ureth{i}']
        assert ureth['network_mode'] == authority['network_mode'] == root['network_mode']
        assert '--rpc.eth-proof-window=16384' in ureth['entrypoint'], 'the paired client keeps the replay window provable'
        assert '--prune.account-history.distance=16384' in ureth['entrypoint'] and \
            '--prune.storage-history.distance=16384' in ureth['entrypoint'], 'and prunes state beyond it: bounded, not archive mode'
        for flag in ('--http.addr', '--authrpc.addr'):
            assert ureth['entrypoint'][ureth['entrypoint'].index(flag) + 1] == '127.0.0.1'
        assert not services[f'evm-rpc{i}'].get('ports')
    assert not (generation / 'faucet-secrets/hcaptcha-secret').exists(), 'the mounted captcha secret was copied'
    return {'vr_genesis_and_compose': 'PASS', 'genesis_assignment': manifest['pos']['genesis_assignment']}


if __name__ == '__main__':
    import argparse
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('generation', type=Path)
    cli.add_argument('--ubft', type=Path, required=True)
    cli.add_argument('--keygen', type=Path)
    args = cli.parse_args()
    try:
        print(json.dumps(validate(args.generation.resolve(), args.ubft.resolve(), args.keygen), indent=2))
    except ValueError as error:
        cli.error(str(error))
