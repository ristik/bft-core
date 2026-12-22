"""Reproducible public evidence for the governed genesis ceremony."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

import bridge_receipts
import utb_protocol

HERE = Path(__file__).resolve().parent
FILE = 'governed-genesis.json'
ROLES = {
    'registry': 'ValidatorRegistryPos', 'governanceFacet': 'VRGovernanceFacetPos',
    'recordsFacet': 'VRRecordsFacetPos', 'repairFacet': 'VRRepairFacetPos',
    'standingFacet': 'VRStandingFacet', 'views': 'VRViews',
    'qualityFacet0': 'QualityGateFacet', 'qualityFacet1': 'QualityQueueFacet',
    'qualityFacet2': 'QualityActionFacet', 'qualityFacet3': 'QualityHistoryFacet',
    'module': 'PosElectionAdapter', 'governor': 'FoundationMultisig',
    'factory': 'PosFactory', 'custody': 'StakeCustody', 'genesisImpl': 'CustodyGenesis',
    'identityImpl': 'CustodyIdentity', 'election': 'ElectionPolicy',
    'electionPublication': 'ElectionPublication', 'evidence': 'Evidence',
    'selection': 'QualitySelectionEngine', 'reader': 'EligibilityReader',
    'policy': 'GovernanceParams', 'rewardPool': 'RewardPool',
}


def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def layout(contracts, name):
    # solc AST numbers vary with the compilation unit. Resolve type IDs
    # to their actual recursive storage shapes before hashing.
    artifact, = (contracts / 'out').glob(f'*.sol/{name}.json')
    schema = read(artifact)['storageLayout']

    def field(entry):
        return [entry['label'], entry['slot'], entry['offset'], shape(entry['type'])]

    def shape(key):
        entry = schema['types'][key]
        item = {k: entry[k] for k in ('label', 'numberOfBytes', 'encoding')}
        for link in ('key', 'value', 'base'):
            if link in entry:
                item[link] = shape(entry[link])
        if 'members' in entry:
            item['members'] = [field(member) for member in entry['members']]
        return item

    return digest(canonical([field(entry) for entry in schema['storage']]))


def manifest(network, contracts, pins, genesis_hash, files):
    inputs = read(HERE / 'governed-inputs.json')
    if any(pins[k] != sha for k, sha in inputs['commits'].items()):
        raise ValueError('governed inputs differ from package pins')
    deployment = read(network / 'deployment.json')
    plan = read(network / 'vr-input.json')
    profile = read(network / 'b1-profile.json')
    seal = read(contracts / 'artifacts/seal-registry.json')
    if profile['runtimeHash'] != seal['codeHash']:
        raise ValueError('governed SealRegistry hash mismatch')
    protocol = read(network / utb_protocol.MANIFEST)['derived']
    pos = plan['pos']
    clocks = {kind: [pos[kind + 'Rounds'], pos[kind + 'Seconds']] for kind in ('cadence', 'emergency')}
    if clocks['cadence'] != clocks['emergency']:
        raise ValueError('governed clocks differ')
    gas = {key: profile[key] for key in ('electGas', 'hRecords', 'hookRecordGas', 'systemGas',
                                         'forcedGas', 'ordinaryCapacity', 'maxGas', 'maxEpochsPerUpdate')}
    stack = {role: {'address': deployment[role], 'codeHash': deployment[role + 'CodeHash'],
                    'layoutSha256': layout(contracts, name)} for role, name in ROLES.items()}
    stack['sealRegistry'] = {'address': seal['registryAddress'], 'codeHash': seal['codeHash'],
                             'layoutSha256': digest(canonical({k: seal[k] for k in ('slotKeys', 'b1Layout', 'recordsLayout')}))}
    # Fixed-slot delegatecall namespaces are absent from solc storageLayout.
    namespaces = {name: digest((contracts / 'src/vr' / name).read_bytes())
                  for name in ('Quality.sol', 'VRLayout.sol', 'VRTypes.sol')}
    return canonical({
        'format': 'unicity.governed-genesis.v1', 'sources': pins,
        'inputsSha256': inputs['sha256'], 'networkSha256': {p.name: digest(p.read_bytes()) for p in files},
        'genesisHash': genesis_hash, 'chainId': plan['chainId'], 'qualityProfile': plan['qualityProfile'],
        'protocol': protocol, 'leaderPolicy': utb_protocol.CODEC4_ORDER, 'contracts': stack,
        'namespaceSourceSha256': namespaces, 'clocks': clocks, 'gas': dict(gas, adapter=10_000_000),
        'assignment': pos['assignmentId'], 'committeeDigest': deployment['committeeDigest'],
        'bondUnit': pos['bondUnit'], 'principals': [row['principal'] for row in plan['identities']],
        'nb2': {'sources': read(HERE / 'bridge/pins.json'), 'hostRelease': bridge_receipts.release_digest(pins['ureth'])},
    })


def verify_host(binary, pin, genesis, expected):
    """Run only offline database initialization, with no authority or network access required."""
    # The inventory check may require sudo. Never run the optional host binary
    # with elevated privileges or give it access to the generation directory.
    credentials = {}
    if os.geteuid() == 0:
        uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
        if uid == 0:
            raise ValueError('offline host validation needs an unprivileged user')
        credentials = dict(user=uid, group=gid, extra_groups=[])
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp)
        chain = path / 'genesis.json'
        chain.write_bytes(genesis.read_bytes())
        if credentials:
            os.chown(chain, uid, gid)
            os.chown(path, uid, gid)

        def run(*args):
            return subprocess.check_output([binary.resolve(), *args], cwd=path, text=True, timeout=120,
                                           stdin=subprocess.DEVNULL, stderr=subprocess.STDOUT,
                                           env={'HOME': temp, 'NO_COLOR': '1', 'RUST_LOG': 'info'}, **credentials)

        if 'Commit SHA: ' + pin not in run('--version').splitlines():
            raise ValueError('offline ureth binary differs from package pin')
        log = run('init', '--chain', chain, '--datadir', path / 'db')
        if not any('Genesis block written' in line and expected in line for line in log.splitlines()):
            raise ValueError('ureth and Go disagree on the genesis hash')
