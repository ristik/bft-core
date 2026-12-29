"""Reproducible public evidence for the governed genesis ceremony."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

import bridge_receipts
import repin_governed
import utb_protocol

HERE = Path(__file__).resolve().parent
FILE = 'governed-genesis.json'
ROLES = {
    'registry': 'ValidatorRegistryPos', 'governanceFacet': 'VRGovernanceFacetPos',
    'recordsFacet': 'VRRecordsFacetPos', 'repairFacet': 'VRRepairFacetPos',
    'standingFacet': 'VRStandingFacet', 'views': 'VRViews',
    'qualityFacet0': 'QualityGateFacet', 'qualityFacet1': 'QualityQueueFacet',
    'qualityLimits': 'QualityLimitsFacet', 'selectionCore': 'QualitySelectionCore',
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


def layout(artifacts, name):
    # solc AST numbers vary with the compilation unit. Resolve type IDs
    # to their actual recursive storage shapes before hashing.
    matches = list(artifacts.glob(f'*.sol/{name}.json'))
    if len(matches) != 1:
        raise ValueError(f'expected one genesis artifact for {name} in {artifacts}, found {len(matches)}')
    schema = read(matches[0])['storageLayout']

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


def checked_inputs(pins):
    inputs = read(HERE / 'governed-inputs.json')
    if any(pins[k] != sha for k, sha in inputs['commits'].items()):
        raise ValueError('governed inputs differ from package pins')
    # The binary and host checkouts are checked in CI. Rehash every package
    # input here too, including measurements which could change after pinning.
    local = {str(path.relative_to(repin_governed.REPO)): digest(path.read_bytes())
             for path in repin_governed.package_inputs()}
    recorded = {name: value for name, value in inputs['sha256'].items() if name.startswith('deploy/testnet/')}
    if recorded != local:
        raise ValueError('stale governed package input digest')
    return inputs


def manifest(network, contracts, artifacts, pins, genesis_hash, files):
    inputs = checked_inputs(pins)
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
                    'layoutSha256': layout(artifacts, name)} for role, name in ROLES.items()}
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
        'namespaceSourceSha256': namespaces, 'clocks': clocks, 'gas': dict(gas, adapter=16_000_000),
        'assignment': pos['assignmentId'], 'committeeDigest': deployment['committeeDigest'],
        'bondUnit': pos['bondUnit'], 'minBond': pos['minBond'], 'maxVotingStake': pos['maxVotingStake'], 'minTopUp': pos['minTopUp'],
        'principals': [row['principal'] for row in plan['identities']],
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


# Export public execution inputs only. Never copy a directory, discover paths
# from metadata or include the operator's generation manifest.
EXECUTION_FILES = ('genesis.json', 'genesis-identities.json', 'b1-profile.json', 'ureth-flags.txt',
                   'full-shard-conf.json', 'trust-base.json', FILE)


def export_execution(out, checksums):
    import re
    import stat

    # Read and validate the entire fixed set before creating any output.
    files = {}
    for name in EXECUTION_FILES:
        path = out / 'network' / name
        if not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError(f'not a regular public input: {name}')
        raw = path.read_bytes()
        if digest(raw) != checksums[name]:
            raise ValueError(f'changed public input: {name}')
        if re.search(rb'private[ _-]?key|secret|password|credential|jwt|-----BEGIN ', raw, re.I):
            raise ValueError(f'unexpected sensitive field: {name}')
        if name == 'ureth-flags.txt':
            if not raw.split() or any(not re.fullmatch(rb'--[a-z0-9.-]+=[a-zA-Z0-9.-]+', arg) for arg in raw.split()):
                raise ValueError('unexpected host flags')
        elif not isinstance(json.loads(raw), (list, dict)):
            raise ValueError(f'invalid public input: {name}')
        files[name] = raw
    destination = out.with_name(out.name + '-execution')
    destination.mkdir(mode=0o700)
    # Retain sole directory access until all seven files are complete.
    uid, gid = os.geteuid(), os.getegid()
    if uid == 0 and 'SUDO_UID' in os.environ:
        uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
    for name, raw in files.items():
        with (destination / name).open('xb') as stream:
            stream.write(raw)
            os.fchmod(stream.fileno(), 0o600)
            if os.geteuid() == 0:
                os.fchown(stream.fileno(), uid, gid)
    if os.geteuid() == 0:
        os.chown(destination, uid, gid)
    return destination
