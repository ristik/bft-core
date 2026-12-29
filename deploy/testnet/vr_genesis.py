"""Governed validator-registry genesis planning and verification for generate.py."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys

import utb_protocol

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
PARTITION = 8
FEE_COLLECTOR = '0x00000000000000000000000000000000000000fe'   # generate.py FEE: the shard nodes' --engine-fee-collector
CONTINUITY = '1/2'                                                # generate.py EVM_CONTINUITY_MAX_DISTANCE
VR = '0xff00000000000000000000000000000000000003'

# The PoS prototype's choices. The committee ceiling and the identity pool are the contracts'
# measured deployment limit (script/VRPosGenesis.s.sol): nMax 5, an index of 8 identities of one lot each.
POS_BOND_UNIT = 100 * 10**18
QUALITY_VOTE_UNIT = 10 * 10**18
QUALITY_MAX_VOTING_STAKE = 200 * 10**18   # assignment.QualityMaxVotingStake
POS_TREASURY = '0x00000000000000000000000000000000000000ee'
POS_REWARD_FUNDING = 10_000 * 10**18
# Per 1,000 certified seconds: 172.8 UCT a day at any round length. Rates per 1,000 root
# rounds paid about 180 UCT a day at 0.48 s per round.
POS_REWARD_RATE = 2 * 10**18
# A design bound for pairing floors, independent of consensus and EVM pacing.
SLOW_ROOT_SECONDS = 2
POS_CADENCE = (600, 1200)
COMPOSE_POS_LIMITS = (4, 5, 16)
WEIGHTED_REHEARSAL_LIMITS = (4, 7, 16)
WEIGHTED_REHEARSAL_PREFIX = 'tn-cp-live-1511-'
WEIGHTED_REHEARSAL_OFFSETS = (1000, 3000)


def weighted_rehearsal_name(name):
    return name.startswith(WEIGHTED_REHEARSAL_PREFIX) and name != WEIGHTED_REHEARSAL_PREFIX


# #1321: the execution client's arguments beyond the certified --unicity.* vector that every validator of a generation runs with. The
# builder's gas limit is the profile's maxGas: ureth refuses to build any other next-block gas limit, so a validator without it has every
# round it leads time out. The persistence threshold is the genesis ureths'.
PERSISTENCE_THRESHOLD = 64

# How much historical state a lane's execution client keeps provable. It is one value, and every validator of a generation runs it: generate.py
# starts the genesis ureths with it, validate-pos.py checks it on every generation, and the validator container (validator.py PROOF_WINDOW) runs
# it when it joins them - a joiner with a wider or narrower window than the ureths it replaces would either prune state the shard still asks
# proofs for or keep state the generation decided to bound.
#
# A root queues one observation per committed round and retains ObservationHistoryLimit (8192, storage.ObservationHistoryLimit) acknowledged
# observations for a checkpoint archive; a checkpoint follower reads the same window while it replays a boundary's suffix. One EVM block per
# root round at most, so twice the observation window covers the oldest boundary an archive may still be exported for, plus the head race (the
# client executes a block a round or two after the root certifies it). Beyond that distance reth prunes account and storage history: bounded
# retention, not archive mode. The old flag (--unicity.archive-state-proofs) set the proof window to u64::MAX and refused to run with any
# pruning, so the state grew without bound.
EVM_PROOF_WINDOW = 2 * 8192


def ureth_runtime_flags(flags, max_gas):
    """The one source of the chain-bound ureth vector: what ureth-flags.txt ships (the validator container and the host package read it) and
    what generate.py starts the genesis ureths with. `flags` is the profile's vector with the genesis commitment, as tokens."""
    return [*flags, f'--unicity.fee-collector={FEE_COLLECTOR}', f'--builder.gaslimit={int(max_gas)}',
            f'--engine.persistence-threshold={PERSISTENCE_THRESHOLD}']


class VRGenesisError(RuntimeError):
    pass


def check_election_cadence(rounds, seconds):
    if not (0 < rounds < 2**64 and 0 < seconds < 2**64):
        raise VRGenesisError('election cadence needs positive uint64 rounds and UC seconds')
    if rounds * SLOW_ROOT_SECONDS > seconds:
        raise VRGenesisError(f'election cadence of {rounds} rounds at {SLOW_ROOT_SECONDS} s exceeds {seconds} UC seconds')


def run(*args, cwd=None, env=None):
    done = subprocess.run([str(a) for a in args], text=True, capture_output=True, cwd=cwd, env=env)
    if done.returncode != 0:
        raise VRGenesisError(' '.join(map(str, args[:4])) + ' failed\n' + done.stdout + done.stderr)
    return done.stdout


# The P85 retirement report profile the contracts' genesis scripts take (#1297/#1298): a resettable testnet is always the testnet profile
# (reportWindow 1,800 s + settlementMargin 1,800 s <= timeFloor 3,600 s), never an operator's ambient P85_PROFILE. Older contracts ignore it.
def pos_genesis_env():
    return dict(os.environ, P85_PROFILE='testnet')


# A development generation's premine (--dev-fund): each identity owner and governor signer, whose keys the plan generates, holds this many
# wei, so they can send the transactions an election needs (an owner's proposeBinding, a multisig queue and execute).
DEV_FUND_WEI = 1000 * 10**18


def dev_network_word(generation):
    """The network word of a development generation; `ubft vr-genesis verify --dev-generation` accepts dev funding only under it."""
    return '0x' + hashlib.sha256(('unicity.dev.vr.' + generation).encode()).hexdigest()


def dev_keys(out, n, new_key=None, *, governor_signers=None):
    """Generate owners and, only for the development default, governor signers."""
    import vr_dev_keys
    return vr_dev_keys.write(out / 'dev-keys', n, governor_signers=governor_signers,
                             **({'new_key': new_key} if new_key else {}))


def governor_addresses(path, threshold, generation, *, public):
    if threshold != 3:
        raise ValueError('FoundationMultisig fixes --governor-threshold at 3 of 5')
    if path is None:
        if public:
            raise ValueError('public --vr-pos requires --governor-signers with five Foundation addresses; development signers are forbidden')
        return None
    try:
        addresses = path.read_text(encoding='ascii').lower().replace(',', ' ').split()
    except (OSError, UnicodeError) as error:
        raise ValueError('cannot read --governor-signers as an ASCII address file') from error
    if (len(addresses) != 5 or len(set(addresses)) != 5 or
            any(not re.fullmatch(r'0x[0-9a-f]{40}', addr) or int(addr, 16) == 0 for addr in addresses)):
        raise ValueError('--governor-signers needs five distinct nonzero 0x addresses only')
    if public and set(addresses).intersection(dev_signers(generation)):
        raise ValueError('public --vr-pos forbids development governor signers')
    return sorted(addresses)


def dev_signers(generation):
    """Five DEV multisig signers nobody holds a key for (a development generation; a real one passes --governor-signers)."""
    return [('0x' + hashlib.sha256(f'unicity.vr.dev-signer/{generation}/{i}'.encode()).hexdigest()[:40]) for i in range(5)]


# The ureth commits verified to know `freeze-commit-expiry-v1-n24` (ristik/ureth#127: the built-in rule, no EVM spec change). A ureth that
# lacks it answers UpgradeRequired on every EVM block once the rule is in force in the registry's activations[] (astra review of
# bft-core#1398). On a genesis-opted chain the rule stays root-only (the root fold refuses to schedule a latched rule again), so this is a
# conservative packaging gate for the release that runs the rule: the genesis opt-in is refused unless the package pins one of these. Add the commit when the package pin (pins.json "ureth", bft-core#1354) moves to a release that carries the rule.
URETH_FREEZE_COMMIT_EXPIRY = frozenset({
    '8cdc106ea4beb8c5f60950dcfe9dcdbe51a360ce',
    'fe30ad3b7ae52e72f90d04c1e301280fce6b8cee',
    '06434a3e0cd20d912c768dd52e55710717892f81',
    'c05f8082f2b0d31c9a1fe9226e3d5a647bad6b53',
    '8758f1cb2a41424fdbb5b5e9f2d47148b04d9f89',  # ureth#139 on #137: test-only changes (hook fixtures), the execution sources are c05f8082f's
    'c810e615ba0ca62d3ba42b4656ac69c93471af6b',  # ureth#141 on #139: test-only measured pins and the contracts #126 fixtures, the execution sources are c05f8082f's
    '0ec4f30eca74258ac50e0ede7b6c902f997097c0',  # ureth #143 changes tx-gossip test teardown only
    '28fdd458dbaa4e65294fb161afacaa1f0a5edcda',  # ureth #133 checks RPC log history without changing the execution rules
    '4deacd8dc3fac2c89dc415ac67b32b2d83af75dc',
    '33926ff1b7fd0f67c093a94aef5bb88abbb96ab3',
    'e4ed4a2a9b7fe2a7d5c57964b1f12a7e225b4c82',
    '9137a57125fc2982d33683fa57711be46d75df36',  # ureth #159 checks counted members in the service evidence, Freeze and Commit are unchanged
    '95eba8b6f0d3a1c7248ab8f68c62a6725a9a0616',  # ureth #160 adds the block-hash history and the fresh flag, Freeze and Commit are unchanged
    'f7344e86ef5e0aa69929a49a041374c697b60a57',  # Ureth #167 changes only the registry hook fixtures and tests.
    '0051cf6c2acaebda27e3e806ffa01eae99211c94',  # Ureth #167 refreshes those fixtures for one pending removal per member.
    'a8858af68ddb3f0d4bd23456bf5d0de0cec41bc0',  # the registry fixtures with the timing record. A block with the result for a timing record is accepted when the ordinary election is not due. The receipt rule, Freeze and Commit and Cargo.lock are unchanged.
    '97e10e2c4a06e9db73ab34c44e5e0908b5e1ed36',  # the registry fixtures with stake values. The execution code and Cargo.lock are unchanged.
})


def check_freeze_commit_ureth(ureth_pin):
    if ureth_pin not in URETH_FREEZE_COMMIT_EXPIRY:
        raise VRGenesisError(f'Freeze/Commit expiry needs a ureth that knows freeze-commit-expiry-v1-n24; the pinned ureth {ureth_pin} '
                             'is not one (vr_genesis.URETH_FREEZE_COMMIT_EXPIRY)')


def freeze_commit_release_digest(ubft):
    """The release digest a genesis records for Freeze/Commit expiry: SHA-256 of the ubft binary, the release that carries the rule. It is
    advisory: a root decides by the rules its binary supports."""
    return '0x' + hashlib.sha256(Path(ubft).read_bytes()).hexdigest()


def partition_params(chain_id, measurement, freeze_commit_release_digest=None, ureth_pin=None):
    params = ['proof_type=exec', f'chain_id={chain_id}', f'continuity_max_distance={CONTINUITY}',
              f'validator_registry={measurement["registry"]}', f'validator_registry_code_hash={measurement["registryCodeHash"]}']
    if freeze_commit_release_digest is not None:
        check_freeze_commit_ureth(ureth_pin if ureth_pin is not None else json.loads((HERE / 'pins.json').read_text())['ureth'])
        digest = freeze_commit_release_digest.removeprefix('0x')
        if not re.fullmatch(r'[0-9a-fA-F]{64}', digest) or int(digest, 16) == 0:
            raise VRGenesisError('Freeze/Commit expiry requires a nonzero 32-byte release digest')
        params.append(f'genesis_freeze_commit_expiry_release_digest=0x{digest.lower()}')
    return ','.join(params)


REQUIRE_CERTIFIED_BLOCK_INTERVAL = '--require-certified-block-interval-v1'


def certified_block_interval_flags(ubft, interval_ms, *, default_ms=1000):
    """Set the authenticated minimum with a signer binary that implements the wait."""
    flag = '--min-certified-block-interval'
    if interval_ms == 0:
        return []
    if interval_ms is not None and interval_ms < 0:
        raise VRGenesisError(f'{flag}-ms must be nonnegative')
    supported = (flag in run(ubft, 'shard-conf', 'generate', '--help')
                 and 'certified-block-interval-flag' in run(ubft, 'shard-conf', '--help')
                 and all(REQUIRE_CERTIFIED_BLOCK_INTERVAL in run(ubft, 'shard-node', command, '--help')
                         for command in ('run', 'restore')))
    if not supported:
        if interval_ms is not None:
            raise VRGenesisError(f'this ubft cannot enforce the certified block interval v1. Use an updated binary')
        print(f'{ubft} lacks the certified block interval v1 startup check. Generating with the signing interval off', file=sys.stderr)
        return []
    return [flag, f'{interval_ms if interval_ms is not None else default_ms}ms']


def merge_alloc(genesis, extra):
    have = {k.lower().removeprefix('0x') for k in genesis['alloc']}
    for address in extra:
        if address.lower().removeprefix('0x') in have:
            raise VRGenesisError(f'the genesis alloc already has {address}')
    genesis['alloc'].update(extra)
    return genesis


def genesis_commitment(genesis):
    slot = run('cast', 'keccak', 'unicity.seal-registry/genesisCommitment').strip().lower()
    alloc = {k.lower().removeprefix('0x'): v for k, v in genesis['alloc'].items()}
    storage = {k.lower(): v for k, v in alloc['ff00000000000000000000000000000000000002']['storage'].items()}
    word = storage.get(slot)
    if not word or int(word, 16) == 0:
        raise VRGenesisError('genesisCommitment is not set in the registry storage of the finalized genesis')
    return '0x' + word.lower().removeprefix('0x').rjust(64, '0')


def git_commit(path):
    """The checkout's commit, or a note that the tree carries no git metadata (a copied tree)."""
    done = subprocess.run(['git', '-C', str(path), 'rev-parse', 'HEAD'], text=True, capture_output=True)
    if done.returncode != 0:
        return 'unknown: no git metadata at ' + str(Path(path).resolve())
    dirty = subprocess.run(['git', '-C', str(path), 'status', '--porcelain'], text=True, capture_output=True).stdout.strip()
    return done.stdout.strip() + (' (modified)' if dirty else '')


def fresh_measurement(a, out):
    """Stage the independent hook measurement for the governed verifier."""
    fresh = Path(a.fresh_measurement).resolve()
    if fresh == Path(a.measurement).resolve():
        raise VRGenesisError('--fresh-measurement is the recorded measurement: a fresh measurement must be taken anew')
    target = out / 'vr-hook-measurement-fresh.json'
    shutil.copy2(fresh, target)
    return target, {
        'mode': "external (operator-supplied; its provenance is the operator's)",
        'path': str(fresh),
        'host': socket.gethostname(),
        'receivedUtc': datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),
    }


def check_pos_stakes(plan, stakes):
    """Check the inputs to compact custody before the genesis script caps each seat."""
    pos = plan['pos']
    unit = int(pos['bondUnit'])
    minimum = int(pos.get('minBond', 0))
    limit = int(pos.get('maxVotingStake', 0))
    if (unit != QUALITY_VOTE_UNIT or minimum != stakes['min_bond'] or limit != stakes['voting_limit']
            or minimum % unit or limit % unit or not 10 * unit <= minimum <= limit <= 4096 * unit):
        raise VRGenesisError('PoS genesis minimum bond and voting limit must match the shard configuration in whole votes')
    for seat in plan['identities']:
        principal = int(seat['principal']) if plan.get('qualityProfile') else seat['rawWeight'] * unit
        if principal < minimum or min(principal, limit) // unit == 0:
            raise VRGenesisError(f"PoS genesis seat {seat['id']} would have insufficient stake")


def pos_sample_deployment(contracts, work, stakes):
    """The contracts deployment report of a sample PoS plan: the custody, the election and the module are constants of the contracts build
    (CREATE addresses of fixed deployers), so the sample names the addresses every generation of this build has. A standing generation's
    custody, election and PosElectionAdapter are the same: the standing consent changes the VR core and adds its facet only (its genesis
    needs signed proofs, so no sample of it exists; `ubft vr-genesis verify` holds the real generation's module to the measurement)."""
    sample = json.loads((contracts / 'test/vr/fixtures/vr-genesis-input.json').read_text())
    sample['limits'].update(nMax=16, vMax=20, lMax=1, rMax=4)
    # This code-only plan has no qualityProfile. The script funds rawWeight * bondUnit.
    for seat in sample['identities']:
        seat['rawWeight'] = stakes['min_bond'] // QUALITY_VOTE_UNIT
    sample['pos'] = {'bondUnit': str(QUALITY_VOTE_UNIT), 'minBond': str(stakes['min_bond']),
                     'maxVotingStake': str(stakes['voting_limit']), 'treasury': POS_TREASURY,
                     'rootNetwork': 3, 'rootGenesis': '0x' + '11' * 32,
                     'assignmentId': '0x' + '22' * 32, 'rewardFunding': str(POS_REWARD_FUNDING), 'rewardRate': str(POS_REWARD_RATE),
                     'cadenceRounds': POS_CADENCE[0], 'cadenceSeconds': POS_CADENCE[1],
                     # Code-only sample, never the deployed profile.
                     'genesisUcTime': 1_797_900_000}
    check_pos_stakes(sample, stakes)
    work.mkdir(parents=True)
    (work / 'sample-input.json').write_text(json.dumps(sample))
    run(contracts / 'script/vr-pos-genesis.sh', work / 'sample-input.json', work / 'out', cwd=contracts, env=pos_genesis_env())
    return json.loads((work / 'out/deployment.json').read_text())


def stake_parameters(minimum, limit):
    """The same base units for the weight calculation and the EVM shard configuration."""
    if minimum is None and limit is None:
        return {'min_bond': POS_BOND_UNIT, 'voting_limit': QUALITY_MAX_VOTING_STAKE}
    if minimum is None or limit is None:
        raise VRGenesisError('give --quality-min-bond and --quality-voting-limit together')
    if minimum <= 0 or limit <= 0:
        raise VRGenesisError('governed stake values must be positive')
    return {'min_bond': minimum * 10**18, 'voting_limit': limit * 10**18}


def genesis_plan(gen):
    """The plan a governed generation's genesis was built from (public: network/vr-input.json)."""
    return json.loads((Path(gen) / 'network/vr-input.json').read_text())


def genesis_weights(plan):
    """{root node id: voting weight} of a governed genesis, from the plan's own vote unit and stakes: whole vote units of the stake up to the
    voting ceiling, with no seat above a quarter of the total."""
    unit = int(plan['pos']['bondUnit'])
    ceiling = int(plan['pos'].get('maxVotingStake', QUALITY_MAX_VOTING_STAKE))  # an older plan does not name it
    units = {i['rootNodeID']: min(int(i['principal']), ceiling) // unit for i in plan['identities']}
    cap = max(c for c in range(1, max(units.values()) + 1) if 4 * c <= sum(min(v, c) for v in units.values()))
    return {root: min(v, cap) for root, v in units.items()}


def standing_policy(generation, chain_id, root_network, root_genesis, custody, election, authorized=()):
    """An authority's --registration-policy of a revision-5 (standing-consent) generation: the VR deployment and the standing deployment
    pinned at start, no registration, and the standing offers it may sign (empty at start; the genesis offer of its seat is authorized
    by a reload once the plan has allocated the ids)."""
    return {'network': dev_network_word(generation), 'chainId': chain_id, 'registry': VR, 'authorized': [],
            'standing': {'rootNetwork': root_network, 'rootGenesis': root_genesis, 'custody': custody, 'election': election,
                         'authorized': list(authorized)}}


def standing_authorizations(requests, evm_node):
    """The policy entries of the genesis offers in a standing-requests file (vr-genesis standing-request) that name this EVM node."""
    actions = {1: 'enroll', 2: 'replace', 3: 'resume'}
    return [{'action': actions[o['action']], 'owner': o['owner'], 'id': o['id'], 'custodyGeneration': o['custodyGeneration'],
             'version': o['version'], 'nonce': o['nonce'], 'rootNodeId': o['rootNodeID'], 'rootKey': o['rootKey'], 'payee': o['payee']}
            for o in requests['offers'] if o['evmNodeID'] == evm_node]


def compose_pos_genesis(a, *, ubft, home, network, generation, roots, evms, root_genesis, funded, flags, bridge=None, standing=None):
    """`standing`: a revision-5 generation's genesis standing consent (#1511 Part C), {'deployment': the sample contracts deployment report
    naming the build's custody and election, 'sign_evm': f(requests) -> the EVM key proof files its authorities wrote}. The owner, root and
    transport keys sign here, with the keys this ceremony already holds; each EVM key signs inside its authority."""
    trust = home / 'trust-base.json'
    conf = home / f'shard-conf-{PARTITION}_0.json'
    profile = home / 'b1-profile.json'
    if not a.quality_principals or not standing:
        raise VRGenesisError(utb_protocol.QUALITY_REQUIRED)
    limits = WEIGHTED_REHEARSAL_LIMITS if a.vr_weighted_rehearsal else (4, a.validators, 16)
    ordered = [principal for _, principal in sorted(zip(roots, a.quality_principals, strict=True))]
    quality_args = ["--pos-genesis-principals", ",".join(map(str, ordered)),
                    "--pos-emergency-rounds", a.pos_cadence_rounds,
                    "--pos-emergency-seconds", a.pos_cadence_seconds]
    keys = dev_keys(home, a.validators, governor_signers=a.governor_signers)
    signers = a.governor_signers or [key['address'] for key in keys['signers']]
    balances = {addr: hex(int(value['balance'])) for addr, value in funded['alloc'].items()}
    balances.update({addr: hex(DEV_FUND_WEI) for addr in [key['address'] for key in keys['owners']] + signers})
    merge_alloc(funded, {addr: {'balance': balances[addr]} for addr in balances if addr not in funded['alloc']})
    if bridge:
        # the immutable emitter table of the bridge-receipt rule (bft-core#1355): a reserved account, never a funded one
        import bridge_receipts
        merge_alloc(funded, {bridge_receipts.TABLE: bridge_receipts.table_account([(e['address'], e['role']) for e in bridge['emitters']])})
    bindings = [{'rootNodeId': root, 'evmNodeId': evm} for root, evm in zip(roots, evms, strict=True)]
    (network / 'genesis-bindings.json').write_text(json.dumps(bindings) + '\n')
    (network / 'funded-accounts.json').write_text(json.dumps(balances) + '\n')

    def write_plan(assignment, consent=None, author_quality=False):
        quality_conf = home / "quality-shard-conf.json"
        run(ubft, 'vr-genesis', 'plan', '--trust-base', trust, '--shard-conf', conf, *(['--standing-consent', consent] if consent else []),
            '--bindings', network / 'genesis-bindings.json', '--owners', home / 'dev-keys/owners.json',
            '--b1-profile', profile, '--network-word', dev_network_word(generation),
            '--governor-signers', ','.join(signers), '--limits', ','.join(map(str, limits)),
            '--fee-collector', FEE_COLLECTOR, '--out-input', network / 'vr-input.json',
            '--out-identities', home / 'genesis-identities.json', '--utb-genesis', home / 'vr-utb.cbor',
            '--utb-genesis-id', home / 'vr-utb.id', '--pos', '--pos-bond-unit', QUALITY_VOTE_UNIT,
            '--pos-treasury', POS_TREASURY, '--pos-root-genesis', root_genesis, '--pos-assignment-id', assignment,
            '--pos-reward-funding', 0 if a.empty_reward_rehearsal else POS_REWARD_FUNDING, '--pos-reward-rate', POS_REWARD_RATE,
            '--pos-cadence-rounds', a.pos_cadence_rounds, '--pos-cadence-seconds', a.pos_cadence_seconds,
            *quality_args, *(['--out-quality-shard-conf', quality_conf] if author_quality else []))
        if author_quality:
            quality_conf.replace(conf)

    def finalize(alloc, prefix=''):
        source = home / (prefix + 'funded.json')
        source.write_text(json.dumps(alloc) + '\n')
        return run(ubft, 'engine-api', 'genesis', '--shard-conf', conf, '--trust-base', trust, '--b1-profile', profile,
            '--alloc-source', source, '--out', home / (prefix + 'genesis.json'),
            '--full-shard-conf', home / (prefix + 'full-shard-conf.json'), '--identities-out', home / (prefix + 'b1-identities.json'))

    write_plan('0x' + '11' * 32, author_quality=True)
    finalize(funded, 'reconcile-')
    reconciled = home / 'reconcile-full-shard-conf.json'
    assignment = re.search(r'genesis assignment id (0x[0-9a-f]{64})',
        run(ubft, 'vr-genesis', 'assignment', '--shard-conf', reconciled, '--genesis-identities', home / 'genesis-identities.json'))
    if assignment is None:
        raise VRGenesisError('vr-genesis assignment printed no id')
    write_plan(assignment[1])
    requests = home / 'standing-requests.json'
    run(ubft, 'vr-genesis', 'standing-request', '--input', network / 'vr-input.json', '--trust-base', trust,
        '--deployment', standing['deployment'], '--out', requests)
    proofs = standing['sign_evm'](requests)
    run(ubft, 'vr-genesis', 'standing-sign', '--requests', requests, '--owner-keys', home / 'dev-keys/keys.json',
        *sum((['--home', home / f'{kind}{i}'] for i in range(1, len(roots) + 1) for kind in ('root', 'evm')), []),
        *sum((['--evm-proof', p] for p in proofs), []), '--out', home / 'standing-consent.json')
    write_plan(assignment[1], home / 'standing-consent.json')
    for actual, pinned in (('vr-utb.cbor', 'utb-genesis.cbor'), ('vr-utb.id', 'utb-genesis.id')):
        if (home / actual).read_bytes() != (network / pinned).read_bytes():
            raise VRGenesisError('the VR plan disagrees with the authority ceremony UTB genesis')
    contracts = a.pos_contracts.resolve()
    check_pos_stakes(genesis_plan(network.parent), a.quality_stakes)
    run(contracts / 'script/vr-pos-genesis.sh', network / 'vr-input.json', home / 'vr-contracts', cwd=contracts, env=pos_genesis_env())
    if a.offline_validation:
        repeat = home / 'repeat-contracts'
        run(contracts / 'script/vr-pos-genesis.sh', network / 'vr-input.json', repeat, cwd=contracts, env=pos_genesis_env())
        for name in ('alloc.json', 'deployment.json'):
            if (repeat / name).read_bytes() != (home / 'vr-contracts' / name).read_bytes():
                raise VRGenesisError(f'non-reproducible governed deployment: {name}')
    shutil.copy2(home / 'vr-contracts/deployment.json', network / 'deployment.json')
    contracts_alloc = json.loads((home / 'vr-contracts/alloc.json').read_text())
    if bridge:
        # the rule is latched at genesis: VR's activations[0] (change id 1), activationCount 1, nextChangeId 2
        import bridge_receipts
        key = next(k for k in contracts_alloc if k.lower().removeprefix('0x') == VR.removeprefix('0x'))
        contracts_alloc[key] = bridge_receipts.patch_vr(contracts_alloc[key], bridge['pins'])
    combined = merge_alloc(funded, contracts_alloc)
    identity = finalize(combined)
    if a.offline_validation:
        finalize(combined, 'repeat-')
        for name in ('genesis.json', 'full-shard-conf.json', 'b1-identities.json'):
            if (home / ('repeat-' + name)).read_bytes() != (home / name).read_bytes():
                raise VRGenesisError(f'non-reproducible governed genesis: {name}')
        print('reproduced governed allocation, deployment, genesis, shard configuration and identities')
    full = home / 'full-shard-conf.json'
    if full.read_bytes() != reconciled.read_bytes():
        raise VRGenesisError('the contracts allocation changed the full shard configuration')
    fresh, provenance = fresh_measurement(a, network)
    flags = [*flags, '--unicity.genesis-commitment=' + genesis_commitment(json.loads((home / 'genesis.json').read_text()))]
    if bridge:
        import bridge_receipts
        flags = [*flags, *bridge_receipts.ureth_flags(bridge['pins'])]
    max_gas = int(json.loads(profile.read_text())['maxGas'])
    (network / 'ureth-flags.txt').write_text(' '.join(ureth_runtime_flags(flags, max_gas)) + '\n')
    (network / 'fee-collector.txt').write_text(FEE_COLLECTOR + '\n')
    print(verify_compose_pos(ubft, network, generation, home))
    deployment = json.loads((network / 'deployment.json').read_text())
    return identity, flags, {'profile': 'vr-pos16', 'registry': VR, 'committee_limits': list(limits), 'contracts': git_commit(contracts),
        'genesis_assignment': assignment[1], 'custody': deployment['custody'], 'election': deployment['election'],
        'rewardPool': deployment['rewardPool'], 'governor_signers': signers, 'governor_threshold': a.governor_threshold,
        'owner_keys': 'vr-owner-keys', 'cadence_rounds': a.pos_cadence_rounds, 'cadence_seconds': a.pos_cadence_seconds,
        'measurement_sha256': hashlib.sha256(fresh.read_bytes()).hexdigest(), 'measurement_provenance': provenance}


def verify_compose_pos(ubft, net, generation, configs=None, *, output=None):
    cfg = configs or net
    return run(ubft, 'vr-genesis', 'verify', '--input', net / 'vr-input.json', '--deployment', net / 'deployment.json',
        '--genesis', cfg / 'genesis.json', '--shard-conf', cfg / 'full-shard-conf.json', '--trust-base', cfg / 'trust-base.json',
        '--b1-profile', cfg / 'b1-profile.json', '--genesis-identities', cfg / 'genesis-identities.json',
        '--vr-hook-measurement', net / 'vr-hook-measurement-fresh.json', '--ureth-flags', (net / 'ureth-flags.txt').read_text(),
        '--fee-collector', (net / 'fee-collector.txt').read_text().strip(), '--out-root-deployment', output or net / 'vr-deployment.json',
        '--utb-genesis', net / 'utb-genesis.cbor', '--utb-genesis-id', net / 'utb-genesis.id',
        '--funded-accounts', net / 'funded-accounts.json', '--dev-generation', generation)
