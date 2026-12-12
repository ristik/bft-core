"""A joiner on the PoS package (TN-S #437): an identity that is not in the genesis registers, bonds and is delegated, and its entity starts as a follower.

Stage `pos-joiner`, run on a FRESH PoS generation (it changes the election's input, so it comes before any election result: up, identity, first-tx, pos-smoke,
pos-joiner). Not in the default list yet: the stages that hand off to five members follow. Part 1, the entity (joiner.py prepare): keys, directories and the
Compose services beside the generation; its signing authority starts at the genesis scope and its operator channel gives the EVM key and node-info. Part 2, the
contract path with `pos-relayer tx join register|bond|admit` (the EVM key stays in the authority): a new custody identity owned by a fresh owner key, ONE lot of one
bond unit (weight 1), a delegation the election's eligibility reads; the live index then holds five identities. Part 3, the follower: pod, ureth and root of the
joiner start; the root reports itself a follower (not a member of the genesis epoch).

The module only uses what `Rehearsal` already provides; nothing here changes those. Keys are the generation's throwaway ones: the joiner's private keys are
written under validator<i>/ (mode 0600, directory 0700) and never to network/.
"""
import json
import os
import re
import subprocess
import time
from pathlib import Path

import handoff_ops
import joiner as joiner_lib
import pos_owner
import root_keys

BOND_UNIT = 100 * 10 ** 18


def joiner_file(owner_key, root_key, withdrawal, payee, root_node_id, evm_node_id, expiry=2 ** 62):
    """The identity file `pos-relayer tx join` takes. No evmKey: the signing authority holds it (--evm-authority-socket)."""
    return {'ownerKey': owner_key, 'rootKey': root_key, 'withdrawal': withdrawal, 'payee': payee, 'rootNodeId': root_node_id, 'evmNodeId': evm_node_id, 'expiry': expiry}


def compose(r, *args, check=True):
    """docker compose with the generation's file AND the joiner override."""
    return subprocess.run(['docker', 'compose', '-f', str(r.gen / 'compose.yaml'), '-f', str(r.gen / 'compose.joiner.json'), *args],
                          stdin=subprocess.DEVNULL, check=check, text=True, capture_output=True).stdout


def new_wallet(r):
    """{'address', 'private_key'} of a fresh key. `cast wallet new` prints them as text ("Address: 0x..", "Private key: 0x..") and, with --json, as an object or a list
    of objects whose key names differ between Foundry versions: the 20-byte and the 32-byte hex strings are read from whatever it prints."""
    text = r.cast_run('wallet', 'new', '--json')
    address = re.search(r'0x[0-9a-fA-F]{40}(?![0-9a-fA-F])', text)
    key = re.search(r'0x[0-9a-fA-F]{64}(?![0-9a-fA-F])', text)
    if not address or not key:
        raise RuntimeError('cast wallet new printed no address and private key')
    return {'address': address.group(0), 'private_key': key.group(0)}


def exec_in(r, service, *command):
    """`docker compose exec` of a joiner service (the base file does not know it)."""
    run = subprocess.run(['docker', 'compose', '-f', str(r.gen / 'compose.yaml'), '-f', str(r.gen / 'compose.joiner.json'), 'exec', '-T', service, *command],
                         stdin=subprocess.DEVNULL, text=True, capture_output=True)
    if run.returncode:
        raise RuntimeError(f'{service}: {" ".join(command[:4])}: exit {run.returncode}: {run.stderr.strip()[-400:]}')
    return run.stdout


def pos_joiner(r):
    deployment = json.loads((r.gen / 'network' / 'pos-deployment.json').read_text())
    election, custody = deployment['election'], deployment['custody']
    live = r.view(election, 'liveCount()(uint32)')[0]
    r.expect(live == r.n, f'precondition: the live index holds the {r.n} genesis identities (a fresh generation)', str(live))

    # --- part 1: the entity ------------------------------------------------------------------------------------------------------
    info = joiner_lib.prepare(r.gen, r.ubft)
    index = info['index']
    r.say(f'  joiner entity {index}: root {info["root"]}, evm {info["evm"]}')
    val = r.gen / f'validator{index}'
    # the joiner's authority starts at the scope of the epoch it will sign in (see joiner.set_scope): the successor trust base, over the five roots, exists first
    r.n = index
    r.joiners.add(index)
    r.next_trust_base()
    work = r.gen / 'network' / 'handoff'
    subprocess.run(['chmod', '-R', 'a+rX', str(work)], check=True)
    joiner_lib.set_scope(r.gen, index, r.target, r.successor_shard_epoch(), f'/network/handoff/trust-base-epoch{r.target}.json')
    compose(r, 'up', '-d', '--no-deps', f'authority{index}')
    auth = f'authority{index}'
    operator = ['--operator-socket', '/authority/operator.sock', '--operator-credential', '/authority/operator.cred']
    r.wait('the joiner\'s signing authority answers', lambda: exec_in(r, auth, 'ubft', 'signing-authority', 'status', *operator), 60)
    exec_in(r, auth, 'ubft', 'signing-authority', 'node-info', *operator, '--out', '/authority/node-info.json')
    r.expect((val / 'auth' / 'node-info.json').is_file(), 'the authority wrote its node-info (the EVM validator the successor shard configuration will name)')

    # --- part 2: register, bond, admit ---------------------------------------------------------------------------------------------
    owner = new_wallet(r)
    withdrawal, payee = new_wallet(r)['address'], new_wallet(r)['address']
    root_key = json.loads((val / 'root' / 'keys.json').read_text())['sigKey']['privateKey']
    identity = val / 'joiner-identity.json'
    fd = os.open(identity, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as out:
        json.dump(joiner_file(owner['private_key'], root_key, withdrawal, payee, info['root'], info['evm']), out)
    r.rescan()   # the identity file and the joiner's authority credentials are secrets the generation scan did not see at the start
    r.funder_send(owner['address'], BOND_UNIT + 10 ** 18)   # the one bond unit and the gas of three transactions
    mounts = [f'{val / "auth"}:/auth']
    evm = ['--evm-authority-socket', '/auth/operator.sock', '--evm-authority-credential', '/auth/operator.cred']
    status, out = r.relayer(identity, 'join', 'register', *evm, joiner=True, mounts=mounts)
    r.expect(status == 0, 'join register: the joiner has a custody identity', out.strip()[-300:])
    found = re.search(r'custody id (\d+)', out)   # the relayer prints the id on stderr
    ident = int(found.group(1)) if found else 0
    r.expect(ident > index - 1, f'the new identity is numbered after the {index - 1} genesis identities', str(ident))
    status, out = r.relayer(identity, 'join', 'bond', '--id', str(ident), '--value-wei', str(BOND_UNIT), *evm, joiner=True, mounts=mounts)
    r.expect(status == 0, 'join bond: one lot of one bond unit', out.strip()[-300:])
    status, out = r.relayer(identity, 'join', 'admit', '--id', str(ident), *evm, joiner=True, mounts=mounts)
    r.expect(status == 0, 'join admit: the delegation to the joiner\'s root and EVM keys', out.strip()[-300:])
    r.wait('the live index holds five identities', lambda: r.view(election, 'liveCount()(uint32)')[0] == index, 120)
    r.expect(r.view_text(election, 'isIndexed(uint64)(bool)', str(ident)).strip() == 'true', 'the joiner is in the live index', str(ident))
    lots = r.view_text(custody, 'generationLots(uint64,uint64)(uint256[])', str(ident), '1').strip('[]').replace(',', ' ').split()
    r.expect(len(lots) == 1, 'the joiner has one lot (lMax 1)', str(lots))
    (r.evidence / 'joiner.json').write_text(json.dumps({'index': index, 'stakingId': ident, 'owner': owner['address'], 'withdrawal': withdrawal, 'payee': payee,
                                                         'rootNodeId': info['root'], 'evmNodeId': info['evm']}, indent=1, sort_keys=True) + '\n')

    # --- part 3: the follower -----------------------------------------------------------------------------------------------------
    compose(r, 'up', '-d', '--no-deps', f'pod{index}', f'ureth{index}')
    compose(r, 'up', '-d', '--no-deps', f'metrics{index}', f'root{index}')
    transport = handoff_ops.DockerTransport(r.gen)
    def follower():
        try:
            code, body = transport.post(index, '/api/v1/q3/status', b'{}')
            return code == 200 and json.loads(body).get('follower') is True
        except (handoff_ops.HandoffError, ValueError):
            return False
    r.expect(r.wait('the joiner\'s root reports itself a follower', follower, 180), 'the joiner\'s root is a follower of the genesis epoch (not a member)')
    # the joiner's shard node: staging-only until the Commit enrolls its authority (it holds no session yet). A genesis configuration does not name it; what it does at
    # start is recorded either way
    compose(r, 'up', '-d', '--no-deps', f'shard{index}')
    time.sleep(15)   # a start that is refused exits within seconds: look after that
    running = f'shard{index}' in compose(r, 'ps', '--status', 'running', '--services').split()
    logs = compose(r, 'logs', '--no-color', '--tail', '40', f'shard{index}', check=False)
    r.keep_redacted(r.evidence / f'shard{index}-start.log', logs)
    r.say(f'  shard{index} after 15 s: {"running" if running else "NOT running"}; last lines: ' + r.scrub(' | '.join(logs.strip().splitlines()[-4:])[-600:], True))
    r.expect(running, f'the joiner\'s shard node stays up as a staging-only node', r.scrub(logs.strip()[-600:], True))
    r.n = index   # from here every stage of this run counts the joiner: its services are in compose_files, its pod in the transport
    r.joiners.add(index)   # but not as a member of the committee that certifies: it follows until the handoff that names it activates



def pos_join_signs(r):
    """After the handoff to five (pos-advance in a run with pos-joiner): the joiner is a member. Four of five roots are the quorum (unit weights), so with root 2 stopped
    all of roots 1, 3, 4 and 5 are needed: the committed round must advance at the new epoch with the joiner's root among the four signers. Root 2 is then started
    again and the five converge. A sampled stored certificate would not show that the joiner signs (the other roots certify without it); this does."""
    joiner = json.loads((r.evidence / 'joiner.json').read_text())
    transport = handoff_ops.DockerTransport(r.gen)
    members = list(range(1, r.n + 1))
    r.expect(len(members) == 5 and not r.joiners, 'five members, no joiner left (pos-advance activated the successor committee)', str(members))
    r.expect(all(r.root_epoch(i, transport) == r.target for i in members), f'all five roots certify at epoch {r.target}')
    def signers(i):
        try:
            code, body = transport.post(i, '/api/v1/q3/signers', b'{}')
            return json.loads(body) if code == 200 else None
        except (handoff_ops.HandoffError, ValueError):
            return None
    before = signers(1)
    r.expect(before is not None and before['threshold'] == 4, 'five roots at unit weight: the quorum threshold is 4', json.dumps(before))
    r.compose('stop', 'root2')
    try:
        start = signers(3)['round']
        def advanced():
            one, three = signers(1), signers(3)
            return bool(one and three and one['epoch'] == r.target and three['epoch'] == r.target and one['round'] > start + 3 and three['round'] > start + 3
                        and three['quorum'] and len(three['signers']) == 4 and joiner['rootNodeId'] in [x['nodeId'] for x in three['signers']])
        r.wait('with root 2 stopped the committed round advances, signed by the four live roots, the joiner\'s among them', advanced, 240)
    finally:
        r.compose('start', 'root2')
    for i in members:
        r.wait(f'root {i} certifies at epoch {r.target}', lambda i=i: r.root_epoch(i, transport) == r.target, 180)


WEIGHT_CHURN = 4   # ElectionPolicy.Reason: None, InvalidProfile, Cardinality, MembershipChurn, WeightChurn, ReferenceCapacity, ReservationRefused, InternalFailure


def pos_join_heavy(r):
    """Unequal weights on the package (TN-S #437): a SECOND joiner bonds TWO units in its one lot (weight 2) after the
    committee of five is in place. The election's selection seeds the committee with the incumbents, then outsiders up to nTarget (6), and judges the whole against the
    incumbent committee: five unit weights to five unit weights and one of weight 2 is D = 2*2/7 = 0.571 > 1/2 (the testnet bound, owner decision 19), so the election records
    NoCandidate with the reason WeightChurn and the committee of five stays. No handoff is attempted and nothing is installed: this is a refusal, recorded with the contract's
    own reason. Run right after pos-advance, before pos-restore-repeat, pos-join-signs and pos-restart of the same run (#1006: restore-repeat outlasts several election cadences, an attempt that came due meanwhile left a result open that only the automatic RejectResult clears). The second joiner needs no signing authority (no handoff names it): its EVM key is a local key."""
    election, custody = (json.loads((r.gen / 'network' / 'pos-deployment.json').read_text())[k] for k in ('election', 'custody'))
    r.expect(r.n == 5 and not r.joiners, 'precondition: five members, no joiner pending (the join ran first)')
    transport = handoff_ops.DockerTransport(r.gen)
    r.expect(all(r.root_epoch(i, transport) == r.target for i in range(1, 6)), f'all five roots certify at epoch {r.target}')
    home = r.gen / 'heavy-joiner'
    home.mkdir(mode=0o700, exist_ok=True)
    for kind, group in (('root', 'root-node'), ('evm', 'shard-node')):
        r.host_ubft(group, 'init', '--home', home / kind, '--generate')
    root_keys.check_generation(r.gen, root_keys.node_info_key(home / 'root' / 'node-info.json'), 'the heavy joiner')   # #1297: never a retired root key
    r.rescan()   # the new key files below are secrets from here on
    keys = {kind: json.loads((home / kind / 'keys.json').read_text())['sigKey']['privateKey'] for kind in ('root', 'evm')}
    node = {kind: r.host_ubft('node-id', '--home', home / kind).strip().splitlines()[-1] for kind in ('root', 'evm')}
    owner, withdrawal, payee = new_wallet(r), new_wallet(r)['address'], new_wallet(r)['address']
    identity = home / 'identity.json'
    fd = os.open(identity, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as out:
        json.dump(dict(joiner_file(owner['private_key'], keys['root'], withdrawal, payee, node['root'], node['evm']), evmKey=keys['evm']), out)
    r.rescan()
    r.funder_send(owner['address'], 2 * BOND_UNIT + 10 ** 18)
    status, out = r.relayer(identity, 'join', 'register', joiner=True)
    found = re.search(r'custody id (\d+)', out)
    r.expect(status == 0 and bool(found), 'join register: the heavy joiner has a custody identity', out.strip()[-300:])
    ident = int(found.group(1))
    status, out = r.relayer(identity, 'join', 'bond', '--id', str(ident), '--value-wei', str(2 * BOND_UNIT), joiner=True)
    r.expect(status == 0, 'join bond: ONE lot of TWO bond units', out.strip()[-300:])
    status, out = r.relayer(identity, 'join', 'admit', '--id', str(ident), joiner=True)
    r.expect(status == 0, 'join admit: the delegation (a local EVM key, no handoff will name it)', out.strip()[-300:])
    r.wait('the live index holds six identities', lambda: r.view(election, 'liveCount()(uint32)')[0] == 6, 120)
    open_result = r.view_text(election, 'openResult()(bytes32)').strip()
    r.expect(int(open_result, 16) == 0, 'no result is open when the heavy joiner becomes eligible (an open result stops further attempts, and a reservation nobody publishes clears only by the automatic RejectResult after 16384 progress rounds: run this stage straight after pos-advance, before pos-restore-repeat, never after a stage that outlasts the election cadence, #1006)', open_result)
    cursor_before = r.view(election, 'attemptCursor()(uint64)')[0]   # read with no result open: an attempt from here on sees the heavy joiner eligible
    # The election runs in the system hook, whose events are not in a receipt (run 40097992670: attemptCursor 6, openResult zero, no NoCandidate log): the outcome is read
    # from its state, the last attempt's stored result: state 2 NoCandidate, and the reason that follows it
    def outcome():
        cursor = r.view(election, 'attemptCursor()(uint64)')[0]
        if cursor <= cursor_before:
            return None
        last = r.view_text(election, 'lastAttemptResult()(bytes32)').strip()
        raw = r.call('eth_call', [{'to': election, 'data': r.cast_run('calldata', 'result(bytes32)', last)}, 'latest'])
        return {'attempt': cursor, 'result': last, 'state': int(raw[2:66], 16), 'reason': int(raw[66:130], 16)}
    try:
        got = r.wait('the election makes an attempt after the heavy joiner is eligible', outcome, 1500)
    except Exception as error:
        lines = [f'{k}: {r.view_text(election, sig).strip()}' for k, sig in (('openResult', 'openResult()(bytes32)'), ('attemptCursor', 'attemptCursor()(uint64)'),
                                                                          ('lastAttemptResult', 'lastAttemptResult()(bytes32)'), ('thresholds', 'thresholds()(uint256,uint256)'),
                                                                          ('liveCount', 'liveCount()(uint32)'))]
        lines += [f'registry {k}: {r.view_text(r.REGISTRY, sig).strip()}' for k, sig in (('progress', 'progress()(uint64)'), ('ucTime', 'ucTime()(uint64)'), ('recordCount', 'recordCount()(uint64)'))]
        lines.append(f'attemptCursor before: {cursor_before}')
        (r.evidence / 'join-heavy-diagnostics.txt').write_text('\n'.join(lines) + '\n')
        r.say('  election state at the timeout: ' + ' | '.join(lines)[:1500])
        raise
    r.say(f'  the election\'s attempt: {got}')
    (r.evidence / 'join-heavy.json').write_text(json.dumps(dict(got, stakingId=ident, weightChurn=WEIGHT_CHURN), indent=1) + '\n')
    r.expect(got['state'] == 2, 'the attempt is a NoCandidate (result state 2), not a reservation', str(got))
    reason = got['reason']
    r.expect(reason == WEIGHT_CHURN, f'the reason is WeightChurn ({WEIGHT_CHURN}): five unit weights to five and one of weight 2 is D = 0.571 > 1/2', str(got))
    zero = '0x' + '00' * 32
    r.expect(r.view_text(election, 'openResult()(bytes32)').strip() == zero, 'no result is open: nothing was reserved')
    r.expect(all(r.root_epoch(i, transport) == r.target for i in range(1, 6)), 'the committee of five still certifies at the same epoch')


def pos_stake_change(r):
    """Unequal weights through a real election and handoff (#1505): the owner of a seated identity bonds a SECOND lot. The package profile has lMax 1
    ("one lifetime lot per identity generation": a second bond reverts with LotCapacity, asserted by pos-election), so this stage needs a generation made with
    `generate.py --pos-lots 2`: the rehearsal profile that admits the top-up, with the election and the records hook measured at the same caps (16,2,6).

    The registry's committed weight of that identity then becomes 2 (two lots of one bond unit), and the next election reserves a result with unequal weights.
    The 1/2 weight-distance bound admits a seated 1 -> 2 in a four-member committee: D = 3*|1/4-1/5| + |1/4-2/5| = 0.3, where the same bound refuses a joiner
    of weight 2 (five members: D = 2/3, the pos-join-heavy refusal). The handoff stages that follow (pos-proposal, pos-propose, pos-install, pos-advance) carry
    the weights: their trust base reads each member's frozen weight (handoff_drive.frozen_members), never 1. Precondition: the genesis committee at one epoch,
    no open result.

    Beyond the reservation, pos-weight-quorum proves the quorum followed the weight: four unit members and one of weight 2 have threshold 4, so three unit
    roots live cannot certify (a count rule would certify 3 of 4)."""
    pos = r.manifest.get('pos')
    r.expect(bool(pos), 'the manifest carries a pos block (this generation was made with --pos)')
    deployment = json.loads((r.gen / 'network' / 'pos-deployment.json').read_text())
    custody, election = deployment['custody'], deployment['election']
    identity = json.loads((r.gen / 'network' / 'pos-plan.json').read_text())['identities'][-1]
    ident = str(identity['stakingId'])
    zero = '0x' + '00' * 32
    open_result = r.view_text(election, 'openResult()(bytes32)').strip()
    r.expect(open_result == zero, 'no result is open when the stake change is made (an open result stops further attempts)', open_result)
    def lots():
        text = r.view_text(custody, 'generationLots(uint64,uint64)(uint256[])', ident, '1').strip()
        return [] if text == '[]' else [int(x) for x in text.strip('[]').replace(',', ' ').split()]
    r.expect(len(lots()) == 1, 'the seated identity has its one genesis lot', str(lots()))
    keys = r.gen / pos['owner_keys'] / f'identity-{ident}'
    if r.balance(identity['owner']) < BOND_UNIT + 10 ** 18:   # the second lot's bond value AND its gas
        r.funder_send(identity['owner'], BOND_UNIT + 10 ** 18)
    r.wait('the seated owner holds the second bond unit and the gas for it', lambda: r.balance(identity['owner']) >= BOND_UNIT, 180)
    # the seated owner's own transaction (the relayer's join path is for a joiner identity file; this is custody.bond(id) from the owner)
    receipt = pos_owner.owner_tx(r, keys / 'owner.key', custody, 'bond(uint64)', ident, value=BOND_UNIT)
    r.expect(receipt.get('status') == '0x1', 'the owner bonds a second lot of one bond unit (lMax 2 in this rehearsal profile)', json.dumps(receipt)[:300])
    r.wait('the custody holds two lots for the seated identity', lambda: len(lots()) == 2, 180)
    live = r.view(election, 'liveCount()(uint32)')[0]
    r.expect(live == r.n, 'the live index is unchanged: no identity joined, one member weighs more', f'{live} / {r.n}')
    r.say(f'  identity {ident} now has lots {lots()}: its registry weight is 2')

    # An attempt that was already due when the bond was mined reads the last certified UC, so it reserves the pre-bond weights (1,1,1,1). That is not a
    # failure of the stake change: the handoff stages publish that result, and the next attempt is the weighted one (pos-weighted-election waits for
    # it). Both outcomes are recorded; the registry weight is the thing this stage proves.
    r.wait('the election reserves a result (after the bond, either the attempt that was already due or the weighted one)',
           lambda: r.view_text(election, 'openResult()(bytes32)').strip() != zero, 1500)
    result = r.view_text(election, 'openResult()(bytes32)').strip()
    state = r.result_state(election, result)
    members = r.view_text(election, 'frozenMembers(bytes32)((uint64,uint64,uint64,uint64,bytes32)[])', result)
    rows = [{'stakingId': int(m.group(1)), 'weight': int(m.group(3)), 'raw': int(m.group(4))}
            for m in re.finditer(r'\((\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*0x', members)]
    weights = sorted(x['weight'] for x in rows)
    weighted = len(set(weights)) > 1 and max(weights) == 2
    (r.evidence / 'stake-change.json').write_text(json.dumps({'stakingId': int(ident), 'result': result, 'state': state, 'frozen': rows,
                                                               'totalWeight': sum(x['weight'] for x in rows), 'registryWeight': 2,
                                                               'threshold': 2 * sum(x['weight'] for x in rows) // 3 + 1,
                                                               'frozeThePostBondWeights': weighted}, indent=1) + '\n')
    r.say(f'  result {result}, state {state}, frozen weights {[ (x["stakingId"], x["weight"]) for x in rows ]}')
    r.expect(state == 1, 'the reserved result is Reserved (state 1): the 1/2 weight-distance bound admits the seated 1 -> 2', str(state))
    if weighted:
        r.say('  the attempt after the bond froze the post-bond weights: unequal, read from the result rather than assumed')
        r.expect(sum(weights) == 5, 'the total weight is 5 (threshold 4), not the member count 4 (threshold 3)', str(weights))
    else:
        r.say('  an attempt that was already due froze the pre-bond weights: hand this result off (pos-proposal..pos-advance), then run '
              'pos-weighted-election for the weighted reservation')


def heavy_and_probe(weights):
    """The member to stop and the root to read with it stopped, from {entity: weight}: the heaviest (ties to the smallest entity) and the first
    other one. The stopped root must never be the one asked (review of #1598, P2: `signers(1)` read a stopped root when entity 1 was the heaviest)."""
    heavy = max(weights, key=lambda i: (weights[i], -i))
    return heavy, next((i for i in sorted(weights) if i != heavy), None)


def pos_weight_quorum(r):
    """The readiness threshold follows the trust base's WEIGHTS, not the member count. The epoch's trust base is read from
    network/handoff/trust-base-epoch<epoch>.json (or the genesis trust-base.json), its node ids are joined to this run's entities through each root's
    node-info.json (never by position: a gapped set after an exit or a join has no entity i for every root index), and the roots' own /api/v1/q3/signers
    answer is required to carry the weighted threshold. Then the heaviest member's root is stopped: the remaining weight is below the threshold while a
    count rule would still certify, so the round must not advance.

    Load must not fail the stage: every wait is a bounded condition poll, the negative window is sampled (30 s, every 2 s) with a tolerated failure rate,
    the round is only read once stable (two equal samples), and a certificate already in flight may close one round (start + 1). The stopped root is never
    the one queried."""
    transport = handoff_ops.DockerTransport(r.gen)
    candidates = sorted((r.gen / 'network' / 'handoff').glob('trust-base-epoch*.json'), key=lambda p: int(p.stem.split('epoch')[-1]))
    current = [p for p in candidates if int(p.stem.split('epoch')[-1]) <= r.target]
    source = current[-1] if current else r.gen / 'network' / 'trust-base.json'
    stakes = {node['nodeId']: node.get('stake', 1) for node in json.loads(source.read_text())['rootNodes']}
    node_ids = r.entity_node_ids()
    weights = {i: stakes[nid] for i, nid in sorted(node_ids.items()) if nid in stakes}
    unnamed = sorted(set(stakes) - set(node_ids.values()))   # a member this run holds no root for: counted in the total, never stopped
    total = sum(weights.values()) + sum(stakes[n] for n in unnamed)
    threshold = 2 * total // 3 + 1
    count_threshold = 2 * len(stakes) // 3 + 1
    r.expect(len(set(weights.values())) > 1 or unnamed, 'the weights are unequal, so the threshold is not a count', str(weights))
    heavy, probe = heavy_and_probe(weights)   # the probe is never the root this stage stops
    r.expect(probe is not None, 'the stage needs a second root to read with the heaviest stopped', str(weights))
    r.say(f'  {source.name}: entities {weights}, unnamed {unnamed}, total {total}, threshold {threshold} (count rule would give {count_threshold})')
    r.expect(weights[heavy] > 1, 'at least one member weighs more than one unit', str(weights))
    def signers(i):
        code, body = transport.post(i, '/api/v1/q3/signers', b'{}')
        return json.loads(body) if code == 200 else None
    before = r.wait(f'the roots report the weighted threshold {threshold}', lambda: (lambda s: s if s and s.get('threshold') == threshold else None)(signers(probe)), 120)
    r.say(f'  root {probe} reports threshold {before["threshold"]} over signed total {before.get("signedTotal")}')
    for i in sorted(weights):
        r.expect(r.root_epoch(i, transport) == r.target, f'root {i} certifies at epoch {r.target}', str(r.root_epoch(i, transport)))
    def stable(i, seconds=90):
        """The round once two consecutive samples agree: a certificate in flight must not be read as the round advancing after the stop."""
        last, same = None, 0
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            now = signers(i)
            if now is not None:
                same = same + 1 if now['round'] == last else 0
                last = now['round']
                if same >= 1:
                    return last
            time.sleep(2)
        r.expect(False, f'the round of root {i} settles (two equal samples) within {seconds} s', str(last))
    start = stable(probe)
    r.compose('stop', f'root{heavy}')
    try:
        remaining = total - weights[heavy]
        r.say(f'  with root {heavy} (weight {weights[heavy]}) stopped: remaining weight {remaining} < {threshold}')
        r.expect(remaining < threshold, 'the remaining roots cannot reach the weighted threshold', f'{remaining} / {threshold}')
        r.expect(len(stakes) - 1 >= count_threshold, 'a count rule WOULD have certified without it (the contrast that makes this a test)', f'{len(stakes) - 1} / {count_threshold}')
        best, samples = start, 0
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:   # a negative check: sampled over a window, failures tolerated (load must not fail it)
            time.sleep(2)
            now = signers(probe)
            if now is None:
                continue
            samples += 1
            best = max(best, now['round'])
        r.say(f'  round over the 30 s window ({samples} samples): {start} -> {best}')
        r.expect(samples >= 5, 'the probe root answered through the window', str(samples))
        r.expect(best <= start + 1, 'the round did not advance without the weight to reach the threshold (a certificate already in flight may close one round)', f'{start} -> {best}')
    finally:
        r.compose('start', f'root{heavy}')
    r.wait('the heavy root is back and the weighted quorum certifies again', lambda: (lambda s: s if s and s['round'] > start + 2 else None)(signers(probe)), 240)


def pos_weighted_election(r):
    """The election's first attempt after pos-stake-change's bond froze the weights it saw before the bond (an attempt already due when the second lot was
    mined uses the last certified UC). After one handoff at the old weights, the next attempt is the weighted one: this stage waits for the reserved result,
    reads the frozen weights from the election (not from any file) and requires them unequal, with the weight-2 member's row. Evidence:
    evidence/weighted-election.json. It sits after pos-stale and before pos-handoff-2, i.e. after the handoff of the pre-bond result: the reservation
    it waits for is the one pos-handoff-2 certifies (a wait of up to 50 minutes, one cadence per attempt, and it tolerates an attempt that was already
    due when the stake changed)."""
    pos = r.manifest.get('pos')
    r.expect(bool(pos), 'the manifest carries a pos block (this generation was made with --pos)')
    deployment = json.loads((r.gen / 'network' / 'pos-deployment.json').read_text())
    election = deployment['election']
    zero = '0x' + '00' * 32
    def frozen_now():
        # An attempt that was already due can still be the pre-bond one (pos-stake-change says so); wait for the reservation whose weights are unequal
        # rather than for the first non-zero one.
        open_result = r.view_text(election, 'openResult()(bytes32)').strip()
        if open_result == zero:
            return None
        text = r.view_text(election, 'frozenMembers(bytes32)((uint64,uint64,uint64,uint64,bytes32)[])', open_result)
        return open_result, [int(m.group(3)) for m in re.finditer(r'\((\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*0x', text)]
    pending = r.wait('the election reserves a result with unequal frozen weights (the attempt after the bond)',
                     lambda: (lambda f: f if f and len(set(f[1])) > 1 and max(f[1]) > 1 else None)(frozen_now()), 3000)
    result = pending[0]
    state = r.result_state(election, result)
    members = r.view_text(election, 'frozenMembers(bytes32)((uint64,uint64,uint64,uint64,bytes32)[])', result)
    rows = [{'stakingId': int(m.group(1)), 'generation': int(m.group(2)), 'weight': int(m.group(3)), 'raw': int(m.group(4))}
            for m in re.finditer(r'\((\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*0x', members)]
    total = sum(x['weight'] for x in rows)
    heavy = max(rows, key=lambda x: x['weight'])
    (r.evidence / 'weighted-election.json').write_text(json.dumps({'result': result, 'state': state, 'frozen': rows, 'totalWeight': total,
                                                                   'threshold': 2 * total // 3 + 1}, indent=1) + '\n')
    r.say(f'  result {result}, state {state}, frozen {( [ (x["stakingId"], x["weight"]) for x in rows ])}, total {total}, threshold {2*total//3+1}')
    r.expect(state == 1, 'the weighted result is Reserved (state 1)', str(state))
    weights = sorted(x['weight'] for x in rows)
    r.expect(len(set(weights)) > 1, 'the frozen weights are unequal: the registry weight of the seated top-up is in the election result', str(weights))
    r.expect(heavy['weight'] > 1, 'the topped-up identity is frozen at its new weight (the result read the live lot count, not the genesis one)', str(heavy))
    r.expect(total == sum(weights) and total > len(weights), 'total weight exceeds the member count', f'{total} over {len(weights)}')
