"""Outages on one disposable governed generation, with the signing authorities left live."""
from concurrent.futures import ThreadPoolExecutor
import json
import time

import governed_rehearsal
import handoff_ops
import operator_rpc
import vr_genesis
import vr_recover
from vr_contracts import SEAL_REGISTRY, VR_REGISTRY

from vr_exactk import decode_record, word_hex, words


def replay(records, before):
    if records[:len(before)] != before:
        raise ValueError('the certified record prefix changed')
    seen = set()
    tip = 0
    for index, raw in enumerate(records):
        row = decode_record(raw)
        ident, predecessor = words(raw)[2:4]
        if row['index'] != index or predecessor != tip or not ident or ident in seen:
            raise ValueError(f'broken record chain at {index}')
        seen.add(ident)
        tip = ident
    return word_hex(tip)


def check_books(state, tip):
    count = state['count']
    if any(state[key] != count for key in ('target', 'registry', 'custody', 'pool')):
        raise ValueError(f'record cursors diverged: {state}')
    if state['custodyTip'] != tip or state['poolTip'] != tip:
        raise ValueError('the applied record tips differ from the replay')
    if state['balance'] != sum(state[k] for k in ('free', 'encumbered', 'draining', 'credits')):
        raise ValueError(f'custody balance differs from liabilities: {state}')
    if state['funding'] != state['accounted'] or state['accounted'] != state['available'] + state['rewards']:
        raise ValueError(f'reward pool does not balance: {state}')


def check_blocks(blocks, before, height):
    for i, hashes in enumerate(blocks, 1):
        if len(hashes) != height or hashes[:len(before)] != before or hashes != blocks[0]:
            raise ValueError(f'validator {i} has missing or changed certified block bytes through {height}')


def restart(r, services, roots=None, evidence=None):
    if not services:
        raise ValueError('empty service list')
    r.compose('stop', *services)
    try:
        if roots:
            stopped = roots()
            time.sleep(300)
            during = roots()
            r.say(f'  root and EVM rounds with all shards stopped: {stopped} -> {during}')
            if evidence is not None:
                evidence.update(stopped=stopped, during=during)
            if len(stopped) != r.n or len(during) != r.n or any(
                    end <= start or not shard <= last <= shard + 1
                    for (start, shard, *_), (end, last, *_) in zip(stopped, during)):
                raise ValueError('roots stalled or the stopped EVM shard advanced beyond its in-flight round')
    finally:
        started = time.monotonic()
        r.compose('start', *services)
    return started


# Each pod shares the loopback namespace of its root, shard and execution client.
# Keep full RLP inside that namespace and compare a digest for every certified block.
PROBE = """
import hashlib, json, subprocess, sys, urllib.request

def rpc(method, params):
    request = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode()
    with urllib.request.urlopen(urllib.request.Request(
            "http://127.0.0.1:8545", request, {"Content-Type": "application/json"}), timeout=8) as response:
        return json.load(response)["result"]

def get(url):
    with urllib.request.urlopen(url, timeout=8) as response:
        return json.load(response)

mode, config = sys.argv[1], json.loads(sys.argv[2])
if mode == "root":
    info = get(config + "/api/v1/roundInfo")
    shard = next(row for row in info["partitionShards"] if row["partitionId"] == 8)
    with urllib.request.urlopen(config + "/api/v1/metrics", timeout=8) as response:
        metrics = response.read().decode().splitlines()
    target = next(line.split()[1] for line in metrics if line.startswith("unicity_root_records_projected "))
    result = [int(info["roundNumber"]), int(shard["roundNumber"]), int(target)]
elif mode == "tip":
    # Verify the UC in the canonical child's seal companion against this pod's root.
    # A journal tip alone may only identify a receipt-complete archive entry.
    uc = json.loads(subprocess.check_output([
        "ubft", "validator", "last-signed-uc", "--execution", "http://127.0.0.1:8545",
        "--root-rpc", config], timeout=15))
    result = None
    if uc:
        block = rpc("eth_getBlockByHash", [uc["blockHash"], False])
        if block and block["hash"].lower() == uc["blockHash"].lower():
            result = dict(height=int(block["number"], 16), hash=block["hash"],
                          rootRound=uc["rootRound"], rootEpoch=uc["rootEpoch"])
elif mode == "blocks":
    result = []
    for height in range(1, config + 1):
        raw = rpc("debug_getRawBlock", [hex(height)])
        if not raw or raw == "0x":
            raise ValueError(f"missing block {height}")
        result.append(hashlib.sha256(bytes.fromhex(raw[2:])).hexdigest())
else:
    result = {key: rpc(method, params) for key, (method, params) in config.items()}
print(json.dumps(result))
"""


def probe(r, mode, config):
    def one(i):
        try:
            return json.loads(r.exec_in(f'pod{i}', 'python3', '-c', PROBE, mode, json.dumps(config), timeout=90))
        except Exception as error:
            if mode != 'tip':
                raise
            r.say(f'  validator {i} tip unavailable: {error}')
            return None

    with ThreadPoolExecutor(max_workers=r.n) as pool:
        return list(pool.map(one, r.members()))


def read(address, signature, *args):
    return address, signature, args


def queries(r, block, views):
    calls = {}
    for key, (address, signature, args) in views.items():
        data = r.cast_run('calldata', signature, *args)
        calls[key] = ('eth_call', [{'to': address, 'data': data}, block])
    return calls


def books(r, block, deployment, recipient):
    custody, pool = deployment['custody'], deployment['rewardPool']
    calls = queries(r, block, {
        'count': read(SEAL_REGISTRY, 'recordCount()'),
        'target': read(SEAL_REGISTRY, 'recordTargetCount()'),
        'registry': read(VR_REGISTRY, 'recordCursor()'),
        'custody': read(custody, 'recordCursor()'),
        'pool': read(pool, 'recordCursor()'),
        'custodyTip': read(custody, 'lastRecordID()'),
        'poolTip': read(pool, 'lastRecordID()'),
        'free': read(custody, 'totalFree()'),
        'encumbered': read(custody, 'totalEncumbered()'),
        'draining': read(custody, 'totalDraining()'),
        'credits': read(custody, 'totalCredits()'),
        'available': read(pool, 'available()'),
        'rewards': read(pool, 'totalCredits()'),
        'accounted': read(pool, 'accounted()'),
    })
    for name, address in [('balance', custody), ('funding', pool), ('recipient', recipient)]:
        calls[name] = ('eth_getBalance', [address, block])
    rows = probe(r, 'calls', calls)
    if any(row != rows[0] for row in rows):
        raise ValueError(f'execution clients disagree at {block}: {rows}')
    return {key: int(value, 16) for key, value in rows[0].items()}


def snapshot(r, deployment, recipient, root, before, minimum, bonds, settle=None):
    def converged():
        rounds = probe(r, 'root', root)
        tips = probe(r, 'tip', root)
        if not all(tips):
            r.say(f'  verified heads: {[t["height"] if t else None for t in tips]}')
            return
        height = min(t['height'] for t in tips)
        if height < minimum:
            return
        state = books(r, hex(height), deployment, recipient)
        count = state['count']
        r.say(f'  height {height}, root targets {[row[2] for row in rounds]}, count {count}, '
              f'VR/custody/pool {state["registry"]}/{state["custody"]}/{state["pool"]}')
        if state['balance'] != bonds:
            return
        if settle and count <= len(before['records']):
            return
        if any(row[2] != count for row in rounds) or any(
                state[k] != count for k in ('target', 'registry', 'custody')):
            return
        if state['pool'] != count and not settle:
            return
        return rounds, tips, height, state

    rounds, tips, height, state = r.wait(f'all validators and roots converge through {minimum}',
                                         converged, 720 if settle else 240, every=2)
    if settle and state['pool'] < state['count']:
        # The pool imports records on explicit settlement, after custody applies them.
        settle()
        return snapshot(r, deployment, recipient, root, before, height + 1, bonds)
    block = hex(height)
    calls = queries(r, block, {str(i): read(SEAL_REGISTRY, 'recordAt(uint64)', str(i))
                               for i in range(state['count'])})
    rows = probe(r, 'calls', calls)
    r.expect(all(row == rows[0] for row in rows), 'all validators serve identical registry records')
    records = [rows[0][str(i)] for i in range(state['count'])]
    last = replay(records, before['records'])
    check_books(state, int(last, 16))
    blocks = probe(r, 'blocks', height)
    check_blocks(blocks, before['blocks'], height)
    r.say(f'  certified height {height}, all tips {[t["height"] for t in tips]}, books {state}')
    return dict(rounds=rounds, tips=tips, height=height, records=records, blocks=blocks[0], state=state)


def stage_record(r, plan):
    """An unchanged routine election can produce no record. Raise a light seat by one vote unit."""
    stakes = {row['rootNodeID']: int(row['principal']) for row in plan['identities']}
    roots = {i: vr_recover.genesis_identity(r.gen, i)[2] for i in r.members()}
    member = min(roots, key=lambda i: stakes[roots[i]])
    old = stakes[roots[member]]
    unit = int(plan['pos']['bondUnit'])
    rec = vr_recover.Recovery(r, member)
    home = rec.home(member, 'outage-operator')
    auth = vr_recover.authority_dir(r.gen, rec.compose, member)
    sent = rec.cli(member, home, 'validator', 'top-up', '--amount', str(unit),
                   '--expected-principal', str(old), mounts=[(auth, '/home/authority:ro')])
    r.expect('sent: 0x' in sent.stdout, f'validator {member} submitted a one-unit top-up')
    r.wait('the top-up is live before the outage',
           lambda: rec.status(member, home, auth, sample='0s')['stake']['live'] == str(old + unit), 120)
    return sum(stakes.values()) + unit, rec, home


def settle_rewards(r, rec, home):
    output = governed_rehearsal.reward(rec, home, 'settle', '--max-steps', '64')
    r.expect('reward pool idle after' in output, 'the relayer settled all reward intervals')


def run(r):
    governed_rehearsal.require_profile(r, governed_rehearsal.RAISE_CADENCE)
    plan = vr_genesis.genesis_plan(r.gen)
    weights = sorted(vr_genesis.genesis_weights(plan).values())
    q = r.wait('governed genesis acknowledged', lambda: q if (q := governed_rehearsal.quality(r))['acknowledged']
               and q['caughtUp'] else None, 180)
    r.expect(len(set(weights)) > 1 and weights == sorted(s['weight'] for s in q['seats']),
             'the installed weights match the unequal genesis', str(weights))
    bonds, rec, home = stage_record(r, plan)
    deployment = json.loads((r.gen / 'network/deployment.json').read_text())
    root, _ = operator_rpc.common_urls(handoff_ops.load_compose(r.gen))
    recipient = '0x' + '22' * 20
    members = r.members()
    cases = [('all-shards', [f'shard{i}' for i in members], lambda: probe(r, 'root', root)),
             ('all-roots', [f'root{i}' for i in members], None),
             ('validator-3', ['shard3', 'ureth3'], None)]
    previous = dict(records=[], blocks=[])
    for name, services, roots in cases:
        r.say(f'== {name}')
        before = snapshot(r, deployment, recipient, root, previous, len(previous['blocks']) + 1, bonds)
        r.expect(before['state']['balance'] == bonds, 'custody holds the genesis bonds and the top-up')
        path = r.evidence / f'outage-{name}.json'
        evidence = dict(weights=weights, services=services, before=before)
        path.write_text(json.dumps(evidence, indent=2))
        baseline = probe(r, 'tip', root)
        r.expect(all(baseline), 'all validators have verified tips at the stop')
        evidence['atStop'] = baseline
        started = restart(r, services, roots, evidence)
        path.write_text(json.dumps(evidence, indent=2))
        cutoff = max(t['height'] for t in baseline)

        def first():
            tips = probe(r, 'tip', root)
            return next((t for t in tips if t and t['height'] > cutoff), None)

        tip = r.wait('a new certified block after restart', first, 240, every=1)
        elapsed = round(time.monotonic() - started, 3)
        r.say(f'  {name}: first observed new certified block {tip["height"]} after {elapsed} s')
        evidence.update(first=tip, seconds=elapsed)
        path.write_text(json.dumps(evidence, indent=2))
        receipt = r.funder_send(recipient, 1)
        paid = int(receipt['blockNumber'], 16)
        settle = (lambda: settle_rewards(r, rec, home)) if name == 'all-shards' else None
        after = snapshot(r, deployment, recipient, root, before, max(paid, tip['height']), bonds, settle)
        if name == 'all-shards':
            def acknowledged():
                status = governed_rehearsal.quality(r)
                if status['rootEpoch'] > q['rootEpoch'] and status['acknowledged'] and status['caughtUp']:
                    return status

            successor = r.wait('the election generated an acknowledged successor after the outage',
                               acknowledged, 120)
            evidence['successorEpoch'] = successor['rootEpoch']
        checks = probe(r, 'calls', {'receipt': ('eth_getTransactionReceipt', [receipt['transactionHash']])})
        r.expect(paid > cutoff and all(row['receipt'] == receipt for row in checks)
                 and after['state']['recipient'] == before['state']['recipient'] + 1,
                 'all validators certified the new paid transfer', receipt['transactionHash'])
        r.expect(after['state']['funding'] == int(plan['pos']['rewardFunding'])
                 and after['state']['balance'] == bonds,
                 'the books reconcile with genesis funding, bonds and the top-up')
        for key in ('funding', 'balance'):
            r.expect(before['state'][key] == after['state'][key], f'{key} conserved through {name}')
        evidence.update(after=after, transaction=receipt['transactionHash'])
        path.write_text(json.dumps(evidence, indent=2))
        previous = after
