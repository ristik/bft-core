"""Outages on one disposable governed generation, with the signing authorities left live."""
from concurrent.futures import ThreadPoolExecutor
import json
import re
from threading import Event, Lock, Thread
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


def sealer(logs, block_hash):
    """Only the node that built the payload logs a seal for this exact hash."""
    pattern = re.compile(r'sealed execution payload.*?blockHash["=: ]+(?:0x)?' + block_hash[2:] + r'\b', re.I)
    matches = [i for i, log in logs.items() if pattern.search(log)]
    if len(matches) > 1:
        raise ValueError(f'multiple sealers for {block_hash}: {matches}')
    return matches[0] if matches else None


def gossip(r):
    """Send only to the last sealer. Its own next turn is inconclusive, so retry with a fresh nonce."""
    def leader(block):
        return r.wait('the block sealer is identifiable', lambda: sealer({
            i: r.compose('logs', '--no-color', '--tail', '500', f'shard{i}') for i in r.members()
        }, block), 20, every=1)

    last_nonce = None
    for _ in range(4):
        head = r.ureth(1, 'eth_getBlockByNumber', ['latest', False])
        sender = leader(head['hash'])

        def next_nonce():
            value = int(r.ureth(sender, 'eth_getTransactionCount', [r.funder_address(), 'latest']), 16)
            return value if last_nonce is None or value > last_nonce else None

        nonce = next_nonce() if last_nonce is None else r.wait('the next gossip nonce', next_nonce, 60, every=1)
        last_nonce = nonce
        price = int(r.ureth(sender, 'eth_gasPrice'), 16)
        raw = r.raw_tx('0x' + '33' * 20, nonce, price)
        tx = r.ureth(sender, 'eth_sendRawTransaction', [raw])
        if not tx:
            raise ValueError('the single execution client did not accept the transfer')
        receipt = r.wait('the transfer is mined', lambda: r.ureth(sender, 'eth_getTransactionReceipt', [tx]), 90, every=1)
        if receipt['status'] != '0x1' or receipt['transactionHash'] != tx:
            raise ValueError('the gossip transfer failed')
        block = receipt['blockHash']
        producer = leader(block)
        if producer != sender:
            def certified():
                final = r.ureth(producer, 'eth_getBlockByNumber', ['finalized', False])
                if final and int(final['number'], 16) >= int(receipt['blockNumber'], 16):
                    return r.ureth(producer, 'eth_getBlockByNumber', [receipt['blockNumber'], False])['hash'] == block

            r.wait('the other sealer certified the transfer', certified, 90, every=1)
            return dict(sender=sender, sealer=producer, transaction=tx, block=block)
    raise ValueError('only the receiving node included the transfers')


def check_finalized(previous, heads, hashes):
    """Compare every observed finalized height on all peers that have reached it."""
    if not heads or set(hashes) != set(heads):
        raise ValueError('missing finalized sample')
    seen = {}
    for i, (height, digest) in heads.items():
        old = previous.get(i)
        if old and height < old[0]:
            raise ValueError(f'validator {i} regressed at finalized height {height}')
        pins = [(height, digest)]
        if old:
            pins.append(old)
        for number, expected in pins:
            if not expected or hashes[i][str(number)] != expected:
                raise ValueError(f'validator {i} changed its finalized block at {number}')
            if seen.setdefault(number, expected) != expected:
                raise ValueError(f'conflicting finalized blocks at {number}')
    for i, (height, _) in heads.items():
        if any(hashes[i][str(n)] != digest for n, digest in seen.items() if n <= height):
            raise ValueError(f'validator {i} disagrees with a survivor at a finalized height')
    previous.update(heads)


class ArchiveCoverage:
    """The chain keeps growing, so every writer gets a fixed target: its certified head when first seen. Each writer
    is done once its frontier and all its replicas have reached that height. They need not catch up at the same instant."""
    def __init__(self, minimum):
        self.minimum = minimum
        self.targets, self.done = {}, {}

    def observe(self, rows):
        for i, row in enumerate(rows):
            tip = row and row['certifiedTip']
            if not tip or i in self.done or tip['height'] < self.minimum:
                continue
            target = self.targets.setdefault(i, tip['height'])
            health, replicas = row['archive'], row['replicas']
            if (tip['height'] - health['uncoveredBlocks'] >= target and not health['frozen']
                    and replicas and len(replicas) == health['replicasConfigured']
                    and all(not r.get('error') and r['lastAcknowledgedHeight'] >= target for r in replicas)):
                self.done[i] = dict(row, target=target)
        return [self.done[i] for i in sorted(self.done)] if rows and len(self.done) == len(rows) else None


class Finality:
    """Sample the live execution clients independently of the blocking Compose commands."""
    def __init__(self, r, evidence, previous):
        self.r, self.evidence = r, evidence
        self.previous = previous
        self.samples = []
        self.missed = 0
        self.stop = Event()
        self.error = None
        self.excluded = None
        self.lock = Lock()

    def exclude(self, member):
        # Finish any in-flight sample before the stop command can take the client offline.
        with self.lock:
            self.excluded = member

    def sample(self):
        """One comparison of all live clients. False when a client did not answer: that says nothing about finality."""
        members = [i for i in self.r.members() if i != self.excluded]
        heads = dict(zip(members, probe(self.r, 'finalized', None, members)))
        if None in heads.values():
            return False
        floor = min(height for height, _ in heads.values())
        heights = {h for h, _ in heads.values()} | {self.previous[i][0] for i in members if i in self.previous}
        hashes = dict(zip(members, probe(self.r, 'hashes', sorted(heights), members)))
        if None in hashes.values():
            return False
        check_finalized(self.previous, heads, hashes)
        self.samples.append(dict(time=time.time(), heads=heads, height=floor, hash=hashes[members[0]][str(floor)]))
        return True

    def watch(self):
        try:
            while not self.stop.wait(2):
                with self.lock:
                    self.missed += not self.sample()
        except Exception as error:
            self.error = error

    def edge(self):
        # Every client has to answer before the outage and after it.
        self.r.wait('every live client serves its finalized block', self.sample, 60, every=1)

    def __enter__(self):
        self.edge()
        self.thread = Thread(target=self.watch)
        self.thread.start()
        return self

    def __exit__(self, error_type, error, traceback):
        self.stop.set()
        self.thread.join()
        self.evidence.update(finalized=self.samples, finalizedMissed=self.missed)
        if error_type:
            return
        if self.error:
            raise self.error
        if self.missed > len(self.samples):
            raise ValueError(f'only {len(self.samples)} finality samples, {self.missed} without an answer')
        self.edge()


def restart(r, services, roots=None, evidence=None, monitor=None):
    if not services:
        raise ValueError('empty service list')
    if monitor and 'ureth3' in services:
        monitor.exclude(3)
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
        if monitor and monitor.excluded:
            r.wait('the restarted execution client serves finalized blocks',
                   lambda: r.ureth(3, 'eth_getBlockByNumber', ['finalized', False]), 90, every=1)
            monitor.exclude(None)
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
elif mode == "archive":
    status = get(config + "/api/v1/operator/status")
    result = {k: status[k] for k in ("certifiedTip", "archive", "replicas")}
elif mode == "finalized":
    block = rpc("eth_getBlockByNumber", ["finalized", False])
    result = [int(block["number"], 16), block["hash"]]
elif mode == "hashes":
    result = {h: block["hash"] if (block := rpc("eth_getBlockByNumber", [hex(h), False])) else None
              for h in config}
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


def probe(r, mode, config, members=None):
    def one(i):
        try:
            return json.loads(r.exec_in(f'pod{i}', 'python3', '-c', PROBE, mode, json.dumps(config), timeout=90))
        except Exception as error:
            if mode != 'tip':
                raise
            r.say(f'  validator {i} tip unavailable: {error}')
            return None

    with ThreadPoolExecutor(max_workers=r.n) as pool:
        return list(pool.map(one, r.members() if members is None else members))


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
    transfer = gossip(r)
    (r.evidence / 'gossip.json').write_text(json.dumps(transfer, indent=2))
    bonds, rec, home = stage_record(r, plan)
    deployment = json.loads((r.gen / 'network/deployment.json').read_text())
    root, shard = operator_rpc.common_urls(handoff_ops.load_compose(r.gen))
    recipient = '0x' + '22' * 20
    members = r.members()
    cases = [('all-shards', [f'shard{i}' for i in members], lambda: probe(r, 'root', root)),
             ('all-roots', [f'root{i}' for i in members], None),
             ('validator-3', ['shard3', 'ureth3'], None)]
    previous = dict(records=[], blocks=[])
    finalized = {}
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
        with Finality(r, evidence, finalized) as monitor:
            started = restart(r, services, roots, evidence, monitor)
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

        coverage = ArchiveCoverage(after['height'])
        try:
            evidence['archive'] = r.wait('all replicas cover the certified heads',
                                         lambda: coverage.observe(probe(r, 'archive', shard)), 120, every=1)
        finally:
            evidence['archiveTargets'] = coverage.targets
            path.write_text(json.dumps(evidence, indent=2))
        evidence.update(after=after, transaction=receipt['transactionHash'])
        path.write_text(json.dumps(evidence, indent=2))
        previous = after
