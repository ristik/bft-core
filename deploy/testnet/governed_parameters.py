"""One change of the timing values on a running governed network, and the way back.

Both changes are queued at the start and wait out the same governance delay (2,000 progress units and one certified hour).
While the first one takes effect, one validator is down: it catches up over the block that brought the new values.
"""
from contextlib import contextmanager
import json
import re
import time

import compose_guard
import foundation
import governed_rehearsal
import handoff_ops
import vr_recover
from vr_contracts import VR_REGISTRY

# VRConstants.PARAMETERS_VERSION at genesis and in every SetParameters payload.
VERSION = 1
NAMES = ('rootRound', 'earlyEnd', 'blockInterval', 't2')
START = (800, 500, 2000, 8000)   # generate.py --block-interval-ms 2000
CHANGED = (600, 400, 1000, 7000)
RECORD = 'parameters()((uint64,uint64,uint64,uint64),uint32,uint64,uint64)'
SAMPLE = 60    # blocks
SETTLE = 5     # blocks after the switch that the sample leaves out
DOWN = 3       # the validator that is down during the first switch


def require_profile(r):
    governed_rehearsal.require_profile(r, governed_rehearsal.RAISE_CADENCE)
    home, _, rpc = r.foundation
    if not r.ubft or not home or not re.fullmatch(r'http://127\.0\.0\.1:[0-9]+/?', rpc or ''):
        raise ValueError('governed-parameters needs --ubft, a disposable signer directory and a private RPC adapter')
    if rpc.rstrip('/') == 'http://127.0.0.1:8545':
        raise ValueError('use a private RPC adapter')
    if sorted(foundation.addresses(home)) != sorted(a.lower() for a in r.manifest['pos']['governor_signers']):
        raise ValueError('wrong genesis signer set')
    if tuple(r.manifest['timing'][n] for n in NAMES) != START:
        raise ValueError(f'governed-parameters starts from the timing values {START}')


def record(r, validator, block='latest'):
    """The timing record in the state of a validator's own execution client: values, version, change, first block."""
    data = r.cast_run('calldata', RECORD.split(')(')[0] + ')')
    raw = r.ureth(validator, 'eth_call', [{'to': VR_REGISTRY, 'data': data}, block])
    return parse_record(json.loads(r.cast_run('abi-decode', RECORD, raw, '--json')))


def parse_record(decoded):
    if isinstance(decoded, dict):
        decoded = decoded['data']
    values, version, change, first = decoded
    if isinstance(values, str):
        values = values.strip('()').split(',')
    return dict(values=tuple(int(v) for v in values), version=int(version), change=int(change), first=int(first))


def height(r, validator):
    return int(r.ureth(validator, 'eth_blockNumber'), 16)


def pace(blocks):
    """Average block interval in ms from (number, timestamp) of the first and the last block. Timestamps are whole seconds."""
    (n0, t0), (n1, t1) = blocks
    return 1000 * (t1 - t0) / (n1 - n0)


def parent_waits(logs, hashes):
    """Match signed requests to canonical children, excluding speculative blocks and repeats."""
    waits = {}
    for line in logs.splitlines():
        if 'certification request signed' not in line:
            continue
        entry = json.loads(line)
        child = entry['childHash']
        if child in hashes:
            waits[child] = entry['parentWaitMs']
    return list(waits.values())


def measure(r, rec, first, now, label):
    start = first + SETTLE
    end = start + SAMPLE
    r.wait(f'{SAMPLE} blocks after the switch', lambda: height(r, 1) >= end, 600)

    def block(number):
        return r.ureth(1, 'eth_getBlockByNumber', [hex(number), False])

    last = [block(n) for n in range(end - 4, end + 1)]
    average = pace([(start, int(block(start)['timestamp'], 16)), (end, int(last[-1]['timestamp'], 16))])
    logs = rec.dc('logs', '--no-log-prefix', '--tail', '2000', 'shard1')
    waits = parent_waits(logs.stdout + '\n' + logs.stderr, {b['hash'][2:] for b in last})
    # The clock margin is below 1 ms. A late build can extend the wait, so
    # require at least one prompt signature and reject every early one.
    interval = now[2]
    r.expect(len(waits) >= 3 and interval <= min(waits) <= interval + 250,
             f'{label}: signing waits from parent certification',
             f'waits {waits} ms, record {interval} ms, block average {average:.0f} ms')
    return dict(block=average, parentWaitMs=waits)


def root_rounds(transport, seconds=40):
    """Average root round in ms. Reported only: the links and the load decide it between the early end and the round length."""
    a, start = transport.round_info(1), time.monotonic()
    time.sleep(seconds)
    b, passed = transport.round_info(1), time.monotonic() - start
    if not a or not b or a['epochNumber'] != b['epochNumber']:
        return None
    rounds = int(b['roundNumber']) - int(a['roundNumber'])
    return round(1000 * passed / rounds) if rounds > 0 else None


def switched(r, change, values, validators):
    """The same record in every validator's state, in force since the same block."""
    def ready():
        found = [record(r, i) for i in validators]
        return found if all(f['change'] == change for f in found) else None
    found = r.wait(f'change {change} is in the state of every validator', ready, 300)
    r.expect(len({json.dumps(f) for f in found}) == 1 and found[0]['version'] == VERSION
             and found[0]['values'] == values,
             f'change {change} is in force with the same values everywhere', json.dumps(found[0]))
    first = found[0]['first']
    r.wait('the first block with the new values', lambda: height(r, 1) >= first, 120)
    before = record(r, 1, hex(first - 2))
    r.expect(before['change'] != change, 'the block before the switch still has the old record', json.dumps(before))
    return first


def queue(r, home, values, *extra):
    flags = [str(v) for pair in zip(('--root-round', '--early-end', '--block-interval', '--t2'), values) for v in pair]
    output = r.foundation_tool(home, 'change', 'parameters', *flags, *extra)
    return int(re.search(r'change (\d+) Queued', output)[1])


def left(text, change):
    """The larger of the two remaining delays of a queued change, from `foundation.py show`."""
    found = re.search(rf'^{change} Queued .* remaining progress and seconds (\d+) (\d+)$', text, re.M)
    if not found:
        raise ValueError(f'change {change} is not queued')
    return max(int(v) for v in found.groups())


def wait_for_delay(r, home, change):
    r.wait('the delay of the first change is nearly over',
           lambda: left(r.foundation_tool(home, 'show'), change) <= 20, 75 * 60, every=10)


@contextmanager
def validator_down(rec):
    services = [f'{kind}{DOWN}' for kind in ('participant', 'shard', 'root', 'ureth')]
    try:
        rec.dc('stop', *services, timeout=120)
    except Exception:
        # A partial stop can fail the lifecycle check before a normal start.
        # Use the same guarded project and overrides to restore it before failing.
        compose_guard.run(rec.gen, 'start', *reversed(services), extra_files=handoff_ops.overrides(rec.gen), timeout=300)
        raise
    try:
        yield
    finally:
        rec.dc('start', *reversed(services), timeout=300)


def run(r):
    require_profile(r)
    home = r.foundation[0]
    transport = handoff_ops.DockerTransport(r.gen)
    rec = vr_recover.Recovery(r, DOWN)
    r.wait('governed genesis acknowledged', lambda: governed_rehearsal.quality(r)['acknowledged'], 300)
    everyone = list(range(1, r.n + 1))
    for i in everyone:
        r.expect(record(r, i) == dict(values=START, version=VERSION, change=0, first=0), f'validator {i} has the genesis record')
    there = queue(r, home, CHANGED)
    back = queue(r, home, START, '--after', there)
    r.expect(back == there + 1, 'the way back waits beside the change')
    report = {'genesis': dict(values=START, rootRound=root_rounds(transport),
                              **measure(r, rec, height(r, 1), START, 'genesis values'))}

    # Stop the validator just before the change is executed: the switch can follow within a minute.
    wait_for_delay(r, home, there)
    with validator_down(rec):
        r.say(f'  validator {DOWN} is down over the switch')
        r.foundation_tool(home, 'finish', there)
        first = switched(r, there, CHANGED, [i for i in everyone if i != DOWN])
        report['changed'] = dict(values=CHANGED, first=first, **measure(r, rec, first, CHANGED, 'changed values'),
                                 rootRound=root_rounds(transport))
    target = height(r, 1)
    r.wait(f'validator {DOWN} catches up over the switch', lambda: height(r, DOWN) >= target, 600)
    hashes = [r.ureth(i, 'eth_getBlockByNumber', [hex(target), False])['hash'] for i in (1, DOWN)]
    r.expect(hashes[0] == hashes[1] and record(r, DOWN) == record(r, 1),
             f'validator {DOWN} has the same blocks and the new record')
    r.funder_send('0x' + '44' * 20, 1)

    r.foundation_tool(home, 'finish', back)
    first = switched(r, back, START, everyone)
    report['back'] = dict(values=START, first=first, **measure(r, rec, first, START, 'the way back'),
                          rootRound=root_rounds(transport))
    r.funder_send('0x' + '55' * 20, 1)

    def settled():
        q = governed_rehearsal.quality(r)
        return q if q['acknowledged'] and q['caughtUp'] else None
    seats = r.wait('both results are acknowledged', settled, 300)['seats']
    r.expect(len(seats) == r.n, 'the committee is unchanged', json.dumps(seats))
    (r.evidence / 'timing-change.json').write_text(json.dumps(report, indent=1) + '\n')
    r.say('  ' + json.dumps(report))
