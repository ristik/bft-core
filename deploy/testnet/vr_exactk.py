#!/usr/bin/env python3
"""vr-exactk-recover: exact-K recovery of a committed but unacknowledged assignment on the governed profile.

Run on a fresh generation made with `generate.py --vr-pos --utb --governed-genesis --quality-profile 1 ...` (quorumProfile D3-checkpoint-quality-v1) from a
vrdev build of ubft (the stage uses the vrdev `vr-handoff.hold` marker and no other hook), after the `up` stage:

    rehearse.py --generation G --evidence E --ubft UBFT --checkpoint-evidence BIN --stages up,vr-exactk-recover

BIN is `go build -o BIN ./deploy/testnet/checkpoint-evidence` from the same source tree. See docs/ci-lanes.md for what it takes and costs.

1. The first election publishes a primary J and its successor is staged; the stage holds the handoff (the vrdev marker) while it stops the
   shard nodes of enough members that J's EVM quorum cannot form (no product hook stalls the acknowledgement; the host lanes stop the EVM
   services the same way). The handoff is then released; the roots commit it and activate root epoch 2. J's shard certifies no block.
2. The stall is observed (stall-window.json) before anything is asked of the roots: root rounds, the EVM, anything waiting on an operator.
3. The operator asks for the exact recovery (the plan request `{"vrRecovery": true}`, what `ubft root handoff propose --vr-recovery` sends),
   the intents go to every root and J's root quorum endorses. The recovery activates root epoch 3.
4. The recovery's candidate is read from the activation bundles: the recovery kind, exactly the identities of the authorization committee K
   the committed primary carried, superseding J's H record, no possession proofs, no readiness receipts, no changes.
5. The stopped shard nodes return, the acknowledgement block of the recovery is certified, custody's positions are unchanged, the election and
   VR show J's result as Recovered, and custody's last acknowledged assignment is the recovery's, with K's seats.
6. The recovery's UTB entry opens offline with `ubft trust-base checkpoint-export` / `checkpoint-open` (the #1549 evidence tools).
"""
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import handoff_ops
import utb_protocol
from vr_contracts import SEAL_REGISTRY, VR_REGISTRY
from vr_recover import Recovery, assert_ack_child, certified_freeze_parent, genesis_identity, utc

PROFILE = utb_protocol.PROFILES[utb_protocol.GOVERNED_GENESIS]
ZERO = '0x' + '00' * 32
RESULT_RECOVERED = 4    # ElectionPolicy.ResultState
VR_OUTPUT_RECOVERED = 6   # VR output state, word 1 of output(bytes32)
RECORD_ACK = 2            # SealRegistry record kind: the acknowledgement of one pending handoff
RECORD_RECOVERY_ACK = 3   # SealRegistry record kind: the acknowledgement of a primary and its recovery
STALL_WINDOW = 180        # seconds of observation before the recovery is asked for
STALL_EVERY = 15
STALL_QUIET = 45          # seconds J must certify nothing before the stall counts as established
STALL_SAMPLE_SLACK = 25   # seconds a gap may exceed two configured intervals by: a sample costs several seconds of probes
RECOVERY_ASK_SECONDS = 420
LOG_KEYWORDS = ('VR recovery', 'VR handoff', 'handoff', 'abort', 'lapse', 'refus', 'unacknowledged', 'epoch')

CERTIFICATE_HELD = 'VR handoff: a complete verified certificate is held'


# --- pure parts (unit tested in test_vr_exactk.py) -----------------------------------------------------------------------------------------

def read_result(reply):
    """The `result` of a full JSON-RPC reply. An `error` member, a missing `result` or anything that is not a reply is a failed observation (ValueError); only an
    explicit successful `\"result\": null` is an absence the caller may read as "there is none"."""
    if not isinstance(reply, dict) or 'error' in reply or 'result' not in reply:
        raise ValueError(f'not a successful JSON-RPC reply: {json.dumps(reply)[:160]}')
    return reply['result']


def parse_height(result):
    """An execution height from a `result`: a 0x-prefixed hex string, else a failed observation (ValueError)."""
    if not isinstance(result, str) or re.fullmatch(r'0x[0-9a-fA-F]{1,16}', result) is None:
        raise ValueError(f'not a block height: {json.dumps(result)[:80]}')
    return int(result, 16)


def block_or_absent(result):
    """None for an explicit null result (no such block); the block for a well-formed block object (hash, parentHash and number present and well
    formed); a ValueError, a failed observation, for any other result: false, an empty string, [], {} or a dict missing a field."""
    if result is None:
        return None
    ok = (isinstance(result, dict) and isinstance(result.get('hash'), str) and re.fullmatch(r'0x[0-9a-fA-F]{64}', result['hash']) is not None
          and isinstance(result.get('parentHash'), str) and re.fullmatch(r'0x[0-9a-fA-F]{64}', result['parentHash']) is not None)
    if ok:
        parse_height(result.get('number'))
        return result
    raise ValueError(f'not a block object: {json.dumps(result)[:120]}')


def stop_set(weights, threshold):
    """The entities whose shard nodes stop so that the others cannot reach `threshold`: heaviest first and, among equals, the highest entity first (the low entities keep serving the stage's reads), until the remaining weight is below it."""
    remaining = dict(weights)
    stopped = []
    for entity in sorted(remaining, key=lambda e: (-remaining[e], -e)):
        if sum(remaining.values()) < threshold:
            break
        stopped.append(entity)
        del remaining[entity]
    if sum(remaining.values()) >= threshold:
        raise ValueError('no set of members can be stopped to break the quorum')
    return sorted(stopped)


def words(raw):
    h = raw.strip().removeprefix('0x')
    if not h or len(h) % 64:
        raise ValueError(f'not whole ABI words: {raw[:80]!r}')
    return [int(h[i:i + 64], 16) for i in range(0, len(h), 64)]


def word_hex(n):
    return '0x' + f'{n:064x}'


def decode_record(raw):
    """A SealRegistry record (tuple layout of recordAt(uint64)): index, id, kind, progress, the committed UC time and its data words."""
    w = words(raw)
    if w[0] != 32 or w[7] != 224 or w[8] != 32 * len(w[9:]):
        raise ValueError('unexpected SealRegistry record layout')
    return {'index': w[1], 'id': word_hex(w[2]), 'kind': w[4], 'progress': w[5], 'ucTime': w[6],
            'data': [word_hex(v) for v in w[9:]]}


def recovery_ack(records, result):
    """The recovered assignment id of the one RecoveryAck of `result` among the registry's records, or None."""
    found = [r for r in records if r['kind'] == RECORD_RECOVERY_ACK and len(r['data']) >= 2 and r['data'][0].lower() == result.lower()]
    if len(found) > 1:
        raise ValueError('more than one RecoveryAck for the result')
    return found[0]['data'][1].lower() if found else None


def seat_rows(rows):
    """(identity, generation, lot) of each custody seat of an assignment, in seat order: the first, second and last word of assignmentSeat."""
    return [(w[0], w[1], w[-1]) for w in map(words, rows)]


def recovery_problems(facts, genesis_roots, plan_checked=True):
    """What the candidate facts (checkpoint-evidence recovery-facts) say against the exact-K rule; an empty list is a pass. `plan_checked=False`
    is the automatic recovery, whose plan no operator holds: the record and the bundle are then checked against each other instead."""
    problems = []
    rec, primary, plan = facts.get('recovery') or {}, facts.get('primary') or {}, facts.get('plan') or {}
    # the zero values must be stated, not merely absent; and the candidates must have been bound to the verified UTB entries
    sections = [(rec, 'recovery', ('pops', 'changes'))]
    if plan_checked:
        sections.append((plan, 'plan', ('receiptsBytes', 'primaryPopsBytes')))
    elif facts.get('plan'):
        problems.append('a plan was checked although none was offered')
    for section, name, fields in sections:
        problems += [f'{name}.{f} is not stated' for f in fields if not isinstance(section.get(f), int)]
    if facts.get('candidatesBoundToEntries') is not True:
        problems.append('the candidates are not bound to the verified UTB entries')
    k = primary.get('authorizationK') or {}
    if not rec.get('isRecoveryKind'):
        problems.append(f'the committed candidate of epoch {facts.get("epoch")} is not a recovery (kind {rec.get("kind")})')
    if not primary.get('isPrimaryKind'):
        problems.append('the candidate the recovery supersedes is not a primary')
    if not k.get('digest'):
        problems.append('the committed primary carries no authorization committee K')
    elif (rec.get('identities') or {}).get('digest') != k['digest']:
        problems.append('the recovery\'s identities are not the primary\'s authorization committee K')
    if sorted(k.get('rootNodeIds') or []) != sorted(genesis_roots):
        problems.append(f'K is not the last acknowledged committee: {k.get("rootNodeIds")} vs {sorted(genesis_roots)}')
    if not rec.get('supersededH') or rec.get('supersededH') != primary.get('hRecordId'):
        problems.append('the recovery does not supersede the primary\'s H record')
    if rec.get('pops'):
        problems.append(f'the recovery carries {rec["pops"]} possession proofs')
    if rec.get('changes'):
        problems.append(f'the recovery carries {rec["changes"]} changes')
    if plan_checked:
        if plan.get('receiptsBytes') or plan.get('primaryPopsBytes'):
            problems.append(f'the recovery plan carries readiness receipts ({plan.get("receiptsBytes")} bytes) or proofs ({plan.get("primaryPopsBytes")} bytes)')
        if not plan.get('candidateMatchesBundle'):
            problems.append('the candidate in the activation bundle is not the one in the plan the operator got')
    return problems


def numeric_fields(status, *, needle='round'):
    """The integer fields of a root status (top level and one level down) whose name contains `needle`, by dotted name."""
    out = {}
    for key, value in (status or {}).items():
        if isinstance(value, bool):
            continue
        if isinstance(value, int) and needle in key.lower():
            out[key] = value
        elif isinstance(value, dict):
            for inner, v in value.items():
                if isinstance(v, int) and not isinstance(v, bool) and needle in inner.lower():
                    out[f'{key}.{inner}'] = v
    return out


def last_vote_round(log_text):
    """The round of the last `signed vote` line of a root's JSON log (what a root certifying rounds writes), or None."""
    found = None
    for line in log_text.splitlines():
        if '"signed vote"' not in line:
            continue
        try:
            round_ = json.loads(line[line.index('{'):]).get('round')
        except ValueError:
            continue
        if isinstance(round_, int):
            found = round_
    return found


def certified_roots(logs):
    """The roots whose log lines report a complete certificate of a successor: {root: lines} -> set of roots."""
    return {i for i, lines in logs.items() if any(CERTIFICATE_HELD in line for line in lines)}


def stall_summary(samples):
    """What a stall window shows, from its samples: each is {'t', 'roots': {i: status | None}, 'votes': {i: last signed-vote round | None},
    'evmBlock', 'ack'}. Observation only."""
    first_round, last_round = {}, {}
    epochs = set()
    for s in samples:
        for i, round_ in (s.get('votes') or {}).items():
            if round_ is not None:
                first_round.setdefault((i, 'signedVoteRound'), round_)
                last_round[(i, 'signedVoteRound')] = round_
        for i, status in s['roots'].items():
            if status is None:
                continue
            if 'activeEpoch' in status:
                epochs.add(status['activeEpoch'])
            for name, value in numeric_fields(status).items():
                first_round.setdefault((i, name), value)
                last_round[(i, name)] = value
    advanced = sorted(f'root{i}.{name}' for (i, name), v in last_round.items() if v > first_round[(i, name)])
    blocks = [s['evmBlock'] for s in samples if s.get('evmBlock') is not None]
    return {'samples': len(samples), 'rootRoundFieldsAdvanced': advanced, 'rootsAdvance': bool(advanced),
            'activeEpochs': sorted(epochs), 'evmBlocks': [blocks[0], blocks[-1]] if blocks else None,
            'evmAdvanced': bool(blocks) and blocks[-1] > blocks[0], 'acknowledged': any(s.get('ack') is True for s in samples),
            # nothing progresses until someone acts: neither the roots' rounds nor anything else moves
            'finding': not advanced,
            'committeeEpochs': 'the status of each root names its active epoch; the committee of that epoch is in stall-window.json under committee'}


def stall_problems(samples, window, quiet, every):
    """What stops a stall window from establishing that J certified nothing; an empty list is a pass. A sample is {'t': seconds since the window opened,
    stamped after its probes, 'ack': True (the acknowledgement child certified) | False (a successful read that found none) | None (the probe failed),
    'evmBlock': height | None (the read failed)}. A failed observation is never taken for an absence: every sample must have succeeded, the first within two intervals of
    the start, the last at or after the deadline, none further apart than three times `every` (a sample takes several seconds of probes), with a non-empty quiet interval (t >= quiet) and one EVM height."""
    if not samples:
        return ['no samples']
    problems = []
    failed = [s for s in samples if s.get('ack') is None or s.get('evmBlock') is None]
    if failed:
        problems.append(f'{len(failed)} of {len(samples)} observations failed (first at +{failed[0]["t"]} s), none counts as "no certificate"')
    if any(s.get('ack') is True for s in samples):
        problems.append('the acknowledgement child of the frozen parent was certified')
    good = [s for s in samples if s.get('ack') is False and s.get('evmBlock') is not None]
    if not good:
        return problems + ['no successful observation']
    if good[0]['t'] > 2 * every:
        problems.append(f'the first successful observation is at +{good[0]["t"]} s')
    if good[-1]['t'] < window:
        problems.append(f'the last successful observation is at +{good[-1]["t"]} s, before the {window} s deadline')
    # One lost sample is tolerated, never more: the loop's period is the configured interval plus the seconds a sample's own probes take, so a
    # single loss leaves a gap of two intervals plus that probe time -- the fixed allowance -- and nothing about the observed gaps can raise the
    # limit (three sparse samples would otherwise license any blind gap between them).
    limit = 2 * every + STALL_SAMPLE_SLACK
    gaps = [b['t'] - a['t'] for a, b in zip(good, good[1:])]
    if gaps and max(gaps) > limit:
        problems.append(f'successful observations are {max(gaps):.0f} s apart, over the {limit:.0f} s of two {every} s intervals and the '
                        f'{STALL_SAMPLE_SLACK} s allowance')
    minimum = window // (2 * every) + 1
    if len(good) < minimum:
        problems.append(f'{len(good)} successful observations, fewer than the {minimum} a {window} s window holds at the {every} s interval '
                        'with one sample in two lost')
    if not [s for s in good if s['t'] >= quiet]:
        problems.append(f'no successful observation in the quiet interval (from +{quiet} s)')
    if len({s['evmBlock'] for s in good}) > 1:
        problems.append(f'the EVM height changed: {sorted({s["evmBlock"] for s in good})}')
    return problems


# --- the stage -----------------------------------------------------------------------------------------------------------------------------

class ExactK:
    same_members = True   # the stalled election keeps every member, so its result needs another change

    def __init__(self, r, helper):
        self.r, self.helper = r, Path(helper)
        self.rec = Recovery(r, 1)
        self.gen = r.gen
        self.ev = r.evidence / 'exactk'
        self.ev.mkdir(parents=True, exist_ok=True)
        self.times = {}
        self.members = r.members()
        self.markers = [self.gen / f'validator{i}/root/vr-handoff.hold' for i in self.members]
        self.verified_entries = None   # (directory, epoch) of the history this run verified and split
        self.created = []   # the markers this run made: the only ones it removes
        self.stopped = []

    # helpers
    def mark(self, name):
        self.times[name] = utc()
        self.r.say(f'  [{self.times[name]}] {name}')

    def word(self, address, signature, *args):
        r = self.r
        data = r.cast_run('calldata', signature, *args)
        return r.call('eth_call', [{'to': address, 'data': data}, 'latest'])

    def evm_call(self, pod, method, params=()):
        """A call to entity `pod`'s execution client with its whole reply checked (read_result): an error reply is a failure, never an absence."""
        return read_result(self.r.inner_reply(f'http://ureth{pod}:8545', method, params))

    def evm_block(self, pod):
        return parse_height(self.evm_call(pod, 'eth_blockNumber'))

    def run_helper(self, *args):
        done = subprocess.run([str(self.helper), *map(str, args)], text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=300)
        if done.returncode:
            raise RuntimeError(f'checkpoint-evidence {args[0]}: exit {done.returncode}: {self.r.scrub((done.stdout + done.stderr).strip()[-600:])}')
        return done.stdout

    def custody_state(self):
        custody = self.rec.deployment['custody']
        return {'lastAckedAssignment': self.word(custody, 'lastAckedAssignment()').lower(),
                'vrLastAcked': self.word(VR_REGISTRY, 'lastAcked()').lower(), 'openOutput': self.word(VR_REGISTRY, 'openOutput()').lower()}

    def seats(self, assignment):
        custody = self.rec.deployment['custody']
        count = words(self.word(custody, 'assignmentSeatCount(bytes32)', assignment))[0]
        return seat_rows([self.word(custody, 'assignmentSeat(bytes32,uint256)', assignment, str(n)) for n in range(count)])

    def registry_records(self):
        count = words(self.word(VR_REGISTRY, 'recordCursor()'))[0]
        return [decode_record(self.word(SEAL_REGISTRY, 'recordAt(uint64)', str(i))) for i in range(count)]

    def logs(self, since=None):
        out = {}
        for i in self.members:
            text = self.rec.dc('logs', '--no-color', '--timestamps', '--since', since or self.rec.since, f'root{i}', check=False).stdout
            out[i] = [l for l in text.splitlines() if any(k.lower() in l.lower() for k in LOG_KEYWORDS)]
        return out

    def held_successor(self, observer, transport, seconds, *, since=None):
        """Wait until the election's successor is staged and every genesis root holds its complete certificate, so the handoff is due and only
        the hold keeps it back."""
        since = since or self.times['handoff-hold-set']

        def held():
            staged = (self.r.q3_status(observer, transport) or {}).get('staged') or {}
            if staged.get('attempt') is None or not certified_roots(self.logs(since)) >= set(self.members):
                return None
            return staged
        return self.r.wait('every root holds the complete certificate of the election\'s successor, its handoff held', held, seconds, every=2)

    # steps
    def run(self):
        self.baseline()
        try:
            self.act()
        finally:
            self.cleanup()

    def baseline(self):
        """The stage's preconditions, and what must not change: the profile, root epoch 1, a certified incumbent certificate, custody's last
        acknowledged assignment and every position. Kept on self for act()."""
        r, rec, ev = self.r, self.rec, self.ev
        rec.since = utc()
        self.mark('start')
        r.expect(r.ubft is not None, 'vr-exactk-recover has the pinned ubft (--ubft)')
        r.expect(self.helper.is_file(), 'the checkpoint evidence helper is built (--checkpoint-evidence)', str(self.helper.name))
        network = self.gen / 'network'
        manifest = json.loads((network / utb_protocol.MANIFEST).read_text())['derived']
        r.expect((r.manifest.get('pos') or {}).get('profile') == 'vr-pos16' and manifest.get('protocolRevision') == utb_protocol.TUPLES[utb_protocol.GOVERNED_GENESIS][0]
                 and manifest.get('quorumProfile') == PROFILE, f'the generation pins --vr-pos and {PROFILE}')
        self.transport = rec.transport
        self.trust = r.previous_trust_base()
        self.weights, self.threshold = handoff_ops.incumbent_quorum(self.transport, self.transport.entities, self.trust)
        self.observer = min(self.members)
        self.genesis_roots = [self.transport.root_node_id(i) for i in self.members]
        r.expect(all(r.root_epoch(i, self.transport) == 1 for i in self.members), 'the stage starts at root epoch 1, before the first election commits')
        self.old = r.wait('a verified incumbent shard certificate', lambda: rec.verified_uc(self.observer, epoch=1), 120)
        r.expect(self.word(VR_REGISTRY, 'openOutput()') == ZERO, 'no election output is open yet')
        if self.same_members:
            import governed_rehearsal   # it imports this module
            self.first_payee = governed_rehearsal.election_work(r, max(self.members), ev / 'new-payee.log')
        self.before = self.custody_state()
        self.idents = {i: genesis_identity(self.gen, i)[0] for i in self.members}
        self.positions_before = {i: rec.position(self.idents[i]) for i in self.members}
        self.seats_before = self.seats(self.before['lastAckedAssignment'])
        r.expect(len(self.seats_before) == len(self.members), 'custody\'s last acknowledged assignment seats every member', str(len(self.seats_before)))
        (ev / 'before.json').write_text(json.dumps({'custody': self.before, 'positions': self.positions_before, 'seats': self.seats_before,
                                                    'uc': self.old}, indent=1) + '\n')
        self.election_wait = 600 + (r.manifest.get('pos') or {}).get('cadence_seconds', 0)

    def act(self):
        """The one thing the stage drives: the producer stalls the election and asks for the exact recovery, and this asks for it."""
        self.stall_and_recover(self.observer, self.transport, self.trust, self.genesis_roots, self.old, self.before,
                               self.positions_before, self.seats_before, self.election_wait, self.idents)

    def cleanup(self):
        """Whatever the run did, leave the network as it was found: no marker of this run, every stopped shard started."""
        for marker in self.created:
            marker.unlink(missing_ok=True)
        if self.stopped:
            self.r.compose('start', *[f'shard{i}' for i in self.stopped], check=False)
        (self.ev / 'times.json').write_text(json.dumps(self.times, indent=1) + '\n')

    def stall_and_recover(self, observer, transport, trust, genesis_roots, old, before, positions_before, seats_before, election_wait, idents):
        """The stage: hold the election's handoff and stall J's shard, observe the window, ask for the recovery, and conclude on it. A stage whose
        recovery must not be asked for (the automatic policy does it) overrides `recover` only."""
        stall = self.hold_and_stall(observer, transport, old, before, election_wait)
        self.recover(stall)
        self.conclude(stall, genesis_roots, before, positions_before, seats_before, idents)

    def hold_and_stall(self, observer, transport, old, before, election_wait):
        """Steps 1 and 2: the election's handoff is held, J's shard is stalled so J cannot certify, the roots commit J and it activates, and the
        window observes that nothing certifies. Returns the stall, which `recover` and `conclude` extend."""
        r, rec, ev = self.r, self.rec, self.ev
        # 1. the election publishes a primary: hold its handoff, then stall J's shard
        r.expect(all(not m.exists() for m in self.markers), 'the hold markers are absent')
        for marker in self.markers:
            marker.touch(exist_ok=False)
            self.created.append(marker)
        self.mark('handoff-hold-set')

        staged = self.held_successor(observer, transport, election_wait)
        self.mark('successor-staged')
        result = self.word(VR_REGISTRY, 'openOutput()').lower()
        r.expect(result != ZERO, 'the election published its result (the primary J)', result)
        frozen_at = self.evm_block(observer)
        stopped = stop_set({i: 1 for i in self.members}, len(self.members) * 2 // 3 + 1)
        self.stopped = stopped
        r.compose('stop', *[f'shard{i}' for i in stopped])
        running = set(r.compose('ps', '--services', '--status', 'running').split())
        r.expect(not any(f'shard{i}' in running for i in stopped), f'the shard nodes of entities {stopped} stopped (J\'s EVM quorum cannot form)')
        r.expect(all(f'shard{i}' in running for i in self.members if i not in stopped), 'the other shard nodes keep running')
        self.mark('shards-stopped')
        for marker in self.created:
            marker.unlink()
        self.created = []
        self.mark('handoff-released')
        target = 2
        activation = r.wait('the verified activation of root epoch 2 (J)', lambda: rec.activation_record(observer, target), election_wait)
        (ev / 'activation-2.json').write_text(json.dumps(activation, indent=1) + '\n')
        self.mark('j-activated')
        parent_j = certified_freeze_parent(activation, target)
        frozen = r.wait('the certified frozen parent is served', lambda: r.ureth(observer, 'eth_getBlockByHash', [parent_j, False]), 120)
        r.expect(int(frozen['number'], 16) >= frozen_at, 'the handoff names a block at or after the one seen during the hold', f'{int(frozen["number"], 16)} vs {frozen_at}')
        frozen = {'hash': frozen['hash'], 'number': frozen['number']}

        # 2. the stall window: observation only
        trust2 = ev / 'trust-base-epoch2.json'
        trust2.write_bytes(rec.fetch(f'root{observer}', 'q3', 'trust-base', '--root-rpc', rec.root_rpc, '--epoch', '2'))
        j_roots = sorted(n['nodeId'] for n in json.loads(trust2.read_text())['rootNodes'])
        j_shard_epoch = old['shardEpoch'] + 1
        samples = self.observe_window(observer, transport, target, j_shard_epoch, frozen, result)
        summary = stall_summary(samples)
        problems = stall_problems(samples, STALL_WINDOW, STALL_QUIET, STALL_EVERY)
        (ev / 'stall-probes.json').write_text(json.dumps({'samples': len(samples), 'successful': sum(s['ack'] is False and s['evmBlock'] is not None for s in samples),
                                                          'failed': sum(s['ack'] is None or s['evmBlock'] is None for s in samples), 'firstT': samples[0]['t'],
                                                          'lastT': samples[-1]['t'], 'window': STALL_WINDOW, 'problems': problems}, indent=1) + '\n')
        r.expect(not problems, 'J\'s shard certifies no block of its epoch: every probe succeeded through the window and the acknowledgement child of the frozen parent never certified',
                 '; '.join(problems) or f'{len(samples)} successful samples, +{samples[0]["t"]} s to +{samples[-1]["t"]} s of a {STALL_WINDOW} s window')
        after_stall = self.custody_state()
        r.expect(after_stall['lastAckedAssignment'] == before['lastAckedAssignment'] and after_stall['openOutput'] == result,
                 'custody still names K as acknowledged and VR still holds J\'s result open (J is committed, unacknowledged)')
        logs = self.logs()
        (ev / 'stall-window.json').write_text(json.dumps({
            'epoch': target, 'result': result, 'stoppedShards': stopped, 'summary': summary, 'samples': samples,
            'custody': after_stall, 'committee': {'rootEpoch2': j_roots, 'genesisK': sorted(self.genesis_roots),
                                                'sameMembership': j_roots == sorted(self.genesis_roots)},
            'rootLogLines': {f'root{i}': lines[-120:] for i, lines in logs.items()},
            'note': 'observation only: the stage adds no timer and asks nothing of the roots during the window'}, indent=1) + '\n')
        r.say(f'  stall window: roots advance={summary["rootsAdvance"]} ({", ".join(summary["rootRoundFieldsAdvanced"][:4])}), active epochs {summary["activeEpochs"]}, '
              f'EVM blocks {summary["evmBlocks"]}, acknowledged={summary["acknowledged"]}, FINDING (nothing progresses)={summary["finding"]}')
        self.mark('stall-observed')
        return {'observer': observer, 'transport': transport, 'target': target, 'result': result, 'frozenAt': frozen_at, 'stopped': stopped,
                'activation': activation, 'frozen': frozen, 'trust2': trust2, 'jRoots': j_roots, 'jShardEpoch': j_shard_epoch,
                'samples': samples, 'summary': summary, 'afterStall': after_stall}

    def recover(self, stall):
        """Step 3: the operator asks for the exact recovery, and the recovery epoch activates."""
        r, rec, ev = self.r, self.rec, self.ev
        observer, target, transport = stall['observer'], stall['target'], stall['transport']
        plan = self.ask_recovery(transport, stall['trust2'])
        (ev / 'recovery-plan.json').write_bytes(plan)
        self.mark('recovery-endorsed')
        recovery_epoch = target + 1
        activation3 = r.wait('the verified activation of root epoch 3 (the recovery)', lambda: rec.activation_record(observer, recovery_epoch), 300)
        (ev / 'activation-3.json').write_text(json.dumps(activation3, indent=1) + '\n')
        self.mark('recovery-activated')
        r.expect(activation3['epoch'] == recovery_epoch, 'the recovery epoch activates', f'root epoch {recovery_epoch}')
        stall.update({'plan': plan, 'recoveryEpoch': recovery_epoch, 'activation3': activation3})
        handoff_logs = self.logs()
        (ev / 'root-recovery.log').write_text('\n'.join(l for i, lines in handoff_logs.items() for l in lines if 'VR recovery' in l or 'outcome' in l) + '\n')
        r.expect(any('VR recovery: the leader orders the Prepare' in l for lines in handoff_logs.values() for l in lines), 'a root logged that its leader ordered the exact recovery\'s Prepare')
        r.expect(any('VR recovery: the leader follows the exact recovery' in l for lines in handoff_logs.values() for l in lines), 'a root logged that its leader followed the exact recovery to the Freeze')

    def conclude(self, stall, genesis_roots, before, positions_before, seats_before, idents):
        """Steps 4 and 5: the candidate is exactly K, K's shard acknowledges, custody is unchanged and the UTB entry opens."""
        r, rec, ev = self.r, self.rec, self.ev
        observer, target, result, stopped, summary = stall['observer'], stall['target'], stall['result'], stall['stopped'], stall['summary']
        recovery_epoch, j_shard_epoch = stall['recoveryEpoch'], stall['jShardEpoch']
        # 4. the candidate: exactly K
        raw = ev / 'raw'
        raw.mkdir(exist_ok=True)
        for e in (target, recovery_epoch):
            (raw / f'proof-envelope-{e}.cbor').write_bytes(rec.fetch(f'root{observer}', 'q3', 'proof-envelope', '--root-rpc', rec.root_rpc, '--epoch', str(e)))
        entries = self.utb_entries(recovery_epoch)
        plan = stall.get('plan')
        plan_args = ['--plan', ev / 'recovery-plan.json'] if plan is not None else []
        facts = json.loads(self.run_helper('recovery-facts', '--epoch', recovery_epoch, '--raw', raw, *plan_args, '--entries', entries))
        (ev / 'recovery-facts.json').write_text(json.dumps(facts, indent=1) + '\n')
        problems = recovery_problems(facts, genesis_roots, plan_checked=plan is not None)
        r.expect(not problems, 'exactly K is restored: the recovery kind, K\'s identities, superseding J, no proofs, no readiness, no changes', '; '.join(problems) or
                 f'{facts["recovery"]["identities"]["count"]} identities, supersedes {facts["recovery"]["supersededH"][:18]}')

        # 5. the acknowledgement, custody and the election
        r.compose('start', *[f'shard{i}' for i in self.stopped])
        self.stopped = []
        self.mark('shards-restarted')
        parent_k = certified_freeze_parent(stall['activation3'], recovery_epoch)
        frozen_k = r.wait('the execution node serves the recovery\'s Freeze parent', lambda: rec.block(parent_k), 180)
        ack = r.wait(f'the verified UC of shard epoch {j_shard_epoch + 1} certifies the direct child of the recovery\'s Freeze parent',
                     lambda: rec.acknowledgement(observer, recovery_epoch, j_shard_epoch + 1, frozen_k), 600, every=3)
        self.mark('recovery-acknowledged')
        assert_ack_child(r.expect, ack['block'], frozen_k)
        (ev / 'ack-uc.json').write_text(json.dumps(ack, indent=1) + '\n')
        self.check_state(result, before, positions_before, seats_before, idents)
        self.utb_checkpoint(recovery_epoch, raw)
        (ev / 'summary.json').write_text(json.dumps({'result': result, 'stalledEntities': stopped, 'rootEpochs': {'primary': target, 'recovery': recovery_epoch},
                                                    'shardEpochs': {'primary': j_shard_epoch, 'recovery': j_shard_epoch + 1}, 'stallSummary': summary,
                                                    'times': self.times}, indent=1) + '\n')

    def observe_ack(self, observer, epoch, shard_epoch, frozen):
        """True when the child of the frozen parent is certified, False when a successful read found no such block, None when the probe failed."""
        height = int(frozen['number'], 16) + 1
        try:
            block = block_or_absent(self.evm_call(observer, 'eth_getBlockByNumber', [hex(height), False]))
        except Exception as error:
            self.r.say(f'  stall sample: child block read failed: {str(error)[-120:]}')
            return None
        if block is None:
            return False
        try:
            return True if self.rec.acknowledgement(observer, epoch, shard_epoch, frozen) is not None else None
        except Exception as error:
            self.r.say(f'  stall sample: acknowledgement check failed: {str(error)[-120:]}')
            return None

    def observe_window(self, observer, transport, epoch, shard_epoch, frozen, result, sample=None):
        """Samples of the stall window. `sample()` is an optional extra probe whose result is stored with each sample (a stage that must show its
        own arrangement held through the whole window reads it here, in the same instant as the EVM height)."""
        r, rec = self.r, self.rec
        samples = []
        started = time.monotonic()
        while True:
            roots = {i: r.q3_status(i, transport) for i in self.members}
            votes = {i: last_vote_round(rec.dc('logs', '--no-color', '--since', '12s', f'root{i}', check=False, timeout=60).stdout) for i in self.members}
            ack = self.observe_ack(observer, epoch, shard_epoch, frozen)
            try:
                block = self.evm_block(observer)
            except Exception:
                block = None
            extra = sample() if sample is not None else {}
            now = time.monotonic() - started
            samples.append({'t': round(now, 1), 'utc': utc(), 'roots': roots, 'votes': votes, 'evmBlock': block, 'ack': ack, **extra})
            r.say(f'  stall +{now:5.0f} s: EVM block {block}, root rounds {sorted(v for v in votes.values() if v)[-1:]}, root epochs {sorted({(s or {}).get("activeEpoch") for s in roots.values()}, key=str)}, acknowledged {ack}'
                  + (f', {extra["line"]}' if extra.get('line') else ''))
            if now >= STALL_WINDOW:
                return samples
            time.sleep(min(STALL_EVERY, STALL_WINDOW - now))

    def ask_recovery(self, transport, trust2):
        """The recovery request as `ubft root handoff propose --vr-recovery` sends it, with the package wrapper's intents and endorsements."""
        r = self.r
        request = json.dumps({'vrRecovery': True}).encode()
        deadline = time.monotonic() + RECOVERY_ASK_SECONDS
        refusals = []
        while True:
            try:
                with handoff_ops.logged_wrapper(self.gen, transport, prepare_timeout=120.0, incumbent_trust_base=trust2) as wrapper:
                    plan = wrapper.plan(request, 1)
                    accepted = wrapper.attempt(request, 1, plan)
                r.expect(accepted >= 1, 'the roots endorsed the exact recovery', f'{accepted} endorsements')
                return plan
            except (handoff_ops.HandoffError, subprocess.TimeoutExpired) as error:
                refusals.append(f'{utc()} {error}')
                (self.ev / 'recovery-refusals.log').write_text('\n'.join(refusals) + '\n')
                r.say(f'  recovery request refused or failed: {str(error)[-300:]}')
                if time.monotonic() >= deadline or len(refusals) >= 6:
                    raise RuntimeError(f'the roots did not take the exact recovery request: {refusals[-1][-500:]}') from error
                time.sleep(20)

    def check_state(self, result, before, positions_before, seats_before, idents):
        r, rec, ev = self.r, self.rec, self.ev
        election = rec.deployment['election']
        state = words(self.word(election, 'result(bytes32)', result))[0]
        r.expect(state == RESULT_RECOVERED, 'the election shows J\'s result as Recovered', f'state {state}')
        vr = words(self.word(VR_REGISTRY, 'output(bytes32)', result))[1]
        r.wait('VR\'s output of J\'s result is Recovered', lambda: words(self.word(VR_REGISTRY, 'output(bytes32)', result))[1] == VR_OUTPUT_RECOVERED, 300)
        r.expect(True, 'VR shows J\'s result as Recovered', f'state {VR_OUTPUT_RECOVERED} (first read {vr})')
        r.wait('VR and custody applied the same records',
               lambda: words(self.word(VR_REGISTRY, 'recordCursor()'))[0] == words(self.word(rec.deployment['custody'], 'recordCursor()'))[0], 300)
        records = self.registry_records()
        recovered = recovery_ack(records, result)
        r.expect(recovered is not None, 'the registry holds the RecoveryAck of J\'s result', str(recovered))
        after = self.custody_state()
        r.expect(after['lastAckedAssignment'] == recovered, 'custody\'s last acknowledged assignment is the recovery\'s (the RecoveryAck\'s)', recovered)
        r.expect(after['vrLastAcked'] == result.lower(), 'VR\'s last acknowledged result is J\'s result, resolved by the recovery', after['vrLastAcked'])
        seats_after = self.seats(recovered)
        r.expect(seats_after == seats_before, 'the recovery assignment seats exactly K: the same identities, generations and lots, in the same order', str(len(seats_after)))
        positions_after = {i: rec.position(idents[i]) for i in positions_before}
        r.expect(positions_after == positions_before, 'custody\'s positions (generation, lots, root keys) are unchanged: nothing unbonded', f'{len(positions_after)} identities')
        (ev / 'state-after.json').write_text(json.dumps({'custody': after, 'recoveryAck': recovered, 'electionState': state, 'seats': seats_after,
                                                        'positions': positions_after, 'records': records}, indent=1) + '\n')

    def utb_entries(self, epoch):
        """The aggregator's verified history reaching `epoch`, split into entry files (once): the directory."""
        r = self.r
        entries = self.ev / 'entries'
        if self.verified_entries == (entries, epoch):
            return entries   # verified and split by this run, in memory: a directory left by an earlier run never stands in for it
        shutil.rmtree(entries, ignore_errors=True)
        pin = r.manifest['utb']['genesis_id']

        def reached():
            status, body = r.utb_page(f'from={r.utb_genesis_epoch()}&maxEntries=64')
            if status != 200 or not body:
                return None
            probe = self.ev / 'utb-history.cbor'
            probe.write_bytes(body)
            ok, _, tip, _, _ = r.utb_verify(probe, pin)
            return tip if ok and tip >= epoch else None
        r.wait(f'the aggregator serves a verifying history reaching the recovery epoch {epoch}', reached, 300)
        self.mark('utb-entry-served')
        self.run_helper('split', '--bundle', self.ev / 'utb-history.cbor', '--out', entries)
        self.verified_entries = (entries, epoch)
        return entries

    def utb_checkpoint(self, epoch, raw):
        """The recovery's UTB entry opens with the #1549 evidence tools: the same check as case 6 of the qualification."""
        r, rec = self.r, self.rec
        utb = r.manifest['utb']
        pin = utb['genesis_id']
        entries = self.utb_entries(epoch)
        tip = epoch
        out = self.ev / f'epoch{epoch}'
        out.mkdir(exist_ok=True)
        # every shard configuration the roots hold: the helper picks the EVM leaf's by hash
        shard_epoch = 0
        for n in range(0, 12):
            try:
                content = rec.fetch(f'root{min(self.members)}', 'q3', 'shard-conf', '--root-rpc', rec.root_rpc, '--epoch', str(n))
            except subprocess.CalledProcessError:
                continue   # not a configuration of this chain
            (raw / f'shard-conf-{n}.json').write_bytes(content)
            shard_epoch += 1
        r.expect(shard_epoch >= 2, 'the roots served their shard configurations', str(shard_epoch))
        public = 'http://' + r.rpc_host
        built = self.run_helper('build', '--epoch', epoch, '--raw', raw, '--entries', entries, '--out', out, '--rpc', public)
        (out / 'build.out').write_text(built)
        r.expect('DERIVATION' in built and 'library==entry:true independent==entry:true' in built,
                 'the descriptor from the library and from the independent CBOR writer both equal the recovery entry\'s StateHash', f'epoch {epoch}, tip {tip}')
        export = subprocess.run([str(r.ubft), 'trust-base', 'checkpoint-export', '--descriptor', out / 'descriptor.cbor', '--body', out / 'body.cbor',
                                 '--commit-proof', out / 'commit-proof.cbor', '--shard-conf', out / 'shard-conf.cbor', '--input-record', out / 'input-record.cbor',
                                 '--tr-hash', (out / 'tr-hash.txt').read_text().strip(), '--shard-path', out / 'shard-path.cbor', '--unicity-path', out / 'unicity-path.cbor',
                                 '--header', out / 'header.rlp', '--entry', out / 'entry.cbor', '--out', out / 'sidecar.bin'],
                                text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=120)
        (out / 'export.out').write_text(export.stdout + export.stderr + f'exit {export.returncode}\n')
        r.expect(export.returncode == 0, 'checkpoint-export frames the recovery\'s handoff evidence', r.scrub(export.stderr.strip()[-300:]))
        history = out / 'history'
        history.mkdir(exist_ok=True)
        for n in range(1, epoch + 1):
            (history / f'e{n:02d}.cbor').write_bytes((entries / f'e{n:02d}.cbor').read_bytes())
        base = [str(r.ubft), 'trust-base', 'checkpoint-open', '--sidecar', str(out / 'sidecar.bin'), '--genesis', str(self.gen / 'network/trust-base.json'),
                '--genesis-entry', str(self.gen / 'network/utb-genesis.cbor'), '--history', str(history), '--utb-genesis-id', pin,
                '--config-id', utb['protocol_config_id'], '--entry', str(out / 'entry.cbor')]
        opened = subprocess.run(base, text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=120)
        (out / 'open.out').write_text(opened.stdout + opened.stderr + f'exit {opened.returncode}\n')
        subprocess.run(base[:3] + ['--json'] + base[3:], text=True, stdout=(out / 'open.json').open('w'), stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, timeout=120)
        r.expect(opened.returncode == 0, 'checkpoint-open opens the recovery\'s entry against the operator\'s own pin', r.scrub((opened.stdout + opened.stderr).strip()[-300:]))
        self.mark('utb-checkpoint-opened')


class GovernedRecovery(ExactK):
    """The disposable four-node run adds an operator Abort and a retry to the exact-K driver."""

    def baseline(self):
        import governed_join
        governed_join.require_profile(self.r)
        r, rec = self.r, self.rec
        services = handoff_ops.load_compose(self.gen)['services']
        r.expect(all(services[f'root{i}'].get('environment', {}).get('UBFT_H6_COMMIT_GATE') == '/state/recovery-gate'
                     for i in self.members), 'the private roots have the H6 Commit gate')
        r.compose('up', '-d', '--no-deps', *[f'participant{i}' for i in self.members])
        super().baseline()
        before = self.vote(1)
        r.expect(before is not None, 'root1 signed a vote before the outage')
        r.compose('stop', 'root4')
        try:
            r.wait('the other roots advanced at least twelve rounds', lambda: self.vote(1) >= before + 12, 180)
        finally:
            rec.since = utc()
            r.compose('start', 'root4')
        r.wait('root4 imported state from a peer', lambda: 'completed recovery' in rec.logs('root4'), 120)
        r.wait('root4 voted after importing state', lambda: self.vote(4) > before + 12, 120)

    def vote(self, root):
        return last_vote_round(self.rec.logs(f'root{root}'))

    def ask_recovery(self, transport, trust2):
        r = self.r
        pending = self.custody_state()
        code, data = transport.post(1, '/api/v1/handoff/evm-assignment/context', b'{}')
        context = json.loads(data)
        r.expect(code == 200 and context['acknowledgementPending'], 'the primary still awaits acknowledgement')
        weights, threshold = handoff_ops.incumbent_quorum(transport, self.members, trust2)
        gates = [m.with_name('recovery-gate') for m in self.markers]
        for gate in gates:
            with gate.open('x') as out:
                out.write(f"hold {context['network']} 2 0\n")
            self.created.append(gate)
        plan = super().ask_recovery(transport, trust2)
        attempt, body = handoff_ops.plan_identity(plan)
        r.expect(attempt == 0, 'the first exact recovery is held before Commit')
        predecessor = context['predecessor']
        flags = ['--network', str(context['network']), '--old-epoch', '2', '--attempt', str(attempt),
                 '--predecessor-body-id', predecessor, '--next-body-id', body]
        log = []
        record, _ = handoff_ops.run_abort(self.gen, flags, weights, threshold, log.append)
        r.keep_redacted(self.ev / 'abort.log', '\n'.join(log))
        r.expect(record and any('signed_abort' in line for line in log), 'the operator Abort committed by quorum', record)
        for gate in gates:
            gate.unlink()
        self.created = []
        r.expect(self.custody_state() == pending and pending['openOutput'] != ZERO,
                 'the primary is still pending after Abort')
        # J still lacks a shard quorum. The payment can only certify after K resumes.
        sender = r.funder_address()
        nonce = int(r.call('eth_getTransactionCount', [sender, 'latest']), 16)
        self.payment = r.call('eth_sendRawTransaction', [r.raw_tx('0x' + '66' * 20, nonce, int(r.call('eth_gasPrice'), 16), 1)])
        retry = super().ask_recovery(transport, trust2)
        number, successor = handoff_ops.plan_identity(retry)
        r.expect(number == 1, 'the recovery retried at the next attempt')
        self.retry_flags = flags[:4] + ['--attempt', str(number), '--predecessor-body-id', predecessor, '--next-body-id', successor]
        return retry

    def conclude(self, stall, *args):
        import governed_join
        import governed_rehearsal
        r, rec = self.r, self.rec
        for i, (cmd, env) in handoff_ops.abort_commands(self.gen, self.members, self.retry_flags).items():
            refused = subprocess.run(cmd, env=env, text=True, capture_output=True, timeout=30)
            r.expect(refused.returncode and 'too late' in refused.stdout + refused.stderr,
                     f'root{i} refuses Abort after the retry committed')
        super().conclude(stall, *args)
        receipt = r.wait('the post-Abort payment was mined', lambda: r.call('eth_getTransactionReceipt', [self.payment]), 180)
        r.expect(receipt['status'] == '0x1' and rec.verified_uc(1, 3, block_hash=receipt['blockHash']),
                 'the post-Abort payment is certified by K', self.payment)
        trust = json.loads(rec.fetch('root1', 'q3', 'trust-base', '--root-rpc', rec.root_rpc, '--epoch', '3'))
        governed_join.check_vote(rec, 3, trust, self.transport.root_node_id(4), 3, self.ev, 'recovered-vote.json')
        from recovery_handover import follow_up
        trust, shard = follow_up(self, stall['jShardEpoch'] + 1)
        governed_rehearsal.check_empty_store(rec, trust, shard, epoch=4)

    def check_state(self, result, before, *args):
        super().check_state(result, before, *args)
        r, custody = self.r, self.rec.deployment['custody']
        records = self.registry_records()
        primary = word_hex(words(self.word(custody, 'session(bytes32)', result))[1])
        recovered = recovery_ack(records, result)
        ack = next(row for row in records if row['kind'] == RECORD_RECOVERY_ACK and row['data'][0] == result)
        genesis = before['lastAckedAssignment']
        r.expect(len({genesis, primary, recovered}) == 3, 'genesis, primary and recovery have distinct assignments')
        for assignment in (genesis, primary):
            closure, = [row for row in records if row['kind'] == 4 and row['data'][0] == assignment]
            state = words(self.word(custody, 'assignments(bytes32)', assignment))
            r.expect(closure['index'] < ack['index'] and state[0] == 2 and state[6] == state[7] == state[9] == 1
                     and state[10:12] == [closure['progress'], closure['ucTime']],
                     'the assignment closed at its own liability anchors before RecoveryAck', assignment)
        state = words(self.word(custody, 'assignments(bytes32)', recovered))
        r.expect(state[0] == 2 and state[6] == 1 and not state[9], 'the recovered assignment is active and open')


def vr_exactk_recover(r, helper):
    if (r.manifest.get('pos') or {}).get('profile') != 'vr-pos16':
        raise ValueError('vr-exactk-recover needs a VR/P85 Compose generation')
    if not helper:
        raise ValueError('vr-exactk-recover needs --checkpoint-evidence (go build -o BIN ./deploy/testnet/checkpoint-evidence)')
    ExactK(r, helper).run()
