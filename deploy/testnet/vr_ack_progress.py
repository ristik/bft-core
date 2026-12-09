#!/usr/bin/env python3
"""vr-ack-progress: the healthy progress from an election's H to J's acknowledgement, at the packaged cadence (design exactk-auto-recovery v2.1 §6:
what `T_ack` is settled against).

`T_ack` is the canonical root progress after which the automatic exact recovery treats a committed-but-unacknowledged primary as stalled. §6 asks
for the healthy measurement before the trial value (240 packaged, 1,200 mainnet) is trusted: how many progress units does J's acknowledgement really
take from H, under a supported restart and a late catch-up? This stage measures three ordinary elections in one generation, back to back:

  1. `baseline`: nothing perturbed;
  2. `rootRestart`: one J root's container restarts as the election's result is published, so it is in flight at H and through the ack;
  3. `shardCatchup`: one J shard node restarts at the same moment, so it has to catch up with its peers.

The perturbation is triggered by the election's own output opening rather than by H: an acknowledgement lands about one to four progress units
after H (a second or two), so a restart issued after H is always to the wrong side of the ack. Triggered at the publication, the restart is
in flight across the handoff, and the measured ack is one the restarted service could not have helped produce.

Each measurement reads the progress from the acknowledgement's own record: the Ack carries the pending primary's `HRound`, `Offset` and `First` and
its own committed progress, so p_H = Offset - 1 and the healthy H-to-Ack progress is `record.progress - p_H`, with no harness arithmetic. `HRound`
is the endpoint's own round and `First - 1` the successor frame's anchor for the same progress; they differ by the rounds the epoch switch spent
(none of them progress), so both are recorded and neither is required to equal the other. The wall time is the record's own committed time against
H's log line, not the moment a poll happened to see the record.

Nothing here stalls or asks for anything: the stage only measures, plus the two supported perturbations, and each perturbation records when it was
issued and when the service answered again. A handoff that was already acknowledged when a perturbation was issued is refused -- such a measurement
says nothing about a restart -- and each measurement records where the acknowledgement landed relative to the restart (`before` / `during` / `after`).
A measurement that catches no H, that carries no acknowledgement timestamp, or whose progress runs backwards is a failure; the comparison with
`T_ack` is reported, not asserted (a healthy acknowledgement slower than `T_ack` is a finding about the trial value, not a broken run).

Run after the `up` stage on a fresh generation:

    rehearse.py --generation G --evidence E --ubft UBFT --stages up,vr-ack-progress

Evidence: `ack-progress/<run>.json` per measurement and `ack-progress/summary.json`.
"""
import json
import time
from datetime import datetime

from vr_exactk import RECORD_ACK, SEAL_REGISTRY, VR_REGISTRY, decode_record, utc, words
from vr_exactk_auto import events_of, handoff_commits
from vr_recover import Recovery

MEASUREMENTS = (('baseline', None), ('rootRestart', 'root'), ('shardCatchup', 'shard'))
PACKAGED_T_ACK = 240


# --- pure parts (unit tested in test_vr_exactk_auto.py) -----------------------------------------------------------------------------------

def ack_progress(record):
    """A healthy acknowledgement's progress from H, from the record alone: the Ack carries the pending primary's `HRound` (word 1), `Offset`
    (word 2) and `First` (word 3) and the record its own committed progress, so p_H = Offset - 1 and the healthy age is progress - p_H
    (rootrecords.State.Ack). `HRound` is the endpoint's own round and `First - 1` the successor frame's anchor for the same progress: they differ
    by the rounds the epoch switch spent, none of which was progress."""
    data = [int(w, 16) for w in record['data']]
    if len(data) < 4:
        raise ValueError(f'the Ack carries {len(data)} words, not the pending handoff\'s round and offsets')
    p_h = data[2] - 1
    return {'result': record['data'][0], 'hRound': data[1], 'hAnchor': data[3] - 1, 'switchRounds': data[3] - 1 - data[1], 'pH': p_h,
            'ackProgress': record['progress'], 'age': record['progress'] - p_h}


def measurement_problems(measurement):
    """What stops one measurement from being usable; an empty list is a pass. The comparison with `T_ack` is reported separately: a healthy
    acknowledgement slower than the trial value is the finding this stage exists for, not a broken measurement."""
    problems = []
    for field in ('name', 'epoch', 'hRound', 'ackProgress', 'age', 'ackWallSeconds'):
        if measurement.get(field) is None:
            problems.append(f'no {field}')
    if measurement.get('switchRounds') is not None and measurement['switchRounds'] < 0:
        problems.append(f'the Ack\'s First - 1 is {measurement["switchRounds"]} rounds before its own H round')
    if measurement.get('age') is not None and measurement['age'] < 0:
        problems.append(f'the acknowledgement is {measurement["age"]} progress units before H')
    if (measurement.get('result') or '').lower() in ('', '0x' + '00' * 32):
        problems.append('the acknowledgement names no election result')
    if measurement.get('perturbed'):
        if not measurement.get('perturbationDone'):
            problems.append(f'the {measurement["name"]} perturbation did not happen: {measurement.get("perturbation")}')
        # the restart must have been triggered by a published result, and the acknowledgement measured must be of that same result: a restart for
        # one election and an ack of the next measure nothing the perturbation could have touched
        published = (measurement.get('perturbation') or {}).get('result')
        if not published:
            problems.append(f'the {measurement["name"]} perturbation was not triggered by a published result')
        elif (measurement.get('result') or '').lower() != published.lower():
            problems.append(f'the acknowledgement names result {measurement.get("result")}, the perturbation was triggered by {published}: '
                            'they are different elections')
        if measurement.get('order') == 'before':
            problems.append(f'the handoff was acknowledged before the {measurement["name"]} perturbation was issued '
                            f'({measurement.get("ackAt")} <= {measurement["perturbation"]["issuedAt"]}): it measures an acknowledgement that '
                            'already happened')
        elif measurement.get('order') not in ('during', 'after'):
            problems.append(f'the {measurement["name"]} perturbation and the acknowledgement are not ordered: {measurement.get("order")}')
    if measurement.get('ackWallSeconds') is None:
        problems.append('no acknowledgement timestamp: the wall time is what the record itself carries')
    return problems


def ack_order(ack_at, restart):
    """Where the acknowledgement landed relative to the perturbation: `before` (its own committed time is earlier than the restart was issued: the
    handoff was already acknowledged and the measurement says nothing about a restart), `during` (issued, and the service had not answered again),
    `after` (the service was back), or `none` (no perturbation). A record's UC time has one-second resolution, which is why the second boundary is
    the test rather than a sub-second one."""
    if not restart:
        return 'none'
    if ack_at is None:
        return None
    if ack_at < restart['issuedAt']:
        return 'before'
    return 'during' if ack_at < restart['readyAt'] else 'after'


def stamp_seconds(stamp):
    """A log line's docker timestamp in seconds since the epoch: what a wall-clock measurement counts from."""
    return datetime.fromisoformat(stamp.replace('Z', '+00:00')).timestamp()


def verdict(age, t_ack):
    """How the healthy measurement sits against the trial value."""
    if age is None or t_ack in (None, 0):
        return 'no T_ack to compare'
    return f'{age} of {t_ack} progress units ({100.0 * age / t_ack:.0f} % of the deadline)' if t_ack else str(age)


# --- the stage ----------------------------------------------------------------------------------------------------------------------------

class AckProgress:
    def __init__(self, r):
        self.r = r
        self.rec = Recovery(r, 1)
        self.ev = r.evidence / 'ack-progress'
        self.ev.mkdir(parents=True, exist_ok=True)
        self.members = r.members()
        self.observer = min(self.members)
        self.genesis_roots = [self.rec.transport.root_node_id(i) for i in self.members]
        self.t_ack = (r.manifest or {}).get('vr_recovery_after', PACKAGED_T_ACK)

    def run(self):
        r = self.r
        r.expect(self.members and len(self.members) >= 4, 'the generation has a committee to elect from', str(self.members))
        (self.ev / 't-ack.json').write_text(json.dumps({'manifest': self.t_ack, 'packaged': PACKAGED_T_ACK,
                                                        'note': 'the comparison only: this stage measures, it does not stall'}, indent=1) + '\n')
        facts = [self.measure(name, perturb) for name, perturb in MEASUREMENTS]
        (self.ev / 'summary.json').write_text(json.dumps({'tAck': self.t_ack, 'measurements': facts,
                                                          'verdicts': [verdict(f['age'], self.t_ack) for f in facts]}, indent=1) + '\n')
        r.say('  healthy H to acknowledgement progress: ' + '; '.join(f'{f["name"]} {f["age"]} units / {f["ackWallSeconds"]} s' for f in facts)
              + f' (T_ack {self.t_ack})')
        r.expect(True, f'every measurement is usable ({len(facts)} of {len(MEASUREMENTS)}), each against T_ack {self.t_ack}',
                 '; '.join(verdict(f['age'], self.t_ack) for f in facts))

    # helpers
    def logs(self, since):
        return {i: self.rec.dc('logs', '--no-color', '--timestamps', '--since', since, f'root{i}', check=False, timeout=120).stdout.splitlines()
                for i in self.members}

    def h_commit(self, epoch, since):
        """The committed handoff of `epoch` as the roots log it: the ordered round and the earliest of their timestamps. None while no root has
        committed it. The handoff into `epoch` is the outcome of `epoch - 1` (the outcome event names the epoch the handoff leaves)."""
        events = events_of(self.logs(since))
        rounds = sorted({r for events_ in events.values() for r in handoff_commits(events_, epoch)})
        if not rounds:
            return None
        stamps = sorted(e['stamp'] for events_ in events.values() for e in events_
                        if e.get('event') == 'root.handoff.outcome' and e.get('rootEpoch') == epoch - 1 and e.get('phase') == 'committed'
                        and e.get('stamp'))
        return {'epoch': epoch, 'rounds': rounds, 'round': min(rounds), 'stamp': stamps[0] if stamps else None}

    def ack_record(self, h_round):
        """The registry's acknowledgement of the handoff whose H round is `h_round`: the Ack record carries that round, so the record itself says
        which handoff it resolves (exactly one does, once it exists)."""
        for record in self.records():
            if record['kind'] == RECORD_ACK and len(record['data']) >= 4 and int(record['data'][1], 16) == h_round:
                return record
        return None

    def records(self):
        count = words(self.word(VR_REGISTRY, 'recordCursor()'))[0]
        return [decode_record(self.word(SEAL_REGISTRY, 'recordAt(uint64)', str(i))) for i in range(count)]

    def word(self, address, signature, *args):
        data = self.r.cast_run('calldata', signature, *args)
        return self.r.call('eth_call', [{'to': address, 'data': data}, 'latest'])

    def next_epoch(self):
        view = self.rec.root_view(self.observer)
        return view['activeEpoch'] + 1, view['activeEpoch']

    def perturb(self, kind, before_output):
        """The supported perturbation, triggered by the election's output opening (which precedes its handoff): restart one J root (it must catch
        up with the root chain), or one J shard node (it must catch up with the EVM chain)."""
        r = self.r
        entity = self.members[0]
        service = f'root{entity}' if kind == 'root' else f'shard{entity}'

        def opened():
            # a nonzero published result: an output that closes to zero restarts nothing in particular, and the ack must name this result
            current = (self.word(VR_REGISTRY, 'openOutput()') or '').lower()
            if not current or int(current, 16) == 0 or current == before_output.lower():
                return None
            return current
        published = r.wait(f'the election publishes its result (so {service} is restarted across its handoff)', opened, 1800, every=1)
        issued = time.time()
        self.rec.dc('restart', service)
        r.say(f'  perturbation: {service} restarted as the election published {published[:18]}')
        if kind == 'root':
            def back():
                status = r.q3_status(entity, self.rec.transport)
                return status if status else None
            r.wait(f'root{entity} answers its status again', back, 240)
        else:
            def up():
                running = self.rec.dc('ps', '--services', '--status', 'running').stdout.split()
                return True if service in running else None
            r.wait(f'{service} is running again', up, 240)
        ready = time.time()
        return {'service': service, 'kind': kind, 'done': True, 'result': published.lower(), 'issuedAt': round(issued, 1), 'readyAt': round(ready, 1),
                'heldSeconds': round(ready - issued, 1)}

    def measure(self, name, perturb):
        r = self.r
        since = utc()
        epoch, current = self.next_epoch()
        # the perturbation hangs off the election's own publication, which precedes the handoff: a restart issued after H would land after an ack
        # that takes a second or two
        before_output = self.word(VR_REGISTRY, 'openOutput()')
        done = self.perturb(perturb, before_output) if perturb else None
        r.say(f'  {name}: waiting for root epoch {epoch} to commit (now at {current})')
        commit = r.wait(f'{name}: root epoch {epoch}\'s handoff commits', lambda: self.h_commit(epoch, since), 1800, every=2)
        r.say(f'  {name}: H at round {commit["round"]} ({commit["stamp"]})')
        # the handoff must not be acknowledged yet when it is read: an acknowledgement already in the log was not produced under the
        # perturbation this measurement claims to apply
        acked_before = self.ack_record(commit['round'])
        detected, observed = None, None

        def ack():
            nonlocal detected, observed
            record = self.ack_record(commit['round'])
            if record is not None and detected is None:
                detected, observed = record, time.time()
            return detected
        record = r.wait(f'{name}: the acknowledgement of the handoff at H round {commit["round"]}', ack, 1800, every=2)
        # the wall time is the record's own committed time against H's log line, not the moment this poll saw it
        ack_at = record.get('ucTime')
        h_at = stamp_seconds(commit['stamp']) if commit['stamp'] else None
        facts = ack_progress(record) | {'name': name, 'epoch': epoch, 'committedAt': commit['stamp'], 'roundsSeen': commit['rounds'],
                                        'hAt': h_at, 'ackAt': ack_at,
                                        'ackWallSeconds': round(ack_at - h_at, 1) if ack_at is not None and h_at is not None else None,
                                        'detectedSeconds': round(observed - h_at, 1) if observed and h_at is not None else None,
                                        'perturbed': bool(perturb), 'perturbation': done or None,
                                        'perturbationDone': bool(done) if perturb else True,
                                        'ackedBeforePerturbation': acked_before is not None,
                                        'restartHeldAtH': (done['readyAt'] > h_at) if done and h_at is not None else None,
                                        'resultMatches': ((record['data'][0] or '').lower() == done['result']) if done else None,
                                        'order': ack_order(ack_at, done)}
        facts['problems'] = measurement_problems(facts)
        if acked_before is not None:
            facts['problems'].append(f'the acknowledgement record {acked_before["index"]} was already in the log when {name}\'s H was read: it is '
                                     'not a measurement of the perturbation')
        facts['verdict'] = verdict(facts['age'], self.t_ack)
        (self.ev / f'{name}.json').write_text(json.dumps(facts, indent=1) + '\n')
        r.expect(not facts['problems'], f'{name}: the handoff was unacknowledged when the measurement started and the record measures it',
                 '; '.join(facts['problems']) or
                 f'H round {facts["hRound"]}, +{facts["age"]} progress units in {facts["ackWallSeconds"]} s by the record\'s own time '
                 f'(order: {facts["order"]})')
        return facts


def run(r):
    if (r.manifest.get('pos') or {}).get('profile') != 'vr-pos16':
        raise ValueError('vr-ack-progress needs a VR/P85 Compose generation')
    AckProgress(r).run()
