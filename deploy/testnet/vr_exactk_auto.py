#!/usr/bin/env python3
"""vr-exactk-auto: the exact-K recovery of a committed but unacknowledged primary with no operator command (design exactk-auto-recovery v2.1 §3,
§6, §9).

The election is stalled exactly as `vr-exactk-recover` stalls it -- its Freeze is held with the vrdev marker, enough shard nodes stop that J's EVM
quorum cannot form, J activates, and a window observes that nothing certifies. Then nothing is asked for: the roots' own policy must recover, once
the canonical root progress is `T_ack` past the pending primary's H (the generation's `vr_recovery_after`, 240 in a packaged testnet generation).
So this stage refuses a generation whose manifest turns the automation off, where `vr-exactk-recover` requires it.

What it establishes, on the roots' own evidence:
  - the recovery is due on every incumbent, at the deadline it carries (`vr.recovery.due` with `afterProgress` = T_ack and `age` >= T_ack);
  - no recovery Prepare commits before that deadline: the due events' ages and the leader's `round` for the Prepare both sit at or past
    H + T_ack, and the stage itself issues no operator request at all;
  - the incumbents endorse it themselves (`vr.recovery.endorsed`);
  - the recovery commits and activates, and the same exact-K facts `vr-exactk-recover` asserts follow: the recovery kind, K's identities (the
    retiring-free committee), the superseding of J's H, no proofs, no readiness and no changes, the acknowledgement as the Freeze parent's direct
    child, custody unchanged, the UTB entry.

Progress is recorded at H, at the deadline (due), at the recovery's Prepare, at its Freeze, at its H and at K's acknowledgement, in canonical
progress units, against `T_ack`. `p_H` is the pending primary's `Offset - 1` and H's round is `First - 1` (rootrecords.State.Commit: the
successor's first round is one past H's progress), both read from the RecoveryAck the acknowledgement projects -- so the round-to-progress
conversion is the product's, not the harness's. The intermediate milestones use the roots' rounds, which advance one progress unit per round.

The Freeze is not a logged step: its round is bracketed by the watcher that samples the observer's staged candidate through the window (the
candidate leaves staging when the Freeze commits), at about two rounds of resolution; the evidence says so.

Run on a fresh standing v2 generation from a vrdev build of ubft, after the `up` stage, on a generation with `vr_recovery_after > 0`:

    rehearse.py --generation G --evidence E --ubft UBFT --checkpoint-evidence BIN --stages up,vr-exactk-auto

Evidence: `exactk-auto/` (before.json, k.json, stall-*.json, staged-watch.json, auto.json, ack-anchors.json, recovery-facts.json, state-after.json,
times.json).
"""
import json
import threading
import time

import vr_exactk
from vr_exactk import RECORD_RECOVERY_ACK, ExactK, utc

AUTO_MILESTONES = ('H', 'due', 'prepare', 'freeze', 'recoveryH', 'ack')


# --- pure parts (unit tested in test_vr_exactk_auto.py) -----------------------------------------------------------------------------------

def log_events(lines):
    """The monitoring events of a root's log lines: each line's JSON payload with the container's own timestamp (the docker prefix dropped).
    A line without a JSON object, or one that does not decode, is skipped: it is not an event."""
    out = []
    for line in lines:
        start = line.find('{"')
        if start < 0:
            continue
        try:
            payload = json.loads(line[start:])
        except ValueError:
            continue
        if not isinstance(payload, dict):
            continue
        prefix = line[:start]
        stamp = prefix.rsplit('|', 1)[-1].strip() if '|' in prefix else ''
        out.append({**payload, 'stamp': stamp})
    return out


def events_of(logs):
    """{root: [events]} of the roots' log lines."""
    return {i: log_events(lines) for i, lines in logs.items()}


def event_rows(events, name, fields):
    """One row per event of `name`, with the `fields` it carries (absent fields stay None) and the container's timestamp."""
    rows = []
    for e in events:
        if e.get('event') != name:
            continue
        row = {f: e.get(f) for f in fields}
        row['stamp'] = e.get('stamp')
        row['node'] = ((e.get('service') or {}).get('node') or {}).get('name')
        rows.append(row)
    return rows


def due_rows(events):
    """The automatic policy's due events: what each root says when its own committed snapshot makes the recovery due."""
    return event_rows(events, 'vr.recovery.due', ('round', 'age', 'afterProgress', 'attempt'))


def endorsed_rows(events):
    return event_rows(events, 'vr.recovery.endorsed', ('round', 'age', 'attempt', 'source'))


def ordered_rows(events):
    """The leader's ordering of the exact recovery's Prepare."""
    return event_rows(events, 'vr.recovery.ordered', ('round', 'attempt'))


def followed_rows(events):
    """A root following the committed exact recovery to the Freeze."""
    return event_rows(events, 'vr.recovery.followed', ('round', 'attempt', 'phase'))


def handoff_commits(events, epoch):
    """The committed handoff that activates root epoch `epoch`: the rounds its control was ordered at, one per root that logged it. The outcome
    event names the epoch the handoff leaves (`rootEpoch`, the control's own epoch), so the handoff into `epoch` is the outcome of `epoch - 1`."""
    rows = event_rows(events, 'root.handoff.outcome', ('phase', 'rootRound', 'rootEpoch', 'outcome'))
    return sorted({r['rootRound'] for r in rows if r['rootEpoch'] == epoch - 1 and r['phase'] == 'committed' and r['outcome'] == 'commit'
                   and isinstance(r['rootRound'], int)})


def h_round_from_due(due):
    """The round of J's H that the due events imply (`round - age`): every root measures the same H, or None when they do not agree."""
    values = {d['round'] - d['age'] for d in due if isinstance(d.get('round'), int) and isinstance(d.get('age'), int)}
    return values.pop() if len(values) == 1 else None


def staged_runs(samples, attempt, since_round=None):
    """The last run of window samples in which `attempt` was the staged candidate, and the first sample after it without it: the interval its
    Prepare was committed and its Freeze had not yet been (the Freeze takes the candidate out of staging). `since_round` drops the earlier run
    of the same attempt a root may still report before its Prepare (the previous epoch's staged candidate)."""
    keep = [i for i, s in enumerate(samples)
            if s.get('attempt') == attempt and (since_round is None or (s.get('round') or 0) >= since_round)]
    runs, run = [], []
    for i in keep:
        if run and i != run[-1] + 1:
            runs.append(run)
            run = []
        run.append(i)
    if run:
        runs.append(run)
    if not runs:
        return {'first': None, 'last': None, 'after': None}
    run = runs[-1]
    after = next((s for s in samples[run[-1] + 1:] if s.get('attempt') != attempt), None)
    return {'first': samples[run[0]], 'last': samples[run[-1]], 'after': after}


def freeze_bracket(samples, attempt, since_round=None):
    """The round of the recovery's Freeze as the staged watcher brackets it: the last round the attempt was still staged and the first one it was
    not. Exact to one sample (about two rounds); None without a bracketing pair."""
    run = staged_runs(samples, attempt, since_round)
    if not run['last'] or not run['after']:
        return None
    before, after = run['last'], run['after']
    if not isinstance(before.get('round'), int) or not isinstance(after.get('round'), int):
        return None
    return {'round': after['round'], 'lastStagedRound': before['round'], 'afterRound': after['round'],
            'seconds': round(after.get('wall', 0) - before.get('wall', 0), 1)}


def milestones(due, ordered, freeze, recovery_h, h_round):
    """Progress at the milestones, in canonical progress units from H: each round minus H's anchor round, one unit per round. Rounds are compared
    only inside one epoch's frame: `h_round` is `j.First - 1`, the record's own anchor for p_H, not the endpoint's round -- an epoch switch burns
    rounds without progress, so the due events' `round - age` is this frame's anchor and the endpoint's round is earlier by the switch's rounds.
    `ack` is filled from the record, not from a round (recovery_anchors)."""
    def age(round_):
        return None if round_ is None or h_round is None else round_ - h_round
    return {'H': {'round': h_round, 'age': 0 if h_round is not None else None},
            'due': {'round': due['round'] if due else None, 'age': due['age'] if due else None, 'roundAge': age(due['round']) if due else None},
            'prepare': {'round': ordered['round'] if ordered else None, 'age': age(ordered['round']) if ordered else None},
            'freeze': {'round': freeze['round'] if freeze else None, 'age': age(freeze['round']) if freeze else None,
                       'resolution': 'the staged candidate leaves staging at the Freeze; bracketed to one watcher sample'},
            'recoveryH': {'round': recovery_h, 'age': age(recovery_h)},
            'ack': {'round': None, 'age': None, 'source': 'the RecoveryAck record (recovery_anchors)'}}


def recovery_anchors(ack, result=None):
    """The progress anchors the RecoveryAck carries (rootrecords.State.Ack: resultID, assignmentID, j.Offset, j.First, k.HRound, k.Offset,
    k.First, k.RootEpoch, evmEpoch): the record's own progress, the pending primary's `Offset` and `First`, and the recovery's `HRound`,
    `Offset` and `First`. p_H = j.Offset - 1 and J's H round = j.First - 1, both by rootrecords.State.Commit (the successor's first round is
    one past the endpoint H committed at); the recovery's H round is carried explicitly and must be its own First - 1."""
    data = [int(w, 16) for w in ack['data']]
    if len(data) < 7:
        raise ValueError(f'the RecoveryAck carries {len(data)} words, not the pending primary\'s offsets and the recovery\'s')
    if result is not None and ack['data'][0].lower() != result.lower():
        raise ValueError('the RecoveryAck belongs to another result')
    return {'record': ack['index'], 'ackProgress': ack['progress'], 'primaryOffset': data[2], 'primaryFirst': data[3],
            'pH': data[2] - 1, 'hAnchor': data[3] - 1, 'recoveryHRound': data[4], 'recoveryOffset': data[5], 'recoveryFirst': data[6],
            # the rounds the switch into the recovery's epoch burned: k.First - 1 is its frame's anchor for the recovery's H, k.HRound the
            # endpoint's own round -- they differ by the rounds the switch spent, none of which was progress
            'recoveryHAnchor': data[6] - 1, 'switchRounds': data[6] - 1 - data[4]}


def ack_age(anchors):
    """The canonical progress between H and the acknowledgement, from the record alone (progress is absolute; p_H is the primary's offset - 1)."""
    return anchors['ackProgress'] - anchors['pH']


def recovery_age(anchors):
    """The canonical progress between H and the recovery's own H, from the record alone: both offsets are the frozen progress of their commit
    plus one, so their difference needs no round arithmetic."""
    return anchors['recoveryOffset'] - anchors['primaryOffset']


def auto_problems(facts, t_ack, incumbents):
    """What stops the automatic recovery from being established, from the facts of one run; an empty list is a pass.
    `facts` carries `due`, `endorsed`, `ordered`, `prepareAge`, `hRound`, `hRoundFromDue`, `recoveryH`, `recoveryHAge`, `ackAge`."""
    problems = []
    due, endorsed, ordered = facts.get('due') or [], facts.get('endorsed') or [], facts.get('ordered') or []
    if not due:
        problems.append('no root logged the recovery as due (vr.recovery.due): it was not the policy that asked')
    late = [d for d in due if not isinstance(d.get('age'), int) or d['age'] < t_ack]
    if late:
        problems.append(f'{len(late)} due events were logged before the deadline: {[d.get("age") for d in late]}')
    wrong = {d.get('afterProgress') for d in due}
    if wrong - {t_ack}:
        problems.append(f'the due events carry a deadline other than the generation\'s T_ack {t_ack}: {sorted(map(str, wrong))}')
    missing = sorted(set(incumbents) - {d.get('node') for d in due})
    if missing:
        problems.append(f'{len(missing)} incumbent roots never logged the recovery as due: {missing}')
    if not endorsed:
        problems.append('no root logged the automatic endorsement (vr.recovery.endorsed): the recovery was not endorsed by the policy')
    if facts.get('hRound') is None:
        problems.append('no due event and no record anchor name H: the deadline cannot be checked')
    elif facts.get('hRoundFromDue') is not None and facts['hRoundFromDue'] != facts['hRound']:
        problems.append(f'the due events imply H at round {facts["hRoundFromDue"]}, the acknowledgement record at {facts["hRound"]}')
    prepare_age = facts.get('prepareAge')
    if prepare_age is None:
        problems.append('no root logged the recovery\'s Prepare: nothing shows the recovery committed')
    elif prepare_age < t_ack:
        problems.append(f'the recovery\'s Prepare committed {prepare_age} progress units after H, before the deadline {t_ack}')
    recovery_age = facts.get('recoveryHAge')
    if recovery_age is None:
        problems.append('no root logged the recovery\'s H')
    elif recovery_age < t_ack:
        problems.append(f'the recovery committed {recovery_age} progress units after H, before the deadline {t_ack}')
    return problems


# --- the staged-candidate watcher ---------------------------------------------------------------------------------------------------------

def watch_staged(r, rec, observer, transport, samples, stop, every=3.0):
    """Sample the observer's staged candidate and its own signed-vote round while the window runs: the recovery's Prepare stages a candidate and
    its Freeze takes it out of staging, which no log line reports. Bounded, one call of each kind per sample, exceptions recorded not raised."""
    while not stop.is_set():
        row = {'wall': time.time(), 'utc': utc()}
        try:
            status = r.q3_status(observer, transport) or {}
            staged = status.get('staged') or {}
            row.update({'activeEpoch': status.get('activeEpoch'), 'attempt': staged.get('attempt'), 'bodyId': staged.get('bodyId')})
        except Exception as error:
            row['statusError'] = str(error)[-160:]
        try:
            text = rec.dc('logs', '--no-color', '--since', '6s', f'root{observer}', check=False, timeout=60).stdout
            row['round'] = vr_exactk.last_vote_round(text)
        except Exception as error:
            row['logError'] = str(error)[-160:]
        samples.append(row)
        stop.wait(every)


# --- the stage ----------------------------------------------------------------------------------------------------------------------------

class AutoExactK(ExactK):
    def __init__(self, r, helper):
        super().__init__(r, helper)
        self.ev = r.evidence / 'exactk-auto'
        self.ev.mkdir(parents=True, exist_ok=True)
        self.t_ack = (r.manifest or {}).get('vr_recovery_after')

    def baseline(self):
        # rehearse.py's stage method refuses a generation that turns the automation off; this records the deadline the run is read against
        super().baseline()
        (self.ev / 't-ack.json').write_text(json.dumps({'vr_recovery_after': self.t_ack, 'manifest': str(self.gen / 'manifest.json')}, indent=1) + '\n')

    def hold_and_stall(self, observer, transport, old, before, election_wait):
        """The manual stage's steps 1-2, with the observer's staged candidate watched through the window so the recovery's Prepare and Freeze get
        rounds of their own."""
        samples, stop = [], threading.Event()
        watcher = threading.Thread(target=watch_staged, args=(self.r, self.rec, observer, transport, samples, stop), daemon=True)
        watcher.start()
        try:
            stall = super().hold_and_stall(observer, transport, old, before, election_wait)
        finally:
            stop.set()
            watcher.join(timeout=60)
        stall['stagedWatch'] = samples
        (self.ev / 'staged-watch.json').write_text(json.dumps(samples, indent=1) + '\n')
        self.r.say(f'  staged-candidate watch: {len(samples)} samples through the window')
        return stall

    def recover(self, stall):
        """No operator request: the policy recovers once due. Wait for the recovery epoch, then read the roots' own evidence for it."""
        r, ev = self.r, self.ev
        observer, target = stall['observer'], stall['target']
        recovery_epoch = target + 1
        # due is at H + T_ack, about two minutes into the window, so the activation may already have happened
        activated = r.wait('the verified activation of root epoch 3 (the recovery the policy ordered)', self.recovery_activation(recovery_epoch), 900)
        (ev / 'activation-3.json').write_text(json.dumps(activated, indent=1) + '\n')
        self.mark('recovery-activated')
        logs = self.logs()
        digits = events_of(logs)
        everything = [e for events in digits.values() for e in events]
        (ev / 'root-events.json').write_text(json.dumps({f'root{i}': [{k: v for k, v in e.items() if k in
                                                                       ('event', 'round', 'age', 'afterProgress', 'attempt', 'phase', 'rootEpoch',
                                                                        'rootRound', 'outcome', 'source', 'stamp')} for e in events
                                                                   if e.get('event')] for i, events in digits.items()}, indent=1) + '\n')
        due, endorsed, ordered = due_rows(everything), endorsed_rows(everything), ordered_rows(everything)
        ordered_round = min((o['round'] for o in ordered if isinstance(o.get('round'), int)), default=None)
        h_round = handoff_commits(everything, target)
        recovery_h = handoff_commits(everything, recovery_epoch)
        recovery_h_round = min(recovery_h, default=None) if recovery_h else None
        first_due = min(due, key=lambda d: d['round']) if all(isinstance(d.get('round'), int) for d in due) and due else None
        facts = {'tAck': self.t_ack, 'epochs': {'primary': target, 'recovery': recovery_epoch},
                 'hRoundFromDue': h_round_from_due(due), 'hRoundsFromCommits': h_round, 'recoveryHRounds': recovery_h,
                 'due': due, 'endorsed': endorsed, 'ordered': ordered, 'followed': followed_rows(everything),
                 'prepareRound': ordered_round, 'recoveryHRound': recovery_h_round,
                 'prepareAge': None, 'recoveryHAge': None, 'hRound': None, 'ackAge': None, 'staged': None}
        # h_round: the due events agree; the record's anchor (conclude) must agree with them
        anchor = facts['hRoundFromDue']
        if anchor is not None:
            facts.update({'hRound': anchor, 'prepareAge': None if ordered_round is None else ordered_round - anchor,
                          'recoveryHAge': None if recovery_h_round is None else recovery_h_round - anchor})
        attempt = first_due['attempt'] if first_due else None
        freeze = freeze_bracket(stall['stagedWatch'], attempt, ordered_round) if attempt is not None else None
        facts['freeze'] = freeze
        facts['milestones'] = milestones(first_due, {'round': ordered_round} if ordered_round is not None else None, freeze, recovery_h_round, anchor)
        facts['incumbents'] = sorted(digits)
        (ev / 'auto.json').write_text(json.dumps(facts, indent=1) + '\n')
        r.say(f'  automatic recovery: due on {len(due)} roots at age {sorted({d["age"] for d in due if isinstance(d.get("age"), int)})} '
              f'against T_ack {self.t_ack}; Prepare {facts["prepareAge"]}, Freeze {"bracketed" if freeze else "not bracketed"}, '
              f'H {facts["recoveryHAge"]} progress units after H; {len(endorsed)} automatic endorsements')
        problems = auto_problems(facts, self.t_ack, self.genesis_roots)
        r.expect(not problems, 'the recovery came from the roots\' own policy: due on every incumbent at T_ack, endorsed without an operator, '
                 'and its Prepare and H committed no earlier than H + T_ack', '; '.join(problems) or
                 f'{len(due)} due, {len(endorsed)} endorsed, Prepare at +{facts["prepareAge"]}, H at +{facts["recoveryHAge"]} of T_ack {self.t_ack}')
        stall.update({'recoveryEpoch': recovery_epoch, 'activation3': activated, 'auto': facts})

    def recovery_activation(self, epoch):
        """The recovery's activation record, or None while it is not committed (the activation for `epoch` is served once it is)."""
        def look():
            try:
                return self.rec.activation_record(self.observer, epoch)
            except Exception:
                return None
        return look

    def conclude(self, stall, *args):
        super().conclude(stall, *args)
        r, ev = self.r, self.ev
        anchors = self.ack_anchors(stall['result'])
        age = ack_age(anchors)
        astride = recovery_age(anchors)
        problems = []
        if stall.get('auto', {}).get('hRound') is not None and stall['auto']['hRound'] != anchors['hAnchor']:
            problems.append(f'the due events imply H at round {stall["auto"]["hRound"]}, the acknowledgement record at {anchors["hAnchor"]}')
        # two independent readings of the same deadline, both in progress units: the record's two offsets, and the recovery's own H round (the
        # endpoint's round) against the frame anchor the due events carry. They differ by the rounds between the endpoint and the control's
        # ordering, which is why they are reported side by side rather than required to be equal.
        by_round = anchors['recoveryHRound'] - anchors['hAnchor']
        if astride < self.t_ack:
            problems.append(f'the recovery\'s H came {astride} progress units after H, before the deadline {self.t_ack}')
        if by_round < self.t_ack:
            problems.append(f'the recovery\'s H round is {by_round} progress units after H, before the deadline {self.t_ack}')
        if anchors['switchRounds'] < 0:
            problems.append(f'the recovery\'s First - 1 is {anchors["switchRounds"]} rounds before its own H round')
        if age < self.t_ack:
            problems.append(f'the acknowledgement came {age} progress units after H, before the deadline {self.t_ack}: the recovery '
                            'was not the outcome the policy waited for')
        if stall.get('auto'):
            stall['auto']['recoveryHProgress'] = astride
            stall['auto']['recoveryHAgeByRound'] = by_round
            stall['auto']['ackAge'] = age
            stall['auto']['milestones']['ack'] = {'round': None, 'age': age, 'source': 'the RecoveryAck record: progress - (primary offset - 1)'}
            (ev / 'auto.json').write_text(json.dumps(stall['auto'], indent=1) + '\n')
        (ev / 'ack-anchors.json').write_text(json.dumps({**anchors, 'recoveryHAge': astride, 'ackAge': age, 'tAck': self.t_ack}, indent=1) + '\n')
        r.expect(not problems, 'the acknowledgement closes the recovery the policy started: the record\'s own anchors agree with the due events and '
                 'with the roots\' rounds, the recovery committed at or after H + T_ack, and the acknowledgement after it',
                 '; '.join(problems) or f'H anchor {anchors["hAnchor"]}, p_H {anchors["pH"]}, recovery at +{astride}, acknowledgement at +{age} '
                 f'progress units of T_ack {self.t_ack}')
        r.say(f'  progress from H: the recovery\'s H +{astride}, K\'s acknowledgement +{age} progress units (T_ack {self.t_ack}); '
              f'H anchor {anchors["hAnchor"]}, recovery H round {anchors["recoveryHRound"]} (+{by_round}), switch rounds {anchors["switchRounds"]}')

    def ack_anchors(self, result):
        found = [record for record in self.registry_records() if record['kind'] == RECORD_RECOVERY_ACK and record['data'][0].lower() == result.lower()]
        if len(found) != 1:
            raise ValueError(f'expected exactly one RecoveryAck of {result}, found {len(found)}')
        return recovery_anchors(found[0], result)


def run(r, helper):
    if (r.manifest.get('pos') or {}).get('profile') != 'vr-pos16':
        raise ValueError('vr-exactk-auto needs a VR/P85 Compose generation')
    if not helper:
        raise ValueError('vr-exactk-auto needs --checkpoint-evidence (go build -o BIN ./deploy/testnet/checkpoint-evidence)')
    AutoExactK(r, helper).run()
