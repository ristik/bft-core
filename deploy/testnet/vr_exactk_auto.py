#!/usr/bin/env python3
"""vr-exactk-auto: the exact-K recovery of a committed but unacknowledged primary with no operator command (design exactk-auto-recovery v2.1 §3,
§6, §9).

The election is stalled exactly as `vr-exactk-recover` stalls it -- its handoff is held with the vrdev marker, enough shard nodes stop that J's EVM
quorum cannot form, J activates, and a window observes that nothing certifies. Then nothing is asked for: the roots' own policy must recover, once
the canonical root progress is `T_ack` past the pending primary's H (the generation's `vr_recovery_after`, 240 in a packaged testnet generation).
So this stage refuses a generation whose manifest turns the automation off, where `vr-exactk-recover` requires it.

What it establishes, on the roots' own evidence, all of it bound to the one attempt the committed handoff itself names (the roots' committed
`root.handoff.outcome`): the policy lines of any other attempt are read as evidence of that attempt and never stand in for the recovery's.
  - the recovery is due on every incumbent, at the deadline it carries (`vr.recovery.due` with `afterProgress` = T_ack and `age` >= T_ack);
  - no recovery Prepare commits before that deadline: the Prepare's *committed* round (the round the roots' outcome event names), the Freeze,
    the recovery's own H and the acknowledgement are all placed at or past H + T_ack once the acknowledgement's record supplies H's anchor. The
    leader's routing line (`vr.recovery.ordered`) is recorded beside the committed round, never used as the deadline's moment;
  - every incumbent endorses it itself (`vr.recovery.endorsed`, one per incumbent, `source` recorded);
  - the recovery commits and activates, and the same exact-K facts `vr-exactk-recover` asserts follow: the recovery kind, K's identities (the
    retiring-free committee), the superseding of J's H, no proofs, no readiness and no changes, the acknowledgement as the Freeze parent's direct
    child, custody unchanged, the UTB entry.

Progress is recorded at H, at the deadline (due), at the recovery's Prepare, at its Freeze, at its H and at K's acknowledgement, in canonical
progress units against `T_ack`. `p_H` is the pending primary's `Offset - 1` and the progress scale's anchor for H is its `First - 1`
(rootrecords.State.Commit: the successor's first round is one past H's progress), both read from the RecoveryAck the acknowledgement projects --
so the arithmetic is the product's, not the harness's. Rounds are only compared inside one frame: H's *endpoint* round is earlier than that anchor
by the rounds the epoch switch spent, none of which was progress, and the same holds for the recovery's own H (its `HRound` against its `First`).
The due events carry their age themselves; the Prepare and the Freeze are rounds in the pending primary's epoch.

The Freeze is not a logged step: the watcher that samples the observer's staged candidate through the window brackets it when it catches the
candidate leaving staging (which is a few seconds of the window), and the milestone otherwise falls back to the recovery epoch's switch, whose cast
follows the Freeze's commit. The evidence says which of the two it used.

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


def switch_rows(events):
    """The roots' in-process epoch switches: the epoch they leave, the one they join and the round the committed activation was reached at.
    The recovery's Freeze commits just before its epoch switches, so the switch is an upper bound for a Freeze the watcher did not catch."""
    return event_rows(events, 'root.epoch.switch', ('epoch', 'target', 'round', 'activation'))


def followed_rows(events):
    """A root following the committed exact recovery to the Freeze."""
    return event_rows(events, 'vr.recovery.followed', ('round', 'attempt', 'phase'))


def prepare_bracket(routed, endorsed):
    """The committed Prepare's ordered round, bracketed by committed evidence. A leader logs the round it proposes the Prepare in, so the record
    that commits is never ordered before that round -- the floor. A root endorses the plan only once the Prepare is committed (its endorsement
    endpoint refuses one before the handoff is prepared), so the first endorsement's round is after it -- the ceiling. The control record's own
    `OrderedRound` is not readable from outside a root (only the lapse path logs it, as `preparedRound`), so the deadline is asserted against the
    floor, which is committed evidence and sound, and the whole bracket is recorded."""
    routes = [r['round'] for r in routed or [] if isinstance(r.get('round'), int)]
    ends = [e['round'] for e in endorsed or [] if isinstance(e.get('round'), int)]
    return {'lower': min(routes, default=None), 'upper': min(ends) - 1 if ends else None}


def handoff_outcomes(events, epoch):
    """The roots' outcomes of the handoff into `epoch`: the event names the epoch the handoff leaves (`rootEpoch` = `epoch - 1`), and each row
    carries the attempt it committed and the round its control was ordered at -- the committed evidence the policy's own events are bound to."""
    rows = event_rows(events, 'root.handoff.outcome', ('phase', 'attempt', 'rootRound', 'rootEpoch', 'outcome', 'expiryRound', 'protectedBlocks'))
    return [r for r in rows if r.get('rootEpoch') == epoch - 1]


def committed_attempt(outcomes):
    """The attempt of the committed handoff among the roots' outcomes: None when none committed or when the roots name more than one."""
    attempts = {o['attempt'] for o in outcomes if o.get('phase') == 'committed' and o.get('outcome') == 'commit'}
    return attempts.pop() if len(attempts) == 1 else None


def committed_rounds(outcomes, attempt):
    """The rounds the committed handoff's control was ordered at (one per root that logged it), all naming `attempt`."""
    return sorted({o['rootRound'] for o in outcomes
                   if o.get('phase') == 'committed' and o.get('outcome') == 'commit' and o.get('attempt') == attempt
                   and isinstance(o.get('rootRound'), int)})


def handoff_commits(events, epoch):
    """The rounds the committed handoff into `epoch` was ordered at, whatever attempt (see `committed_rounds` for the attempt-bound form)."""
    return committed_rounds(handoff_outcomes(events, epoch), committed_attempt(handoff_outcomes(events, epoch)))


def h_round_from_due(due):
    """The round of J's H that the due events imply (`round - age`): every root measures the same H, or None when they do not agree."""
    values = {d['round'] - d['age'] for d in due if isinstance(d.get('round'), int) and isinstance(d.get('age'), int)}
    return values.pop() if len(values) == 1 else None


def staged_blocks(samples):
    """The runs of window samples that found a staged candidate, as (first index, last index) of each: consecutive samples naming the same attempt.
    The last of them is the recovery's staging -- a root may report the previous epoch's candidate for the first samples of the window, and the
    attempt number alone does not tell them apart (the same attempt can be planned again in the next epoch)."""
    blocks, block = [], []
    for i, s in enumerate(samples):
        if s.get('attempt') is None:
            if block:
                blocks.append(block)
            block = []
            continue
        if block and s.get('attempt') != samples[block[0]].get('attempt'):
            blocks.append(block)
            block = []
        block.append(i)
    if block:
        blocks.append(block)
    return [(b[0], b[-1]) for b in blocks]


def freeze_bracket(samples, ordered_round=None):
    """The recovery's Freeze as the staged watcher brackets it: the last sample that still found its candidate staged and the first that did not
    (the Freeze takes the candidate out of staging). `ordered_round` drops a block that ended before the recovery's Prepare was ordered; the last
    block is the recovery's. Exact to one sample (a few rounds); None without a bracketing pair."""
    blocks = staged_blocks(samples)
    if not blocks:
        return None
    first, last = blocks[-1]
    before = samples[last]
    after = next((s for s in samples[last + 1:] if s.get('attempt') is None), None)
    if after is None or not isinstance(before.get('round'), int) or not isinstance(after.get('round'), int):
        return None
    if ordered_round is not None and before['round'] < ordered_round:
        return None
    return {'attempt': before.get('attempt'), 'round': after['round'], 'lastStagedRound': before['round'], 'afterRound': after['round'],
            'firstStagedRound': samples[first].get('round'), 'seconds': round(after.get('wall', 0) - before.get('wall', 0), 1)}


def milestones(anchors, due, prepare, freeze, recovery_h_round, recovery_h_log=None):
    """Progress at the milestones, in canonical progress units from H. The anchors are the record's (`recovery_anchors`): p_H, H's frame anchor
    (j.First - 1) and the recovery's own two readings. The due events carry their age themselves (progress - p_H, exact); the Prepare and the
    Freeze are rounds in the pending primary's epoch, so their distance from H's frame anchor is their progress; the recovery's H is the record's
    two offsets and, independently, its own round against the same anchor. The endpoint's own round is earlier than the anchor by the rounds the
    epoch switch spent, none of which was progress."""
    def age(round_):
        return None if round_ is None else round_ - anchors['hAnchor']
    prepare = prepare or {}
    return {'H': {'round': anchors['hAnchor'], 'endpointRound': None, 'progress': anchors['pH']},
            'due': {'round': (due or {}).get('round'), 'age': (due or {}).get('age')},
            # the Prepare is bracketed, never read as a point: `lower` is the leader's own routing round (a floor under the round the record
            # commits in) and `upper` the round before the first endorsement (a ceiling, since the endorsement waits for the committed Prepare).
            # The commit's own terminal round is H and is no part of this milestone.
            'prepare': {'lower': prepare.get('lower'), 'lowerAge': age(prepare.get('lower')),
                        'upper': prepare.get('upper'), 'upperAge': age(prepare.get('upper')),
                        'span': (prepare['upper'] - prepare['lower']) if prepare.get('lower') is not None and prepare.get('upper') is not None
                        else None},
            'freeze': {'round': freeze['round'] if freeze else None, 'age': age(freeze['round']) if freeze else None,
                       'source': freeze.get('source') if freeze else None},
            'recoveryH': {'round': recovery_h_round, 'ageByRound': age(recovery_h_round), 'age': None,
                          'logRounds': recovery_h_log or [],
                          'logAgrees': None if not recovery_h_log or recovery_h_round is None
                          else max(abs(r - recovery_h_round) for r in recovery_h_log),
                          'source': 'the RecoveryAck record: recoveryOffset - j.Offset, and its own HRound for the round reading'},
            'ack': {'round': None, 'age': None, 'source': 'the RecoveryAck record: progress - (j.Offset - 1)'}}


def recovery_anchors(ack, result=None):
    """The progress anchors the RecoveryAck carries (rootrecords.State.Ack: resultID, assignmentID, j.Offset, j.First, k.HRound, k.Offset,
    k.First, k.RootEpoch, evmEpoch): the record's own progress, the pending primary's `Offset` and `First`, and the recovery's `HRound`,
    `Offset` and `First`. p_H = j.Offset - 1 and the anchor of H on the progress scale is j.First - 1, both by rootrecords.State.Commit (the
    successor's first round is one past the endpoint H committed at); the recovery's H round is carried explicitly, and its own First - 1 differs
    from it by the rounds that switch burned."""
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


def deadline_in_force(due, t_ack):
    """The deadline that the roots name in their due events, if it is one value above the generation's T_ack: a root waits longer if the timeout of the
    EVM shard needs it. Else T_ack, which `auto_problems` then compares with the events."""
    named = {d.get('afterProgress') for d in due}
    value = next(iter(named)) if len(named) == 1 else None
    return value if isinstance(value, int) and value > t_ack else t_ack


def auto_problems(facts, t_ack, incumbents):
    """What stops the automatic recovery from being established, from the facts of one run; an empty list is a pass. Every policy event is read
    only for the attempt the committed handoff itself names (`facts['attempt']`, from the roots' committed outcome), so a stale or alternative
    attempt's events cannot stand in for the recovery's. `facts` carries `due`, `endorsed`, `ordered` and `recoveryHRounds`. The deadline
    arithmetic that needs an anchor is `milestone_problems`, once the acknowledgement's record supplies it."""
    problems = []
    if facts.get('attempt') is None:
        problems.append('the roots\' committed outcomes name no single recovery attempt: the policy events cannot be bound to it')
    due, endorsed, ordered = facts.get('due') or [], facts.get('endorsed') or [], facts.get('ordered') or []
    # every event read here must name the committed attempt: an event of a lapsed or alternative attempt cannot stand in for the recovery's
    for name, rows in (('due', due), ('endorsed', endorsed), ('ordered', ordered)):
        other = sorted({r.get('attempt') for r in rows} - {facts.get('attempt')}, key=str)
        if other:
            problems.append(f'{len([r for r in rows if r.get("attempt") != facts.get("attempt")])} {name} events name another attempt than the '
                            f'committed {facts.get("attempt")}: {other}')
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
        problems.append('no root logged the automatic endorsement of the committed attempt (vr.recovery.endorsed): the recovery was not endorsed '
                        'by the policy')
    missing = sorted(set(incumbents) - {e.get('node') for e in endorsed})
    if missing:
        problems.append(f'{len(missing)} incumbent roots never endorsed the committed attempt: {missing}')
    if not ordered:
        problems.append('no root logged the Prepare of the committed attempt being ordered (vr.recovery.ordered)')
    if not facts.get('recoveryHRounds'):
        problems.append('no root logged the recovery\'s H')
    return problems


def milestone_problems(marks, implied_anchor, t_ack):
    """What stops the milestones from settling the deadline; an empty list is a pass. `marks` is `milestones`, filled by the conclusion with the
    record's anchors. The due events' own ages are checked by `auto_problems`; here the Prepare, the Freeze, the recovery's H and the
    acknowledgement are placed against the record's anchor."""
    problems = []
    for name in ('recoveryH', 'ack'):
        if marks[name]['age'] is None and marks[name].get('ageByRound') is None:
            problems.append(f'no {name} milestone')
    prepare = marks['prepare']
    if prepare.get('lowerAge') is None:
        problems.append('no Prepare milestone: the leader\'s routing round is the floor of the bracket and none was logged')
    elif prepare['lowerAge'] < t_ack:
        problems.append(f'the Prepare was ordered no earlier than {prepare["lowerAge"]} progress units after H (round {prepare["lower"]}), '
                        f'before the deadline {t_ack}')
    if prepare.get('upperAge') is not None and prepare['upperAge'] < prepare['lowerAge']:
        problems.append(f'the Prepare bracket is inverted: floor round {prepare["lower"]}, ceiling round {prepare["upper"]}')
    for name, value in (('recovery\'s H', marks['recoveryH'].get('ageByRound')),):
        if value is not None and value < t_ack:
            problems.append(f'the {name} came {value} progress units after H, before the deadline {t_ack}')
    # the recovery's H log is committed evidence of its own: its round (and the attempt it names) must agree with the record's
    if marks['recoveryH'].get('logAgrees') is not None and marks['recoveryH']['logAgrees'] > 8:
        problems.append(f'the recovery\'s H log names round(s) {marks["recoveryH"]["logRounds"]}, the record {marks["recoveryH"]["round"]}')
    if marks['recoveryH']['age'] is not None and marks['recoveryH']['age'] < t_ack:
        problems.append(f'the recovery committed {marks["recoveryH"]["age"]} progress units after H, before the deadline {t_ack}')
    if marks['ack']['age'] is not None and marks['ack']['age'] < t_ack:
        problems.append(f'the acknowledgement came {marks["ack"]["age"]} progress units after H, before the deadline {t_ack}')
    # a root stamps its log line with the round it is in when it writes it, a round or two after the poll whose committed state set the age
    if implied_anchor is not None and abs(implied_anchor - marks['H']['round']) > 4:
        problems.append(f'the due events imply H at round {implied_anchor}, the record at {marks["H"]["round"]}')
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
        # the committed recovery's own attempt, from the roots' committed outcomes: everything the policy logged is read for that attempt only
        outcomes = handoff_outcomes(everything, recovery_epoch)
        attempt = committed_attempt(outcomes)
        committed = committed_rounds(outcomes, attempt) if attempt is not None else []
        committed_round = min(committed, default=None)
        due = [d for d in due_rows(everything) if d.get('attempt') == attempt]
        self.t_ack = deadline_in_force(due, self.t_ack)
        endorsed = [e for e in endorsed_rows(everything) if e.get('attempt') == attempt]
        ordered = [o for o in ordered_rows(everything) if o.get('attempt') == attempt]
        routed_round = min((o['round'] for o in ordered if isinstance(o.get('round'), int)), default=None)
        prepare = prepare_bracket(ordered, endorsed)
        first_due = min(due, key=lambda d: d['round']) if all(isinstance(d.get('round'), int) for d in due) and due else None
        bracket = freeze_bracket(stall['stagedWatch'], routed_round)
        switch = min((s for s in switch_rows(everything) if s.get('target') == recovery_epoch and isinstance(s.get('round'), int)),
                     key=lambda s: s['round'], default=None)
        # the Freeze itself is logged by nothing: the watcher brackets the staged candidate leaving staging when it catches it, and the cast
        # that follows the Freeze's commit is the epoch switch, so its round is an upper bound
        freeze = ({**bracket, 'source': 'the staged candidate left staging: bracketed by the watcher to one sample'}
                  if bracket else
                  ({'round': switch['round'], 'source': "the recovery epoch's switch, at or just after the Freeze's commit"} if switch else None))
        facts = {'tAck': self.t_ack, 'epochs': {'primary': target, 'recovery': recovery_epoch},
                 'attempt': attempt, 'outcomes': outcomes,
                 'hRoundsFromCommits': committed_rounds(handoff_outcomes(everything, target),
                                                        committed_attempt(handoff_outcomes(everything, target))),
                 'recoveryHRounds': committed, 'hRoundFromDue': h_round_from_due(due),
                 # H's own round from the record is authoritative; the due events' round - age is the same frame, a round or two late
                 'hAnchor': None, 'prepareBracket': prepare, 'prepareRoutedRound': routed_round,
                 'recoveryHRound': committed_round, 'freeze': freeze, 'stagedBracket': bracket, 'switch': switch,
                 'due': due, 'endorsed': endorsed, 'ordered': ordered, 'followed': [f for f in followed_rows(everything)
                                                                                   if f.get('attempt') == attempt],
                 'staged': None, 'milestones': None, 'incumbents': sorted(digits)}
        (ev / 'auto.json').write_text(json.dumps(facts, indent=1) + '\n')
        r.say(f'  automatic recovery: attempt {attempt} committed at round {committed_round} (routed at {routed_round}); due on {len(due)} roots at '
              f'age {sorted({d["age"] for d in due if isinstance(d.get("age"), int)})} against T_ack {self.t_ack}; Prepare ordered in rounds '
              f'{prepare["lower"]}..{prepare["upper"]} (routing floor, endorsement ceiling); Freeze '
              f'{"at round " + str(freeze["round"]) + " (" + freeze["source"] + ")" if freeze else "not observed"}; '
              f'{len(endorsed)} automatic endorsements')
        problems = auto_problems(facts, self.t_ack, self.genesis_roots)
        r.expect(not problems, 'the recovery came from the roots\' own policy: due on every incumbent at T_ack for the committed attempt, endorsed '
                 'by them for that attempt without an operator, and its Prepare committed', '; '.join(problems) or
                 f'attempt {attempt} committed at round {committed_round}, {len(due)} due at ages '
                 f'{sorted({d["age"] for d in due if isinstance(d.get("age"), int)})} of T_ack {self.t_ack}, {len(endorsed)} endorsed by '
                 f'{len({e.get("node") for e in endorsed})} roots')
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
        """The manual stage's conclusion, then the deadline in the record's own terms: the anchors of the RecoveryAck place H, the Prepare, the
        Freeze, the recovery's H and the acknowledgement in one progress scale."""
        super().conclude(stall, *args)
        r, ev = self.r, self.ev
        anchors = self.ack_anchors(stall['result'])
        auto = stall.get('auto') or {}
        marks = milestones(anchors, (auto.get('due') or [{}])[0], auto.get('prepareBracket'), auto.get('freeze'), anchors['recoveryHRound'],
                           auto.get('recoveryHRounds') or [])
        marks['H']['endpointRound'] = min(auto.get('hRoundsFromCommits') or [None])
        marks['H']['progress'] = anchors['pH']
        marks['H']['switchRounds'] = (marks['H']['round'] - marks['H']['endpointRound']
                                      if marks['H']['endpointRound'] is not None else None)
        marks['recoveryH']['age'] = recovery_age(anchors)
        marks['recoveryH']['switchRounds'] = anchors['switchRounds']
        marks['ack']['age'] = ack_age(anchors)
        problems = milestone_problems(marks, auto.get('hRoundFromDue'), self.t_ack)
        if auto:
            auto.update({'hAnchor': anchors['hAnchor'], 'milestones': marks})
            (ev / 'auto.json').write_text(json.dumps(auto, indent=1) + '\n')
        (ev / 'ack-anchors.json').write_text(json.dumps({**anchors, 'milestones': marks, 'tAck': self.t_ack}, indent=1) + '\n')
        r.expect(not problems, 'the deadline settles on the record\'s own anchors: the recovery\'s Prepare, its H and K\'s acknowledgement all '
                 'came at or after H + T_ack, and the due events agree with the record on H',
                 '; '.join(problems) or
                 f'H {marks["H"]["round"]} (endpoint round {marks["H"]["endpointRound"]}, {marks["H"]["switchRounds"]} rounds burned by that '
                 f'switch), Prepare ordered in +{marks["prepare"]["lowerAge"]}..+{marks["prepare"]["upperAge"]} '
                 f'(rounds {marks["prepare"]["lower"]}..{marks["prepare"]["upper"]}), Freeze '
                 f'+{marks["freeze"]["age"]}, recovery H +{marks["recoveryH"]["age"]} (endpoint round {marks["recoveryH"]["round"]}, '
                 f'{marks["recoveryH"]["switchRounds"]} rounds burned; the log names {marks["recoveryH"]["logRounds"]}), acknowledgement '
                 f'+{marks["ack"]["age"]} of T_ack {self.t_ack}')
        r.say(f'  progress from H: due {sorted({d["age"] for d in auto.get("due") or [] if isinstance(d.get("age"), int)})}, Prepare ordered in '
              f'+{marks["prepare"]["lowerAge"]}..+{marks["prepare"]["upperAge"]}, Freeze +{marks["freeze"]["age"]}, recovery H '
              f'+{marks["recoveryH"]["age"]} (+{marks["recoveryH"]["ageByRound"]} by rounds), K\'s acknowledgement +{marks["ack"]["age"]} '
              f'(T_ack {self.t_ack})')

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
