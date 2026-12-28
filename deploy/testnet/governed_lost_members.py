"""Six governed elections on one disposable six-validator generation.

If validator 5 completed a turn before it stopped, the first election
records the outage and the next one must establish silence.

Votes are in directory order here. Certified data uses staking ID order.

1. With (16,10,10,10,10,10), validator 5 goes offline. Removing it
   would leave (13,10,10,10,10). Two tens fit the old allowance of
   21 and exceed the new 17. The recorded refusal marks the voter.
2. Validator 5 returns. Top-ups for 2 and 3 give (20,15,15,10,10,10).
   The raisers cost 20 but would count for 30 against the new 26.
   The former rule stopped at 11 each. The new rule counts 20.
3. Validator 6 goes offline. The new roster would be (16,15,15,10,10).
   A 15 and a 10 cost 25 against 26, exceeding the new 21. Refusal.
4. The second silence reduces the budget to 16. Validator 6 leaves.
5. Validator 2 requests retirement. Four tens would have allowance 13.
   Two tens cost 20 against 21. The refusal records the wait.
6. The exit reduces the budget to 6. The four remaining voters certify.
"""
from itertools import combinations
import json
import subprocess
import time

import governed_rehearsal
import pos_owner
import vr_genesis
import vr_recover
from vr_contracts import VR_REGISTRY
from vr_weighted_roster import DepartureWatch, assert_weights, frozen_members

UNITS = (2, 1, 1, 1, 1, 1)
CADENCE = {'rounds': 150, 'ucSeconds': 300}
RAISERS = (2, 3)
LEAVER, RETURNING, DEAD = 2, 5, 6
VOTE = vr_genesis.QUALITY_VOTE_UNIT
# Decode the seats and queue too. An unchanged committee alone cannot
# establish a refusal or tell us whether an applicant was available.
ASSESSMENT = (governed_rehearsal.ASSESSMENT[:-1]
              + ',(uint64,uint64,uint64,uint64,bytes32,bytes32,bytes32,bytes32,address,bytes32,uint256)[]'
              + ',((uint64,uint64,uint256,bytes32,bytes32,bytes32,(uint64,uint64),bool,bool,(uint64,uint64),'
              + 'uint64,uint256,uint256,bool)[],(uint64,uint64,uint64,uint64,bytes32)[],uint16,uint16))')
STATUS = ('ubft', 'validator', 'status', '--home', '/participant', '--no-keys', '--quality-profile', '1',
          '--sample', '0s')
EXIT_TEXT = 'exit wait complete. Eligible without a replacement in Routine'
DEAD_TEXT = 'marked dead at this member’s last complete election measurement'


def require_profile(r):
    governed_rehearsal.require_profile(r, CADENCE, validators=len(UNITS))
    plan = vr_genesis.genesis_plan(r.gen)
    stakes = sorted(int(i['principal']) for i in plan['identities'])
    if (stakes != sorted(u * vr_genesis.POS_BOND_UNIT for u in UNITS)
            or int(plan['pos']['bondUnit']) != VOTE or r.joiners or r.manual_vr_publication):
        raise ValueError('lost-members requires six genesis voters, automatic publication and no applicants')


def effective(stakes):
    """Voting units after the stake ceiling and the one-quarter share cap."""
    units = {i: min(20, amount // VOTE) for i, amount in stakes.items()}
    ceiling = max(c for c in range(1, max(units.values()) + 1)
                  if 4 * c <= sum(min(c, v) for v in units.values()))
    return {i: min(v, ceiling) for i, v in units.items()}


def groups(old, new, lost=(), *, legacy=False):
    """Enumerate whole groups, including the empty one, independently of selection."""
    budget = (sum(old.values()) - 1) // 3
    if not legacy:
        budget = max(0, budget - sum(old[i] for i in lost))
    limit = (sum(new.values()) - 1) // 3
    for n in range(1, len(new) + 1):
        for members in combinations(new, n):
            cost = sum(old[i] for i in members)
            value = sum(new[i] if legacy else min(old[i], new[i]) for i in members)
            if cost <= budget and value > limit:
                return dict(members=members, cost=cost, value=value, budget=budget, limit=limit)
    return None


def trial(old, stakes, departed=None, *, waited=False):
    """The one proposed change, with no entrants. Check all the other
    applicable limits before attributing a refusal to the group rule."""
    survivors = {i: amount for i, amount in stakes.items() if i != departed}
    if not 4 <= len(survivors) <= 16:
        raise ValueError('the trial violates a separate committee limit')
    new = effective(survivors)
    w, v = sum(old.values()), sum(new.values())
    if (len(old) - len(new) > min(len(old), len(new)) // 4
            or 3 * sum(old[i] for i in new) <= 2 * w or 4 * max(new.values()) > v
            or 2 * sum(abs(old[i] * v - new.get(i, 0) * w) for i in old) > w * v):
        raise ValueError('the trial violates a separate committee limit')
    lost = (departed,) if waited else ()
    return new, groups(old, new, lost), groups(old, new, legacy=True)


def check_measurement(before, after, data, stakes, *, silent=None, outage=None, leaving=None, departed=None):
    """Require the actual ordered election, including the exact refusal code."""
    exists, a, evidence, seats, queue = data
    last = after['lastAssessment']
    ids = [s['id'] for s in before['seats']]
    old = {s['id']: s['weight'] for s in before['seats']}
    expected = effective({i: stake for i, stake in stakes.items() if i != departed})
    installed = {s['id']: s['weight'] for s in after['seats']}
    prior = before['lastAssessment']
    epoch = int(installed != old)
    absent = outage if outage is not None else silent
    mask = 1 << ids.index(absent) if absent is not None else 0
    silent_mask = mask if silent is not None else 0
    why = [0 if i != departed else 5 if i == leaving else 4 for i in ids]
    if (not exists or not last or last['attempt'] != (prior['attempt'] if prior else 0) + 1
            or int(a[0]) != last['attempt'] or not int(a[1], 16) or a[1] != last['resultId']
            or a[2] != before['assignmentId'] or evidence[8] != before['assignmentDigest']
            or last['assignmentId'] != a[2] or last['assignmentDigest'] != evidence[8]
            or last['evaluatedSeats'] != len(ids) or last['samples'] != int(evidence[10])
            or last['collectorWeight'] != int(evidence[11])
            or int(evidence[5]) != before['rootEpoch'] or int(evidence[6]) != before['shardEpoch']
            or any(int(t) < int(before[key]) for t, key in zip(a[3], ('dueProgress', 'dueTime'), strict=True))):
        raise ValueError('missing or out-of-order assessment of the preceding assignment')
    if (not after['acknowledged'] or not after['caughtUp'] or not after['operational']
            or (after['assignmentId'] != before['assignmentId']) != bool(epoch)
            or (after['assignmentDigest'] != before['assignmentDigest']) != bool(epoch)
            or after['rootEpoch'] != before['rootEpoch'] + epoch
            or after['shardEpoch'] != before['shardEpoch'] + epoch
            or installed != expected or len(installed) != len(after['seats'])
            or any(s['rawWeight'] != s['weight'] for s in after['seats'])
            or any(int(s['principal']) != stakes[s['id']] or s['generation'] != 1 for s in after['seats'])):
        raise ValueError(f'wrong installed committee: {installed}, expected {expected}')
    if ([(int(s[0]), int(s[2])) for s in seats] != list(old.items())
            or any(int(s[1]) != 1 or int(s[3]) != int(s[2]) for s in seats)
            or [int(o[0]) for o in queue[0]] != ids or queue[1] or int(queue[2]) or int(queue[3])
            or {int(o[0]) for o in queue[0] if o[8]} != ({leaving} if leaving is not None else set())
            or any(int(o[2]) != stakes[int(o[0])] or int(o[1]) != 1 for o in queue[0])):
        raise ValueError('the evaluated queue differs from the incumbents and their requests')
    rows = evidence[-1]
    classes = list(map(int, a[-2]))
    # The first leader after genesis has no fresh root receipt yet and passes on
    # its round. With under eight turns in the first election that one round
    # leaves it neither healthy nor poor.
    first_round = 0
    if last['attempt'] == 1:
        first_round = sum(1 << j for j, row in enumerate(rows) if j < len(ids) and not mask >> j & 1
                          and int(row[8]) < before['turns'] and int(row[8]) - int(row[9]) == 1)
        if first_round.bit_count() > 1:
            raise ValueError('more than one live voter missed a turn in the first election')
    if (last['mode'] != 'Routine' or int(a[8]) != 1
            or int(evidence[9]) != len(ids) or int(evidence[10]) != len(ids) * before['turns']
            or len(rows) != len(ids)
            or 2 * int(evidence[11]) <= sum(old.values()) or int(evidence[12])
            or any(int(row[8]) < before['turns'] // 2 for row in rows)
            or classes[0] | first_round != ((1 << len(ids)) - 1) ^ mask or classes[0] & first_round
            or classes[1:4] != [mask, 0, silent_mask]):
        raise ValueError(f'incomplete or unexpected service measurement: {classes}')
    if outage is not None:
        row = rows[ids.index(outage)]
        if (silent is not None or last['attempt'] != 1 or leaving is not None or departed is not None
                or classes[4:] != [mask, 0, mask] or any(int(row[j]) for j in (0, 6))
                or not 0 < int(row[9]) <= int(row[8])):
            raise ValueError('unexpected service during the initial outage')
    if silent is not None:
        row = rows[ids.index(silent)]
        if any(int(row[j]) for j in (0, 6, 9)) or (sum(old.values()) - 1) // 3 - old[silent] < min(old.values()):
            raise ValueError('the absent voter was not silent in Routine')
    outcome = (2, 0) if epoch else (3, 3)
    if ((last['outcome'], last['reason']) != outcome or tuple(map(int, a[9:11])) != outcome
            or list(map(int, a[-1])) != why):
        raise ValueError(f'expected outcome and reason {outcome} with departures {why}, got {a[9:11]} and {a[-1]}')
    return installed


class Rehearsal:
    def __init__(self, r):
        self.r = r
        self.rec = vr_recover.Recovery(r, 1)
        self.ev = r.evidence / 'lost-members'
        self.ev.mkdir(exist_ok=True)
        self.seats = {}
        for member in r.members():
            ident, owner, root, evm = vr_recover.genesis_identity(r.gen, member)
            self.seats[member] = dict(ident=ident, owner=owner, root=root, evm=evm)
        self.stakes = {s['ident']: u * vr_genesis.POS_BOND_UNIT for s, u in zip(self.seats.values(), UNITS, strict=True)}
        self.started = time.monotonic()
        self.deadline = self.started + 3150
        self.observed = set()

    def record(self, name, data):
        (self.ev / name).write_text(json.dumps(data, indent=2) + '\n')

    def timing(self, event):
        elapsed = round(time.monotonic() - self.started, 3)
        with (self.ev / 'timing.jsonl').open('a') as log:
            log.write(json.dumps(dict(event=event, elapsed=elapsed)) + '\n')
        self.r.say(f'lost-members {elapsed:.3f}s {event}')

    def identity(self, member):
        return self.seats[member]['ident']

    def status(self, member=1, *, text=False):
        args = (*STATUS, '--id', str(self.identity(member)))
        result = self.r.exec_in('participant1', *args, *(() if text else ('--json',)), timeout=45)
        if text:
            return result
        report = json.loads(result)
        with (self.ev / 'status.jsonl').open('a') as log:
            log.write(json.dumps(report) + '\n')
        if report['id'] != self.identity(member) or not report.get('quality') or report.get('unknown'):
            raise ValueError('the status reader did not resolve the requested identity')
        return report

    def wait(self, label, probe, seconds=540):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('lost-members stage exceeded its time budget')
        self.timing(f'waiting for {label}')
        result = self.r.wait(label, probe, min(remaining, seconds), every=5)
        self.timing(label)
        return result

    def mark(self, member, name, *, silent=False, waited=False):
        report = self.status(member)
        self.record(f'{name}-status.json', report)
        text = self.status(member, text=True)
        self.r.keep_redacted(self.ev / f'{name}-status.txt', text)
        offer = report['quality']['identityOffer']
        self.r.expect(report['member'] == (self.identity(member) in self.stakes)
                      and offer['id'] == self.identity(member) and offer['generation'] == 1
                      and offer.get('silentMarked', False) == silent and offer.get('exitWaited', False) == waited
                      and (DEAD_TEXT in text) == silent and (EXIT_TEXT in text) == waited
                      and (not waited or offer['exitPending']), f'validator{member} shows its election marks in status')

    def raise_stake(self, member):
        r, rec, s = self.r, self.rec, self.seats[member]
        home = rec.home(member, 'raise-operator')
        auth = vr_recover.authority_dir(r.gen, rec.compose, member)
        amount, old = 5 * VOTE, self.stakes[s['ident']]
        r.wait_receipt_block(r.funder_send(s['owner'], amount + 10**18), validator=member)
        done = rec.cli(member, home, 'validator', 'top-up', '--amount', str(amount), '--expected-principal',
                       str(old), mounts=[(auth, '/home/authority:ro')])
        r.keep_redacted(self.ev / f'validator{member}-top-up.log', done.stdout + done.stderr)
        report = rec.status(member, home, auth, sample='0s')
        self.record(f'validator{member}-top-up-status.json', report)
        paid = report['stake']
        r.expect('sent: 0x' in done.stdout and int(paid['live']) == old + amount
                 and int(paid['installed']['principal']) == old and paid['installed']['weight'] == 10,
                 f'validator{member} added 50 UCT with ten votes still installed')
        self.stakes[s['ident']] += amount

    def transition(self, member, action, watch):
        label = f'validator{member}-{action}'
        self.timing(f'{label} requested')
        try:
            done = self.rec.dc(action, *watch.services, timeout=120)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            self.r.keep_redacted(self.ev / f'{label}.log', f'{error}\n{error.stdout}\n{error.stderr}')
            raise
        self.r.keep_redacted(self.ev / f'{label}.log', f'{action} {watch.services}\n{done.stdout}\n{done.stderr}')
        self.timing(label)

    def stop(self, member):
        # The signing authority stays live as required by the package. Stop
        # every service that can vote, produce a block or publish a proof.
        watch = DepartureWatch(self.rec, member, self.ev / f'validator{member}-outage.jsonl',
                               parts=('participant', 'root', 'shard', 'ureth'))
        watch.check('before stop')
        self.transition(member, 'stop', watch)
        watch.stopped()
        return watch

    def assessment(self, report):
        block = hex(report['block'])
        data = self.r.ureth(1, 'eth_call', [{'to': VR_REGISTRY, 'data': self.r.cast_run('calldata', 'lastAssessment()')},
                                            block])
        attempt = report['quality']['lastAssessment']['attempt']
        self.record(f'{attempt}-assessment-raw.json', dict(block=block, data=data))
        decoded = json.loads(self.r.cast_run('abi-decode', ASSESSMENT, data, '--json'))
        if isinstance(decoded, dict):
            decoded = decoded['data']
        self.record(f'{attempt}-assessment.json', decoded)
        return decoded

    def election(self, label, before, *, silence=None, leaving=None, departed=None, watch=None,
                 initial_outage=False):
        r = self.r
        previous = before['lastAssessment']
        attempt = (previous['attempt'] if previous else 0) + 1
        old = {s['id']: s['weight'] for s in before['seats']}
        changed = departed is not None or effective(self.stakes) != old

        def ready():
            q = (report := self.status())['quality']
            a = q['lastAssessment']
            if a and a['attempt'] not in self.observed:
                self.record(f"{a['attempt']}-observed.json", report)
                self.assessment(report)
                self.observed.add(a['attempt'])
                self.timing(f"assessment {a['attempt']} recorded")
            if (a and a['attempt'] >= attempt and q['acknowledged'] and q['caughtUp']
                    and (a['attempt'] > attempt or a['outcome'] != 2 or q['rootEpoch'] > before['rootEpoch'])):
                return report
            return None

        report = self.wait(label, ready)
        after = report['quality']
        evidence = dict(before=before, after=after, block=report['block'])
        try:
            decoded = self.assessment(report)
        except Exception:
            self.record(f'{attempt}-{label}.json', evidence)
            raise
        outage = None
        if initial_outage:
            ids = [s['id'] for s in before['seats']]
            if int(decoded[2][-1][ids.index(silence)][9]):
                outage, silence = silence, None
                label = 'returning-outage'
        path = f'{attempt}-{label}.json'
        evidence.update(assessment=decoded)
        self.record(path, evidence)
        if watch:
            watch.stopped()
        r.expect(report.get('openOutput') is None, 'no unresolved candidate remains after the election')
        installed = check_measurement(before, after, decoded, self.stakes, silent=silence, outage=outage,
                                      leaving=leaving, departed=departed)
        if outage is not None:
            # No removal was proposed. Keep the same outage through the
            # next assessment, whose interval starts after the stop.
            self.mark(RETURNING, label)
            return self.election('returning-marked', after, silence=outage, watch=watch)
        candidate = departed if changed else silence or leaving
        proposed, blocked, legacy = trial(old, self.stakes, candidate, waited=departed is not None)
        r.expect(legacy and (blocked is None if changed else blocked is not None),
                 f'{label} agrees with the independent group calculation', str(legacy))
        if changed:
            r.expect(installed == proposed, 'the proposed votes became effective at handoff')
        calculation = dict(candidate=candidate, proposed=proposed, blocked=blocked, legacy=legacy)
        evidence.update(calculation=calculation)
        self.record(path, evidence)
        if changed:
            result = after['lastAssessment']['resultId']
            frozen = frozen_members(r.view_text(self.rec.deployment['election'],
                                                'frozenMembers(bytes32)((uint64,uint64,uint64,uint64,bytes32)[])',
                                                result, block=hex(report['block'])))
            trust = json.loads(self.rec.fetch('root1', 'q3', 'trust-base', '--root-rpc', self.rec.root_rpc,
                                             '--epoch', str(after['rootEpoch'])))
            conf = json.loads(self.rec.fetch('root1', 'q3', 'shard-conf', '--root-rpc', self.rec.root_rpc,
                                            '--epoch', str(after['shardEpoch'])))
            seats = [dict(s, weight=installed[s['ident']]) for s in self.seats.values() if s['ident'] in installed]
            evidence.update(frozen=frozen, trust=trust, shard=conf)
            self.record(path, evidence)
            assert_weights(r, seats, frozen, trust, conf)
        return after

    def run(self):
        r = self.r
        before = self.wait('acknowledged genesis', lambda: q if (q := self.status()['quality'])['acknowledged']
                           and q['caughtUp'] else None, 180)
        self.record('genesis.json', before)
        r.expect(before['rootEpoch'] == 1 and not before['lastAssessment'] and before['operational']
                 and before['regular'] == before['emergencyMinimum'] == CADENCE
                 and {s['id']: s['weight'] for s in before['seats']} == effective(self.stakes)
                 and all(int(s['principal']) == self.stakes[s['id']] for s in before['seats']),
                 'the first election starts with the planned six voters')
        leaving, returning, dead = map(self.identity, (LEAVER, RETURNING, DEAD))
        self.wait('the temporary departure signed at genesis',
                  lambda: self.rec.verified_uc(1, before['rootEpoch'], signer=self.seats[RETURNING]['root']), 90)
        watch = self.stop(RETURNING)
        stopped = self.status()['quality']
        self.record('returning-stopped.json', stopped)
        r.expect(not stopped['lastAssessment'] and stopped['lastAttempt'] == before['lastAttempt'],
                 'the returning validator stopped before the first assessment')
        refused = self.election('returning-marked', before, silence=returning, watch=watch, initial_outage=True)
        self.mark(RETURNING, 'returning-marked', silent=True)
        self.transition(RETURNING, 'start', watch)

        def signed_again():
            uc = self.rec.verified_uc(1, before['rootEpoch'], signer=self.seats[RETURNING]['root'])
            return uc and uc['rootRound'] > refused['lastAssessment']['authorizedRound']

        self.wait('the returning voter signs again', signed_again, 150)
        for member in RAISERS:
            self.raise_stake(member)
        raised = self.election('raise', refused)
        self.mark(RETURNING, 'returning-cleared')
        self.wait('the departing validator signed after the raise',
                  lambda: self.rec.verified_uc(1, raised['rootEpoch'], signer=self.seats[DEAD]['root']), 90)
        watch = self.stop(DEAD)
        marked = self.election('dead-marked', raised, silence=dead, watch=watch)
        self.mark(DEAD, 'dead-marked', silent=True)
        removed = self.election('dead-removed', marked, silence=dead, departed=dead, watch=watch)
        del self.stakes[dead]
        self.mark(DEAD, 'dead-removed')
        pos_owner.retire(self.rec)
        refused = self.election('exit-refused', removed, leaving=leaving, watch=watch)
        self.mark(LEAVER, 'exit-refused', waited=True)
        final = self.election('exit', refused, leaving=leaving, departed=leaving, watch=watch)
        del self.stakes[leaving]
        self.mark(LEAVER, 'exit-removed')
        r.expect(len(final['seats']) == 4 and returning in {s['id'] for s in final['seats']},
                 'the returning voter stayed and the continuously absent voter left')
        self.wait('a certified block with the final four voters',
                  lambda: self.rec.verified_uc(1, final['rootEpoch'], signer=self.seats[RETURNING]['root']), 120)
        watch.stopped()


def run(r):
    require_profile(r)
    Rehearsal(r).run()
