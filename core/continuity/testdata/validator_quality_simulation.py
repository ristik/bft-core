"""Finite, offline slot-model qualification of validator_quality_reference.

Root schedule port: leader/epoch_reputation.go, weighted.go and
types/leader_state.go (bootstrap and lag 4*n+4, last four of each 256-slot
period reserved for rotating recovery, otherwise newest carried-QC signer
set at or before the committed cutoff). EVM: storage/sharding.go selectLeader.
No network, keys, messages, or consensus process are operated here.
"""
import argparse
from bisect import bisect_right
from collections import Counter, deque
from dataclasses import dataclass
from fractions import Fraction as Q
from functools import lru_cache
from hashlib import sha256
import json
from math import gcd
from itertools import product

from validator_quality_reference import (
    Classes, Decision, Mode, Offer, Parameters, Row, Evidence, Sample, Seat,
    Turn, classify, cooldown, due, effective, fault, limits, mode,
    root_observations, select, share_distance, summarize, total, weight,
)


@lru_cache(maxsize=256)
def weighted_table(weights: tuple[tuple[int, int], ...]) -> tuple[int, ...]:
    """The deployed Weighted period, ties in canonical node order."""
    ordered = tuple(sorted(weights))
    w = sum(b for _, b in ordered)
    priorities = [0] * len(ordered)
    result = []
    for _ in range(w // gcd(*(b for _, b in ordered))):
        for i, (_, b) in enumerate(ordered):
            priorities[i] += b
        winner = max(range(len(ordered)), key=lambda i: priorities[i])
        result.append(ordered[winner][0])
        priorities[winner] -= w
    assert not any(priorities)
    return tuple(result)


class Reputation:
    def __init__(self, seats, start=1):
        self.seats = seats
        self.ids = tuple(sorted(s.identity for s in seats))
        self.start = start
        self.lag = 4 * len(seats) + 4
        self.rounds = [start - 1]
        self.voters = [None]
        self.all_weights = tuple((s.identity, s.weight) for s in seats)

    def leader(self, r):
        offset = r - self.start
        active = None
        if offset >= self.lag:
            t = offset - self.lag
            if t % 256 >= 252:
                return self.ids[(t // 256) % len(self.ids)]
            cutoff = r - self.lag
            if cutoff > self.rounds[-1]:
                return None  # ErrHistoryUnavailable
            active = self.voters[bisect_right(self.rounds, cutoff) - 1]
        table = weighted_table(self.all_weights if active is None else
                               tuple((i, b) for i, b in self.all_weights if i in active))
        return table[offset % len(table)]

    def commit(self, r, carried):
        self.rounds.append(r)
        self.voters.append(carried)
        # Keep the newest record at or below r-lag, as LeaderState.Next.
        keep = max(0, bisect_right(self.rounds, r - self.lag) - 1)
        if keep:
            self.rounds = self.rounds[keep:]
            self.voters = self.voters[keep:]


def evm_leader(ids, attempt, last_hash, first=False):
    """Genesis uses first ID; later TR uses (round + little-endian prefix) % n."""
    if first:
        return ids[0]
    offset = int.from_bytes(last_hash[:4], "little") if len(last_hash) >= 4 else 0
    return ids[((attempt + offset) % (1 << 64)) % len(ids)]


@dataclass(frozen=True)
class Case:
    name: str
    root_down: frozenset[int] = frozenset()
    evm_down: frozenset[int] = frozenset()
    late: frozenset[int] = frozenset()
    skip: frozenset[int] = frozenset()
    omit_collectors: frozenset[int] = frozenset()
    omit_member: int | None = None
    offers: int = 0
    slowdown: bool = False
    reapply: bool = False


def cases(n):
    dead = frozenset({1})
    f = n - (2 * n // 3 + 1)
    minority = frozenset(range(f))
    result = [
        Case("dead-no-applicant", dead, dead),
        Case("dead-working-applicant", dead, dead, offers=1),
        Case("dead-silent-applicant", dead | {n}, dead | {n}, offers=1, reapply=True),
        Case("dead-at-wrap", frozenset({n-1}), frozenset({n-1}), offers=1),
        Case("evm-only", evm_down=dead, offers=1),
        Case("root-always-late", late=dead, offers=1),
        Case("slow-recover", slowdown=True),
        Case("minority-omission", omit_collectors=minority, omit_member=n-1),
        Case("minority-skips", skip=minority, offers=1),
    ]
    if n >= 7:
        adjacent, separated = frozenset({1, 2}), frozenset({1, n-1})
        result += [
            Case("two-adjacent", adjacent, adjacent, offers=2),
            Case("two-separated", separated, separated, offers=2),
            Case("two-one-applicant", adjacent, adjacent, offers=1),
            Case("two-evm-only", evm_down=adjacent, offers=2),
        ]
    return result


def simulate(n, case, root_ms, evm_ms, seed=0, evaluations=6,
             params=Parameters()):
    """Optimistic committed-slot abstraction, not a network consensus run.

    One ordinary root slot per root_ms, success requires present proposer,
    following collector and quorum of timely votes. A missing collector can
    therefore suppress its predecessor. The model commits successful carriers
    immediately, so schedule cutoffs use their parent ancestry. EVM attempts
    resolve at the first new root progress after their nominal interval.
    Successful synthetic state hashes vary by seed/block, repeats preserve hash.
    Elect from the preceding certified EVM resolution, on both clocks.
    Handoffs with both ready quorums acknowledge immediately, with no delay.
    """
    roster = tuple(Seat(i) for i in range(n))
    offers = {i: Offer(Seat(i)) for i in range(n, n + case.offers)}
    cooldowns = {}
    deferred = {}
    counts = Counter()
    schedule = Reputation(roster)
    attempt = 1
    evm_hash = b""
    block_count = 0
    evm_slot = 0
    evm_first = True
    next_evm = evm_ms
    samples, roots, evms = deque(), deque(), deque()
    cert = None
    parent_qc = None
    anchor = (0, Q(0))
    evaluations_log = []
    epoch_round = 0
    global_progress = 0
    epoch_progress_base = 0
    removed = {}
    good_removed = []
    original_faults = (case.root_down | case.evm_down | case.late | case.skip) & set(range(n))
    # Stable independent EVM peer ordering, deterministic for each seed and identity.
    def shard_order():
        return tuple(sorted((s.identity for s in roster),
                            key=lambda i: sha256(f"shard:{seed}:{i}".encode()).digest()))
    shard = shard_order()
    # Slowdown ends after the first nominal due time; any subsequent lack of
    # coverage is observable at an actual certified evaluation.
    for now in range(root_ms, (evaluations + 3) * params.time_interval * 1000, root_ms):
        epoch_round += 1
        ids = frozenset(s.identity for s in roster)
        stalled = case.slowdown and 900_000 <= now < 1_300_000
        timely = ids - case.root_down - case.late
        if stalled:
            timely = frozenset()
        eligible_leaders = ids - case.root_down - case.skip
        leader = schedule.leader(epoch_round)
        collector = schedule.leader(epoch_round + 1)
        q = 2 * total(roster) // 3 + 1
        voters = timely
        if collector in case.omit_collectors and case.omit_member in voters:
            trial = voters - {case.omit_member}
            if weight(roster, trial) >= q:
                voters = trial
        if leader not in eligible_leaders or collector not in eligible_leaders or weight(roster, voters) < q:
            continue
        parent = schedule.rounds[-1]
        attributed = {epoch_round: leader}
        if 1 <= epoch_round - parent - 1 <= 4 * len(roster) + 4:
            attributed[epoch_round - 1] = schedule.leader(epoch_round - 1)
            assert attributed[epoch_round - 1] is not None
        roots.extend(root_observations(parent, epoch_round, attributed, len(roster)))
        if parent_qc is not None and epoch_round == parent + 1:
            samples.append(Sample(leader, parent_qc))
        schedule.commit(epoch_round, parent_qc)
        parent_qc = voters
        global_progress = epoch_progress_base + epoch_round
        horizon = 2 * len(roster) * params.window
        while len(samples) > len(roster) * params.window:
            samples.popleft()
        while roots and roots[0].slot <= epoch_round - horizon:
            roots.popleft()
        if now < next_evm:
            continue
        if weight(roster, ids - case.evm_down) <= total(roster) // 2:
            continue
        this_leader = evm_leader(shard, attempt, evm_hash, evm_first)
        evm_first = False
        success = this_leader not in case.evm_down
        evm_slot += 1
        attempt += 1
        next_evm = now + evm_ms
        evms.append(Turn(evm_slot, this_leader, success))
        while evms and evms[0].slot <= evm_slot - horizon:
            evms.popleft()
        # The block consumes the previously certified origin/record. The
        # current attempt becomes an observation only in its resulting UC.
        new_roster = None
        if success:
            block_count += 1
            evm_hash = sha256(f"state:{seed}:{block_count}".encode()).digest()
            if cert is not None and due(cert[0], cert[1], anchor, params):
                progress, certified_time, snapshot = cert
                evidence = summarize(roster, *snapshot, params)
                anchor = progress, certified_time
                if case.reapply:
                    for i, (p_due, t_due, seat) in tuple(cooldowns.items()):
                        if progress >= p_due and certified_time >= t_due:
                            offers[i] = Offer(seat, (progress, 0))
                            del cooldowns[i]
                for i, (evaluation, offer) in tuple(deferred.items()):
                    if len(evaluations_log) + 1 >= evaluation:
                        offers[i] = offer
                        del deferred[i]
                classes = classify(roster, evidence, params)
                proposal = select(roster, classes, tuple(offers.values()), params)
                after = frozenset(s.identity for s in proposal.seats)
                changed = proposal.seats != roster
                ready = weight(proposal.seats, after - case.root_down - case.late) >= 2 * total(proposal.seats) // 3 + 1
                ready = ready and weight(proposal.seats, after - case.evm_down) > total(proposal.seats) // 2
                outcome = "ack" if changed and ready else "reject" if changed else "unchanged"
                entry = dict(time=str(certified_time), progress=progress,
                             mode=proposal.mode.value, outcome=outcome,
                             H=sorted(classes.healthy), P=sorted(classes.poor),
                             D=sorted(classes.silent), N=sorted(classes.unmeasured),
                             samples=evidence.samples, qualifying=evidence.qualifying_weight,
                             departures=list(proposal.departures) if outcome == "ack" else [],
                             candidate=sorted(after), seats=sorted(ids),
                             rows={i: [r.included, str(r.lower), str(r.upper), r.root_attempts,
                                       r.root_successes, r.evm_attempts, r.evm_successes]
                                   for i, r in evidence.rows.items()})
                evaluations_log.append(entry)
                if outcome == "ack":
                    for i, reason in proposal.departures:
                        removed.setdefault(i, len(evaluations_log))
                        if i not in case.root_down | case.evm_down | case.late | case.skip:
                            good_removed.append(i)
                        if reason == "service":
                            counts[i] += 1
                            dp, dt = cooldown(counts[i], params)
                            seat = next(s for s in roster if s.identity == i)
                            cooldowns[i] = (global_progress + dp, Q(now, 1000) + dt, seat)
                    for i in after:
                        offers.pop(i, None)
                    new_roster = proposal.seats
                elif outcome == "reject":
                    # One evaluation deferral for proposed newcomers. Keep
                    # their offers, but omit on exactly the following attempt.
                    for i in after - ids:
                        offer = offers.pop(i, None)
                        if offer is not None:
                            deferred[i] = (len(evaluations_log) + 2, offer)
        if new_roster is not None:
            roster = new_roster
            schedule = Reputation(roster)
            epoch_progress_base = global_progress
            epoch_round = 0
            samples, roots, evms = deque(), deque(), deque()
            parent_qc, evm_slot = None, 0
            attempt += 1  # reconfiguration TR, no scored EVM turn
            shard = shard_order()
            anchor = (global_progress, Q(now, 1000))
        cert = (global_progress, Q(now, 1000),
                (tuple(samples), tuple(roots), tuple(evms), epoch_round, evm_slot))
        if len(evaluations_log) >= evaluations:
            break
    return dict(n=n, scenario=case.name, root_ms=root_ms, evm_ms=evm_ms, seed=seed,
                evaluations=evaluations_log,
                original_out={i: removed.get(i) for i in sorted(original_faults)},
                healthy_removed=good_removed, final=sorted(s.identity for s in roster),
                hold_count=sum(e["mode"] == Mode.HOLD.value for e in evaluations_log))


def classes_for(seats, bad=(), silent=(), unknown=(), healthy=None):
    ids = {s.identity for s in seats}
    poor = frozenset(bad)
    return Classes(frozenset(ids - poor - set(unknown) if healthy is None else healthy),
                   poor, frozenset(silent), frozenset(unknown), {i: 1 for i in poor})


def arithmetic():
    """Rebuild the unit-loss table by applying the actual mode/trial limits."""
    sizes = [4, 5, 7, 10, 13, 16]
    table, fixed = [], []
    for n in sizes:
        old = tuple(Seat(i) for i in range(n))
        f = fault(old)
        routine, repair, rc, ec = [], [], [], []
        for d in range(1, n):
            dead = set(range(d))
            candidate = tuple(s for s in old if s.identity not in dead) + tuple(Seat(n+i) for i in range(d))
            cl = classes_for(old, dead, dead)
            if not structural_only(old, candidate, Mode.ROUTINE):
                routine.append(d)
            if d <= f and not structural_only(old, candidate, Mode.REPAIR):
                repair.append(d)
            if d <= f:
                m = mode(old, cl)
                result = select(old, cl, tuple(Offer(Seat(n+i)) for i in range(d)))
                if not dead & {s.identity for s in result.seats}:
                    (rc if m == Mode.ROUTINE else ec).append(d)
        table.append([n, 2*n//3+1, f, max(routine, default=0), max(repair, default=0),
                      max(rc, default=0), max(ec, default=0)])
        if n in (4, 5, 7):
            # Two skipped slots per period: absent member 1 and predecessor 0.
            leaders = {r: r % n for r in range(3*n)}
            committed = [r for r in range(3*n) if leaders[r] not in {0, 1}]
            terms = [t for a, b in zip(committed, committed[1:])
                     for t in root_observations(a, b, leaders, n) if n <= t.slot < 2*n]
            pairs = sum(n <= b < 2*n and b == a+1 for a, b in zip(committed, committed[1:]))
            fixed.append([n, sum(t.success for t in terms),
                          sum(not t.success and t.member == 0 for t in terms),
                          sum(not t.success and t.member == 1 for t in terms), pairs])
    # The paper also describes two adjacent losses and a missing predecessor.
    leaders = {r: r % 7 for r in range(21)}
    committed = [r for r in range(21) if leaders[r] not in {0, 1, 2}]
    adjacent = [t for a, b in zip(committed, committed[1:])
                for t in root_observations(a, b, leaders, 7) if 7 <= t.slot < 14]
    adjacent_counts = [sum(t.success for t in adjacent),
                       sum(not t.success and t.member == 2 for t in adjacent),
                       sum(7 <= b < 14 and b == a+1 for a, b in zip(committed, committed[1:]))]
    five = tuple(Seat(i) for i in range(5))
    # Exact summary of the paper's fully covered five-seat example.
    h = Row(40, Q(1), Q(1), 8, 8, 0, 8, 8)
    d = Row(0, Q(0), Q(0), 0, 0, 0, 6, 0)
    poor = Row(40, Q(1), Q(1), 8, 3, 2, 8, 8)
    c = classify(five, Evidence(40, 4, {0: h, 1: h, 2: h, 3: d, 4: poor}))
    example5 = select(five, c, ())
    replacement = five[:3] + (five[4], Seat(5))
    sixteen = tuple(Seat(i) for i in range(16))
    cl16 = classes_for(sixteen)
    tie = select(sixteen, cl16, (Offer(Seat(16)),))
    larger = select(sixteen, cl16, (Offer(Seat(16, 6)),))
    unequal = tuple(Seat(i, b, b) for i,b in enumerate((2,2,2,1,1)))
    smaller = tuple(Seat(i, s.principal, 1) for i,s in enumerate(unequal) if i != 0)
    costs = []
    for n,p in ((4,16),(16,16),(64,64)):
        pair = 272 + 18*(n+p)
        costs.append([n,2*n*(n+1),pair,60000+6000*n+16*pair])
    return dict(loss_table=table, fixed_rotation=fixed, adjacent_seven=adjacent_counts, costs=costs,
                five=dict(H=sorted(c.healthy), P=sorted(c.poor), D=sorted(c.silent),
                          mode=example5.mode.value, shrink=[s.identity for s in example5.seats],
                          replacement_errors=limits(five,replacement,c,Mode.REPAIR)),
                sixteen=dict(tie_unchanged=tie.seats==sixteen,
                             weights=[s.weight for s in larger.seats],
                             delta=str(share_distance(sixteen,larger.seats)),
                             k=2*total(larger.seats)//3+1,F=fault(larger.seats)),
                unequal_shrink=limits(unequal,smaller,classes_for(unequal,{0}),Mode.ROUTINE),
                return_six=limits(tuple(Seat(i) for i in range(6)),
                                  tuple(Seat(i) for i in range(7)),
                                  classes_for(tuple(Seat(i) for i in range(6))),Mode.ROUTINE),
                acknowledged_shrink=limits(tuple(Seat(i) for i in range(7)),
                                           tuple(Seat(i) for i in range(6)),
                                           classes_for(tuple(Seat(i) for i in range(7)),{6}),Mode.ROUTINE))


def structural_only(old, new, m):
    from validator_quality_reference import structural
    return structural(old, new, m, Parameters())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arithmetic", action="store_true")
    parser.add_argument("--sizes", type=int, nargs="+", default=[4,5,7,10,16])
    parser.add_argument("--scenario", action="append")
    parser.add_argument("--seeds", type=int, default=1)
    parser.add_argument("--evaluations", type=int, default=6)
    args = parser.parse_args()
    if args.arithmetic:
        print(json.dumps(arithmetic(), indent=2))
        return
    for n, root_ms, evm_ms, seed in product(args.sizes, (500,2000), (1000,10000), range(args.seeds)):
        for scenario in cases(n):
            if args.scenario and scenario.name not in args.scenario:
                continue
            print(json.dumps(simulate(n, scenario, root_ms, evm_ms, seed, args.evaluations)), flush=True)


if __name__ == "__main__":
    main()
