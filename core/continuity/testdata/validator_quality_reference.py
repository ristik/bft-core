"""Service elections and continuity, including phased mandatory departures.

Synthetic integer identities stand for lexicographically ordered stable IDs.
All ratios use Fraction. Only committed observations enter this module.
A separate simulation supplies observations using the implementation schedules.
"""
from collections import Counter
from dataclasses import dataclass, replace
from fractions import Fraction as Q
from enum import Enum
from typing import Iterable


@dataclass(frozen=True)
class Parameters:
    minimum: int = 4
    maximum: int = 16
    weight_limit: int = 65536
    bond_unit: int = 1
    max_voting_stake: int | None = None

    @property
    def voting_cap(self):
        return 2 * self.bond_unit if self.max_voting_stake is None else self.max_voting_stake

    cap: Q = Q(1, 4)
    window: int = 8
    collector_min: int = 4
    turn_min: int = 4
    poor: Q = Q(1, 2)
    healthy: Q = Q(7, 8)
    turnover: Q = Q(1, 4)
    distance: Q = Q(1, 2)
    non_silent_removals: int = 1
    progress_interval: int = 600
    time_interval: int = 1200
    cooldown_first: int = 2
    cooldown_max: int = 8
    min_bond: int | None = None

    @property
    def fine(self):
        return (self.bond_unit, self.min_bond, self.voting_cap) == (10**19, 10**20, 2 * 10**20)


@dataclass(frozen=True)
class Seat:
    identity: int
    principal: int = 1
    weight: int = 1
    binding: int = 0
    allocation: int | None = None  # voting units, never the locked principal

    @property
    def authority(self):
        return self.identity, self.binding


@dataclass(frozen=True)
class Offer:
    seat: Seat
    position: tuple[int, int] = (0, 0)
    eligible: bool = True


@dataclass(frozen=True)
class Sample:
    collector: int
    voters: frozenset[int]


@dataclass(frozen=True)
class Turn:
    slot: int
    member: int
    success: bool
    next_collector: int | None = None


@dataclass(frozen=True)
class Row:
    included: int
    lower: Q
    upper: Q
    root_attempts: int
    root_successes: int
    collector_weight: int
    evm_attempts: int
    evm_successes: int


@dataclass(frozen=True)
class Evidence:
    samples: int
    qualifying_weight: int
    rows: dict[int, Row]


@dataclass(frozen=True)
class Classes:
    healthy: frozenset[int]
    poor: frozenset[int]
    silent: frozenset[int]
    unmeasured: frozenset[int]
    poor_duties: dict[int, int]


class Mode(str, Enum):
    HOLD = "Hold"
    ROUTINE = "Routine"
    REPAIR = "Emergency"


def total(seats: Iterable[Seat]) -> int:
    return sum(s.weight for s in seats)


def fault(seats: Iterable[Seat]) -> int:
    w = total(seats)
    return w - (2 * w // 3 + 1)


def weight(seats: Iterable[Seat], identities: set[int] | frozenset[int]) -> int:
    return sum(s.weight for s in seats if s.identity in identities)


def root_observations(parent: int, child: int, leaders: dict[int, int],
                      n: int) -> tuple[Turn, ...]:
    """The last skipped slot only, if gap <= 4n+4; callers exclude suffix/anchor."""
    gap = child - parent - 1
    if gap < 0:
        raise ValueError("non-increasing ordinary rounds")
    result = []
    if 1 <= gap <= 4 * n + 4:
        result.append(Turn(child - 1, leaders[child - 1], False, leaders[child]))
    result.append(Turn(child, leaders[child], True))
    return tuple(result)


def summarize(seats: tuple[Seat, ...], samples: Iterable[Sample],
              roots: Iterable[Turn], evms: Iterable[Turn], root_slot: int,
              evm_slot: int, p: Parameters = Parameters()) -> Evidence:
    """Derive SR rows from ordered windows. Horizons include the ending slot."""
    n = len(seats)
    horizon = 2 * n * p.window
    samples = tuple(samples)[-n * p.window:]
    counts = Counter(s.collector for s in samples)
    ids = {s.identity for s in seats}
    w = total(seats)
    quorum = 2 * w // 3 + 1
    for s in samples:
        if s.collector not in ids or not s.voters <= ids or weight(seats, s.voters) < quorum:
            raise ValueError("sample is not a committee QC")
    qualifying = [s for s in seats if counts[s.identity] >= p.collector_min]
    roots = tuple(t for t in roots if root_slot - horizon < t.slot <= root_slot)
    evms = tuple(t for t in evms if evm_slot - horizon < t.slot <= evm_slot)
    for turns, root in ((roots, True), (evms, False)):
        if any(a.slot >= b.slot for a, b in zip(turns, turns[1:])):
            raise ValueError("non-increasing turn slots")
        for t in turns:
            if t.member not in ids or (root and not t.success and t.next_collector not in ids):
                raise ValueError("invalid turn")
    rows = {}
    for member in seats:
        i = member.identity
        included = Counter(s.collector for s in samples if i in s.voters)
        rates = [(Q(included[c.identity], counts[c.identity]), c.weight)
                 for c in qualifying]
        lower = max([Q(0)] + [r for r, _ in rates
                              if 2 * sum(v for a, v in rates if a >= r) > w])
        upper = min([Q(1)] + [r for r, _ in rates
                              if 2 * sum(v for a, v in rates if a <= r) > w])
        r = [t for t in roots if t.member == i][-p.window:]
        e = [t for t in evms if t.member == i][-p.window:]
        collectors = {t.next_collector for t in r if not t.success}
        rows[i] = Row(sum(included.values()), lower, upper,
                      len(r), sum(t.success for t in r), weight(seats, collectors),
                      len(e), sum(t.success for t in e))
    return Evidence(len(samples), total(qualifying), rows)


def classify(seats: tuple[Seat, ...], evidence: Evidence,
             p: Parameters = Parameters()) -> Classes:
    w, f = total(seats), fault(seats)
    if (set(evidence.rows) != {s.identity for s in seats}
            or not 0 <= evidence.samples <= len(seats) * p.window
            or not 0 <= evidence.qualifying_weight <= w):
        raise ValueError("invalid statistical context")
    full = evidence.samples == len(seats) * p.window
    majority = 2 * evidence.qualifying_weight > w
    h, poor, silent, unknown = set(), set(), set(), set()
    duties = {}
    for i, row in evidence.rows.items():
        if not (0 <= row.included <= evidence.samples and 0 <= row.lower <= row.upper <= 1
                and row.lower.denominator <= max(1, evidence.samples)
                and row.upper.denominator <= max(1, evidence.samples)
                and 0 <= row.root_successes <= row.root_attempts <= p.window
                and 0 <= row.evm_successes <= row.evm_attempts <= p.window
                and 0 <= row.collector_weight <= w
                and (row.collector_weight == 0) == (row.root_attempts == row.root_successes)):
            raise ValueError("invalid statistical row")
        if not majority and (row.lower != 0 or row.upper != 1):
            raise ValueError("unqualified collector bounds")
        vote_h = full and row.lower >= p.healthy
        vote_p = full and row.upper <= p.poor
        root_h = row.root_attempts >= p.turn_min and row.root_successes >= p.healthy * row.root_attempts
        evm_h = row.evm_attempts >= p.turn_min and row.evm_successes >= p.healthy * row.evm_attempts
        root_p = (row.root_attempts - row.root_successes >= p.turn_min
                  and row.root_successes <= p.poor * row.root_attempts
                  and row.collector_weight > f)
        evm_p = (row.evm_attempts - row.evm_successes >= p.turn_min
                 and row.evm_successes <= p.poor * row.evm_attempts)
        duties[i] = sum((vote_p, root_p, evm_p))
        if vote_h and root_h and evm_h:
            h.add(i)
        if duties[i]:
            poor.add(i)
            if (full and majority and row.included == 0 and
                    row.root_successes == row.evm_successes == 0 and
                    row.evm_attempts >= p.turn_min):
                silent.add(i)
        elif not full or not majority or row.evm_attempts < p.turn_min:
            unknown.add(i)
    if weight(seats, silent) > f:
        raise ValueError("silent weight exceeds QC omission allowance")
    return Classes(frozenset(h), frozenset(poor), frozenset(silent),
                   frozenset(unknown), duties)


def mode(seats: tuple[Seat, ...], classes: Classes) -> Mode:
    if 2 * weight(seats, classes.healthy) <= total(seats):
        return Mode.HOLD
    if fault(seats) - weight(seats, classes.silent) < min(s.weight for s in seats):
        return Mode.REPAIR
    return Mode.ROUTINE


def ceiling(x: tuple[int, ...], gamma: Q) -> int:
    if not x or min(x) < 1 or not Q(1, len(x)) <= gamma <= Q(1, 4):
        raise ValueError("invalid capped roster")
    lo, hi = 1, max(x)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid <= gamma * sum(min(i, mid) for i in x):
            lo = mid
        else:
            hi = mid - 1
    return lo


def ceil(q: Q) -> int:
    return -(-q.numerator // q.denominator)


def effective(x: tuple[int, ...], p: Parameters = Parameters()) -> tuple[tuple[int, ...], tuple[int, ...]]:
    """Return backing units y and effective weights b from F.7."""
    if p.bond_unit <= 0 or p.voting_cap < p.bond_unit:
        raise ValueError("invalid maximum voting stake")
    x = tuple(min(i, p.voting_cap // p.bond_unit) for i in x)
    if sum(x) >= 1 << 64 or p.weight_limit <= len(x):
        raise ValueError("raw weight overflow or invalid limit")
    c = ceiling(x, p.cap)
    y = tuple(min(i, c) for i in x)
    scale = 1 if sum(y) <= p.weight_limit else ceil(Q(sum(y), p.weight_limit - len(y)))
    z = tuple(max(1, i // scale) for i in y)
    c = ceiling(z, p.cap)
    return y, tuple(min(i, c) for i in z)


def reweight(roster: tuple[Seat, ...], p: Parameters) -> tuple[Seat, ...]:
    ordered = tuple(sorted(roster, key=lambda s: s.identity))
    if p.bond_unit <= 0:
        raise ValueError("invalid bond unit")
    def units(s):
        backed = min(s.principal, p.voting_cap) // p.bond_unit
        if s.allocation is None:
            return backed
        if not 1 <= s.allocation <= backed:
            raise ValueError("unbacked allocation")
        return s.allocation
    _, votes = effective(tuple(units(s) for s in ordered), p)
    return tuple(replace(s, weight=b) for s, b in zip(ordered, votes))


def shared(old: tuple[Seat, ...], new: tuple[Seat, ...]):
    o = {s.authority: s for s in old}
    n = {s.authority: s for s in new}
    return o, n, o.keys() & n.keys()


def share_distance(old: tuple[Seat, ...], new: tuple[Seat, ...]) -> Q:
    o, n, _ = shared(old, new)
    w, v = total(old), total(new)
    return sum((abs(Q(o[k].weight if k in o else 0, w) -
                    Q(n[k].weight if k in n else 0, v))
                for k in o.keys() | n.keys()), Q(0))


def structural(old: tuple[Seat, ...], new: tuple[Seat, ...], m: Mode,
               p: Parameters) -> tuple[str, ...]:
    """Symmetric size, cap, overlap and distance; Routine count limits."""
    if not old or not new or min(s.weight for s in old + new) <= 0:
        return ("weights",)
    o, n, u = shared(old, new)
    errors = []
    for c in (old, new):
        w = total(c)
        if not 4 <= len(c) <= 16:
            errors.append("size")
        if (len({s.identity for s in c}) != len(c) or w > p.weight_limit or
                any(s.weight <= 0 or s.weight > p.cap * w or s.weight * p.bond_unit > s.principal for s in c)):
            errors.append("weights")
        if 4 <= len(c) <= 16:
            try:
                if reweight(c, p) != tuple(sorted(c, key=lambda s: s.identity)):
                    errors.append("quantization")
            except ValueError:
                errors.append("quantization")
    if (3 * sum(o[k].weight for k in u) <= 2 * total(old)
            or 3 * sum(n[k].weight for k in u) <= 2 * total(new)):
        errors.append("overlap")
    d, a = len(o) - len(u), len(n) - len(u)
    delta = share_distance(old, new)
    if m == Mode.HOLD and (a or d or delta):
        errors.append("hold")
    if m == Mode.ROUTINE:
        if max(a, d) > p.turnover * min(len(old), len(new)):
            errors.append("routine-count")
        if delta > p.distance:
            errors.append("routine-distance")
    if m == Mode.REPAIR and delta >= Q(2, 3):
        errors.append("repair-distance")
    return tuple(errors)


def limits(old: tuple[Seat, ...], new: tuple[Seat, ...], classes: Classes,
           m: Mode, p: Parameters = Parameters(), *,
           service_departure: int | None = None, double_signed: frozenset[int] = frozenset(), barred: frozenset[int] = frozenset(), lost: frozenset[int] = frozenset()) -> tuple[str, ...]:
    """Primary and authorized exact return to old; use original classes on return."""
    if not old or not new:
        return ("size",)
    if min(s.weight for s in old + new) <= 0:
        return ("weights",)
    errors = list(structural(old, new, m, p))
    errors.extend("return-" + e for e in structural(new, old, m, p))
    o, n, u = shared(old, new)
    d, a = len(o) - len(u), len(n) - len(u)
    survivors = {n[k].identity for k in u}
    removed = {o[k].identity for k in o.keys() - u}
    arriving = {n[k].identity for k in n.keys() - u}
    mu = min((s.weight for s in new if s.identity in survivors or
              (s.principal <= p.voting_cap and s.allocation is None)), default=total(new))
    if any(n[k].weight > o[k].weight for k in u if o[k].identity in barred):
        errors.append("barred-increase")
    if any(s.identity in barred for s in new if s.authority not in u):
        errors.append("barred-reentry")
    f, nf = fault(old), fault(new)
    if a and weight(new, ((classes.poor | classes.unmeasured | barred) & survivors) | arriving) > nf:
        errors.append("retained-exclusion")
    margin = Q(f - weight(old, classes.silent), total(old))
    if m == Mode.REPAIR:
        if not removed or not removed <= classes.silent or a > d:
            errors.append("repair-departures")
        if Q(nf - weight(new, classes.silent & survivors), total(new)) <= margin:
            errors.append("repair-margin")
    if m != Mode.HOLD and (a or d or share_distance(old, new)):
        uncertain = weight(new, ((classes.poor | classes.unmeasured) & survivors) | arriving)
        allowed = max(mu, nf - mu) if m == Mode.ROUTINE else nf - ceil(total(new) * margin)
        if uncertain > allowed:
            # Only the ordinary reserve may yield, for one certified service
            # swap. A rebind of the same identity is not a new applicant.
            prior = weight(old, classes.poor | classes.unmeasured)
            if not (m == Mode.ROUTINE and d == a == 1
                    and removed == {service_departure} and removed <= classes.poor
                    and arriving.isdisjoint(s.identity for s in old)
                    and (prior >= f or removed <= double_signed) and uncertain <= nf
                    and (nf - uncertain) * total(old) >= (f - prior) * total(new)):
                errors.append("uncertain-weight")
    # All surviving stable identities, including rebindings. Build the
    # Pareto frontier of (old cost, new value) independently of both clients.
    after = {s.identity: s.weight for s in new}
    f = max(0, f - weight(old, (lost | (barred & double_signed)) - after.keys()))
    frontier = {0: 0}
    for seat in old:
        value = after.get(seat.identity, 0)
        if not value:
            continue
        for cost, gain in list(frontier.items()):
            k = cost + seat.weight
            if k <= f:
                frontier[k] = max(frontier.get(k, 0), gain + min(value, seat.weight))
    if max(frontier.values()) > nf:
        errors.append("group")
    return tuple(dict.fromkeys(errors))


@dataclass(frozen=True)
class Decision:
    mode: Mode
    seats: tuple[Seat, ...]
    departures: tuple[tuple[int, str], ...]
    resume: int = 0


def select(old: tuple[Seat, ...], classes: Classes, offers: tuple[Offer, ...],
           p: Parameters = Parameters(), barred: frozenset[int] = frozenset(),
           scheduled: tuple[tuple[int, int, int], ...] = (),
           exits: tuple[tuple[int, int], ...] = (),
           double_signed: frozenset[int] = frozenset(),
           rebindings: tuple[Seat, ...] = (), resume: int = 0,
           marked_dead: frozenset[int] = frozenset(), waited: frozenset[int] = frozenset()) -> Decision:
    """7.3 ordered trials. scheduled=(position, change ID, identity); exits=(position,id)."""
    if p.voting_cap > 4 * p.bond_unit and not p.fine:
        raise ValueError("unsupported voting stake for paged selection")
    m = mode(old, classes)
    if m == Mode.HOLD:
        return Decision(m, old, (), resume)
    previous = {s.identity: s for s in old}
    queue = sorted((o for o in offers if o.eligible and o.seat.identity not in previous
                    and o.seat.identity not in barred and o.seat.principal >= (p.min_bond or p.bond_unit)),
                   key=lambda a: (-a.seat.principal, a.position, a.seat.identity))
    def backed(s):
        return min(s.principal, p.voting_cap) // p.bond_unit

    def allocate(s, amount):
        return replace(s, allocation=amount if amount < backed(s) else None)

    roster = tuple(allocate(s, s.weight) for s in old) if p.fine else old
    reasons = {}
    scheduled_ids = {i for _, _, i in scheduled}
    exit_ids = {i for _, i in exits}
    dead = classes.silent if m == Mode.REPAIR else classes.silent & marked_dead
    mature = (exit_ids & waited) - scheduled_ids - barred if m == Mode.ROUTINE else set()
    lost = dead | mature

    slots = {s.identity: i for i, s in enumerate(old)}
    pending = {s.identity for s in rebindings}
    # The 20-offer bound includes at least four incumbents. Keep 16
    # displacement ranks and a disjoint repair departure per position.
    repair = 0xffff << 112
    done, current, trials, stopped = resume, 0, 0, False
    failed = None

    def begin(slot):
        nonlocal done, current
        if stopped or done & (1 << slot):
            return False
        current = 1 << slot
        done |= current
        return True

    def distinct_bids():
        used = {s.identity for s in roster}
        seen = set()
        for o in queue:
            s = o.seat
            if s.identity in used:
                continue
            start = backed(s)
            if p.fine:
                start -= start % 5
            key = start, s.principal > p.voting_cap or start < backed(s)
            if key not in seen:
                seen.add(key)
                yield s

    def evaluate(trial, service=None, final=False):
        nonlocal trials, stopped
        if not final:
            if trials == 32:
                stopped = True
                return None
            trials += 1
        distance = lambda seats: max(0, p.minimum - len(seats), len(seats) - p.maximum)
        if distance(trial) and distance(trial) >= distance(old):
            return None
        try:
            candidate = reweight(trial, p)
        except ValueError:
            return None
        errors = limits(old, candidate, classes, m, p, service_departure=service, double_signed=barred & double_signed, barred=barred, lost=lost)
        if any(s.identity in (barred | exit_ids) and s.identity in previous and
               s.weight > previous[s.identity].weight for s in candidate):
            return None
        return candidate if not errors else None

    def admissible(trial, service=None):
        # A retained offender never regains votes after a successful handover.
        # Only the failed handover's exact K may restore its predecessor.
        # Keep each accepted award fixed as later bids are tried.
        before, after, common = shared(old, trial)
        d, a = len(before) - len(common), len(after) - len(common)
        distance = lambda seats: max(0, p.minimum - len(seats), len(seats) - p.maximum)
        if (not 4 <= len(trial) <= 16 or
                (distance(trial) and distance(trial) >= distance(old)) or
                (m == Mode.ROUTINE and 4 * max(d, a) > min(len(old), len(trial))) or
                (m == Mode.REPAIR and (not d or a > d))):
            evaluate(trial, service)
            return None
        installed = {s.authority for s in roster}
        arrival = next((s for s in trial if s.authority not in installed), None)
        top = backed(arrival) if arrival else 1
        awards = range(top - top % 5, 9, -5) if p.fine and arrival else range(top, 0, -1)
        for award in awards:
            candidate = tuple(replace(s, allocation=award) if s == arrival and award < top
                              else s for s in trial)
            accepted = evaluate(candidate, service)
            if accepted is not None:
                return accepted
            reduced = tuple(replace(s, allocation=1)
                            if s.identity in barred & double_signed and s.weight > 1 else s
                            for s in candidate)
            if reduced != candidate:
                accepted = evaluate(reduced, service)
                if accepted is not None:
                    return accepted
        return None

    def depart(identity, reason):
        nonlocal roster, failed
        if identity not in {s.identity for s in roster}:
            return False
        rest = tuple(s for s in roster if s.identity != identity)
        actual = ("excluded" if identity in barred else
                  "governance" if identity in scheduled_ids else reason)
        group = {"excluded": 0, "governance": 16}.get(actual, 32)
        if m == Mode.REPAIR:
            group = 112
        if not begin(group + slots[identity]):
            return False
        outgoing = next(s for s in roster if s.identity == identity)
        key = (actual, previous[identity].weight, outgoing.allocation or previous[identity].weight,
               identity in double_signed, identity in double_signed & classes.poor,
               identity in classes.poor | classes.unmeasured, identity in classes.silent,
               identity in barred | exit_ids | pending, identity in lost)
        if key == failed:
            return False
        for additions in [(s,) for s in distinct_bids()] + [()]:
            trial = admissible(rest + additions, identity if actual == "service" or (actual == "excluded" and identity in double_signed) else None)
            if trial is not None:
                roster = trial
                reasons[identity] = actual
                failed = None
                return True
        failed = key
        return False

    required = barred.intersection(previous)
    for i in sorted(required if m == Mode.ROUTINE else required & classes.silent,
                    key=lambda i: (-previous[i].weight, i)):
        depart(i, "excluded")
    if m == Mode.ROUTINE:
        for _, _, i in sorted(scheduled):
            depart(i, "governance")
    for i in sorted(classes.silent - required - mature, key=lambda i: (-previous[i].weight, i)):
        depart(i, "service")
    if m == Mode.ROUTINE:
        accepted = 0
        for i in sorted(classes.poor - classes.silent - required - mature,
                        key=lambda i: (-classes.poor_duties[i], i)):
            if accepted >= p.non_silent_removals:
                break
            if depart(i, "service"):
                accepted += 1
        for _, i in sorted(exits):
            if i not in required and (i not in classes.poor or i in mature):
                depart(i, "exit")
        for seat in sorted(rebindings, key=lambda x: x.identity):
            i = seat.identity
            if i in required | exit_ids or i in reasons or i not in previous:
                continue
            if not begin(48 + slots[i]):
                continue
            trial = admissible(tuple(seat if s.identity == i else s for s in roster))
            if trial is not None:
                roster = trial
                reasons[i] = "rebinding"
        while len(roster) < p.maximum:
            _, after, common = shared(old, roster)
            if not begin(80 + len(after) - len(common)):
                break
            trial = next((v for bid in distinct_bids()
                          if (v := admissible(roster + (bid,))) is not None), None)
            if trial is None:
                break
            roster = trial
        if len(roster) == p.maximum and not ({s.identity for s in roster} & (classes.poor | exit_ids)):
            for rank, a in enumerate(queue):
                if a.seat.identity in {s.identity for s in roster}:
                    continue
                candidates = [s for s in roster if s.identity in classes.healthy]
                if not candidates:
                    break
                lowest = min(candidates, key=lambda s: (s.principal, -s.identity))
                if a.seat.principal <= lowest.principal or not begin(96 + rank):
                    continue
                trial = admissible(tuple(s for s in roster if s != lowest) + (a.seat,))
                if trial is not None:
                    roster = trial
                    reasons[lowest.identity] = "excluded" if lowest.identity in barred else "displacement"
    if m == Mode.ROUTINE:
        raisers = classes.healthy - barred - exit_ids - pending - reasons.keys()
        if p.fine:
            if not reasons and len(roster) == len(old):
                for seat in old:
                    i = seat.identity
                    if i in barred & double_signed and begin(64 + slots[i]) and seat.weight > 1:
                        trial = tuple(allocate(a, 1) if a.identity == i else a for a in roster)
                        roster = evaluate(trial) or roster

            def raised(step, identities):
                return tuple(allocate(a, min(backed(a), (a.allocation or backed(a)) + step))
                             if a.identity in identities else a for a in roster)

            if begin(95):
                gap = max((backed(s) - s.weight for s in old if s.identity in raisers), default=0)
                for step in range(gap, 0, -1):
                    candidate = evaluate(raised(step, raisers))
                    if candidate is not None:
                        roster = candidate
                        break
                    if stopped:
                        break
            for i in sorted(raisers):
                if begin(64 + slots[i]):
                    trial = raised(1, {i})
                    if trial != roster:
                        roster = evaluate(trial) or roster
        else:
            for seat in old:
                i = seat.identity
                if i in reasons or not begin(64 + slots[i]):
                    continue
                if i in barred & double_signed:
                    if reasons or len(roster) != len(old):
                        continue
                    allocation = 1
                elif i in classes.healthy - barred - exit_ids - pending:
                    allocation = None
                else:
                    continue
                trial = tuple(replace(a, allocation=allocation) if a.identity == i else a for a in roster)
                if trial != roster:
                    candidate = evaluate(trial)
                    if candidate is not None and any(a.weight != b.weight for a,b in zip(candidate,roster)):
                        roster = candidate
    resume = done ^ current if stopped else done & (repair if m == Mode.ROUTINE else ~repair)
    if roster == old or (p.fine and not reasons and len(roster) == len(old)
                         and all(a.weight == b.weight for a, b in zip(roster, old))):
        return Decision(m, old, (), resume)
    service = next((i for i, why in reasons.items() if why in ("service", "excluded")), None)
    final = evaluate(roster, service, final=True)
    if final is None:
        return Decision(m, old, (), resume)
    return Decision(m, final, tuple(sorted(reasons.items())), resume)


def cooldown(removal: int, p: Parameters = Parameters()) -> tuple[int, int]:
    if removal < 1:
        raise ValueError("removal count starts at one")
    intervals = min(p.cooldown_max, p.cooldown_first << min(removal - 1, p.cooldown_max.bit_length()))
    return intervals * p.progress_interval, intervals * p.time_interval


def due(progress: int, seconds: Q, anchor: tuple[int, Q], p: Parameters = Parameters()) -> bool:
    return progress - anchor[0] >= p.progress_interval and seconds - anchor[1] >= p.time_interval
