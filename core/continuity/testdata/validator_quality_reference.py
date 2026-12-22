"""Yellowpaper service elections and continuity, including the step 6 revisions.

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


@dataclass(frozen=True)
class Seat:
    identity: int
    principal: int = 1
    weight: int = 1
    binding: int = 0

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
    _, votes = effective(tuple(s.principal // p.bond_unit for s in ordered), p)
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


def toward_range(old_size: int, new_size: int, p: Parameters) -> bool:
    """The governed range applies only to the proposed committee."""
    def distance(size):
        return max(p.minimum - size, size - p.maximum, 0)
    return distance(new_size) == 0 or distance(new_size) < distance(old_size)


def limits(old: tuple[Seat, ...], new: tuple[Seat, ...], classes: Classes,
           m: Mode, p: Parameters = Parameters(), *,
           service_departure: int | None = None, native: bool = False,
           scheduled_work: bool = False) -> tuple[str, ...]:
    """Primary and authorized exact return to old; use original classes on return."""
    if not old or not new:
        return ("size",)
    if min(s.weight for s in old + new) <= 0:
        return ("weights",)
    errors = list(structural(old, new, m, p))
    unchanged = tuple(sorted(old, key=lambda s: s.identity)) == tuple(sorted(new, key=lambda s: s.identity))
    if not toward_range(len(old), len(new), p) and not (native and scheduled_work and unchanged):
        errors.insert(0, "size")
    errors.extend("return-" + e for e in structural(new, old, m, p))
    o, n, u = shared(old, new)
    d, a = len(o) - len(u), len(n) - len(u)
    if native and (m != Mode.ROUTINE or a or classes.healthy or classes.poor or classes.silent or classes.unmeasured):
        errors.append("native-authority")
    survivors = {n[k].identity for k in u}
    removed = {o[k].identity for k in o.keys() - u}
    arriving = {n[k].identity for k in n.keys() - u}
    mu, f, nf = min(s.weight for s in new), fault(old), fault(new)
    margin = Q(f - weight(old, classes.silent), total(old))
    if m == Mode.REPAIR:
        if not removed or not removed <= classes.silent or a > d:
            errors.append("repair-departures")
        if Q(nf - weight(new, classes.silent & survivors), total(new)) <= margin:
            errors.append("repair-margin")
    if not native and m != Mode.HOLD and (a or d or share_distance(old, new)):
        uncertain = weight(new, ((classes.poor | classes.unmeasured) & survivors) | arriving)
        allowed = max(mu, nf - mu) if m == Mode.ROUTINE else nf - ceil(total(new) * margin)
        if uncertain > allowed:
            # Only the ordinary reserve may yield, for one certified service
            # swap. A rebind of the same identity is not a new applicant.
            prior = weight(old, classes.poor | classes.unmeasured)
            if not (m == Mode.ROUTINE and d == a == 1
                    and removed == {service_departure} and removed <= classes.poor
                    and arriving.isdisjoint(s.identity for s in old)
                    and prior >= f and uncertain <= nf
                    and (nf - uncertain) * total(old) >= (f - prior) * total(new)):
                errors.append("uncertain-weight")
    # The reference for the shrink test in either direction is the acknowledged O.
    for source, target in ((old, new), (new, old)):
        if len(target) < len(source):
            y = {s.authority: s for s in target}
            if any(f * y[k].weight // o[k].weight > fault(target) for k in u):
                errors.append("shrink")
    return tuple(dict.fromkeys(errors))


@dataclass(frozen=True)
class Decision:
    mode: Mode
    seats: tuple[Seat, ...]
    departures: tuple[tuple[int, str], ...]


def select(old: tuple[Seat, ...], classes: Classes, offers: tuple[Offer, ...],
           p: Parameters = Parameters(), barred: frozenset[int] = frozenset(),
           scheduled: tuple[tuple[int, int, int], ...] = (),
           exits: tuple[tuple[int, int], ...] = ()) -> Decision:
    """7.3 ordered trials. scheduled=(position, change ID, identity); exits=(position,id)."""
    m = mode(old, classes)
    if m == Mode.HOLD:
        return Decision(m, old, ())
    previous = {s.identity: s for s in old}
    queue = sorted((o for o in offers if o.eligible and o.seat.identity not in previous
                    and o.seat.identity not in barred),
                   key=lambda a: (-a.seat.principal, a.position, a.seat.identity))
    roster = old
    reasons = {}
    scheduled_ids = {i for _, _, i in scheduled}
    exit_ids = {i for _, i in exits}

    def admissible(trial, service=None):
        if not 4 <= len(trial) <= 16 or not toward_range(len(old), len(trial), p):
            return None
        try:
            candidate = reweight(trial, p)
        except ValueError:
            return None
        errors = limits(old, candidate, classes, m, p, service_departure=service)
        return candidate if not errors else None

    def depart(identity, reason):
        nonlocal roster
        if identity not in {s.identity for s in roster}:
            return False
        rest = tuple(s for s in roster if s.identity != identity)
        unused = [o.seat for o in queue if o.seat.identity not in {s.identity for s in roster}]
        actual = ("excluded" if identity in barred else
                  "governance" if identity in scheduled_ids else reason)
        for additions in [(s,) for s in unused] + [()]:
            trial = admissible(rest + additions, identity if actual == "service" else None)
            if trial is not None:
                roster = trial
                reasons[identity] = actual
                return True
        return False

    if m == Mode.ROUTINE:
        roster = tuple(s for s in roster if s.identity not in barred)
        reasons.update((i, "excluded") for i in barred if i in previous)
        for _, _, i in sorted(scheduled):
            depart(i, "governance")
    for i in sorted(classes.silent, key=lambda i: (-previous[i].weight, i)):
        depart(i, "service")
    if m == Mode.ROUTINE:
        accepted = 0
        for i in sorted(classes.poor - classes.silent,
                        key=lambda i: (-classes.poor_duties[i], i)):
            if accepted >= p.non_silent_removals:
                break
            if depart(i, "service"):
                accepted += 1
        for _, i in sorted(exits):
            if i not in classes.poor:
                depart(i, "exit")
        while len(roster) < p.maximum:
            ids = {s.identity for s in roster}
            trial = next((v for a in queue if a.seat.identity not in ids
                          and (v := admissible(roster + (a.seat,))) is not None), None)
            if trial is None:
                break
            roster = trial
        if len(roster) == p.maximum and not ({s.identity for s in roster} & (classes.poor | exit_ids)):
            for a in queue:
                if a.seat.identity in {s.identity for s in roster}:
                    continue
                candidates = [s for s in roster if s.identity in classes.healthy]
                if not candidates:
                    break
                lowest = min(candidates, key=lambda s: (s.principal, -s.identity))
                if a.seat.principal <= lowest.principal:
                    continue
                trial = admissible(tuple(s for s in roster if s != lowest) + (a.seat,))
                if trial is not None:
                    roster = trial
                    reasons[lowest.identity] = "displacement"
    if roster == old:
        return Decision(m, old, ())
    service = next((i for i, why in reasons.items() if why == "service"), None)
    final = admissible(roster, service)
    if final is None or any(s.identity in barred for s in final):
        return Decision(m, old, ())
    return Decision(m, final, tuple(sorted(reasons.items())))


def cooldown(removal: int, p: Parameters = Parameters()) -> tuple[int, int]:
    if removal < 1:
        raise ValueError("removal count starts at one")
    intervals = min(p.cooldown_max, p.cooldown_first << min(removal - 1, p.cooldown_max.bit_length()))
    return intervals * p.progress_interval, intervals * p.time_interval


def due(progress: int, seconds: Q, anchor: tuple[int, Q], p: Parameters = Parameters()) -> bool:
    return progress - anchor[0] >= p.progress_interval and seconds - anchor[1] >= p.time_interval
