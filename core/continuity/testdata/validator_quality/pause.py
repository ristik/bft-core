#!/usr/bin/env python3
"""Reference and shared cases for the decision to pause committee changes.

counted() states the rule with sets and exact fractions on top of the pinned
reference model. Each case holds the encoded service state, from which a
consumer derives the summary, and the mask of the counted members. Constructed
cases also state here whether changes go on, independently of counted().

Without options pause.json is written anew; --check compares it. --random N
writes N further cases to --out, for longer comparisons outside the repository.
"""
import argparse
from fractions import Fraction as Q
import itertools
import json
from pathlib import Path
import random

import generate as g

HERE = Path(__file__).resolve().parent
SCHEMA = "validator-quality-pause/1"


def counted(seats, evidence, roots, root_slot, p):
    """Return (healthy, counted). An empty second set leaves the decision to healthy."""
    m = g.model
    w, f = m.total(seats), m.fault(seats)
    classes = m.classify(seats, evidence, p)
    if 2 * m.weight(seats, classes.healthy) > w:
        return classes.healthy, frozenset()
    serving = {s.identity for s in seats
               if s.identity not in classes.poor | classes.unmeasured
               and evidence.samples == len(seats) * p.window
               and evidence.rows[s.identity].lower >= p.healthy
               and evidence.rows[s.identity].evm_successes >= p.healthy * evidence.rows[s.identity].evm_attempts}
    horizon = root_slot - 2 * len(seats) * p.window
    history = {i: [t for t in reversed(roots) if t.member == i and t.slot > horizon][:2 * p.window] for i in serving}
    ids = [s.identity for s in seats]
    for mask in range(1, 2 ** len(ids)):
        group = {i for k, i in enumerate(ids) if mask >> k & 1}
        if m.weight(seats, group) > f:
            continue
        names, inside, outside = set(), [], []
        for i in serving - group:
            newest, older = history[i][:p.window], history[i][p.window:]
            chosen = [t for t in newest if t.next_collector not in group]
            missing = max(0, p.turn_min - len(chosen))
            chosen += [t for t in older if t.next_collector not in group][:missing]
            if len(chosen) < p.turn_min or Q(sum(t.success for t in chosen), len(chosen)) < p.healthy:
                continue
            names.add(i)
            if i not in classes.healthy:
                inside += [t for t in newest if t.next_collector in group]
                outside += chosen
        if 2 * m.weight(seats, names) <= w:
            continue
        rate = lambda turns: Q(sum(not t.success for t in turns), len(turns)) if turns else Q(0)
        if rate(inside) >= 3 * rate(outside):
            return classes.healthy, frozenset(names)
    return classes.healthy, frozenset()


def build(name, network, weights, turns, misses_of=None, evm=None, samples=None):
    """turns: per member its (collector index, success), oldest first."""
    n = len(weights)
    seats, bindings = g.fixtures(n, weights)
    case = dict(network=network, bindings=bindings)
    trace = g.Trace(case, seats, g.event("genesis", 0))
    # The generator sets the windows only; here the turn minimum decides too.
    trace.p = g.replace(trace.p, turn_min=trace.p.collector_min)
    l = trace.p.window
    assert all(len(t) <= 2 * l for t in turns)
    # Interleave the members' turns, each in its own slot. The newest slot of
    # a service state is always a success.
    last = next(i for i in range(n) if turns[i] and turns[i][-1][1])
    order = [i for i in range(n) if i != last] + [last]
    depth = max(map(len, turns))
    slot = 0
    for k in range(depth, 0, -1):
        for i in order:
            slot += 1
            if k <= len(turns[i]):
                collector, success = turns[i][-k]
                trace.roots.append(g.model.Turn(slot, trace.ids[i], bool(success), trace.ids[collector]))
    trace.root_slot = slot
    if slot <= n * l:  # room for a full vote window
        shift = n * l + 1 - slot
        trace.roots = [g.replace(t, slot=t.slot + shift) for t in trace.roots]
        trace.root_slot += shift
    evm = evm or [(l, 0)] * n  # attempts, misses
    for k in range(l, 0, -1):
        for i in range(n):
            trace.evm_slot += 1
            attempts, missed = evm[i]
            if k <= attempts:
                trace.evms.append(g.model.Turn(trace.evm_slot, trace.ids[i], k > missed))
    # The last attempt always leaves a turn.
    if trace.evms and trace.evms[-1].slot != trace.evm_slot:
        back = trace.evm_slot - trace.evms[-1].slot
        trace.evms = [g.replace(t, slot=t.slot + back) for t in trace.evms]
    if samples is None:
        samples = [(k % n, range(n)) for k in range(n * l)]
    trace.samples = [g.model.Sample(trace.ids[c], frozenset(trace.ids[i] for i in v)) for c, v in samples]
    evidence = g.model.summarize(trace.roster, trace.samples, trace.roots, trace.evms, trace.root_slot, trace.evm_slot, trace.p)
    healthy, names = counted(trace.roster, evidence, trace.roots, trace.root_slot, trace.p)
    mask = lambda s: str(sum(1 << i for i, identity in enumerate(trace.ids) if identity in s))
    continues = bool(names) or 2 * g.model.weight(trace.roster, healthy) > sum(weights)
    return dict(id=name, profile=str(trace.profile), assignment=g.hx(trace.preimage), service=g.hx(trace.service()),
                healthy=mask(healthy), counted=mask(names), continues=continues)


def steady(n, i, count):
    """Successful turns before all other members in turn."""
    return [((i + 1 + k % (n - 1)) % n, 1) for k in range(count)]


def constructed():
    out = []

    def add(name, want, network, weights, turns, **kw):
        case = build(name, network, weights, turns, **kw)
        if (case["continues"], case["counted"] != "0") != want:
            raise ValueError(f"{name}: continues, counted = {case['continues']}, {case['counted']}")
        out.append(case)

    HEALTHY, GROUP, PAUSE = (True, False), (True, True), (False, False)

    # Four equal members; the first one drops blocks. Each victim has eight turns, `bad` of them missed before member 0.
    def four(inside, bad, outside_bad=0, victims=(1, 2, 3)):
        rows = []
        for i in range(4):
            others = [j for j in range(1, 4) if j != i]
            row = steady(4, i, 8)
            if i in victims:
                row = [(0, k >= bad) for k in range(inside)]
                row += [(others[k % 2], k >= outside_bad) for k in range(8 - inside)]
            rows.append(row)
        return rows

    add("healthy-suffice", HEALTHY, "test", [1] * 4, four(3, 1))
    add("one-drops", GROUP, "test", [1] * 4, four(3, 2))
    # Two healthy of four are exactly half and don't suffice.
    add("healthy-exact-half", GROUP, "test", [1] * 4, four(3, 2, victims=(2, 3)))
    # Four turns outside are enough, three need older ones.
    add("four-outside", GROUP, "test", [1] * 4, four(4, 2))
    add("three-outside", PAUSE, "test", [1] * 4, four(5, 2))
    older = lambda ok, extra: [[(2 if i != 2 else 3, ok)] + [(0, 1)] * extra + four(5, 2)[i] if i else four(5, 2)[0] for i in range(4)]
    add("older-turn", GROUP, "test", [1] * 4, older(1, 0))
    add("older-miss", PAUSE, "test", [1] * 4, older(0, 0))
    add("oldest-kept-turn", GROUP, "test", [1] * 4, older(1, 7))
    # Older turns count newest first, only as many as needed, and never those before the group.
    before = lambda *extra: [[((2 if i != 2 else 3) if c else 0, ok) for c, ok in extra] + four(5, 2)[i] if i else four(5, 2)[0]
                             for i in range(4)]
    add("older-newest-first", GROUP, "test", [1] * 4, before((1, 0), (1, 1)))
    add("older-inside-skipped", GROUP, "test", [1] * 4, before((1, 1), (0, 0)))
    # A single failure in four outside is below 7/8.
    add("one-miss-outside", PAUSE, "test", [1] * 4, four(4, 2, 1))

    # Weights 3,2,2,2,1: total 10, allowance 3. The mask's weight must exceed 5.
    def five(group, victims, weights, name, want):
        rows = []
        for i in range(5):
            row = steady(5, i, 8)
            if i in victims:
                inside = [j for j in group if j != i] or [group[0]]
                outside = [j for j in range(5) if j not in group and j != i]
                row = [(inside[k % len(inside)], k > 1) for k in range(4)] + [(outside[k % len(outside)], 1) for k in range(4)]
            rows.append(row)
        add(name, want, "test", weights, rows)
    five((0,), (1, 2, 3, 4), [3, 2, 2, 2, 1], "group-at-allowance", GROUP)
    five((0,), (1, 2, 3, 4), [4, 2, 2, 2, 1], "group-above-allowance", PAUSE)
    five((1, 4), (0, 2, 3), [3, 2, 2, 2, 1], "two-of-uneven-weight", GROUP)

    # Main windows, 16 members. The base case pools the eleven members 5 to 15, all with the same counts.
    def sixteen(inside, bad, outside_bad):
        rows = []
        for i in range(16):
            row = steady(16, i, 64)
            if i >= 5:
                outside = [j for j in range(5, 16) if j != i]
                row = [(k % 5, k >= bad) for k in range(inside)]
                row += [(outside[k % 10], k >= outside_bad) for k in range(64 - inside)]
            rows.append(row)
        return rows
    # 16 turns inside, 48 outside: 6 misses outside pass 7/8, and 3x needs at least 6 inside.
    add("three-times", GROUP, "main", [1] * 16, sixteen(16, 6, 6))
    add("below-three-times", PAUSE, "main", [1] * 16, sixteen(16, 5, 6))
    # Members that are healthy anyway stay out of the comparison: here they would halve the rate inside.
    rows = sixteen(16, 6, 6)
    for i in (13, 14, 15):
        rows[i] = [(k % 5, 1) for k in range(32)] + [(5 + k % 8, 1) for k in range(32)]
    add("healthy-not-pooled", GROUP, "main", [1] * 16, rows)
    add("below-seven-eighths-outside", PAUSE, "main", [1] * 16, sixteen(16, 12, 7))

    # Failures of all members spread over all collectors.
    add("general-slowdown", PAUSE, "test", [1] * 16,
        [[((i + 1 + (3 * i + 5 * k) % 15) % 16, k % 4 != 0) for k in range(16)] for i in range(16)])

    # Five members withhold votes and keep three victims just above the 3/8 limit.
    rows = []
    for i in range(16):
        row = steady(16, i, 64)
        if 5 <= i < 8:
            row = [(j, k >= 2) for j in range(4) for k in range(6)] + [(4, k >= 1) for k in range(3)]
            row += [(8 + k % 8, 1) for k in range(37)]
        rows.append(row)
    withheld = [(k % 16, range(5, 16)) for k in range(1024)]
    add("votes-withheld", GROUP, "main", [1] * 16, rows, samples=withheld)

    # All members at 6 of 8, nine of them with both misses before one group of five.
    rows = [[] for _ in range(16)]
    for p, (b, a) in enumerate(((b, a) for a in range(5) for b in range(a)), 0):
        if p < 9:
            rows[5 + p] = [(a, 0), (a, 1), (b, 0), (b, 1)] + [(5 + (p + k + 1) % 11, 1) for k in range(4)]
    for q, i in enumerate((0, 1, 2, 3, 4, 14, 15)):
        rows[i] = [(5 + (2 * q + k) % 11, k > 1) for k in range(8)]
    add("unlucky-spread", GROUP, "test", [1] * 16, rows)

    # Missing observations never count, whatever the failures look like.
    drops = four(3, 2)
    full = [(k % 4, range(4)) for k in range(32)]
    add("vote-window-short", PAUSE, "test", [1] * 4, drops, samples=full[:31])
    add("collectors-exact-half", PAUSE, "test", [1] * 4, drops, samples=[(k % 2, range(4)) for k in range(32)])
    add("evm-turns-short", PAUSE, "test", [1] * 4, drops, evm=[(8, 0), (8, 0), (3, 0), (3, 0)])
    add("evm-turns-enough", GROUP, "test", [1] * 4, drops, evm=[(8, 0), (8, 0), (4, 0), (4, 0)])
    # Six of eight is neither poor nor healthy.
    add("evm-below-seven-eighths", PAUSE, "test", [1] * 4, drops, evm=[(8, 0), (8, 0), (8, 2), (8, 2)])
    # Voting: three of four collectors saw both members in too few certificates.
    add("votes-below-seven-eighths", PAUSE, "test", [1] * 4, drops,
        samples=[(c, [0, 1, 2, 3] if k > 3 else [0, 1, 2 + k % 2]) for k in range(8) for c in range(4)])
    # Members 13 to 15 fail half their turns, a few of them outside the group. They are poor and don't count,
    # although 32 of their 36 turns outside succeeded. The other eight victims are exactly half the weight.
    # The group withholds its votes, so that none of its own members counts for a smaller group.
    rows = sixteen(16, 10, 2)
    for i in (13, 14, 15):
        rows[i] = [(k % 5, 0) for k in range(28)] + [(5 + k % 8, k > 3) for k in range(36)]
    add("poor-root-duty", PAUSE, "main", [1] * 16, rows, samples=withheld)
    return out


def randomly(count, seed):
    r = random.Random(seed)
    for number in range(count):
        network = "main" if number % 12 == 11 else "test"
        n = r.choice((4, 5, 6, 7, 9, 12) if network == "test" else (4, 5, 7, 10))
        l = 8 if network == "test" else 64
        weights = [1] * n if n == 4 else [r.randint(3, 4) for _ in range(n)]
        f = (sum(weights) - 1) // 3
        group, left = set(), f
        for i in r.sample(range(n), n):
            if weights[i] <= left:
                group.add(i)
                left -= weights[i]
        drop, noise = r.choice((.3, .6, .8, 1)), r.choice((0, 0, .02, .04, .08, .15))
        turns = []
        for i in range(n):
            row = []
            for _ in range(r.choice((2 * l, 2 * l, 2 * l, l, l + 3, l // 2))):
                j = r.choice([j for j in range(n) if j != i])
                row.append((j, int(r.random() >= (drop if j in group and i not in group else noise))))
            turns.append(row)
        if not any(t and t[-1][1] for t in turns):
            turns[0][-1] = (turns[0][-1][0], 1)
        evm = [(l, 0)] * n
        if r.random() < .2:
            evm = [(r.randint(l // 2 - 1, l), r.choice((0, 0, l // 8, l // 8 + 1))) for _ in range(n)]
        samples = [(k % n, range(n)) for k in range(n * l)]
        if r.random() < .3:
            absent = r.choice([i for i in range(n) if weights[i] <= f])
            late = r.choice((.1, .125, .2))
            samples = [(c, [i for i in v if i != absent or r.random() >= late]) for c, v in samples]
        yield build(f"random-{number:04}", network, weights, turns, evm=evm, samples=samples)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reference")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--random", type=int)
    ap.add_argument("--seed", type=int, default=1795)
    ap.add_argument("--out")
    args = ap.parse_args()
    g.model = g.load_model(args.reference)
    if args.random:
        if not args.out:
            ap.error("--random needs --out")
        cases, path = list(randomly(args.random, args.seed)), Path(args.out)
    else:
        cases, path = constructed() + list(randomly(72, args.seed)), HERE / "pause.json"
    raw = g.canon(dict(schema=SCHEMA, cases=cases))
    if args.check:
        if path.read_bytes() != raw:
            raise ValueError(f"{path.name} drift")
    else:
        path.write_bytes(raw)
    go_on = sum(c["continues"] for c in cases)
    by_group = sum(c["counted"] != "0" for c in cases)
    print(f"{len(cases)} cases, {go_on} go on, {by_group} of them by a group, {g.hx(g.h(raw))}")


if __name__ == "__main__":
    main()
