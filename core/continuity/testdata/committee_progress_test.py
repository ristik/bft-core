"""Finite progress check. Run with python3 -B committee_progress_test.py."""
from collections import Counter
from functools import lru_cache
from itertools import combinations, product
import unittest

import validator_quality_reference as ref

P = ref.Parameters()
PUBLIC = (2,) + (1,) * 7
PRIVATE = (20000, 20000, 20000, 10001, 9999)
EMPTY = frozenset()


def rosters():
    plans = {(1,) * n for n in range(4, 17)}
    plans.update((2,) + (1,) * (n - 1) for n in range(4, 17))
    # Enumerate even unreachable subsets so a missed shrink cannot hide a case.
    for plan in PUBLIC, PRIVATE, (2,2,2,1,1), (2,2,1,1,1,1):
        for n in range(4, len(plan) + 1):
            plans.update(combinations(plan, n))
    for plan in sorted(plans, key=lambda x: (len(x), x)):
        yield ref.reweight(tuple(ref.Seat(i, stake) for i, stake in enumerate(plan, 1)), P)


def subsets(old):
    # Equal principal and duty have interchangeable identities. Retain the
    # smallest IDs in each group to exercise the actual tie breaker.
    groups = {}
    for seat in old:
        groups.setdefault(seat.principal, []).append(seat)
    for count in product(*(range(len(g)+1) for g in groups.values())):
        targets = [s for g, k in zip(groups.values(), count) for s in g[:k]]
        if targets and ref.total(targets) <= ref.fault(old):
            yield frozenset(s.identity for s in targets)


def classes(old, silent, poor):
    healthy = frozenset(s.identity for s in old) - poor
    return ref.Classes(healthy, poor, silent, EMPTY, dict.fromkeys(poor, 3))


@lru_cache(None)
def native(old, bars):
    # Overdue fee. No service risk test, no entrants. No empty repair
    # while mandatory work needs an applicant.
    trial = old
    for s in sorted(old, key=lambda x: (-x.weight, x.identity)):
        if s.identity not in bars or len(trial) == 4:
            continue
        new = ref.reweight(tuple(t for t in trial if t.identity != s.identity), P)
        if ref.limits(old, new, classes(old,EMPTY,EMPTY), ref.Mode.ROUTINE, P, barred=bars, double_signed=bars):
            continue
        if any(t.weight > o.weight
               for t in new for o in old if t.identity == o.identity):
            continue
        trial = new
    return trial  # a due fee may bind with the unchanged committee


@lru_cache(None)
def service(old, bars, silent, poor, exits, funded, measured):
    applicants = ()
    if funded:
        # Offer exact replacement lots, then unit bids, within 20 places.
        bids = sorted((s.principal for s in old if s.identity in bars | silent | exits),
                      reverse=True)
        bids = (bids + [1]*5)[:min(5, 20-len(old))]
        applicants = tuple(ref.Offer(ref.Seat(old[-1].identity+i, b))
                           for i, b in enumerate(bids, 1))
    return ref.select(old, classes(old, silent, poor), applicants, P, bars,
                      exits=tuple((1, i) for i in sorted(exits)), double_signed=bars,
                      marked_dead=silent if measured else EMPTY,
                      waited=exits if measured else EMPTY).seats


def invariant(old, new, proven):
    retained = {s.identity: s.weight for s in new}
    budget = max(0, ref.fault(old) - ref.weight(old, proven - retained.keys()))
    worst = [0] * (budget + 1)
    for s in old:
        votes = min(s.weight, retained.get(s.identity, 0))
        for i in range(budget, s.weight - 1, -1):
            worst[i] = max(worst[i], worst[i - s.weight] + votes)
    assert worst[-1] <= ref.fault(new), (old, new, proven)


def trace(old, targets, kind, health, overdue, funded):
    bars = targets if kind.startswith('excluded') else EMPTY
    silent = targets if kind in ('silent', 'excluded-silent') else EMPTY
    poor = targets if kind == 'excluded-poor' else silent
    exits = targets if kind == 'leaving' else EMPTY
    # Two independent claims per excluded seat. An exit never changes a
    # hold. Recovery can still install O until Ack, so it cannot pay early.
    claims = dict.fromkeys(bars, (1, 1))
    # Balances in UCT. A unit lot starts at the minimum bond. Each case
    # charges one UCT including 0.1 UCT of reporter credit.
    balance = {s.identity: 100*s.principal for s in old}
    reporter_tenths = paid = 0
    retry = False
    last = (0, 0)
    seen = set()
    measured = False
    for _ in range(24):
        state = (old, health, overdue, funded, retry, measured)
        if state in seen:
            return False
        seen.add(state)
        # A paid attempt consumes both clocks, even after rollback.
        due = lambda r, t: r >= last[0]+600 and t >= last[1]+1200
        assert not due(last[0]+599, last[1]+1200)
        assert not due(last[0]+600, last[1]+1199)
        now = (last[0]+600, last[1]+1200)
        assert due(*now)
        last = now
        nxt = native(old, bars) if overdue and not retry else ()
        if health == 'faulted' and nxt:
            # One funded failure, even though a feasible trial exists.
            retry = funded = True
            continue
        retry = False
        lost = bars
        if nxt:
            health = 'stalled' if health == 'healthy' else health
            overdue = False
        else:
            health = 'healthy'
            mode = ref.mode(old, classes(old, silent, poor))
            if measured or mode == ref.Mode.REPAIR:
                lost |= silent
            if measured:
                lost |= exits
            nxt = service(old, bars, silent, poor, exits, funded, measured)
            if mode != ref.Mode.HOLD:
                measured = True
            if nxt != old:
                overdue = False
        # No commitment is lost on an unsuccessful trial.
        assert 4 <= len(nxt) <= 16
        invariant(old, nxt, lost)
        # A deferred debit cannot change principal, the claim or the reward.
        before = {s.identity for s in old}
        after = {s.identity for s in nxt}
        assert set(claims) <= before
        for i in before - after:
            reserved = sum(claims.get(i, ()))
            # The prior roster is returnable through the boundary. An exit
            # requests all principal, but the hold prevents a withdrawal.
            assert balance.get(i, 0) >= reserved
            if reserved:
                assert balance[i] >= 100
                # Only after Ack is settlement permitted.
                balance[i] -= sum(claims.pop(i))
                paid += reserved
                reporter_tenths += reserved
        assert reporter_tenths == paid
        assert paid + sum(map(sum, claims.values())) == 2*len(bars)
        if not after & targets:
            assert not claims
            return True
        poor = poor.intersection(after)
        silent = silent.intersection(after)
        exits = exits.intersection(after)
        old = nxt
        funded = True
    raise AssertionError('trace bound')


class Progress(unittest.TestCase):
    def test_fine_raises_and_guard(self):
        uct = 10**18
        p = ref.Parameters(bond_unit=10*uct, min_bond=100*uct, max_voting_stake=200*uct)
        for n, expected in ((5, [20]*5 + [10]*11), (16, [20]*16)):
            old = tuple(ref.Seat(i, (200 if i <= n else 100)*uct, 10, allocation=10 if i <= n else None)
                        for i in range(1, 17))
            c = classes(old, EMPTY, EMPTY)
            d = ref.select(old, c, (), p)
            self.assertEqual([s.weight for s in d.seats], expected)
            invariant(old, d.seats, EMPTY)
        for field in ('bond_unit', 'min_bond', 'max_voting_stake'):
            with self.assertRaises(ValueError):
                ref.select(old, c, (), ref.replace(p, **{field: getattr(p, field) + 1}))

        barred = frozenset(range(1, 5))
        bids = tuple(ref.Offer(ref.Seat(i, amount*uct))
                     for i, amount in enumerate((210, 200, 190, 150), 17))
        scheduled = tuple((i, i, i+4) for i in range(1, 5))
        d = ref.select(old, c, bids, p, barred, scheduled)
        self.assertFalse(d.resume)
        invariant(old, d.seats, EMPTY)

    def test_two_silent_heavy_departures_in_one_page(self):
        old = tuple(ref.Seat(i, 2, 2) if i <= 6 else ref.Seat(i) for i in range(1, 12))
        silent = frozenset((1, 2, 7))
        barred = frozenset((3,))
        bids = tuple(ref.Offer(ref.Seat(12+i, price)) for i, price in enumerate((3, 2, 1)))

        def page(c, done):
            return ref.select(old, c, bids, barred=barred, exits=((1, 1),),
                              double_signed=barred, resume=done)

        first = page(classes(old, silent, silent), 0)
        self.assertFalse(first.resume)
        self.assertEqual(first.departures, ((1, "service"), (2, "service")))
        invariant(old, first.seats, silent)

    def test_budget_preserves_departures_and_repricing_cannot_restart_a_page(self):
        for cap, heavy in ((2, 3), (4, 0)):
            p = ref.Parameters(max_voting_stake=cap)
            old = tuple(ref.Seat(i, cap, cap) if i <= heavy else ref.Seat(i)
                        for i in range(1, 17))
            bindings = tuple(ref.replace(s, binding=1) for s in old)
            barred = frozenset((1, 2, 3))
            done = 0
            for page in range(117):
                bids = tuple(ref.Offer(ref.Seat(17+i, price))
                             for i, price in enumerate((1, 2, 3, 4+page)))
                d = ref.select(old, classes(old, EMPTY, EMPTY), bids, p, barred,
                               tuple((i,i,i) for i in range(5, 9)), (), barred,
                               bindings, done)
                if page == 0:
                    self.assertTrue(d.resume)
                    self.assertIn((1, "excluded"), d.departures)
                    self.assertEqual(d.resume & 7, 7)
                    self.assertEqual((d.resume >> 20) & 15, 15)
                if not d.resume:
                    break
                self.assertEqual(d.resume & done, done)
                self.assertNotEqual(d.resume, done)
                done = d.resume
            else:
                self.fail("no progress across election pages")

    def test_double_sign_proof_and_unequal_weight(self):
        larger = ref.replace(P, max_voting_stake=20000)
        old = ref.reweight(tuple(ref.Seat(i, stake) for i, stake in enumerate(PRIVATE, 1)), larger)
        bars = frozenset((4,5))
        for stake, votes in ((8000,4000), (10002,5001), (10010,None)):
            # This legacy vector checks fixed proposed votes, independently
            # of the search for a smaller award on a rejected large bid.
            new = ref.reweight(old[:3] + old[4:] + (ref.Seat(6, stake),), larger)
            args = (old, new, classes(old, EMPTY, bars), ref.Mode.ROUTINE, larger)
            # The two poor weights already exceed the ordinary reserve.
            # Proof still cannot waive the remaining fraction test.
            self.assertEqual(not ref.limits(*args, barred=bars), votes is not None)
            errors = ref.limits(*args, double_signed=bars, barred=bars)
            self.assertEqual(not errors, votes is not None, errors)
            if votes:
                self.assertEqual(new[-1].weight, votes)
                invariant(old, new, bars)

    def test_progress(self):
        counts, blocked = Counter(), []
        for old in rosters():
            counts['rosters'] += 1
            for ids in subsets(old):
                for args in product(('excluded', 'silent', 'leaving', 'excluded-silent', 'excluded-poor'),
                                    ('healthy', 'stalled', 'faulted'), (False, True), (False, True)):
                    counts['traces'] += 1
                    if not trace(old, ids, *args):
                        blocked.append((tuple(s.principal for s in old), sorted(ids), *args))
        print(counts, 'blocked', len(blocked))
        for b in sorted({(x[0],tuple(x[1]),x[2]) for x in blocked}):
            print(b)
        self.assertEqual(len(blocked), 0)


if __name__ == '__main__':
    unittest.main()
