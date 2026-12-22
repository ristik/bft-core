"""Reproducible checks of the paper's arithmetic and the pure reference."""
import unittest
from dataclasses import replace
from fractions import Fraction as Q
from itertools import product
from collections import Counter
from math import lcm

from validator_quality_reference import (
    Classes, Evidence, Mode, Offer, Parameters, Row, Sample, Seat, Turn,
    ceiling, classify, cooldown, due, effective, fault, limits, mode,
    reweight, root_observations, select, summarize, total,
)
from validator_quality_simulation import (
    Case, Reputation, arithmetic, classes_for, cycle_order, evm_leader,
    raw_order, simulate, weighted_table,
)


class QualityReferenceTest(unittest.TestCase):
    def test_native_governance_same_roster_outside_range(self):
        classes = Classes(frozenset(), frozenset(), frozenset(), frozenset(), {})
        old = tuple(Seat(i + 1) for i in range(5))
        for p in (replace(Parameters(), minimum=6), replace(Parameters(), maximum=4)):
            with self.subTest(p=p):
                self.assertEqual(limits(old, old, classes, Mode.ROUTINE, p,
                                        native=True, scheduled_work=True), ())
                self.assertIn("size", limits(old, old, classes, Mode.ROUTINE, p, native=True))
                self.assertIn("size", limits(old, old, classes, Mode.ROUTINE, p))
                changed = reweight(old[:-1] + (replace(old[-1], principal=2),), p)
                self.assertIn("size", limits(old, changed, classes, Mode.ROUTINE, p,
                                             native=True, scheduled_work=True))
                rebound = old[:-1] + (replace(old[-1], binding=1),)
                self.assertIn("size", limits(old, rebound, classes, Mode.ROUTINE, p,
                                             native=True, scheduled_work=True))
        self.assertIn("size", limits(old, old[:-1], classes, Mode.ROUTINE,
                                      replace(Parameters(), minimum=6), native=True, scheduled_work=True))
        self.assertEqual(limits(old, old[:-1], classes, Mode.ROUTINE,
                                replace(Parameters(), maximum=4), native=True, scheduled_work=True), ())

    def test_tables_examples_and_sizes(self):
        a = arithmetic()
        self.assertEqual(a["loss_table"], [
            [4,3,1,1,1,0,1], [5,4,1,1,1,0,1], [7,5,2,1,2,1,2],
            [10,7,3,2,3,2,3], [13,9,4,3,4,3,4], [16,11,5,4,5,4,5]])
        self.assertEqual(a["fixed_rotation"], [[4,2,0,1,1],[5,3,0,1,2],[7,5,0,1,4]])
        self.assertEqual(a["adjacent_seven"], [4,1,3])
        self.assertEqual(a["costs"], [[4,40,632,94112],
                                     [16,544,848,169568], [64,8320,2576,485216]])
        self.assertEqual(a["five"]["mode"], "Emergency")
        self.assertEqual(a["five"]["shrink"], [0,1,2,4])
        self.assertEqual(a["five"]["replacement_errors"], ("uncertain-weight",))
        self.assertTrue(a["sixteen"]["tie_unchanged"])
        self.assertEqual(a["sixteen"]["weights"], [1]*15+[5])
        self.assertEqual(a["sixteen"]["delta"], "1/2")
        self.assertEqual(a["unequal_shrink"], ("shrink",))
        self.assertEqual(a["return_six"], ())
        self.assertEqual(a["acknowledged_shrink"], ("shrink",))

    def test_narrowed_governed_range_and_exact_return(self):
        old = tuple(Seat(i) for i in range(7))
        grown = old + (Seat(7),)
        for minimum in (8, 9):
            p = replace(Parameters(), minimum=minimum)
            self.assertEqual(limits(old, grown, classes_for(old), Mode.ROUTINE, p), ())
            self.assertEqual(select(old, classes_for(old), (Offer(Seat(7)),), p).seats, grown)
            self.assertIn("size", limits(old, old[:-1], classes_for(old), Mode.ROUTINE, p))
        p = replace(Parameters(), maximum=7)
        self.assertEqual(limits(grown, old, classes_for(grown), Mode.ROUTINE, p), ())
        self.assertEqual(select(grown, classes_for(grown), (), p, exits=((1, 7),)).seats, old)
        self.assertIn("size", limits(grown, grown, classes_for(grown), Mode.ROUTINE, p))
        self.assertIn("size", limits(old, old[:3], classes_for(old), Mode.ROUTINE, p))

    def test_gap_and_expiry(self):
        turns = root_observations(1, 4, {3: 2, 4: 3}, n=4)
        self.assertEqual(turns, (Turn(3, 2, False, 3), Turn(4, 3, True)))
        self.assertEqual(root_observations(1, 23, {23: 0}, n=4), (Turn(23, 0, True),))
        seats = tuple(Seat(i) for i in range(4))
        evidence = summarize(seats, (), [Turn(1, 0, True), Turn(2, 0, True)],
                             [Turn(1, 0, True), Turn(2, 0, True)], 65, 65)
        self.assertEqual(evidence.rows[0].root_attempts, 1)
        self.assertEqual(evidence.rows[0].evm_attempts, 1)

    def test_half_weight_has_no_median_verdict(self):
        seats = tuple(Seat(i) for i in range(4))
        samples = [Sample(collector, frozenset({0, 1, 2})) for collector in (0, 1) for _ in range(16)]
        evidence = summarize(seats, samples, (), (), 0, 0)
        self.assertEqual(evidence.qualifying_weight, 2)
        self.assertEqual(evidence.rows[3].included, 0)
        self.assertEqual((evidence.rows[3].lower, evidence.rows[3].upper), (Q(0), Q(1)))
        classes = classify(seats, evidence)
        self.assertFalse(classes.silent)
        self.assertEqual(mode(seats, classes), Mode.HOLD)

    def test_silence_without_root_turns(self):
        seats = tuple(Seat(i) for i in range(4))
        samples = [Sample(i % 3, frozenset({0, 1, 2})) for i in range(32)]
        root = [Turn(3*r+i+1, i, True) for r in range(8) for i in range(3)]
        evm = [Turn(4*r+i+1, i, i != 3) for r in range(8) for i in range(4)]
        classes = classify(seats, summarize(seats, samples, root, evm, 24, 32))
        self.assertEqual(classes.healthy, {0, 1, 2})
        self.assertEqual(classes.silent, {3})
        self.assertEqual(mode(seats, classes), Mode.REPAIR)
        self.assertEqual(select(seats, classes, ()).seats, seats)
        self.assertEqual(select(seats, classes, (Offer(Seat(4)),)).departures, ((3, "service"),))

    def test_exact_cap_for_small_and_large_vectors(self):
        for x in product(range(1, 5), repeat=5):
            expected = max(c for c in range(1, max(x)+1) if 4*c <= sum(min(i,c) for i in x))
            self.assertEqual(ceiling(x, Q(1,4)), expected)
            y, b = effective(x)
            self.assertEqual(y, tuple(min(i,expected) for i in x))
            self.assertEqual(y, b)
        for x in ((1,1,1,1,2**60), (500000,)*16, (65536,1,4,5,60000,12345,20)):
            y, b = effective(x)
            self.assertTrue(all(1 <= i <= j <= k for i,j,k in zip(b,y,x)))
            self.assertTrue(all(4*i <= sum(b) for i in b))
            self.assertLessEqual(sum(b), 65536)

    def test_exhausted_reserve_only_allows_a_service_swap(self):
        seats = tuple(Seat(i) for i in range(7))
        classes = classes_for(seats, {1,2})
        self.assertEqual(mode(seats, classes), Mode.ROUTINE)
        swap = tuple(s for s in seats if s.identity != 1) + (Seat(7),)
        self.assertIn("uncertain-weight", limits(seats, swap, classes, Mode.ROUTINE))
        self.assertEqual(limits(seats, swap, classes, Mode.ROUTINE, service_departure=1), ())
        offers = (Offer(Seat(7)), Offer(Seat(8)))
        first = select(seats, classes, offers)
        self.assertEqual(first.seats, swap)
        self.assertEqual(first.departures, ((1, "service"),))
        second = select(first.seats, classes_for(first.seats, {2}), offers[1:])
        self.assertEqual(second.departures, ((2, "service"),))
        # A different reason, a rebound identity or an unmeasured departure
        # cannot spend the exception even when total uncertainty stays at F.
        rebound = tuple(replace(s, binding=1) if s.identity == 1 else s for s in seats)
        for trial, assessed, reason in ((swap, classes, None), (rebound, classes, 1),
                                       (swap, classes_for(seats, {2}, unknown={1}), 1)):
            self.assertIn("uncertain-weight", limits(seats, trial, assessed, Mode.ROUTINE,
                                                    service_departure=reason))
        self.assertEqual(select(seats, classes, offers, scheduled=((1, 1, 1), (2, 2, 2))).seats,
                         seats)
        self.assertIn("uncertain-weight", limits(seats, swap + (Seat(8),), classes,
                                                Mode.ROUTINE, service_departure=1))
        self.assertEqual(select(seats, classes_for(seats, {1,2,3,4}), offers,
                                scheduled=((1, 1, 1),)).seats, seats)

    def test_exception_preserves_margin_and_every_other_limit(self):
        seats = tuple(Seat(i) for i in range(16))
        # Five votes for the entrant plus one retained poor vote would use
        # F'=6 but the old committee still had three spare votes.
        heavy = reweight(seats[1:] + (Seat(16, 6),), Parameters())
        for bad in (range(2), range(5)):
            self.assertIn("uncertain-weight", limits(seats, heavy, classes_for(seats, bad),
                                                    Mode.ROUTINE, service_departure=0))
        two = seats[2:] + (Seat(16), Seat(17))
        self.assertIn("uncertain-weight", limits(seats, two, classes_for(seats, range(5)),
                                                Mode.ROUTINE, service_departure=0))
        self.assertEqual(select(seats, classes_for(seats, range(5)),
                                tuple(Offer(Seat(i)) for i in range(16,21))).departures,
                         ((0, "service"),))

    def test_both_clocks_and_cooldown(self):
        self.assertFalse(due(599, Q(2000), (0,Q(0))))
        self.assertFalse(due(10000, Q(1199), (0,Q(0))))
        self.assertTrue(due(600, Q(1200), (0,Q(0))))
        self.assertEqual([cooldown(i) for i in range(1,6)],
                         [(1200,2400),(2400,4800),(4800,9600),(4800,9600),(4800,9600)])

    def test_principal_ranking_above_raw_floor(self):
        p = replace(Parameters(), bond_unit=10, maximum=4)
        seats = tuple(Seat(i, principal=10) for i in range(4))
        result = select(seats, classes_for(seats), (Offer(Seat(4, principal=11)),), p)
        self.assertEqual(result.departures, ((3,"displacement"),))
        self.assertEqual(total(result.seats),4)

    def test_schedule_boundaries(self):
        self.assertEqual(weighted_table(((0,1),(1,1),(2,1),(3,1))), (0,1,2,3))
        schedule = Reputation(tuple(Seat(i) for i in range(5)), start=100, shuffle=False)
        self.assertEqual([schedule.leader(r) for r in range(100,124)], [i%5 for i in range(24)])
        self.assertIsNone(schedule.leader(124))
        self.assertEqual([schedule.leader(r) for r in range(376,380)], [0]*4)
        self.assertEqual([schedule.leader(r) for r in range(632,636)], [1]*4)
        self.assertEqual(evm_leader((10,20,30,40), 1, b"", first=True), 10)
        self.assertEqual(evm_leader((10,20,30,40), 2, b"\x01\x02\x03\x04"), 40)

    def test_public_cycle_vectors_and_borders(self):
        self.assertEqual(cycle_order(0, 0, 5), (0,1,4,2,3))
        self.assertEqual(cycle_order(1, 0, 4), (3,2,1,0))
        for n in range(4,17):
            swaps = 0
            for c in range(1,257):
                order = cycle_order(17, c, n)
                self.assertEqual(sorted(order), list(range(n)))
                self.assertNotEqual(cycle_order(17, c-1, n)[-1], order[0])
                self.assertEqual(order[-1], raw_order(17, c, n)[-1])
                swaps += order != raw_order(17, c, n)
            self.assertGreater(swaps, 0)

    def test_weighted_cycle_and_active_set(self):
        seats = tuple(Seat(i,b,b) for i,b in enumerate((2,2,2,1,1)))
        schedule = Reputation(seats, start=71, epoch=9)
        n = len(seats)
        full = weighted_table(schedule.all_weights)
        for table in (full, weighted_table(schedule.all_weights[1:])):
            period = lcm(n, len(table))
            original = [table[i % len(table)] for i in range(period)]
            actual = []
            for c in range(period // n):
                block = original[c*n:(c+1)*n]
                ordered = [block[j] for j in cycle_order(9,c,n)]
                self.assertEqual(Counter(block), Counter(ordered))
                actual.extend(ordered)
            self.assertEqual(Counter(actual), Counter(original))
        # The real round selects the lagged QC before indexing the table.
        active = frozenset({1,2,3,4})
        table = weighted_table(schedule.all_weights[1:])
        for r in range(71, 320):
            offset = r - 71
            c, k = divmod(offset,n)
            selected = full if offset <= schedule.lag else table
            self.assertEqual(schedule.leader(r),
                             selected[(c*n + cycle_order(9,c,n)[k]) % len(selected)])
            schedule.commit(r, None if r == 71 else active)
        with self.assertRaises(ValueError):
            schedule.leader(100)

    def test_recovery_is_unconditional_even_with_no_history(self):
        for n in (4,5,7,10,16):
            sched = Reputation(tuple(Seat(i) for i in range(n)), start=19, epoch=55)
            for i in range(2*n):
                r = 19 + sched.lag + 256*i + 252
                self.assertIsNone(sched.leader(r-1))
                self.assertEqual([sched.leader(j) for j in range(r,r+4)], [i % n]*4)
                self.assertIsNone(sched.leader(r+4))

    def test_repeated_targeted_drops_cannot_establish_poor_service(self):
        for n in (4,5,7,10,16):
            seats = tuple(Seat(i) for i in range(n))
            for m in {1, fault(seats)}:
                # All retained turns missed, all accusations by the same
                # minority. Neither repeated turns nor a slot reset adds weight.
                turns = [Turn(i+1, n-1, False, i % m) for i in range(8)]
                evidence = summarize(seats, (), turns, (), 8, 0)
                self.assertEqual(evidence.rows[n-1].collector_weight, m)
                self.assertNotIn(n-1, classify(seats, evidence).poor)
                run = simulate(n, Case("target", drop_collectors=frozenset(range(m)),
                                       drop_proposer=n-1), 2000, 10000, evaluations=1)
                self.assertGreater(run["slots"]["targeted"], 0)
                self.assertNotIn(n-1, run["evaluations"][0]["P"])

    def test_silent_applicant_does_not_reapply(self):
        dead = frozenset({1,4})
        run = simulate(4, Case("dead", dead, dead, offers=1), 2000, 10000)
        self.assertEqual(run["final"], [0,2,3,4])
        self.assertEqual(set(run["cancelled"]), {1})
        self.assertEqual(sum(bool(e["departures"]) for e in run["evaluations"]), 1)

    def test_supply_and_rotation(self):
        faults = frozenset(range(5))
        run = simulate(16, Case("stopped", faults, faults, offers=5), 2000, 1000,
                       evaluations=3)
        self.assertLessEqual(len(run["evaluations"][0]["departures"]), 4)
        self.assertNotIn(20, run["evaluations"][0]["candidate"])
        self.assertIn(20, run["final"])
        for n in (4,5,7,10,16):
            case = Case("voting", skip=frozenset({1}), offers=1)
            fixed = simulate(n, case, 2000, 10000, evaluations=1, shuffle=False)
            varied = simulate(n, case, 2000, 10000, evaluations=1)
            self.assertIsNone(fixed["original_out"][1])
            self.assertEqual(varied["original_out"][1], 1)
            self.assertEqual(varied["healthy_removed"], [])


if __name__ == "__main__":
    unittest.main()
