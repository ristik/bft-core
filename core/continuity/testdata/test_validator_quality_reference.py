"""Reproducible checks of the paper's arithmetic and the pure reference."""
import unittest
from dataclasses import replace
from fractions import Fraction as Q
from itertools import product

from validator_quality_reference import (
    Evidence, Mode, Offer, Parameters, Row, Sample, Seat, Turn,
    ceiling, classify, cooldown, due, effective, limits, mode,
    root_observations, select, summarize, total,
)
from validator_quality_simulation import (
    Reputation, arithmetic, classes_for, evm_leader, weighted_table,
)


class QualityReferenceTest(unittest.TestCase):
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

    def test_uncertainty_can_block_all_routine_replacements(self):
        seats = tuple(Seat(i) for i in range(7))
        classes = classes_for(seats, {1,2})
        self.assertEqual(mode(seats, classes), Mode.ROUTINE)
        swap = tuple(s for s in seats if s.identity != 1) + (Seat(7),)
        self.assertIn("uncertain-weight", limits(seats, swap, classes, Mode.ROUTINE))
        self.assertEqual(select(seats, classes, (Offer(Seat(7)), Offer(Seat(8)))).seats, seats)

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
        schedule = Reputation(tuple(Seat(i) for i in range(5)), start=100)
        self.assertEqual([schedule.leader(r) for r in range(100,124)], [i%5 for i in range(24)])
        self.assertIsNone(schedule.leader(124))
        self.assertEqual([schedule.leader(r) for r in range(376,380)], [0]*4)
        self.assertEqual([schedule.leader(r) for r in range(632,636)], [1]*4)
        self.assertEqual(evm_leader((10,20,30,40), 1, b"", first=True), 10)
        self.assertEqual(evm_leader((10,20,30,40), 2, b"\x01\x02\x03\x04"), 40)


if __name__ == "__main__":
    unittest.main()
