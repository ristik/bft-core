#!/usr/bin/env python3
"""Unit tests of vr_exactk_member.py's pure parts (the membership-changing exact-K stage)."""
import unittest

import vr_exactk_member as m


def committee(*entities):
    return {e: 1 for e in entities}


class Thresholds(unittest.TestCase):
    def test_the_shard_threshold_is_a_strict_majority(self):
        # core/quorumweight/request.go: floor(W/2)+1
        self.assertEqual([m.threshold(committee(*range(n))) for n in (4, 5, 6, 7)], [3, 3, 4, 4])

    def test_the_root_threshold_is_two_thirds(self):
        # core/quorumweight: floor(2W/3)+1
        self.assertEqual([m.root_threshold(n) for n in (4, 5, 6)], [3, 4, 5])


class Continuity(unittest.TestCase):
    def test_a_swap_of_one_at_five_seats_is_admissible(self):
        self.assertEqual(m.membership_change([1, 2, 3, 4, 5], [1, 2, 3, 4, 6]), (1, 1))
        self.assertEqual(m.continuity_problems([1, 2, 3, 4, 5], [1, 2, 3, 4, 6]), [])

    def test_an_addition_is_admissible_but_the_stall_cannot_be_arranged_for_it(self):
        self.assertEqual(m.continuity_problems([1, 2, 3, 4], [1, 2, 3, 4, 5]), [])
        with self.assertRaises(ValueError):
            m.stop_shards([committee(1, 2, 3, 4, 5)], committee(1, 2, 3, 4))

    def test_the_strict_turnover_boundary_is_two_in_four_or_five(self):
        for seats in (4, 5):
            k = list(range(1, seats + 1))
            j = k[:2] + [seats + 1, seats + 2]
            problems = m.continuity_problems(k, j)
            self.assertTrue(any('turnover' in p for p in problems), problems)

    def test_an_unchanged_committee_is_its_own_problem(self):
        self.assertEqual(m.membership_change([1, 2], [1, 2]), (0, 0))

    def test_the_overlap_must_be_strictly_above_two_thirds(self):
        # three of five unchanged is not "strictly more than two thirds" of five
        problems = m.continuity_problems([1, 2, 3, 4, 5], [1, 2, 3, 6, 7])
        self.assertTrue(any('three' in p or 'overlap' in p or 'turnover' in p for p in problems), problems)

    def test_the_distance_of_a_five_seat_swap_is_below_the_packaged_half(self):
        # 1/5 + 1/5 = 0.4, the packaged budget is 1/2 (generate.py EVM_CONTINUITY_MAX_DISTANCE)
        self.assertFalse([p for p in m.continuity_problems([1, 2, 3, 4, 5], [1, 2, 3, 4, 6]) if 'distance' in p])


class Stops(unittest.TestCase):
    def test_a_five_seat_swap_stops_the_joiner_and_two_genesis_members(self):
        k = committee(1, 2, 3, 4, 5)          # the four genesis members and the seated joiner f
        without = committee(1, 2, 3, 4, 6)    # J, once the retirement is in force
        # the retiring member's shard is not stopped (it is in K), and K is left at exactly its own threshold
        self.assertEqual(m.stop_shards([without], k), [3, 4, 6])

    def test_both_rosters_are_covered_when_the_retirement_is_not_in_force(self):
        k = committee(1, 2, 3, 4, 5)
        self.assertEqual(m.stop_shards([committee(1, 2, 3, 4, 5, 6), committee(1, 2, 3, 4, 6)], k), [3, 4, 6])

    def test_a_six_seat_swap_needs_three_stops_and_keeps_k_at_four(self):
        k = committee(1, 2, 3, 4, 5, 6)
        # 6 is the member J dropped: stopping it would cost K without taking anything from J
        self.assertEqual(m.stop_shards([committee(1, 2, 3, 4, 5, 7)], k), [4, 5, 7])

    def test_the_retiring_member_is_protected_while_its_shard_is_what_keeps_k_up(self):
        k = committee(1, 2, 3, 4, 5)
        self.assertEqual(m.stop_shards([committee(1, 2, 3, 4, 6)], k, protect=(5,)), [3, 4, 6])
        with self.assertRaises(ValueError):
            # five seats, K of four: the retiring member's shard is the only one that can be spared, and then K has no quorum
            m.stop_shards([committee(1, 2, 3, 4, 5)], committee(1, 2, 3, 4), protect=(5,))

    def test_a_stall_that_would_cost_k_its_quorum_is_refused(self):
        # one added seat at four: J needs 3 stopped, which leaves K with 2 of 4 -- below its own threshold of 3
        with self.assertRaises(ValueError):
            m.stop_shards([committee(1, 2, 3, 4, 5), committee(1, 2, 3, 4, 5, 6)], committee(1, 2, 3, 4))

    def test_a_removal_of_one_at_six_seats_cannot_be_stalled_with_k_up(self):
        # J = K without one member: J needs three stops of five, every one of them a member of K, which can afford only two of six
        with self.assertRaises(ValueError):
            m.stop_shards([committee(1, 2, 3, 4, 6)], committee(1, 2, 3, 4, 5, 6), protect=(5,))

    def test_a_removal_of_one_at_seven_seats_leaves_k_at_its_threshold(self):
        self.assertEqual(m.stop_shards([committee(1, 2, 3, 4, 6, 7)], committee(1, 2, 3, 4, 5, 6, 7), protect=(5,)), [4, 6, 7])

    def test_the_facts_state_both_sides(self):
        k = committee(1, 2, 3, 4, 5)
        facts = m.stall_facts([committee(1, 2, 3, 4, 6)], k, [3, 4, 6])
        self.assertTrue(facts['ok'])
        self.assertEqual(facts['K'], {'weight': 5, 'threshold': 3, 'left': 3, 'hasQuorum': True})
        self.assertEqual(facts['rosters'][0], {'members': [1, 2, 3, 4, 6], 'weight': 5, 'threshold': 3, 'left': 2, 'belowThreshold': True})

    def test_the_facts_report_a_stall_that_shows_nothing(self):
        k = committee(1, 2, 3, 4, 5)
        facts = m.stall_facts([committee(1, 2, 3, 4, 5)], k, [5])
        self.assertFalse(facts['ok'])
        self.assertFalse(facts['rosters'][0]['belowThreshold'])


class Samples(unittest.TestCase):
    """The stop arrangement read in every stall-window sample: K at or above its own threshold, J below its own, against the shard services that
    run at that instant (sol's P2 on #1578: an EVM that stays flat while K's quorum has gone would show nothing)."""

    K = {1: 1, 2: 1, 3: 1, 4: 1, 5: 1}   # the retiring member is 5, the joiner 6
    J = {1: 1, 2: 1, 3: 1, 4: 1, 6: 1}

    def test_the_intended_arrangement_holds_with_the_retiring_shard_up(self):
        facts = m.quorum_facts(self.K, self.J, {1, 2, 5})
        self.assertTrue(facts['K']['hasQuorum'])
        self.assertTrue(facts['J']['belowThreshold'])
        self.assertEqual((facts['K']['weight'], facts['K']['threshold']), (3, 3))
        self.assertEqual((facts['J']['weight'], facts['J']['threshold']), (2, 3))

    def test_a_retiring_shard_that_exits_breaks_k_and_the_sample_says_so(self):
        facts = m.quorum_facts(self.K, self.J, {1, 2})
        self.assertFalse(facts['K']['hasQuorum'])
        self.assertTrue(facts['J']['belowThreshold'])

    def test_a_shared_shard_that_comes_back_gives_j_its_quorum_again(self):
        facts = m.quorum_facts(self.K, self.J, {1, 2, 3, 5, 6})
        self.assertTrue(facts['K']['hasQuorum'])
        self.assertFalse(facts['J']['belowThreshold'])

    def test_weighted_committees_are_judged_by_their_own_weights(self):
        # the retiring member carries weight 2, so K totals 6 (threshold 4) and J 5 (threshold 3): the same three members are short for K and
        # enough for J
        k, j = {1: 1, 2: 1, 3: 1, 4: 1, 5: 2}, {1: 1, 2: 1, 3: 1, 4: 1, 6: 1}
        self.assertFalse(m.quorum_facts(k, j, {1, 2, 3})['K']['hasQuorum'])
        self.assertFalse(m.quorum_facts(k, j, {1, 2, 3})['J']['belowThreshold'])
        self.assertTrue(m.quorum_facts(k, j, {1, 2, 5})['K']['hasQuorum'])
        self.assertTrue(m.quorum_facts(k, j, {1, 2, 5})['J']['belowThreshold'])


class Arrangement(unittest.TestCase):
    """The sample the stage stores in the window and asserts on: the arrangement has to be under `stops` (the stage reads `s['stops']`), name the
    services that run and those that are down unexpectedly, and state both sides."""

    def test_the_sample_carries_the_arrangement_under_stops(self):
        sample = m.stop_arrangement(Samples.K, Samples.J, {1, 2, 5}, [3, 4, 6])
        self.assertEqual(sorted(sample), ['line', 'stops'])
        self.assertTrue(sample['stops']['K']['hasQuorum'])
        self.assertTrue(sample['stops']['J']['belowThreshold'])
        self.assertEqual(sample['stops']['shardServices'], {'running': [1, 2, 5], 'stopped': [3, 4, 6], 'unexpectedlyDown': []})
        self.assertIn('K 3 of 5', sample['line'])

    def test_a_service_down_that_was_not_stopped_is_named(self):
        sample = m.stop_arrangement(Samples.K, Samples.J, {1, 2}, [3, 4, 6])
        self.assertEqual(sample['stops']['shardServices']['unexpectedlyDown'], [5])
        self.assertFalse(sample['stops']['K']['hasQuorum'])


class Guard(unittest.TestCase):
    """The rehearsed guard (rehearse.Rehearsal.vr_exactk_member): the packaged generation now runs the automatic exact recovery with a 240-unit
    deadline (#1576), about 120 s at the observed rate, which would fire inside this stage's stall window and spend the one recovery first."""

    def guard(self, manifest, ran):
        """Run the rehearsed guard against a fake stage whose `expect` raises on a false condition, as the rehearsal's does; `ran` records whether
        the stage's own run was reached."""
        import rehearse
        import vr_exactk_member
        seen = []

        class Stage:
            checkpoint_evidence = None

            def __init__(self):
                self.manifest = manifest

            def expect(self, ok, what, detail=None):
                seen.append(ok)
                if not ok:
                    raise RuntimeError(what)

        original = vr_exactk_member.run
        vr_exactk_member.run = lambda *args: ran.append(args)
        try:
            rehearse.Rehearsal.vr_exactk_member(Stage())
        finally:
            vr_exactk_member.run = original
        return seen

    def test_a_generation_with_the_automatic_recovery_on_is_refused_before_the_stage_runs(self):
        for manifest in ({'vr_recovery_after': 240}, {}, {'vr_recovery_after': None}):
            ran = []
            with self.assertRaises(RuntimeError):
                self.guard(manifest, ran)
            self.assertEqual(ran, [])

    def test_the_stage_runs_only_when_the_automatic_recovery_is_off(self):
        ran = []
        self.assertEqual(self.guard({'vr_recovery_after': 0}, ran), [True])
        self.assertEqual(len(ran), 1)


if __name__ == '__main__':
    unittest.main()
