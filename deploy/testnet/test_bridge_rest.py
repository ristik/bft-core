"""Checks for the governed bridge rehearsal."""
import unittest

import governed_join


class ReplacementLimits(unittest.TestCase):
    def setUp(self):
        # The three dynamic tails of QualityResult are departures, primary and recovery.
        rows = [[i, 1, 10, 10, i, i, i, i, i, i, 10**20] for i in range(1, 5)]
        self.output = [0] * 65
        self.output[60:63] = [65 * 32, 70 * 32, 115 * 32]
        self.output.extend([4, 0, 0, 0, 0, 4, *sum(rows, []), 4, *sum(rows, [])])

    def test_two_replacements_keep_the_weights_and_exact_recovery(self):
        trial = governed_join.two_replacements(self.output)
        self.assertEqual(trial[66:70], [0, 0, 3, 3])
        self.assertEqual(trial[71:93], self.output[71:93])
        self.assertEqual(trial[115:], self.output[115:])
        self.assertEqual([trial[i] for i in (71, 82, 93, 104)], [1, 2, 5, 6])
        for i in (93, 104):
            self.assertEqual(trial[i+2:i+4], [10, 10])
            self.assertNotEqual(trial[i+4:i+8], self.output[i+4:i+8])
        self.assertEqual(self.output[93], 3)

    def test_refuses_a_malformed_or_unequal_control(self):
        for i in (65, 70, 73, 115):
            broken = self.output.copy()
            broken[i] += 1
            with self.assertRaises(ValueError):
                governed_join.two_replacements(broken)
