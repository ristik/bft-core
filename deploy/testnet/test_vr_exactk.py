#!/usr/bin/env python3
"""Unit tests of vr_exactk.py's pure parts (the exact-K recovery stage)."""
import unittest

import vr_exactk as x


def record_raw(index, kind, data):
    head = [32, index, 0xaa, 0xbb, kind, 5, 1000, 7 * 32]
    return '0x' + ''.join(f'{w:064x}' for w in head + [len(data) * 32] + data)


class Stall(unittest.TestCase):
    def test_stop_set_breaks_the_quorum_from_the_top(self):
        self.assertEqual(x.stop_set({1: 1, 2: 1, 3: 1, 4: 1}, 3), [3, 4])
        self.assertEqual(x.stop_set({i: 1 for i in range(1, 6)}, 4), [4, 5])

    def test_stop_set_takes_the_heaviest_first(self):
        self.assertEqual(x.stop_set({1: 1, 2: 1, 3: 5, 4: 1}, 6), [3])

    def test_stop_set_refuses_when_no_set_helps(self):
        with self.assertRaises(ValueError):
            x.stop_set({1: 1, 2: 1}, 0)

    def test_summary_distinguishes_progress_from_a_standstill(self):
        moving = [{'t': 0, 'roots': {1: {'activeEpoch': 2, 'round': 10}}, 'evmBlock': 7, 'ack': False},
                  {'t': 15, 'roots': {1: {'activeEpoch': 2, 'round': 25}}, 'evmBlock': 7, 'ack': False}]
        s = x.stall_summary(moving)
        self.assertTrue(s['rootsAdvance'] and not s['finding'] and not s['evmAdvanced'] and not s['acknowledged'])
        self.assertEqual(s['activeEpochs'], [2])
        still = [dict(m, roots={1: {'activeEpoch': 2, 'round': 10}}) for m in moving]
        self.assertTrue(x.stall_summary(still)['finding'])

    def test_last_vote_round_reads_the_json_log(self):
        log = '\n'.join(['t {"message":"signed vote","round":7}', 't {"message":"other","round":99}', 't {"message":"signed vote","round":8}', 'garbage {x'])
        self.assertEqual(x.last_vote_round(log), 8)
        self.assertIsNone(x.last_vote_round('nothing'))

    def test_summary_counts_voting_roots_as_progress(self):
        s = x.stall_summary([{'t': 0, 'roots': {1: {'activeEpoch': 2}}, 'votes': {1: 10}, 'evmBlock': 7, 'ack': False},
                             {'t': 15, 'roots': {1: {'activeEpoch': 2}}, 'votes': {1: 40}, 'evmBlock': 7, 'ack': False}])
        self.assertTrue(s['rootsAdvance'] and not s['finding'])

    def test_numeric_fields_reads_nested_rounds_only(self):
        self.assertEqual(x.numeric_fields({'round': 3, 'flag': True, 'switch': {'targetRound': 9, 'phase': 'running'}, 'epoch': 4}),
                         {'round': 3, 'switch.targetRound': 9})


class Registry(unittest.TestCase):
    RESULT = '0x' + '11' * 32

    def test_recovery_ack_names_the_recovered_assignment(self):
        records = [x.decode_record(record_raw(0, 4, [1])), x.decode_record(record_raw(1, 3, [int(self.RESULT, 16), 0x77, 0, 0]))]
        self.assertEqual(x.recovery_ack(records, self.RESULT), x.word_hex(0x77))
        self.assertIsNone(x.recovery_ack(records, '0x' + '22' * 32))
        with self.assertRaises(ValueError):
            x.recovery_ack(records + records[1:], self.RESULT)

    def test_decode_record_refuses_another_layout(self):
        with self.assertRaises(ValueError):
            x.decode_record('0x' + '00' * 64)

    def test_seat_rows_read_identity_generation_and_lot(self):
        row = '0x' + ''.join(f'{v:064x}' for v in [5, 1] + [0] * 10 + [9])
        self.assertEqual(x.seat_rows([row]), [(5, 1, 9)])


class Facts(unittest.TestCase):
    def facts(self, **change):
        f = {'epoch': 3, 'recovery': {'isRecoveryKind': True, 'kind': 2, 'pops': 0, 'changes': 0, 'supersededH': '0xaa', 'identities': {'digest': '0xd1', 'count': 4}},
             'primary': {'isPrimaryKind': True, 'hRecordId': '0xaa', 'authorizationK': {'digest': '0xd1', 'rootNodeIds': ['b', 'a']}},
             'plan': {'receiptsBytes': 0, 'primaryPopsBytes': 0, 'candidateMatchesBundle': True}}
        for path, value in change.items():
            section, key = path.split('__')
            f[section][key] = value
        return f

    def test_exact_k_passes(self):
        self.assertEqual(x.recovery_problems(self.facts(), ['a', 'b']), [])

    def test_each_departure_is_named(self):
        for change, text in [({'recovery__isRecoveryKind': False}, 'not a recovery'), ({'recovery__supersededH': '0xbb'}, 'supersede'),
                             ({'recovery__pops': 2}, 'possession'), ({'recovery__changes': 1}, 'changes'), ({'plan__receiptsBytes': 40}, 'readiness'),
                             ({'plan__candidateMatchesBundle': False}, 'bundle'), ({'recovery__identities': {'digest': '0xd2'}}, 'authorization committee K')]:
            self.assertTrue(any(text in p for p in x.recovery_problems(self.facts(**change), ['a', 'b'])), change)

    def test_k_must_be_the_acknowledged_committee(self):
        self.assertTrue(any('last acknowledged' in p for p in x.recovery_problems(self.facts(), ['a', 'c'])))


if __name__ == '__main__':
    unittest.main()
