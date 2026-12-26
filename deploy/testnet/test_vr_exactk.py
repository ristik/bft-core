#!/usr/bin/env python3
"""Unit tests of vr_exactk.py's pure parts (the exact-K recovery stage)."""
import tempfile
import unittest
from pathlib import Path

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


class HeldSuccessor(unittest.TestCase):
    def test_only_roots_that_report_a_complete_certificate_count(self):
        held = f'root1 | {{"msg":"{x.CERTIFICATE_HELD} (I-RET)"}}'
        self.assertEqual(x.certified_roots({1: ['VR handoff: other', held], 2: [], 3: ['VR handoff: assembled'], 4: [held]}), {1, 4})


class StallProbes(unittest.TestCase):
    @staticmethod
    def window(end=180, every=15, **change):
        return [dict({'t': float(t), 'ack': False, 'evmBlock': 95}, **change) for t in range(0, end + 1, every)]

    def test_a_complete_quiet_window_passes(self):
        self.assertEqual(x.stall_problems(self.window(), 180, 45, 15), [])

    def test_probe_errors_are_not_an_absence(self):
        problems = x.stall_problems(self.window(ack=None), 180, 45, 15)
        self.assertTrue(any('observations failed' in p for p in problems) and 'no successful observation' in problems)
        failing = self.window()
        failing[3]['ack'] = None
        self.assertTrue(any('failed' in p for p in x.stall_problems(failing, 180, 45, 15)))
        blind = self.window()
        blind[2]['evmBlock'] = None
        self.assertTrue(x.stall_problems(blind, 180, 45, 15))

    def test_a_short_window_fails(self):
        self.assertTrue(any('before the 180 s deadline' in p for p in x.stall_problems(self.window(end=165), 180, 45, 15)))
        self.assertTrue(any('quiet interval' in p for p in x.stall_problems(self.window(end=30), 30, 45, 15)))

    def test_a_late_start_or_a_gap_fails(self):
        late = self.window()[4:]
        self.assertTrue(any('first successful' in p for p in x.stall_problems(late, 180, 45, 15)))
        gap = [s for s in self.window() if s['t'] not in (60.0, 75.0, 90.0)]
        self.assertTrue(any('apart' in p for p in x.stall_problems(gap, 180, 45, 15)))

    def test_one_lost_sample_of_a_slow_loop_is_tolerated(self):
        # live, a sample costs ~8 s of probes, so the loop ran at ~23 s and a single failure left a 52 s gap (tn-exa-n)
        slow = [dict({'t': float(t), 'ack': False, 'evmBlock': 95}) for t in (9, 34, 57, 80, 132, 155, 178, 187)]
        self.assertEqual(x.stall_problems(slow, 180, 45, 15), [])

    def test_a_sparse_window_cannot_license_a_blind_gap(self):
        # sol's case: three samples (+5, +30, +185) would give a 90 s "cadence" and let a 155 s blind gap through
        sparse = [dict({'t': float(t), 'ack': False, 'evmBlock': 95}) for t in (5, 30, 185)]
        problems = x.stall_problems(sparse, 180, 45, 15)
        self.assertTrue(any('apart' in p for p in problems))
        self.assertTrue(any('fewer than' in p for p in problems))

    def test_too_few_samples_fail_even_without_a_gap(self):
        few = [dict({'t': float(t), 'ack': False, 'evmBlock': 95}) for t in (5, 35, 65, 95, 125, 155, 185)]
        self.assertEqual(x.stall_problems(few, 180, 45, 15), [])
        self.assertTrue(any('fewer than' in p for p in x.stall_problems(few[1:], 180, 45, 15)))

    def test_a_certificate_or_a_moving_chain_fails(self):
        certified = self.window()
        certified[-1]['ack'] = True
        self.assertTrue(any('was certified' in p for p in x.stall_problems(certified, 180, 45, 15)))
        moving = self.window()
        moving[-1]['evmBlock'] = 96
        self.assertTrue(any('EVM height changed' in p for p in x.stall_problems(moving, 180, 45, 15)))

    def test_no_samples_fails(self):
        self.assertEqual(x.stall_problems([], 180, 45, 15), ['no samples'])


class Replies(unittest.TestCase):
    def test_an_error_reply_or_a_missing_result_is_a_failed_observation(self):
        for reply in ({'jsonrpc': '2.0', 'id': 1, 'error': {'code': -32000, 'message': 'x'}}, {'jsonrpc': '2.0', 'id': 1}, {'result': None, 'error': {'code': 1}}, None, []):
            with self.assertRaises(ValueError, msg=str(reply)):
                x.read_result(reply)

    def test_only_an_explicit_null_result_is_an_absence(self):
        self.assertIsNone(x.read_result({'jsonrpc': '2.0', 'id': 1, 'result': None}))
        self.assertEqual(x.read_result({'result': '0x5f'}), '0x5f')

    BLOCK = {'hash': '0x' + 'ab' * 32, 'parentHash': '0x' + 'cd' * 32, 'number': '0x60'}

    def test_only_null_is_an_absent_block(self):
        self.assertIsNone(x.block_or_absent(None))
        self.assertEqual(x.block_or_absent(self.BLOCK), self.BLOCK)
        for bad in (False, '', [], {}, 0, 'null', {'number': '0x60', 'parentHash': self.BLOCK['parentHash']}, {'hash': self.BLOCK['hash'], 'parentHash': self.BLOCK['parentHash']},
                    dict(self.BLOCK, number='60'), dict(self.BLOCK, hash='0x12')):
            with self.assertRaises(ValueError, msg=repr(bad)):
                x.block_or_absent(bad)

    def test_a_height_is_a_hex_string(self):
        self.assertEqual(x.parse_height('0x5f'), 95)
        for bad in (None, False, '', 95, '5f', '0x', '0xzz', {}):
            with self.assertRaises(ValueError, msg=repr(bad)):
                x.parse_height(bad)

    def test_a_malformed_child_block_is_a_failed_probe(self):
        e = x.ExactK.__new__(x.ExactK)
        e.r = type('R', (), {'say': lambda self, t: None})()
        for result in (False, '', [], {}, {'number': '0x60'}):
            e.r.inner_reply = lambda url, method, params=(), result=result: {'result': result}
            self.assertIsNone(e.observe_ack(1, 2, 3, {'number': '0x5f'}), repr(result))
        e.r.inner_reply = lambda *a, **k: {'result': None}
        self.assertIs(e.observe_ack(1, 2, 3, {'number': '0x5f'}), False)

    def test_the_stage_reads_the_whole_reply(self):
        e = x.ExactK.__new__(x.ExactK)
        e.r = type('R', (), {'say': lambda self, t: None})()
        for reply, want in (({'error': {'message': 'boom'}}, None), ({'result': None}, False)):
            e.r.inner_reply = lambda url, method, params=(), reply=reply: reply
            self.assertIs(e.observe_ack(1, 2, 3, {'number': '0x5f'}), want)
        e.r.inner_reply = lambda *a, **k: {'jsonrpc': '2.0', 'id': 1}
        self.assertIsNone(e.observe_ack(1, 2, 3, {'number': '0x5f'}))


class Entries(unittest.TestCase):
    def stage(self, tmp):
        calls = []
        e = x.ExactK.__new__(x.ExactK)
        e.ev, e.verified_entries, e.times = Path(tmp), None, {}
        e.mark = lambda name: None
        e.run_helper = lambda *args: calls.append(('split', args[0])) or (e.ev / 'entries').mkdir(exist_ok=True)
        verified = []

        def utb_page(query):
            return 200, b'bundle'

        def utb_verify(path, pin):
            verified.append(path)
            return True, 1, 3, '0xtip', 'ok'
        e.r = type('R', (), {'manifest': {'utb': {'genesis_id': '0xpin'}}, 'utb_page': staticmethod(utb_page), 'utb_verify': staticmethod(utb_verify),
                             'utb_genesis_epoch': lambda self: 1, 'wait': lambda self, what, probe, seconds, **k: probe(), 'say': lambda self, t: None})()
        return e, calls, verified

    def test_a_leftover_directory_never_skips_the_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / 'entries').mkdir()
            (Path(tmp) / 'entries' / 'e01.cbor').write_bytes(b'left by an earlier run')
            e, calls, verified = self.stage(tmp)
            e.utb_entries(3)
            self.assertEqual(len(verified), 1, 'the history is verified afresh')
            self.assertEqual(calls, [('split', 'split')])
            self.assertFalse((Path(tmp) / 'entries' / 'e01.cbor').exists(), 'the leftover entry is gone')

    def test_this_runs_own_verification_is_reused(self):
        with tempfile.TemporaryDirectory() as tmp:
            e, calls, verified = self.stage(tmp)
            e.utb_entries(3)
            e.utb_entries(3)
            self.assertEqual(len(verified), 1)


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
        f = {'epoch': 3, 'candidatesBoundToEntries': True, 'recovery': {'isRecoveryKind': True, 'kind': 2, 'pops': 0, 'changes': 0, 'supersededH': '0xaa', 'identities': {'digest': '0xd1', 'count': 4}},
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

    def test_zero_values_must_be_stated_and_candidates_bound(self):
        f = self.facts()
        del f['recovery']['pops']
        self.assertTrue(any('recovery.pops is not stated' in p for p in x.recovery_problems(f, ['a', 'b'])))
        f = self.facts()
        del f['plan']['receiptsBytes']
        self.assertTrue(any('plan.receiptsBytes' in p for p in x.recovery_problems(f, ['a', 'b'])))
        f = self.facts()
        del f['candidatesBoundToEntries']
        self.assertTrue(any('bound to the verified UTB entries' in p for p in x.recovery_problems(f, ['a', 'b'])))

    def test_k_must_be_the_acknowledged_committee(self):
        self.assertTrue(any('last acknowledged' in p for p in x.recovery_problems(self.facts(), ['a', 'c'])))


if __name__ == '__main__':
    unittest.main()
