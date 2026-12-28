"""Offline checks for the lost-members profile. No containers or chain access."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import governed_lost_members as stage

# Deliberately different from directory order, as in a generated network.
IDS = (18, 7, 42, 3, 12, 24)
VOTE = stage.VOTE
GENESIS = {i: principal * 10**18 for i, principal in zip(IDS, (200, 100, 100, 100, 100, 100), strict=True)}
RAISED = {**GENESIS, 7: 150 * 10**18, 42: 150 * 10**18}
FIVE = {i: amount for i, amount in RAISED.items() if i != 24}
FIRST = dict(zip(IDS, (16, 10, 10, 10, 10, 10), strict=True))
SECOND = dict(zip(IDS, (20, 15, 15, 10, 10, 10), strict=True))
THIRD = {18: 16, 7: 15, 42: 15, 3: 10, 12: 10}
FOURTH = {18: 10, 42: 10, 3: 10, 12: 10}


class Calculation(unittest.TestCase):
    def test_six_elections(self):
        for old, stakes, departed, waited, expected, limit in (
                (FIRST, GENESIS, 12, False, (13, 10, 10, 10, 10), 17),
                (FIRST, RAISED, None, False, (20, 15, 15, 10, 10, 10), 26),
                (SECOND, RAISED, 24, False, (16, 15, 15, 10, 10), 21),
                (SECOND, RAISED, 24, True, (16, 15, 15, 10, 10), 21),
                (THIRD, FIVE, 7, False, (10, 10, 10, 10), 13),
                (THIRD, FIVE, 7, True, (10, 10, 10, 10), 13)):
            with self.subTest(departed=departed, waited=waited):
                proposed, blocked, legacy = stage.trial(old, stakes, departed, waited=waited)
                self.assertEqual(tuple(proposed.values()), expected)
                self.assertEqual(legacy['limit'], limit)
                self.assertLessEqual(legacy['cost'], legacy['budget'])
                self.assertGreater(legacy['value'], limit)
                self.assertEqual(blocked is None, waited or departed is None)
                if departed is not None and not waited:
                    self.assertEqual(blocked, legacy)

    def test_old_common_raise_stops_at_eleven(self):
        for award in range(11, 16):
            votes = stage.effective({**GENESIS, 7: award * VOTE, 42: award * VOTE})
            self.assertEqual(stage.groups(FIRST, votes, legacy=True) is None, award == 11)
            self.assertIsNone(stage.groups(FIRST, votes))

    def test_other_limits_still_apply(self):
        with self.assertRaisesRegex(ValueError, 'separate committee limit'):
            stage.trial(FOURTH, {i: FIVE[i] for i in FOURTH}, 42, waited=True)


def status(weights, stakes, epoch=1, last=None):
    return dict(seats=[dict(id=i, generation=1, principal=str(stakes[i]), weight=weights[i],
                            rawWeight=weights[i]) for i in sorted(weights)],
                rootEpoch=epoch, shardEpoch=epoch, assignmentId=f'0x{epoch:064x}',
                assignmentDigest=f'0x{epoch+100:064x}', lastAssessment=last,
                acknowledged=True, caughtUp=True, operational=True, turns=8,
                dueProgress='150', dueTime='300', regular=stage.CADENCE, emergencyMinimum=stage.CADENCE)


def measurement(before, weights, stakes, *, silent=None, leaving=None, departed=None):
    ids = [s['id'] for s in before['seats']]
    changed = weights != {s['id']: s['weight'] for s in before['seats']}
    attempt = (before['lastAssessment'] or {}).get('attempt', 0) + 1
    result = f'0x{attempt+200:064x}'
    outcome, reason = (2, 0) if changed else (3, 3)
    last = dict(attempt=attempt, resultId=result, mode='Routine', outcome=outcome, reason=reason)
    after = status(weights, stakes, before['rootEpoch'] + changed, last)
    mask = 1 << ids.index(silent) if silent else 0
    classes = [(1 << len(ids)) - 1 - mask, mask, 0, mask, mask, 0, mask]
    why = [0 if i != departed else 5 if i == leaving else 4 for i in ids]
    a = [attempt, result, before['assignmentId'], [150, 300], 1, None, None, None, 1, outcome, reason, classes, why]
    rows = [[0, 0, 1, 0, 1, 0, 0, 0, 8, 0] if i == silent else
            [len(ids)*8, 1, 1, 1, 1, 8, 8, 0, 8, 8] for i in ids]
    collectors = sum(s['weight'] for s in before['seats'] if s['id'] != silent)
    ev = [None]*5 + [before['rootEpoch'], before['shardEpoch'], 100, before['assignmentDigest'],
                     len(ids), len(ids)*8, collectors, 0, rows]
    last.update(assignmentId=before['assignmentId'], assignmentDigest=before['assignmentDigest'],
                evaluatedSeats=len(ids), samples=len(ids)*8, collectorWeight=collectors)
    seats = [[s['id'], 1, s['weight'], s['rawWeight']] for s in before['seats']]
    offers = [[i, 1, str(stakes[i]), None, None, None, None, True, i == leaving] for i in ids]
    return after, [True, a, ev, seats, [offers, [], 0, 0]]


class Measurements(unittest.TestCase):
    def test_returning_voter_first_election(self):
        for turns, completed in ((7, 0), (8, 1)):
            with self.subTest(turns=turns, completed=completed):
                before = status(FIRST, GENESIS)
                first, data = measurement(before, FIRST, GENESIS, silent=12)
                data[2][-1][sorted(FIRST).index(12)][8:] = [turns, completed]
                reports = [dict(quality=first, block=1)]
                assessments = [data]
                if completed:
                    data[1][-2][3] = 0
                    second, silent = measurement(first, FIRST, GENESIS, silent=12)
                    reports.append(dict(quality=second, block=2))
                    assessments.append(silent)
                test = stage.Rehearsal.__new__(stage.Rehearsal)
                test.r = Mock()
                test.r.expect.side_effect = lambda ok, what, *detail: self.assertTrue(ok, what)
                test.stakes = GENESIS
                test.wait = Mock(side_effect=reports)
                test.assessment = Mock(side_effect=assessments)
                test.record = Mock()
                test.mark = Mock()
                watch = Mock()
                result = test.election('returning-marked', before, silence=12, watch=watch, initial_outage=True)
                self.assertIs(result, reports[-1]['quality'])
                self.assertEqual(watch.stopped.call_count, len(reports))
                self.assertEqual(test.wait.call_count, len(reports))
                if completed:
                    test.mark.assert_called_once_with(stage.RETURNING, 'returning-outage')
                    self.assertEqual(test.record.call_args.args[0], '2-returning-marked.json')
                else:
                    test.mark.assert_not_called()
                    self.assertEqual(test.record.call_args.args[0], '1-returning-marked.json')

    def test_initial_outage_cannot_pass_as_silence(self):
        before = status(FIRST, GENESIS)
        after, data = measurement(before, FIRST, GENESIS, silent=12)
        row = data[2][-1][sorted(FIRST).index(12)]
        row[9] = 1
        with self.assertRaisesRegex(ValueError, 'was not silent'):
            stage.check_measurement(before, after, data, GENESIS, silent=12)
        with self.assertRaises(ValueError):
            stage.check_measurement(before, after, data, GENESIS, outage=12)
        data[1][-2][3] = 0
        self.assertEqual(stage.check_measurement(before, after, data, GENESIS, outage=12), FIRST)
        later, repeated = measurement(after, FIRST, GENESIS, silent=12)
        repeated[2][-1][sorted(FIRST).index(12)][9] = 1
        with self.assertRaisesRegex(ValueError, 'was not silent'):
            stage.check_measurement(after, later, repeated, GENESIS, silent=12)

    def test_order_and_identity(self):
        before = status(FIRST, GENESIS)
        for weights, stakes, changes in (
                (FIRST, GENESIS, dict(silent=12)),
                (SECOND, RAISED, {}),
                (SECOND, RAISED, dict(silent=24)),
                (THIRD, RAISED, dict(silent=24, departed=24)),
                (THIRD, FIVE, dict(leaving=7)),
                (FOURTH, FIVE, dict(leaving=7, departed=7))):
            after, data = measurement(before, weights, stakes, **changes)
            self.assertEqual(stage.check_measurement(before, after, data, stakes, **changes), weights)
            before = after
        self.assertEqual(before['rootEpoch'], 4)
        self.assertEqual(before['lastAssessment']['attempt'], 6)

    def test_the_first_round_may_leave_one_voter_unmarked(self):
        before = status(FIRST, GENESIS)

        def missed(turns, *rows, attempt=None):
            b = deepcopy(before)
            if attempt:
                b['lastAssessment'] = dict(attempt=attempt)
            after, data = measurement(b, FIRST, GENESIS, silent=12)
            for j in rows:
                data[2][-1][j][8:] = [turns, turns - 1]
                data[1][-2][0] &= ~(1 << j)
            return b, after, data

        live = [j for j, i in enumerate(sorted(FIRST)) if i != 12]
        b, after, data = missed(6, live[-1])
        self.assertEqual(stage.check_measurement(b, after, data, GENESIS, silent=12), FIRST)
        for label, case in (('later election', missed(6, live[-1], attempt=1)),
                            ('two voters', missed(6, live[0], live[-1])),
                            ('all eight turns', missed(8, live[-1]))):
            with self.subTest(label=label), self.assertRaises(ValueError):
                stage.check_measurement(case[0], case[1], case[2], GENESIS, silent=12)
        b, after, data = missed(6, live[-1])
        data[2][-1][live[-1]][9] = 4
        with self.assertRaises(ValueError):
            stage.check_measurement(b, after, data, GENESIS, silent=12)

    def test_refusal_is_an_actual_decision(self):
        before = status(THIRD, FIVE, 3)
        after, data = measurement(before, THIRD, FIVE, leaving=7)
        after['lastAssessment']['reason'] = data[1][10] = 2
        with self.assertRaisesRegex(ValueError, 'outcome and reason'):
            stage.check_measurement(before, after, data, FIVE, leaving=7)

    def test_reject_incomplete_or_unexpected_measurements(self):
        before = status(SECOND, RAISED, 2)
        after, data = measurement(before, SECOND, RAISED, silent=24)
        for label, change in (
                ('skipped election', lambda q, d: q['lastAssessment'].update(attempt=2)),
                ('wrong epoch', lambda q, d: q.update(shardEpoch=3)),
                ('wrong weight', lambda q, d: q['seats'][0].update(weight=11)),
                ('applicant', lambda q, d: d[4][0].append([99])),
                ('short sample', lambda q, d: d[2][-1][0].__setitem__(8, 3)),
                ('absent member voted', lambda q, d: d[2][-1][4].__setitem__(0, 1)),
                ('wrong mark', lambda q, d: d[1][-2].__setitem__(3, 0)),
                ('unrelated departure', lambda q, d: d[1][-1].__setitem__(1, 4))):
            with self.subTest(label=label), self.assertRaises(ValueError):
                q, d = deepcopy((after, data))
                change(q, d)
                stage.check_measurement(before, q, d, RAISED, silent=24)


class Profile(unittest.TestCase):
    def test_workflow_and_genesis(self):
        workflow = (Path(__file__).resolve().parents[2] / '.github/workflows/testnet-rehearsal.yml').read_text()
        units = ','.join(map(str, stage.UNITS))
        for value in (str(len(IDS)), f'--quality-genesis-units {units}', str(stage.CADENCE['rounds']),
                      str(stage.CADENCE['ucSeconds'])):
            self.assertIn(f"matrix.profile == 'lost-members' && '{value}'", workflow)
        self.assertIn("matrix.profile == 'outages' && 44 || (matrix.profile == 'governed' || matrix.profile == 'raise') && 60 || 45", workflow)
        self.assertIn('--stages up,governed-lost-members', workflow)
        stage.vr_genesis.check_election_cadence(*stage.CADENCE.values())
        self.assertLess(7 * stage.CADENCE['ucSeconds'], 45 * 60)
        plan = dict(identities=[dict(principal=str(v)) for v in GENESIS.values()], pos=dict(bondUnit=str(VOTE)))
        r = SimpleNamespace(gen=Path('tn-rehearsal-pos'), joiners=[], manual_vr_publication=False)
        with patch.object(stage.governed_rehearsal, 'require_profile') as check, \
                patch.object(stage.vr_genesis, 'genesis_plan', return_value=plan):
            stage.require_profile(r)
            check.assert_called_once_with(r, stage.CADENCE, validators=6)
            for field, value in (('joiners', [7]), ('manual_vr_publication', True)):
                with self.assertRaises(ValueError):
                    stage.require_profile(SimpleNamespace(**{**vars(r), field: value}))

    def test_marks_use_the_requested_identity_and_both_status_formats(self):
        with tempfile.TemporaryDirectory() as work:
            r = Mock(evidence=Path(work), gen=Path(work))
            r.members.return_value = range(1, 7)
            r.expect.side_effect = lambda ok, what: self.assertTrue(ok, what)
            with patch.object(stage.vr_recover, 'Recovery'), \
                    patch.object(stage.vr_recover, 'genesis_identity',
                                 side_effect=lambda gen, i: (IDS[i-1], None, None, None)):
                test = stage.Rehearsal(r)
            offer = dict(id=12, generation=1, silentMarked=True)
            report = dict(id=12, member=True, quality=dict(identityOffer=offer))
            r.exec_in.side_effect = [json.dumps(report), stage.DEAD_TEXT]
            test.mark(5, 'marked', silent=True)
            self.assertIn('12', r.exec_in.call_args.args)
            r.exec_in.side_effect = [json.dumps(report), '']
            with self.assertRaises(AssertionError):
                test.mark(5, 'missing', silent=True)
            self.assertEqual(json.loads((test.ev / 'missing-status.json').read_text()), report)
            self.assertEqual(len((test.ev / 'status.jsonl').read_text().splitlines()), 2)
            report['id'] = 7
            r.exec_in.side_effect = [json.dumps(report)]
            with self.assertRaises(ValueError):
                test.status(5)


if __name__ == '__main__':
    unittest.main()
