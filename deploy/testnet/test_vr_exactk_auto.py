#!/usr/bin/env python3
"""Unit tests of the pure parts of vr_exactk_auto.py: the roots' log events, the deadline arithmetic and the automatic recovery's problems."""
import unittest

import vr_ack_progress as p
import vr_exactk_auto as a


def line(payload, stamp='2026-12-09T16:20:16.684646117Z', service='root1-1'):
    import json
    return f'{service}  | {stamp} {json.dumps(payload)}'


def due(round_, age, after=240, attempt=0, node='n1', stamp='2026-12-09T16:20:16Z'):
    return {'event': 'vr.recovery.due', 'round': round_, 'age': age, 'afterProgress': after, 'attempt': attempt,
            'service': {'node': {'name': node}}, 'stamp': stamp}


def endorsed(round_, age, attempt=0, node='n1', source='companion'):
    return {'event': 'vr.recovery.endorsed', 'round': round_, 'age': age, 'attempt': attempt, 'source': source,
            'service': {'node': {'name': node}}, 'stamp': '2026-12-09T16:20:20Z'}


def outcome(epoch, attempt=0, root_round=692, phase='committed', result='commit', node='n1'):
    return {'event': 'root.handoff.outcome', 'phase': phase, 'outcome': result, 'attempt': attempt, 'rootEpoch': epoch,
            'rootRound': root_round, 'expiryRound': 700, 'protectedBlocks': 0, 'service': {'node': {'name': node}},
            'stamp': '2026-12-09T16:20:22Z'}


class Events(unittest.TestCase):
    def test_a_docker_prefixed_line_yields_its_payload_and_timestamp(self):
        found = a.log_events([line({'event': 'vr.recovery.due', 'round': 1841, 'age': 240})])
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0]['round'], found[0]['age']), (1841, 240))
        self.assertEqual(found[0]['stamp'], '2026-12-09T16:20:16.684646117Z')

    def test_lines_without_a_payload_or_with_broken_json_are_skipped(self):
        self.assertEqual(a.log_events(['no json here', 'x  | 2026-01-01T00:00:00Z {"broken": ']), [])

    def test_events_of_keeps_the_root(self):
        self.assertEqual(sorted(a.events_of({1: [line(due(100, 240))], 3: []})), [1, 3])

    def test_due_and_endorsed_rows_carry_what_the_assertions_need(self):
        rows = a.due_rows([due(100, 240, attempt=1, node='x')])
        self.assertEqual((rows[0]['round'], rows[0]['age'], rows[0]['afterProgress'], rows[0]['attempt'], rows[0]['node']), (100, 240, 240, 1, 'x'))
        endorsed = a.endorsed_rows([{'event': 'vr.recovery.endorsed', 'round': 101, 'age': 241, 'source': 'companion'}])
        self.assertEqual(endorsed[0]['source'], 'companion')

    def test_handoff_commits_reads_the_outcome_of_the_epoch_the_handoff_leaves(self):
        events = [{'event': 'root.handoff.outcome', 'phase': 'committed', 'outcome': 'commit', 'rootEpoch': 1, 'rootRound': 422},
                  {'event': 'root.handoff.outcome', 'phase': 'committed', 'outcome': 'commit', 'rootEpoch': 2, 'rootRound': 692},
                  {'event': 'root.handoff.outcome', 'phase': 'lapsed', 'rootEpoch': 2, 'rootRound': 600}]
        self.assertEqual(a.handoff_commits(events, 2), [422])
        self.assertEqual(a.handoff_commits(events, 3), [692])

    def test_a_handoff_that_never_committed_is_not_counted(self):
        self.assertEqual(a.handoff_commits([{'event': 'root.handoff.outcome', 'phase': 'committed', 'outcome': 'abort', 'rootEpoch': 2,
                                             'rootRound': 5}], 3), [])

    def test_the_committed_attempt_comes_from_the_roots_committed_outcomes(self):
        events = [outcome(2, attempt=0, node='n1'), outcome(2, attempt=0, node='n2'), outcome(2, attempt=1, phase='lapsed', result='lapse')]
        outcomes = a.handoff_outcomes(events, 3)
        self.assertEqual(a.committed_attempt(outcomes), 0)
        self.assertEqual(a.committed_rounds(outcomes, 0), [692])

    def test_outcomes_that_name_two_attempts_yield_none(self):
        # a root that committed a different attempt than its peers leaves nothing to bind the policy events to
        outcomes = a.handoff_outcomes([outcome(2, attempt=0), outcome(2, attempt=1)], 3)
        self.assertIsNone(a.committed_attempt(outcomes))

    def test_the_outcomes_of_another_handoff_are_not_read(self):
        self.assertEqual(a.handoff_outcomes([outcome(1, root_round=418)], 3), [])


class Deadline(unittest.TestCase):
    def test_the_due_events_agree_on_h(self):
        self.assertEqual(a.h_round_from_due(a.due_rows([due(1800, 240), due(1802, 242)])), 1560)

    def test_due_events_that_disagree_on_h_yield_none(self):
        self.assertIsNone(a.h_round_from_due(a.due_rows([due(1800, 240), due(1802, 250)])))

    def test_switches_name_the_epoch_they_leave_and_join(self):
        rows = a.switch_rows([{'event': 'root.epoch.switch', 'epoch': 2, 'target': 3, 'round': 694, 'activation': 'ab'}])
        self.assertEqual((rows[0]['epoch'], rows[0]['target'], rows[0]['round']), (2, 3, 694))

    def test_milestones_are_progress_units_from_the_records_anchor(self):
        anchors = a.recovery_anchors(RECOVERY_ACK)      # hAnchor 1576
        marks = a.milestones(anchors, {'round': 1800, 'age': 240}, {'lower': 1814, 'upper': 1830}, {'round': 1818, 'source': 'test'}, 1862)
        self.assertEqual(marks['H']['round'], 1576)
        self.assertEqual(marks['due']['age'], 240)
        self.assertEqual((marks['prepare']['lowerAge'], marks['prepare']['upperAge'], marks['prepare']['span']), (238, 254, 16))
        self.assertEqual(marks['freeze']['age'], 242)
        self.assertEqual(marks['recoveryH']['ageByRound'], 286)

    def test_milestones_without_a_prepare_carry_no_age(self):
        marks = a.milestones(a.recovery_anchors(RECOVERY_ACK), None, None, None, None)
        self.assertIsNone(marks['prepare']['lowerAge'])
        self.assertIsNone(marks['recoveryH']['ageByRound'])

    def test_the_record_places_the_three_steps_against_the_deadline(self):
        anchors = a.recovery_anchors(RECOVERY_ACK)
        marks = a.milestones(anchors, {'round': 1800, 'age': 240}, {'lower': 1816, 'upper': 1830}, {'round': 1818}, 1862)
        marks['recoveryH']['age'] = a.recovery_age(anchors)
        marks['ack']['age'] = a.ack_age(anchors)
        self.assertEqual(a.milestone_problems(marks, 1576, 240), [])
        self.assertTrue(any('Prepare' in p for p in a.milestone_problems(
            a.milestones(anchors, None, {'lower': 1700}, None, 1862) | {'ack': {'age': 400}}, 1576, 240)))

    def test_a_prepare_floor_inside_the_deadline_is_a_failure(self):
        # sol's round 2 case: routing at +239 and H at +249 must not pass a +240 deadline, even though the terminal round is past it
        anchors = a.recovery_anchors(RECOVERY_ACK)
        marks = a.milestones(anchors, None, a.prepare_bracket([{'round': 1815}], [{'round': 1830}]), None, 1862)
        marks['recoveryH']['age'] = a.recovery_age(anchors)
        marks['ack']['age'] = a.ack_age(anchors)
        self.assertEqual((marks['prepare']['lowerAge'], marks['prepare']['upperAge']), (239, 253))
        self.assertTrue(any('before the deadline' in p for p in a.milestone_problems(marks, 1576, 240)))

    def test_a_prepare_floor_without_a_ceiling_is_still_checked(self):
        anchors = a.recovery_anchors(RECOVERY_ACK)
        marks = a.milestones(anchors, None, a.prepare_bracket([{'round': 1810}], []), None, 1862)
        marks['recoveryH']['age'] = a.recovery_age(anchors)
        marks['ack']['age'] = a.ack_age(anchors)
        self.assertIsNone(marks['prepare']['upperAge'])
        self.assertTrue(any('before the deadline' in p for p in a.milestone_problems(marks, 1576, 240)))

    def test_an_inverted_bracket_is_a_failure(self):
        anchors = a.recovery_anchors(RECOVERY_ACK)
        marks = a.milestones(anchors, None, {'lower': 1850, 'upper': 1840}, None, 1862)
        marks['recoveryH']['age'] = a.recovery_age(anchors)
        marks['ack']['age'] = a.ack_age(anchors)
        self.assertTrue(any('inverted' in p for p in a.milestone_problems(marks, 1576, 240)))

    def test_a_due_event_stamped_a_few_rounds_late_is_tolerated_but_not_a_drifted_one(self):
        anchors = a.recovery_anchors(RECOVERY_ACK)
        marks = a.milestones(anchors, {'round': 1800, 'age': 240}, {'lower': 1816, 'upper': 1830}, None, 1862)
        marks['recoveryH']['age'] = a.recovery_age(anchors)
        marks['ack']['age'] = a.ack_age(anchors)
        self.assertEqual(a.milestone_problems(marks, 1579, 240), [])
        self.assertTrue(any('imply H' in p for p in a.milestone_problems(marks, 1590, 240)))


RECOVERY_ACK = {'index': 12, 'id': '0x' + '11' * 32, 'kind': 3, 'progress': 1990, 'data': [
    '0x' + '22' * 32,            # result
    '0x' + '33' * 32,            # assignment
    '0x' + f'{1561:064x}',       # the pending primary's Offset: p_H = 1560
    '0x' + f'{1577:064x}',       # its First: H's round = 1576
    '0x' + f'{1862:064x}',       # the recovery's H round (its First - 1)
    '0x' + f'{1863:064x}',       # the recovery's Offset
    '0x' + f'{1863:064x}',       # the recovery's First
    '0x' + f'{3:064x}',          # the recovery's root epoch
    '0x' + f'{3:064x}']}         # the EVM epoch


class Anchors(unittest.TestCase):
    def test_the_record_names_h_and_the_deadline_base(self):
        anchors = a.recovery_anchors(RECOVERY_ACK)
        self.assertEqual((anchors['pH'], anchors['hAnchor']), (1560, 1576))
        self.assertEqual((anchors['recoveryOffset'], anchors['recoveryHRound']), (1863, 1862))
        self.assertEqual(anchors['switchRounds'], 0)   # this record's switch burned no round

    def test_the_acknowledgement_age_is_progress_past_p_h(self):
        self.assertEqual(a.ack_age(a.recovery_anchors(RECOVERY_ACK)), 430)

    def test_a_switch_that_burned_rounds_is_reported_not_refused(self):
        # the endpoint's own round is earlier than its successor frame's anchor by the rounds the switch spent (none of them progress)
        burned = {**RECOVERY_ACK, 'data': RECOVERY_ACK['data'][:4] + ['0x' + f'{1836:064x}'] + RECOVERY_ACK['data'][5:]}
        self.assertEqual(a.recovery_anchors(burned)['switchRounds'], 26)

    def test_the_recoverys_age_comes_from_the_two_offsets(self):
        self.assertEqual(a.recovery_age(a.recovery_anchors(RECOVERY_ACK)), 302)

    def test_an_acknowledgement_of_another_result_is_refused(self):
        with self.assertRaises(ValueError):
            a.recovery_anchors(RECOVERY_ACK, '0x' + '44' * 32)

    def test_a_record_without_offsets_is_refused(self):
        with self.assertRaises(ValueError):
            a.recovery_anchors({'index': 1, 'progress': 10, 'data': ['0x' + '00' * 32] * 4})


class Prepare(unittest.TestCase):
    def test_the_bracket_is_the_routing_floor_and_the_round_before_the_first_endorsement(self):
        bracket = a.prepare_bracket([{'round': 1816, 'attempt': 0}, {'round': 1818, 'attempt': 0}],
                                    [{'round': 1820, 'attempt': 0}, {'round': 1820, 'attempt': 0}])
        self.assertEqual((bracket['lower'], bracket['upper']), (1816, 1819))

    def test_without_an_endorsement_the_ceiling_is_unknown(self):
        self.assertEqual(a.prepare_bracket([{'round': 1816}], [])['upper'], None)

    def test_without_a_routing_line_there_is_no_floor(self):
        # nothing else bounds the Prepare from below: an endorsement alone does not bracket it into the deadline's favour
        self.assertIsNone(a.prepare_bracket([], [{'round': 1820}])['lower'])


class Problems(unittest.TestCase):
    GOOD = {'attempt': 0,
            'due': a.due_rows([due(1800, 240, node='n1'), due(1801, 241, node='n2')]),
            'endorsed': a.endorsed_rows([endorsed(1802, 242, node='n1'), endorsed(1802, 242, node='n2')]),
            'ordered': [{'round': 1816, 'attempt': 0}], 'recoveryHRounds': [1846], 'hRoundFromDue': 1560}

    def test_the_good_facts_pass(self):
        self.assertEqual(a.auto_problems(self.GOOD, 240, ['n1', 'n2']), [])

    def test_no_due_event_is_a_failure(self):
        self.assertTrue(any('due' in p for p in a.auto_problems({**self.GOOD, 'due': []}, 240, ['n1', 'n2'])))

    def test_a_due_event_inside_the_deadline_is_a_failure(self):
        facts = {**self.GOOD, 'due': a.due_rows([due(1700, 140, node='n1'), due(1801, 241, node='n2')])}
        self.assertTrue(any('before the deadline' in p for p in a.auto_problems(facts, 240, ['n1', 'n2'])))

    def test_a_due_event_with_another_deadline_is_a_failure(self):
        self.assertTrue(any('T_ack' in p for p in a.auto_problems({**self.GOOD, 'due': a.due_rows([due(1800, 240, after=120)])}, 240, ['n1', 'n2'])))

    def test_the_roots_may_wait_longer_than_the_generation_asks(self):
        rows = a.due_rows([due(1800, 721, after=720), due(1801, 722, after=720)])
        self.assertEqual(a.deadline_in_force(rows, 240), 720)
        self.assertEqual(a.deadline_in_force(rows + a.due_rows([due(1802, 723, after=240)]), 240), 240)  # they disagree: auto_problems reports it
        self.assertEqual(a.deadline_in_force(a.due_rows([due(1800, 240, after=120)]), 240), 240)
        self.assertEqual(a.deadline_in_force([], 240), 240)

    def test_an_incumbent_that_never_saw_it_due_is_a_failure(self):
        self.assertTrue(any('never logged' in p for p in a.auto_problems(self.GOOD, 240, ['n1', 'n2', 'n3'])))

    def test_no_automatic_endorsement_is_a_failure(self):
        self.assertTrue(any('endorsed' in p for p in a.auto_problems({**self.GOOD, 'endorsed': []}, 240, ['n1', 'n2'])))

    def test_a_recovery_without_a_logged_prepare_or_h_is_a_failure(self):
        self.assertTrue(any('Prepare' in p for p in a.auto_problems({**self.GOOD, 'ordered': []}, 240, ['n1', 'n2'])))
        self.assertTrue(any('H' in p for p in a.auto_problems({**self.GOOD, 'recoveryHRounds': []}, 240, ['n1', 'n2'])))

    def test_an_endorsement_from_another_attempt_is_not_the_recoverys(self):
        # the mocked set sol describes: every policy event of the committed attempt is missing except one endorsement of attempt 7
        facts = {**self.GOOD, 'endorsed': a.endorsed_rows([endorsed(1802, 242, attempt=7, node='n1'), endorsed(1802, 242, attempt=7, node='n2')])}
        problems = a.auto_problems(facts, 240, ['n1', 'n2'])
        self.assertTrue(any('endorsed' in problem for problem in problems))

    def test_an_incumbent_that_did_not_endorse_the_committed_attempt_is_a_failure(self):
        facts = {**self.GOOD, 'endorsed': a.endorsed_rows([endorsed(1802, 242, node='n1')])}
        self.assertTrue(any('never endorsed' in problem for problem in a.auto_problems(facts, 240, ['n1', 'n2'])))

    def test_an_unknown_committed_attempt_binds_nothing(self):
        self.assertTrue(any('attempt' in problem for problem in a.auto_problems({**self.GOOD, 'attempt': None}, 240, ['n1', 'n2'])))


class Staged(unittest.TestCase):
    SAMPLES = [{'wall': 0.0, 'attempt': 0, 'round': 1500}, {'wall': 3.0, 'attempt': 1, 'round': 1816},
               {'wall': 6.0, 'attempt': 1, 'round': 1818}, {'wall': 9.0, 'attempt': None, 'round': 1820}]

    def test_the_freeze_is_bracketed_by_the_candidate_leaving_staging(self):
        bracket = a.freeze_bracket(self.SAMPLES)
        self.assertEqual((bracket['lastStagedRound'], bracket['afterRound']), (1818, 1820))
        self.assertEqual(bracket['seconds'], 3.0)

    def test_without_a_later_sample_there_is_no_bracket(self):
        self.assertIsNone(a.freeze_bracket(self.SAMPLES[:3]))

    def test_no_staged_sample_has_no_bracket(self):
        self.assertIsNone(a.freeze_bracket([{'wall': 0.0, 'attempt': None, 'round': 10}]))

    def test_the_last_block_is_the_recoverys_when_a_stale_one_precedes_it(self):
        # a root may still report the previous epoch's staged candidate in the window's first samples: the recovery's staging is the last block,
        # and a block that ended before the recovery's Prepare was ordered is not it
        samples = [{'wall': 0.0, 'attempt': 0, 'round': 421}, {'wall': 3.0, 'attempt': 0, 'round': 446},
                   {'wall': 6.0, 'attempt': None, 'round': 448}, {'wall': 9.0, 'attempt': 1, 'round': 686},
                   {'wall': 12.0, 'attempt': 1, 'round': 689}, {'wall': 15.0, 'attempt': None, 'round': 691}]
        bracket = a.freeze_bracket(samples, 680)
        self.assertEqual((bracket['attempt'], bracket['lastStagedRound'], bracket['afterRound']), (1, 689, 691))
        self.assertIsNone(a.freeze_bracket(samples, 700))


ACK = {'index': 7, 'id': '0x' + '55' * 32, 'kind': 2, 'progress': 1780,
       'data': ['0x' + '22' * 32, '0x' + f'{1576:064x}', '0x' + f'{1561:064x}', '0x' + f'{1577:064x}']}


class HealthyAck(unittest.TestCase):
    """The healthy H-to-acknowledgement measurement of vr_ack_progress.py."""

    def test_the_record_gives_the_age_and_both_h_rounds(self):
        facts = p.ack_progress(ACK)
        self.assertEqual((facts['pH'], facts['hRound'], facts['hAnchor']), (1560, 1576, 1576))
        self.assertEqual(facts['age'], 220)

    def test_a_switch_that_burned_rounds_between_the_endpoint_and_its_frame_is_reported(self):
        # live, the Ack's HRound is the endpoint's own round and First - 1 the successor frame's anchor, 29 rounds apart
        burned = {**ACK, 'data': ACK['data'][:1] + ['0x' + f'{1547:064x}'] + ACK['data'][2:]}
        facts = p.ack_progress(burned)
        self.assertEqual((facts['hRound'], facts['hAnchor'], facts['switchRounds']), (1547, 1576, 29))

    def test_a_record_without_offsets_is_refused(self):
        with self.assertRaises(ValueError):
            p.ack_progress({'index': 1, 'progress': 5, 'data': ['0x' + '00' * 32] * 3})

    def baseline(self, **extra):
        return p.ack_progress(ACK) | {'name': 'baseline', 'epoch': 2, 'ackAt': 1780, 'ackWallSeconds': 12.0, 'perturbed': False} | extra

    def restart(self, **extra):
        restart = {'service': 'root1', 'kind': 'root', 'done': True, 'issuedAt': 1770.0, 'readyAt': 1776.0, 'heldSeconds': 6.0,
                   'result': ACK['data'][0]}
        return p.ack_progress(ACK) | {'name': 'rootRestart', 'epoch': 3, 'ackAt': 1780, 'ackWallSeconds': 20.0, 'perturbed': True,
                                      'perturbationDone': True, 'perturbation': restart, 'order': p.ack_order(1780, restart)} | extra

    def test_a_measurement_is_usable_when_its_parts_are_there(self):
        self.assertEqual(p.measurement_problems(self.baseline()), [])
        self.assertTrue(any('First - 1' in problem for problem in p.measurement_problems(self.baseline(switchRounds=-1))))

    def test_a_measurement_without_the_records_own_time_is_a_failure(self):
        self.assertTrue(any('acknowledgement timestamp' in problem for problem in p.measurement_problems(self.baseline(ackWallSeconds=None))))

    def test_an_unperformed_perturbation_is_a_failure(self):
        self.assertTrue(any('did not happen' in problem for problem in p.measurement_problems(self.restart(perturbationDone=False))))

    def test_a_negative_age_is_a_failure(self):
        self.assertTrue(any('before H' in problem for problem in p.measurement_problems(self.baseline(age=-3))))

    def test_an_acknowledgement_that_was_already_there_is_refused(self):
        # the Ack's own committed second is earlier than the restart was issued: the handoff was acknowledged before the perturbation
        restart = {'service': 'root1', 'kind': 'root', 'done': True, 'issuedAt': 1800.0, 'readyAt': 1806.0}
        facts = self.restart() | {'ackAt': 1780, 'perturbation': restart, 'order': p.ack_order(1780, restart)}
        self.assertEqual(facts['order'], 'before')
        self.assertTrue(any('acknowledged before' in problem for problem in p.measurement_problems(facts)))

    def test_an_acknowledgement_without_a_perturbation_is_not_ordered(self):
        self.assertEqual(p.ack_order(1780, None), 'none')

    def test_a_restart_triggered_by_another_result_is_not_this_acknowledgements(self):
        # sol's round 2 case: a restart for result A and a later ack of result B must not pass as one measurement
        restart = self.restart()['perturbation'] | {'result': '0x' + '77' * 32}
        self.assertTrue(any('different elections' in problem for problem in
                            p.measurement_problems(self.restart() | {'perturbation': restart})))

    def test_a_restart_triggered_by_nothing_published_is_a_failure(self):
        restart = self.restart()['perturbation'] | {'result': None}
        self.assertTrue(any('not triggered by a published result' in problem for problem in
                            p.measurement_problems(self.restart() | {'perturbation': restart})))

    def test_a_restart_triggered_by_the_same_result_is_usable(self):
        self.assertEqual(p.measurement_problems(self.restart()), [])
        self.assertEqual(p.measurement_problems(self.restart(resultMatches=True)), [])

    def test_an_acknowledgement_of_no_result_is_a_failure(self):
        self.assertTrue(any('names no election result' in problem for problem in
                            p.measurement_problems(self.baseline(result='0x' + '00' * 32))))

    def test_the_order_of_a_restart_and_the_acknowledgement(self):
        restart = {'issuedAt': 1770.0, 'readyAt': 1776.0}
        self.assertEqual(p.ack_order(1769, restart), 'before')
        self.assertEqual(p.ack_order(1772, restart), 'during')
        self.assertEqual(p.ack_order(1776, restart), 'after')
        self.assertIsNone(p.ack_order(None, restart))

    def test_the_verdict_compares_with_the_trial_value(self):
        self.assertEqual(p.verdict(220, 240), '220 of 240 progress units (92 % of the deadline)')
        self.assertEqual(p.verdict(10, 0), 'no T_ack to compare')


if __name__ == '__main__':
    unittest.main()
