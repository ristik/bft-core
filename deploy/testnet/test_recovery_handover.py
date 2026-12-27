import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock, patch

import recovery_handover as handover
import governed_rehearsal as governed


def expect(ok, message, detail=''):
    if not ok:
        raise AssertionError(message)


class Handover(unittest.TestCase):
    def setUp(self):
        self.r = Mock(expect=expect, members=lambda: [1, 2, 3, 4], wait=lambda _, probe, seconds: probe())

    def test_signed_history_must_extend_the_same_recovery(self):
        ids = ['0x' + str(i) * 64 for i in range(1, 5)]
        run = Mock(ev=Path('.'))
        run.r.manifest = {'utb': {'genesis_id': ids[0]}}
        run.r.utb_verify.return_value = (True, 1, 4, ids[-1], 'ok')
        run.run_helper.return_value = '\n'.join(
            f'entry epoch={i} file=e0{i}.cbor bytes=99 entryId={entry} epochStart=1 members=4'
            for i, entry in enumerate(ids, 1))
        entries = handover.history(run, 'bundle', 4)
        handover.check_extension(entries[:3], entries)
        with self.assertRaises(ValueError):
            handover.check_extension(entries[:2] + [(3, ids[1])], entries)
        run.run_helper.return_value = run.run_helper.return_value.replace('epoch=3', 'epoch=2')
        with self.assertRaises(ValueError):
            handover.history(run, 'bundle', 4)
        run.r.utb_verify.return_value = (False, 1, 4, ids[-1], 'wrong pin')
        with self.assertRaises(ValueError):
            handover.history(run, 'bundle', 4)

    def test_each_local_roster_and_fresh_vote_are_required(self):
        seats = [dict(ident=i, root=f'r{i}', evm=f's{i}', weight=10) for i in self.r.members()]
        frozen = [dict(stakingId=i, weight=10) for i in self.r.members()]
        trust = dict(epoch=4, rootNodes=[dict(nodeId=s['root'], stake=10) for s in seats])
        conf = dict(epoch=3, validators=[dict(nodeId=s['evm'], stake=10) for s in seats])
        nodes = {i: dict(active=4, trust=deepcopy(trust), conf=deepcopy(conf), vote=101,
                         uc=dict(rootEpoch=4, shardEpoch=3, rootRound=102, signer=f'r{i}'))
                 for i in self.r.members()}

        def check(data):
            handover.check_installation(self.r, seats, frozen, 4, 3, 100, data)

        check(nodes)
        for key, value in [('vote', 100), ('active', 3), ('conf', conf | {'epoch': 2}),
                           ('trust', trust | {'rootNodes': trust['rootNodes'][:-1]}),
                           ('uc', nodes[4]['uc'] | {'signer': 'r3'})]:
            with self.subTest(key=key), self.assertRaises(AssertionError):
                check(nodes | {4: nodes[4] | {key: value}})
        with self.assertRaises(AssertionError):
            check({i: nodes[i] for i in (1, 2, 3)})

    def test_payment_needs_its_own_successful_certificate(self):
        run = Mock(r=self.r)
        run.rec.transfer.return_value = dict(transactionHash='tx', blockHash='block', status='0x1')
        run.rec.verified_uc.return_value = dict(rootEpoch=3, shardEpoch=2, blockHash='block')
        handover.payment(run, 'during', 3, 2)
        run.rec.verified_uc.return_value['blockHash'] = 'another'
        with self.assertRaises(AssertionError):
            handover.payment(run, 'during', 3, 2)

    def test_payee_change_is_not_an_authority_rebinding(self):
        seats = [dict(id=i, weight=10, principal=str(governed.vr_genesis.POS_BOND_UNIT)) for i in self.r.members()]
        before = dict(rootEpoch=3, shardEpoch=2, assignmentId='K', assignmentDigest='digest',
                      seats=seats, dueProgress='300', dueTime='600')
        status = dict(mode='Routine', resultId='new', assignmentId='K', assignmentDigest='digest',
                      rootEpoch=3, shardEpoch=2, samples=32, evaluatedAt=dict(progress=300, ucTime=600))
        after = dict(rootEpoch=4, shardEpoch=3, seats=seats, lastAssessment=status)
        assessment = [0, 'new', [15, 0, 0, 0, 0, 0, 0], [0, 0, 0, 0]]
        row = [32, 1, 1, 1, 1, 8, 8, 0, 8, 8]
        evidence = [0] * 8 + ['digest', 4, 32, 40, 0, [row] * 4]

        def check():
            handover.check_election(self.r, before, after, 'new', assessment, evidence)

        check()
        for key, wrong in [('mode', 'EmergencyRepair'), ('assignmentId', 'J'), ('resultId', 'stale'),
                           ('evaluatedAt', dict(progress=299, ucTime=600))]:
            with self.subTest(key=key), patch.dict(status, {key: wrong}), self.assertRaises(AssertionError):
                check()
        assessment[-1] = [7, 0, 0, 0]
        with self.assertRaises(AssertionError):
            check()

    def test_both_staged_payees_and_no_others_change(self):
        old = {1: 'one', 2: 'two', 3: 'three'}
        requested = {1: 'first', 2: 'second'}
        handover.check_payees(self.r, old, old | requested, requested)
        for wrong in (old, old | {2: 'second'}, old | requested | {3: 'extra'}):
            with self.assertRaises(AssertionError):
                handover.check_payees(self.r, old, wrong, requested)


class Rewards(unittest.TestCase):
    def setUp(self):
        self.events = [dict(kind='close', start=0, end=50, rate=1000, budget=0, distributed=0),
                       dict(kind='fund', amount=100),
                       dict(kind='close', start=50, end=70, rate=1000, budget=20, distributed=20),
                       dict(kind='close', start=70, end=100, rate=1000, budget=30, distributed=30),
                       dict(kind='claim', amount=30, payee='p')]

    def test_three_closes_refill_and_deferred_claim(self):
        governed.check_intervals(self.events)
        for missing in (1, 3):
            with self.assertRaises(ValueError):
                governed.check_intervals(self.events[:missing] + self.events[missing + 1:])
        with self.assertRaises(ValueError):
            governed.check_intervals(self.events[:3] + self.events[4:] + self.events[3:4])
        for index, wrong in [(0, {'budget': 1}), (2, {'distributed': 0}), (3, {'start': 71})]:
            events = deepcopy(self.events)
            events[index].update(wrong)
            with self.assertRaises(ValueError):
                governed.check_intervals(events)

    def test_one_wei_mismatch_in_each_book_is_refused(self):
        state = dict(credits={'p': 0, 'q': 20}, available=50, totalCredits=20)
        governed.check_books(self.events, state, 70)
        for key in ('available', 'totalCredits'):
            with self.assertRaises(ValueError):
                governed.check_books(self.events, state | {key: state[key] + 1}, 70)
        with self.assertRaises(ValueError):
            governed.check_books(self.events, state, 71)

    def test_repeat_must_revert_and_move_nothing(self):
        r = Mock(expect=expect)
        r.view.return_value = [0]
        r.balance.side_effect = lambda addr, validator: {'recipient': 30, 'pool': 70}[addr]
        args = (r, 'p', 'pool', 30, 'recipient', 'receipt', 70)
        with patch.object(governed.pos_owner, 'revert_data', return_value='0x1234'):
            r.cast_run.return_value = '0x1234'
            governed.check_repeat_claim(*args)
            r.view.return_value = [1]
            with self.assertRaises(AssertionError):
                governed.check_repeat_claim(*args)
        with patch.object(governed.pos_owner, 'revert_data', return_value=''):
            with self.assertRaises(AssertionError):
                governed.check_repeat_claim(*args)
