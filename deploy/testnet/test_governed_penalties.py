"""The offline half of the penalties rehearsal: what it signs against, what it expects and how the workflow starts it."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import governed_penalties as stage
import rehearse
import vr_genesis
from governed_rehearsal import RAISE_CADENCE, reference

WORKFLOW = (Path(__file__).resolve().parents[2] / '.github/workflows/testnet-rehearsal.yml').read_text()


def committee(weights):
    return tuple(reference.Seat(i, u * vr_genesis.POS_BOND_UNIT, w) for i, (u, w) in weights.items())


class Votes(unittest.TestCase):
    def test_the_round_is_one_the_offender_signed_nothing_for(self):
        def log(rounds):
            return ''.join(f'root2-1 | "message":"sending vote to next leader 16UiuX, round {n}","x":1\n' for n in rounds)
        gap = log([*range(90, 100), *range(104, 112)])
        self.assertEqual(103, stage.missed_round(gap, 80))
        self.assertEqual(102, stage.missed_round(gap + '"sending block 103 vote after recovery to next leader 16UiuX"', 80))
        self.assertIsNone(stage.missed_round(gap, 101))                                  # too close to the member's entry
        self.assertIsNone(stage.missed_round(log([*range(90, 100), 101]), 80))   # not finished yet
        self.assertIsNone(stage.missed_round(log(range(90, 100)), 80))
        self.assertIsNone(stage.missed_round('', 1))

    def test_a_statement_becomes_the_contract_tuple(self):
        plain = dict(committing=False, parent=6, exec='11' * 32, timestamp=9, signature='aa')
        self.assertEqual(f"(6,0x{'11' * 32},9,false,0x{'00' * 32},0,0,0,0xaa,0x)", stage.vote_args(plain))
        commit = dict(plain, committing=True, commitHash='22' * 32, commitRound=6, commitEpoch=1, commitTimestamp=9, sealSignature='bb')
        self.assertEqual(f"(6,0x{'11' * 32},9,true,0x{'22' * 32},6,1,9,0xaa,0xbb)", stage.vote_args(commit))
        self.assertEqual(f"{'11' * 31}10", stage.changed(plain)['exec'])


class Departures(unittest.TestCase):
    def test_both_offenders_can_leave_one_per_election(self):
        plan = {'pos': {'bondUnit': str(vr_genesis.QUALITY_VOTE_UNIT)}, 'identities': [
            dict(rootNodeID=i, principal=str(u * vr_genesis.POS_BOND_UNIT)) for i, u in enumerate(stage.UNITS, 1)]}
        weights = vr_genesis.genesis_weights(plan)
        self.assertEqual([20, 10, 10, 20, 20, 10], list(weights.values()))
        old = committee({i: (u, weights[i]) for i, u in enumerate(stage.UNITS, 1)})
        for offender, want in ((2, {1: 20, 3: 10, 4: 20, 5: 20, 6: 10}), (3, {1: 10, 4: 10, 5: 10, 6: 10})):
            decision, params = stage.model_decision(old, [(1 << len(old)) - 1, 0, 0, 0, 0, 0, 0], offender)
            self.assertEqual(((offender, 'excluded'),), decision.departures)
            self.assertEqual(want, {s.identity: s.weight for s in decision.seats})
            self.assertLessEqual(reference.share_distance(old, decision.seats), params.distance)
            old = decision.seats


class Rewards(unittest.TestCase):
    def test_the_first_interval_ending_after_admission_must_withhold_a_real_share(self):
        rewards = stage.governed_rehearsal.rewards_check
        segments = [('G', 0, None)]
        members = [rewards.Member(1, 'a', 1, 1001), rewards.Member(3, 'b', 2)]
        events = [dict(kind='close', segment=0, start=0, end=1000, budget=100),
                  dict(kind='close', segment=0, start=1000, end=2000, budget=100)]
        stops = {1: ('G', 1000)}
        checked = rewards.check_stops(events, segments, lambda _: members, stops)
        self.assertEqual(checked[1], dict(time=1000, start=1000, end=2000, unpaid=25))
        for closes in (events[:1], [events[0], dict(events[1], budget=0)]):
            with self.assertRaises(rewards.ReplayError):
                rewards.check_stops(closes, segments, lambda _: members, stops)
        with self.assertRaises(rewards.ReplayError):
            rewards.check_stops(events, segments, lambda _: members, {1: ('G', 999)})

    def test_books_include_the_genesis_allocation_and_claims(self):
        events = [dict(kind='fund', amount=3), dict(kind='claim', amount=4)]
        state = dict(credits={'a': 2, 'b': 3}, totalCredits=5, available=4)
        books = stage.governed_rehearsal.check_books(events, state, 9, initial_funding=10)
        self.assertEqual(books, dict(funding=13, paid=4, outstanding=5, balance=9))
        with self.assertRaises(ValueError):
            stage.governed_rehearsal.check_books(events, state, 10, initial_funding=10)


class Progress(unittest.TestCase):
    def test_the_longest_gap_counts_missing_answers_and_the_tail(self):
        self.assertEqual((4, 6), stage.longest_gap([(0, 5), (1, 6), (2, 6), (3, None), (5, 7), (6, 6)]))
        self.assertEqual((9, 6), stage.longest_gap([(0, 5), (1, 6), (10, 6)]))

    def test_the_samples_must_cover_the_stage(self):
        stage.check_span([(0, 5), (50, None), (100, 9)], 0, 101)
        for samples in ([], [(0, 5)], [(0, 5), (100, 5)], [(0, 5), (40, 9)], [(60, 5), (100, 9)], [(0, None), (100, None)]):
            with self.assertRaises(ValueError, msg=samples):
                stage.check_span(samples, 0, 101)

    def test_only_a_running_submitter_without_an_outcome_was_interrupted(self):
        self.assertTrue(stage.interrupted(True, True, 137, ''))
        done = 'epoch 1 round 90 ab: submitted case=01 tx=0x02 \n'
        for case in ((False, True, 137, ''), (True, False, 137, ''), (True, True, 0, ''), (True, True, 137, done)):
            self.assertFalse(stage.interrupted(*case), case)


class Profile(unittest.TestCase):
    def test_the_workflow_starts_the_generation_the_stage_requires(self):
        self.assertTrue(callable(rehearse.Rehearsal.governed_penalties))
        self.assertIn(f"matrix.profile == 'penalties' && '--quality-genesis-units {','.join(map(str, stage.UNITS))}'", WORKFLOW)
        self.assertIn(f"matrix.profile == 'penalties' && '{len(stage.UNITS)}'", WORKFLOW)
        self.assertIn(f"matrix.profile == 'governed' && '600' || '{RAISE_CADENCE['rounds']}' }}}}", WORKFLOW)
        self.assertIn('--vote-harness "$RUNNER_TEMP/vote-harness" --stages up,governed-penalties\n', WORKFLOW)

    def test_a_root_without_a_journal_is_refused(self):
        services = {f'root{i}': {'entrypoint': ['--evidence-journal']} for i in range(1, 7)}
        plan = {'identities': [{'principal': str(u * vr_genesis.POS_BOND_UNIT)} for u in stage.UNITS]}
        r = Mock(vote_harness=Path('harness'))
        with patch.object(stage.governed_rehearsal, 'require_profile'), patch.object(stage.vr_genesis, 'genesis_plan', return_value=plan), \
                patch.object(stage.handoff_ops, 'load_compose', return_value={'services': services}):
            stage.require_profile(r)
            services['root4']['entrypoint'] = []
            with self.assertRaisesRegex(ValueError, 'journal'):
                stage.require_profile(r)

    def test_the_selection_by_event_and_path(self):
        start = WORKFLOW.index('          revision="$GITHUB_SHA"')
        script = '\n'.join(line[10:] for line in WORKFLOW[start:WORKFLOW.index('  # The image build runs once')].splitlines())

        def select(path=None, **env):
            with tempfile.TemporaryDirectory() as work:
                def git(*args):
                    subprocess.run(['git', '-c', 'user.name=t', '-c', 'user.email=t@invalid', *args], cwd=work, check=True, capture_output=True)
                git('init', '-q')
                git('commit', '-q', '--allow-empty', '-m', 'base')
                if path:
                    (Path(work) / path).parent.mkdir(parents=True, exist_ok=True)
                    (Path(work) / path).write_text('x')
                    git('add', '.')
                git('commit', '-q', '--allow-empty', '-m', 'change')
                out = Path(work) / 'out'
                values = dict(EVENT='pull_request', DRAFT='false', FULL='false', RECOVERY_ONLY='', PENALTIES_ONLY='', STAGES='', GITHUB_SHA='x',
                              GITHUB_OUTPUT=str(out), PATH='/usr/bin:/bin:/usr/local/bin') | env
                subprocess.run(['bash', '-e', '-c', script], cwd=work, env=values, check=True, capture_output=True)
                got = dict(line.split('=', 1) for line in out.read_text().splitlines())
                return got['build'], got['poa'], json.loads(got['profiles'])
        for path, profiles in (('evm/pos/evidence/x.go', ['penalties']),
                               ('core/handoff/x.go', ['recovery', 'outages']),
                               ('evm/archive/x.go', ['outages']),
                               ('deploy/testnet/rehearse.py', ['outages', 'lost-members']),
                               ('deploy/testnet/governed_lost_members.py', ['lost-members']),
                               ('deploy/testnet/test_governed_lost_members.py', ['lost-members']),
                               ('core/continuity/governed.go', ['recovery', 'outages', 'lost-members']),
                               ('cli/ubft/cmd/validator_status.go', ['outages', 'lost-members']),
                               ('cli/ubft/cmd/vr_genesis_quality.go', ['lost-members']),
                               ('evm/registry/root/x.go', ['recovery', 'outages', 'penalties'])):
            self.assertEqual(('true', 'false', profiles), select(path), path)
        self.assertEqual(('false', 'false', []), select('docs/x.md'))
        self.assertEqual(('false', 'false', []), select('evm/pos/evidence/x.go', DRAFT='true'))
        self.assertEqual(('true', 'false', ['recovery', 'outages', 'penalties', 'lost-members']), select(EVENT='schedule'))
        for profile in ('recovery', 'outages', 'penalties', 'raise'):
            self.assertEqual(('true', 'false', [profile]), select(EVENT='workflow_dispatch', **{profile.upper() + '_ONLY': 'true'}))
        self.assertEqual(('true', 'false', ['lost-members']), select(EVENT='workflow_dispatch', LOST_MEMBERS_ONLY='true'))
        with self.assertRaises(subprocess.CalledProcessError):
            select(EVENT='workflow_dispatch', OUTAGES_ONLY='true', PENALTIES_ONLY='true')
        with self.assertRaises(subprocess.CalledProcessError):
            select(EVENT='workflow_dispatch', RAISE_ONLY='true', RECOVERY_ONLY='true')
        with self.assertRaises(subprocess.CalledProcessError):
            select(EVENT='workflow_dispatch', LOST_MEMBERS_ONLY='true', RECOVERY_ONLY='true')
        self.assertEqual(('true', 'true', ['governed', 'raise', 'join', 'recovery', 'outages', 'penalties', 'lost-members', 'parameters']), select(FULL='true'))


if __name__ == '__main__':
    unittest.main()
