"""One-person rehearsal file and approval safety checks."""
import contextlib
import io
import json
import subprocess
from types import SimpleNamespace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import foundation


class Foundation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.home = self.root / 'foundation'
        self.addresses = [f'0x{x:040x}' for x in range(5, 0, -1)]

    def create(self, *args):
        path = args[-1]
        path.touch(mode=0o600, exist_ok=False)
        return 'private diagnostic\nsigner address ' + self.addresses[int(path.stem[-1]) - 1]

    def test_missing_ubft_leaves_init_path_free(self):
        with patch.object(foundation.shutil, 'which', return_value=None):
            with self.assertRaisesRegex(ValueError, 'Install the matching ubft'):
                foundation.init(self.home)
        self.assertFalse(self.home.exists())

    def test_refusal_shows_only_numeric_steps(self):
        step = '  1: --root-round 800ms --early-end 500ms --block-interval 1500ms --t2 8000ms'
        reply = subprocess.CompletedProcess([], 1, '', f'private diagnostic\n{step}\nthe roots would refuse')
        with patch.object(foundation.subprocess, 'run', return_value=reply), contextlib.redirect_stderr(io.StringIO()) as out:
            with self.assertRaisesRegex(ValueError, 'the roots would refuse'):
                foundation.run('propose', 'parameters')
        self.assertEqual(out.getvalue(), step + '\n')

    def test_init(self):
        out = io.StringIO()
        with patch.object(foundation.shutil, 'which', return_value='ubft'), patch.object(foundation, 'run', self.create), contextlib.redirect_stdout(out):
            foundation.init(self.home)
            with self.assertRaises(FileExistsError):
                foundation.init(self.home)
            (self.root / '.git').touch()
            with self.assertRaisesRegex(ValueError, 'git'):
                foundation.init(self.root / 'worktree')
        self.assertEqual(out.getvalue().splitlines(), sorted(self.addresses))
        self.assertEqual((self.home / 'signers.txt').read_text().strip(), ','.join(sorted(self.addresses)))
        self.assertEqual(self.home.stat().st_mode & 0o777, 0o700)
        self.assertEqual(foundation.addresses(self.home), self.addresses)

    def test_pins(self):
        args = type('Args', (), dict(chain_id=3, registry=self.addresses[0],
                    multisig=self.addresses[1], pins=[]))()
        state = dict(chainId=3, registry=args.registry, config=dict(Governor=args.multisig))
        for bad in (dict(chainId=4), dict(registry=self.addresses[2]), dict(config=dict(Governor=self.addresses[3]))):
            with patch.object(foundation, 'run', return_value=json.dumps({**state, **bad})):
                with self.assertRaisesRegex(ValueError, 'mismatch'):
                    foundation.live(args)

    def test_both_clocks(self):
        state = dict(clock=dict(Progress=40, UcTime=80))
        self.assertEqual(foundation.remaining(state, 40, 81), (0, 1))
        self.assertEqual(foundation.remaining(state, 41, 80), (1, 0))

    def test_missing_or_old_ubft(self):
        error = subprocess.CompletedProcess([], 1, '', 'unknown flag: --json')
        for result in (FileNotFoundError(), error):
            with patch.object(foundation.subprocess, 'run', side_effect=[result]):
                with self.assertRaisesRegex(ValueError, 'Install the matching ubft'):
                    foundation.run('list', '--json')

    def test_finish_visits_each_terminal_change_once(self):
        with patch.object(foundation.shutil, 'which', return_value='ubft'), patch.object(foundation, 'run', self.create), contextlib.redirect_stdout(io.StringIO()):
            foundation.init(self.home)
        registry, multisig = self.addresses[:2]
        proposal = dict(chainId=3, registry=registry, multisig=multisig)
        root = self.home / 'changes'
        root.mkdir()
        def save(number, fee):
            path = root / str(number)
            path.mkdir()
            foundation.write(path / 'proposal.json', json.dumps(proposal))
            foundation.write(path / 'approved', 'approved')
            foundation.write(path / 'plan.json', json.dumps(dict(kind='fee-params', values=[fee, 8, registry])))
        save(9, 1)
        calls = []
        fee = 1
        def chain(args, *extra):
            if not extra:
                return {}
            number = int(extra[1])
            calls.append(number)
            state = {10: 'Cancelled', 11: 'Rejected'}.get(number, 'Active')
            return dict(changes=[dict(State=state, MatchesProposal=True, Description='fee', ActiveRootEpoch=1)],
                        block='0x20', config=dict(FeesEffectiveBlock=1, FeesCurrent=dict(
                            BaseFeeFloor=fee, ChangeDenominator=8, FeeCollector=registry)))
        argv = ['foundation.py', '--dir', str(self.home), '--rpc', 'http://127.0.0.1:1234',
                '--chain-id', '3', '--registry', registry, '--multisig', multisig, 'finish']
        with patch('sys.argv', argv), patch.object(foundation, 'live', chain), contextlib.redirect_stdout(io.StringIO()):
            foundation.main()
            fee = 2
            for number in (12, 11, 10):
                save(number, fee)
            foundation.main()
            foundation.main()
        self.assertEqual(calls, [9, 10, 11, 12])
        self.assertEqual((root / '10' / 'verified').read_text().strip(), 'Cancelled')
        self.assertEqual((root / '11' / 'verified').read_text().strip(), 'Rejected')

    def test_old_set_can_execute_but_cannot_approve(self):
        args = SimpleNamespace(directory=self.home, rpc='http://127.0.0.1:1234', pins=[], once=True,
                               chain_id=3, registry=self.addresses[0], multisig=self.addresses[1])
        state = dict(signers=[f'0x{x:040x}' for x in range(6, 11)])
        state['changes'] = [dict(State='Queued', MatchesProposal=True, NotBeforeTime=1, NotBeforeProgress=1)]
        path = self.root / '7'
        path.mkdir()
        foundation.write(path / 'proposal.json', json.dumps(dict(chainId=3, registry=args.registry,
                                                                multisig=args.multisig)))
        foundation.write(path / 'plan.json', '{}')
        foundation.write(path / 'approved', 'approved')
        with patch.object(foundation, 'addresses', return_value=self.addresses), \
                patch.object(foundation, 'live', return_value=state), \
                patch.object(foundation, 'wait_delay', return_value=True), \
                patch.object(foundation, 'run') as run, \
                patch.object(foundation, 'funded_key', return_value=self.home/'signer-1.key'):
            foundation.finish(args, path)
            run.assert_called_once_with('execute', '--change', '7', '--sender-key', self.home/'signer-1.key')
            with self.assertRaisesRegex(ValueError, 'active Foundation'):
                foundation.sender(args, state)

    def test_rotation_resumes_after_an_intervening_approval(self):
        args = SimpleNamespace(command='replace-signers', new=self.home, rpc='http://127.0.0.1:1234',
                               chain_id=3, registry=self.addresses[0], multisig=self.addresses[1],
                               pins=[], dry_run=False, once=True)
        next_set = sorted(self.addresses)
        state = dict(signers=[f'0x{x:040x}' for x in range(6, 11)], nextSigners=next_set,
                     nonce=8, signerProgress=1, signerTime=1)
        path = self.root / 'signers-6'
        path.mkdir()
        proposal = dict(chainId=3, registry=args.registry, multisig=args.multisig, nonce=6, digest='reviewed')
        foundation.write(path / 'proposal.json', json.dumps(proposal))
        foundation.write(path / 'approved', proposal['digest'])
        foundation.write(path / 'plan.json', json.dumps(dict(kind='replace-signers', values=next_set)))
        with patch.object(foundation, 'addresses', return_value=self.addresses), \
                patch.object(foundation, 'funded_key'), patch.object(foundation, 'live', return_value=state), \
                patch.object(foundation, 'wait_delay', return_value=True), \
                patch.object(foundation, 'sender', return_value='payer'), patch.object(foundation, 'run') as run:
            foundation.work(args, state, self.root)
            run.assert_called_once_with('signers', 'apply', '--proposal', path / 'proposal.json',
                                        '--sender-key', 'payer', '--data-dir', path)

    def test_unfunded_replacement_stops_before_prompt(self):
        args = SimpleNamespace(command='replace-signers', new=self.home, rpc='http://127.0.0.1:1234')
        state = dict(signers=[f'0x{x:040x}' for x in range(6, 11)])
        with patch.object(foundation, 'addresses', return_value=self.addresses), \
                patch('urllib.request.urlopen') as request, patch('builtins.input') as prompt:
            request.return_value.__enter__.return_value.read.return_value = '{"result":"0x0"}'
            with self.assertRaisesRegex(ValueError, min(self.addresses)):
                foundation.work(args, state, self.root)
            prompt.assert_not_called()

    def test_reward_bound_before_rpc(self):
        argv = ['foundation.py', '--rpc', 'http://127.0.0.1:1234', 'change', 'reward-rate',
                '--rate', '10.000000000000000001']
        with patch('sys.argv', argv), patch.object(foundation, 'run') as run, \
                contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            foundation.main()
        run.assert_not_called()

    def test_reward_finish_waits_for_election(self):
        path = self.root / 'reward-2'
        path.mkdir()
        args = SimpleNamespace(once=True, chain_id=3, registry=self.addresses[0], multisig=self.addresses[1], pins=[])
        proposal = dict(chainId=3, registry=args.registry, multisig=args.multisig, reward=dict(Nonce=2))
        foundation.write(path / 'proposal.json', json.dumps(proposal))
        foundation.write(path / 'plan.json', '{}')
        foundation.write(path / 'approved', 'approved')
        state = dict(reward=dict(Rate=10**18, Pending=dict(Progress=8, Time=9)), config=dict(KnownRootEpoch=3))
        with patch.object(foundation, 'live', return_value=state), patch.object(foundation, 'run') as run, \
                patch.object(foundation, 'sender', return_value=self.home/'signer-1.key'), \
                patch.object(foundation, 'wait_delay', side_effect=[False, True]), contextlib.redirect_stdout(io.StringIO()):
            for status in ('Queued', 'Queued', 'Scheduled'):
                state['rewardStatus'] = status
                foundation.finish(args, path)
                self.assertFalse((path / 'verified').exists())
            run.assert_called_once_with('execute', '--reward', path/'proposal.json', '--sender-key',
                                        self.home/'signer-1.key')
            state['rewardStatus'] = 'Active'
            state['reward']['Rate'] = 2 * 10**18
            foundation.finish(args, path)
            self.assertEqual((path / 'verified').read_text(), 'Active\n')

    def test_rate_limit_and_diagnostic_privacy(self):
        error = subprocess.CompletedProcess([], 1, 'private diagnostic', 'HTTP 429 private diagnostic')
        success = subprocess.CompletedProcess([], 0, 'ok', '')
        with patch.object(foundation.subprocess, 'run', side_effect=[error, success, error]) as call, \
                patch.object(foundation.time, 'sleep'):
            self.assertEqual(foundation.run('list'), 'ok')
            with self.assertRaises(ValueError) as failure:
                foundation.run('execute', '--sender-key', self.home / 'signer-1.key')
            self.assertNotIn('private diagnostic', str(failure.exception))
            self.assertEqual(call.call_count, 3)
            self.assertNotIn('private diagnostic', str(call.call_args_list))

    def test_parameters(self):
        def record(values, change=0, first=0):
            return dict(Version=1, ChangeId=change, FirstBlock=first,
                        Timing=dict(zip(('RootRound', 'EarlyEnd', 'BlockInterval', 'T2'), values)))
        base = [800, 500, 2000, 8000]
        fields = dict(kind='parameters', root_round=None, early_end=None, block_interval=1000, t2=None, after=None, shard_conf=None)
        state = dict(timing=record(base))
        with contextlib.redirect_stdout(io.StringIO()):
            command, plan = foundation.change(SimpleNamespace(**fields), state)
            self.assertEqual(plan['values'], [800, 500, 1000, 8000])
            self.assertEqual(command, ['propose', 'parameters', '--root-round', '800ms', '--early-end', '500ms',
                                       '--block-interval', '1000ms', '--t2', '8000ms'], 'all four values are explicit')
            text = 'SetParameters(version=1, rootRound=600, earlyEnd=400, blockInterval=1000, t2=7000)'
            with patch.object(foundation, 'live', return_value=dict(changes=[dict(Description=text)])):
                command, plan = foundation.change(SimpleNamespace(**dict(fields, after=1, t2=8000, block_interval=2000)), state)
                self.assertEqual((plan['values'], command[2:4]), ([600, 400, 2000, 8000], ['--after', 1]))
            with self.assertRaisesRegex(ValueError, 'same'):
                foundation.change(SimpleNamespace(**dict(fields, block_interval=2000)), state)
            with self.assertRaisesRegex(ValueError, 'no timing record'):
                foundation.change(SimpleNamespace(**fields), dict(timing=dict(record([0] * 4), Version=0)))
        plan = dict(kind='parameters', values=[800, 500, 1000, 8000])
        def effect(change, values, first, block):
            return foundation.verify_effect(dict(config={}, block=hex(block), timing=record(values, change, first)), plan, dict(ID=4))
        self.assertTrue(effect(4, plan['values'], 90, 90))
        self.assertFalse(effect(4, plan['values'], 90, 89), 'the values apply from the first block of the record')
        self.assertTrue(effect(5, base, 95, 99), 'a later change replaced it')
        for change, values in ((3, plan['values']), (4, base)):
            with self.assertRaises(ValueError):
                effect(change, values, 90, 99)

    def test_refused_proposal_allows_corrected_plan_at_same_nonce(self):
        args = SimpleNamespace(command='change', kind='parameters', block_interval=1, root_round=None, early_end=None, t2=None,
                               after=None, shard_conf=None,
                               dry_run=False, pins=[], chain_id=1, registry='registry', multisig='multisig')
        state = dict(nonce=7, timing=dict(Version=1, Timing=dict(RootRound=800, EarlyEnd=500, BlockInterval=2000, T2=8000)))

        def propose(*command):
            if '1ms' in command:
                raise ValueError('refused: the roots would refuse')
            foundation.write(command[-1], json.dumps(dict(chainId=1, registry='registry', multisig='multisig',
                                                          nonce=7, predictedChangeId=42)))
            return 'preview'

        with patch.object(foundation, 'run', propose), patch('builtins.input', return_value='n'), \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(ValueError, 'the roots would refuse'):
                foundation.work(args, state, self.root)
            self.assertFalse((self.root / 'proposal-7').exists())
            args.block_interval = 1500
            args.shard_conf = [Path("other.json")]
            foundation.work(args, state, self.root)
        plan = foundation.read(self.root / '42' / 'plan.json')
        self.assertEqual(plan['values'], [800, 500, 1500, 8000])
        self.assertEqual(plan['flags'][-2:], ['--shard-conf', 'other.json'])

    def test_stake_values(self):
        args = SimpleNamespace(kind='stake-values', min_bond=120, voting_limit=150)
        unit = 10**18
        state = dict(config={}, stakeValues=dict(BondUnit=10*unit, MinBond=100*unit, VotingLimit=200*unit))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            command, plan = foundation.change(args, state)
        self.assertIn('100', out.getvalue())
        self.assertEqual(command, ['propose', 'stake-values', '--min-bond', 120*unit, '--voting-limit', 150*unit, '--preview-seats'])
        self.assertEqual(plan['values'], [120*unit, 150*unit])
        with self.assertRaisesRegex(ValueError, 'effect differs'):
            foundation.verify_effect(state, plan, {})
        state['stakeValues'].update(MinBond=120*unit, VotingLimit=150*unit)
        self.assertTrue(foundation.verify_effect(state, plan, {}))
        with self.assertRaisesRegex(ValueError, 'same'):
            foundation.change(args, state)
        with self.assertRaisesRegex(ValueError, 'no stake values'):
            foundation.change(args, {})
        reply = subprocess.CompletedProcess([], 0, 'proposal', 'committee preview\n')
        with patch.object(foundation.subprocess, 'run', return_value=reply):
            self.assertEqual(foundation.run(*command), 'committee preview\nproposal')

    def test_refused_stake_proposal_allows_corrected_plan_at_same_nonce(self):
        args = SimpleNamespace(command='change', kind='stake-values', min_bond=125, voting_limit=200,
                               dry_run=False, pins=[], chain_id=1, registry='registry', multisig='multisig')
        state = dict(nonce=7, config={}, stakeValues=dict(BondUnit=10*10**18, MinBond=100*10**18, VotingLimit=200*10**18))

        def propose(*command):
            if command[3] == 125*10**18:
                raise ValueError('refused: StakeValues')
            foundation.write(command[-1], json.dumps(dict(chainId=1, registry='registry', multisig='multisig',
                                                          nonce=7, predictedChangeId=42)))
            return 'preview'

        with patch.object(foundation, 'run', propose), patch('builtins.input', return_value='n'), \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(ValueError, 'StakeValues'):
                foundation.work(args, state, self.root)
            self.assertFalse((self.root / 'proposal-7' / 'plan.json').exists())
            args.min_bond = 120
            foundation.work(args, state, self.root)
        self.assertEqual(foundation.read(self.root / '42' / 'plan.json')['values'], [120*10**18, 200*10**18])

    def test_approval_restarts(self):
        args = type('Args', (), dict(chain_id=3, registry=self.addresses[0], directory=self.home,
                    multisig=self.addresses[1], pins=[]))()
        proposal = dict(chainId=3, registry=args.registry, multisig=args.multisig, nonce=8)
        state = dict(nonce=8)
        for interrupt in range(1, 5):
            path = self.root / str(interrupt)
            path.mkdir()
            foundation.write(path / 'proposal.json', json.dumps(proposal))
            calls = []
            def fake(*argv):
                calls.append(argv[0])
                if '--out' in argv:
                    foundation.write(argv[-1], json.dumps(dict(proposal=proposal)))
                if len(calls) == interrupt:
                    raise InterruptedError()
            with patch.object(foundation, 'run', fake), patch.object(foundation, 'sender', return_value=self.home/'signer-1.key'):
                with self.assertRaises(InterruptedError):
                    foundation.approve(args, path, state, False)
                foundation.approve(args, path, state, False)
                self.assertEqual(calls, ['sign', 'sign', 'sign', 'aggregate', 'execute'])
                with self.assertRaisesRegex(ValueError, 'stale'):
                    foundation.approve(args, path, dict(nonce=9), False)
                self.assertEqual(len(calls), 5)


if __name__ == '__main__':
    unittest.main()
