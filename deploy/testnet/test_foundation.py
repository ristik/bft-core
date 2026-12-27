"""One-person rehearsal file and approval safety checks."""
import contextlib
import io
import json
import subprocess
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

    def test_init(self):
        out = io.StringIO()
        with patch.object(foundation, 'run', self.create), contextlib.redirect_stdout(out):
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
