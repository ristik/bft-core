"""Checks for the governed bridge rehearsal."""
import hashlib
from pathlib import Path
import tempfile
import unittest

import bridge_archive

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


class ArchiveContinuity(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.archive = Path(self.temp.name)
        request = b'context' + bytes([1]) * 32
        self.name = 'v2-' + hashlib.sha256(request).hexdigest()
        self.path = self.archive / 'records' / self.name[3:5] / self.name
        self.path.parent.mkdir(parents=True)
        manifest = b'ARCHIVE2' + len(request).to_bytes(4, 'big') + request + b'consensus-receipts-v2'
        manifest += hashlib.sha256(manifest).digest()
        self.record = b'ARCHPAK1' + len(manifest).to_bytes(4, 'big') + manifest + b'block, receipts and UC'
        self.path.write_bytes(self.record)

    def test_digest_covers_the_entire_packed_record_and_names_the_block(self):
        before = bridge_archive.history(self.archive)
        self.assertEqual(before, {'0x' + '01' * 32: hashlib.sha256(self.record).hexdigest()})
        self.path.write_bytes(self.record + b'changed')
        with self.assertRaises(ValueError):
            bridge_archive.compare(before, bridge_archive.history(self.archive))

    def test_missing_and_misnamed_records_fail(self):
        before = bridge_archive.history(self.archive)
        self.path.rename(self.path.with_name('v2-' + '00' * 32))
        with self.assertRaises(ValueError):
            bridge_archive.history(self.archive)
        with self.assertRaises(ValueError):
            bridge_archive.compare(before, {})
        with self.assertRaises(ValueError):
            bridge_archive.compare({}, before)


class Workflow(unittest.TestCase):
    def test_wuct_collects_the_deposit_proof_before_mint(self):
        source = (Path(__file__).parent / 'bridge/nb2/wuct.ts').read_text()
        self.assertLess(source.index('bridge.submitDeposit('), source.index('bridge.collectDepositProof('))
        self.assertLess(source.index('bridge.collectDepositProof('), source.index('bridge.mint('))

    def test_the_disposable_job_has_all_three_checks(self):
        workflow = (Path(__file__).resolve().parents[2] / '.github/workflows/testnet-bridge-pos.yml').read_text()
        self.assertIn("matrix.profile == 'rest' && 44", workflow)
        self.assertIn('--wuct-instances 1', workflow)
        self.assertIn('--phase wuct', workflow)
        self.assertIn('vr-wait-epoch,bridge-refusal 2', workflow)
        self.assertIn('vr-wait-epoch,bridge-archive 3', workflow)
        self.assertIn('--restore-pin /tmp/tn-h4pin', workflow)
