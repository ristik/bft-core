"""The issuer calibrations must name the pin set the package actually ships.

`publish_admission.py` compares a calibration's `scope` with the generation's, field by field, and refuses a mismatch. The files therefore
have to be rewritten whenever a scope field moves, even when every measured figure stays the same: a Ureth revision whose execution tree is
unchanged (tests, testdata and CI only) keeps the bounds, but its commit is part of the scope. This test is the reminder: regen11's
calibrations named ureth `c05f8082` while the package shipped `0ec4f30ec`, and the only symptom was a refusal at publish time, after a
29-minute deployment.
"""
import hashlib
import json
import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
for path in (HERE, HERE / 'bridge', HERE / 'bridge/nb2'):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

import bridge_receipts  # noqa: E402
from admission_envelopes import digest  # noqa: E402
from publish_admission import ISSUER_TEMPLATES, ISSUER_WIDE_PLANNER, verify_issuer_measurements  # noqa: E402
from release_nb2 import disposable_recovery  # noqa: E402

PINS = json.loads((HERE / 'pins.json').read_text())
BRIDGE_PINS = json.loads((HERE / 'bridge/pins.json').read_text())
CALIBRATIONS = ('issuer-calibration-v1.json', 'issuer-calibration-batches-v1.json', 'issuer-calibration-wide-v1.json')


def load(name):
    return json.loads((HERE / 'bridge/nb2' / name).read_text())


class IssuerCalibrationScope(unittest.TestCase):

    def test_every_calibration_names_the_pinned_ureth_release(self):
        for name in CALIBRATIONS:
            with self.subTest(name):
                self.assertEqual(load(name)['scope']['ureth'], PINS['ureth'])

    def test_the_ureth_pin_is_a_reviewed_release_with_the_bridge_receipt_rule(self):
        self.assertIn(PINS['ureth'], bridge_receipts.RULE_URETH_RELEASES)

    def test_every_calibration_names_the_pinned_bridge_contracts(self):
        for name in CALIBRATIONS:
            with self.subTest(name):
                self.assertEqual(load(name)['scope']['contracts'], BRIDGE_PINS['contracts'])

    def test_every_calibration_binds_the_packaged_bridge_build(self):
        build = json.loads(bridge_receipts.ERC20_BUILD.read_bytes())
        for name in CALIBRATIONS:
            with self.subTest(name):
                self.assertEqual(load(name)['scope']['bridgeBuildSha256'], digest(build))

    def test_every_calibration_names_the_pinned_receipt_rule(self):
        for name in CALIBRATIONS:
            with self.subTest(name):
                self.assertEqual(load(name)['scope']['receiptRule'], bridge_receipts.rule_id())

    def test_every_calibration_covers_both_templates(self):
        for name in CALIBRATIONS:
            with self.subTest(name):
                self.assertEqual(set(load(name)['measurements']), set(ISSUER_TEMPLATES))

    def test_the_scope_keys_are_the_publisher_s(self):
        for name in CALIBRATIONS:
            with self.subTest(name):
                self.assertEqual(set(load(name)['scope']), {'planner', 'contracts', 'ureth', 'bridgeBuildSha256',
                                                            'semanticProfileHash', 'receiptRule', 'sealSpacingBlocks'})


class ReturnHistoryCalibration(unittest.TestCase):
    # Independent maxima from the pinned execution replay, aggregated by packet
    # shape across both templates and proof paths. Keep these separate from the
    # rows so a smaller but internally consistent quote still fails the test.
    evidence = (HERE / 'testdata/return-history-replays.json').read_bytes()
    samples = json.loads(evidence)
    ingress = {'gas': 24_000_000, 'calldataBytes': 393_216, 'signedBytes': 524_288,
               'peerSignedBytes': 10_485_696, 'frameBytes': 1_048_576}

    def check_replay(self, row, sample):
        shape = sample['shape']
        self.assertEqual(row['max']['entry'], shape['entry'])
        for field in ('operations', 'gaps'):
            self.assertEqual(row['max'][field], shape[field])
        for field in ('pages', 'openingBytes', 'receiptBytes', 'calldataBytes'):
            self.assertGreaterEqual(row['max'][field], shape[field], field)
        self.assertLessEqual(row['minReceiptBytes'], 1)
        execution = int(row['execution'])
        self.assertGreaterEqual(execution, sample['executionBound'])
        gas = 21_000 + 16 * shape['calldataBytes'] + (6 * execution + 4) // 5
        if shape['entry'] == 'redeemRecovered':
            gas += 500_000
        self.assertGreaterEqual(gas, max(sample['gasUsed'], sample['quote']))
        self.assertLessEqual(gas, self.ingress['gas'])
        if 'maxGas' in row:
            self.assertGreaterEqual(int(row['maxGas']), gas)
            self.assertGreaterEqual(row['maxSignedBytes'], sample['worstSignedBytes'])

    def test_native_dense_runs_keep_the_t7_margin(self):
        _, ranges, ordinary = disposable_recovery()
        runs = [r for r in ranges if r['max']['entry'] == 'run']
        self.assertEqual(len(runs), 18)
        for row, sample in zip(runs[16:], self.samples['native']):
            with self.subTest(shape=sample['shape']):
                self.assertEqual(row['execution'], ordinary[0]['execution'])
                self.assertEqual(row['max']['calldataBytes'], self.ingress['calldataBytes'])
                self.check_replay(row, sample)

    def test_every_wider_issuer_row_covers_its_replay(self):
        previous = load(CALIBRATIONS[1])
        wide = load(CALIBRATIONS[2])
        self.assertEqual(wide['scope'], {**previous['scope'], 'planner': ISSUER_WIDE_PLANNER})
        verified = verify_issuer_measurements(wide, wide['scope'], self.ingress)
        for template, measured in verified.items():
            old = previous['measurements'][template]
            self.assertEqual(measured['ordinaryRanges'], old['ordinaryRanges'])
            self.assertEqual(measured['bounds']['advanceBatch'], 64)
            self.assertEqual(measured['bounds']['evidenceSha256'], '0x' + hashlib.sha256(self.evidence).hexdigest())
            prefix = len(old['ranges'])
            self.assertEqual(measured['ranges'][:prefix], old['ranges'])
            new = measured['ranges'][prefix:]
            self.assertEqual(len(new), 124)
            for row in new:
                shape = row['max']
                with self.subTest(template=template, shape=shape):
                    self.assertEqual(row['minReceiptBytes'], 1)
                    self.assertEqual(shape['receiptBytes'], 26489)
                    sample, = (s for s in self.samples['issuer'] if all(
                        s['shape'][k] == shape[k] for k in ('entry', 'operations', 'gaps')))
                    self.check_replay(row, sample)
            self.assertEqual({r['max']['operations'] for r in new if r['max']['entry'] == 'run'}, {8, 9})

    def test_missing_tail_or_advance_and_wrong_planner_are_refused(self):
        wide = load(CALIBRATIONS[2])
        measured = wide['measurements']['FixedSupplyToken']
        for entry, gaps in [('advanceGaps', 64), ('redeemRecovered', 63)]:
            with self.subTest(entry=entry):
                i = next(i for i, row in enumerate(measured['ranges'])
                         if row['max']['entry'] == entry and row['max']['gaps'] == gaps)
                row = measured['ranges'].pop(i)
                work = measured['runAndGapWork'].pop(i)
                with self.assertRaises(SystemExit):
                    verify_issuer_measurements(wide, wide['scope'], self.ingress)
                measured['ranges'].insert(i, row)
                measured['runAndGapWork'].insert(i, work)
        wide['scope']['planner'] = load(CALIBRATIONS[1])['scope']['planner']
        with self.assertRaises(SystemExit):
            verify_issuer_measurements(wide, wide['scope'], self.ingress)


if __name__ == '__main__':
    unittest.main()
