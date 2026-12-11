"""The issuer calibrations must name the pin set the package actually ships.

`publish_admission.py` compares a calibration's `scope` with the generation's, field by field, and refuses a mismatch. The files therefore
have to be rewritten whenever a scope field moves, even when every measured figure stays the same: a Ureth revision whose execution tree is
unchanged (tests, testdata and CI only) keeps the bounds, but its commit is part of the scope. This test is the reminder: regen11's
calibrations named ureth `c05f8082` while the package shipped `0ec4f30ec`, and the only symptom was a refusal at publish time, after a
29-minute deployment.
"""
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
from publish_admission import ISSUER_TEMPLATES  # noqa: E402

PINS = json.loads((HERE / 'pins.json').read_text())
BRIDGE_PINS = json.loads((HERE / 'bridge/pins.json').read_text())
CALIBRATIONS = ('issuer-calibration-v1.json', 'issuer-calibration-batches-v1.json')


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


if __name__ == '__main__':
    unittest.main()
