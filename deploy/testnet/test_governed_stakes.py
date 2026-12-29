"""Offline checks for the two elections of the eight-member Foundation rehearsal."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import governed_rehearsal as stage


class StakeElections(unittest.TestCase):
    def test_both_policies_and_rosters(self):
        unit = 10**18
        old = [dict(id=i, generation=1, principal=str(200*unit), weight=20, rawWeight=20) for i in range(1, 9)]
        old[2].update(principal=str(100*unit), weight=10, rawWeight=10)
        survivors = [dict(s, weight=15, rawWeight=15) for s in old if s['id'] != 3]

        def result(number, minimum, limit, departures):
            body = [0] * 65
            body[2:4] = [1, number]
            body[30:33] = [10*unit, minimum*unit, limit*unit]
            body[60] = 65 * 32
            return '0x' + ''.join(f'{v:064x}' for v in [1, 64, *body, 8, *departures])

        def status(epoch, seats):
            return dict(rootEpoch=epoch, seats=seats, acknowledged=True, caughtUp=True,
                        lastAssessment=dict(resultId=hex(epoch)))

        with tempfile.TemporaryDirectory() as tmp:
            r = Mock(evidence=Path(tmp))
            r.expect.side_effect = lambda ok, what, *detail: self.assertTrue(ok, what)
            r.wait.side_effect = lambda what, probe, seconds: probe()
            r.foundation_tool.return_value = 'verified 4 SetStakeValues at root epoch 6'
            queue = Mock(return_value=4)
            r.ureth.side_effect = [result(6, 100, 200, [0]*8), result(7, 120, 150, [0, 0, 2, 0, 0, 0, 0, 0])]
            with patch.object(stage, 'quality', side_effect=[status(1, old), status(6, old), status(7, survivors)]):
                stage.stake_elections(r, 'foundation', queue)
            queue.assert_called_once_with('stake-values', '--min-bond', 120, '--voting-limit', 150)
            report = json.loads((r.evidence/'stake-values.json').read_text())
            self.assertEqual(report['carrying']['policy'], [100, 200])
            self.assertEqual(report['following']['policy'], [120, 150])
            self.assertEqual(report['following']['status']['seats'], survivors)
