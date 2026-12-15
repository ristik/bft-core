from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from shutil import rmtree
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest

import network_ids


class PrivateNetworkIDs(unittest.TestCase):
    def test_concurrent_generations_cannot_take_the_same_id(self):
        with TemporaryDirectory() as work, ThreadPoolExecutor(max_workers=2) as pool:
            root = Path(work)
            ledger = root / 'reservations'
            ready = Barrier(2, timeout=5)

            def run(i):
                target, keys = root / f'tn-private-{i}', root / f'keys-{i}'
                keys.mkdir()
                ready.wait()
                # Exclude every candidate except 6, including a public history on 5.
                try:
                    with network_ids.reserve(target, keys, {5, *range(7, 24)}, directory=ledger) as network:
                        return network
                except ValueError as error:
                    self.assertIn('exhausted', str(error))
                    return None

            self.assertCountEqual(pool.map(run, (1, 2)), [6, None])

    def test_final_pass_requires_the_exact_reservation(self):
        with TemporaryDirectory() as work:
            root = Path(work)
            ledger = root / 'reservations'
            keys = root / 'keys'
            keys.mkdir()
            target = root / 'tn-private'
            with network_ids.reserve(target, keys, directory=ledger) as claimed:
                self.assertEqual(claimed, 5)
            with self.assertRaisesRegex(ValueError, 'no matching reservation'):
                with network_ids.reserve(target, keys, directory=ledger, claimed=6, resuming=True):
                    self.fail('accepted a different network')
            with network_ids.reserve(target, keys, directory=ledger, claimed=claimed, resuming=True) as network:
                self.assertEqual(network, claimed)

    def test_clean_rerun_at_the_same_paths_reclaims_the_id(self):
        with TemporaryDirectory() as work:
            root = Path(work)
            ledger = root / 'reservations'
            keys, target = root / 'keys', root / 'tn-private'
            keys.mkdir()
            with network_ids.reserve(target, keys, directory=ledger) as claimed:
                pass
            with network_ids.reserve(target, keys, directory=ledger, claimed=claimed, resuming=True):
                target.mkdir()
            rmtree(keys)
            keys.mkdir()
            with self.assertRaisesRegex(ValueError, 'already has a private network reservation'):
                with network_ids.reserve(target, keys, directory=ledger):
                    self.fail('accepted a new claim while the old output exists')
            rmtree(target)
            with network_ids.reserve(target, keys, directory=ledger) as network:
                self.assertEqual(network, claimed)
            rmtree(keys)
            keys.mkdir()
            with self.assertRaisesRegex(ValueError, 'no matching reservation'):
                with network_ids.reserve(target, keys, directory=ledger, claimed=claimed, resuming=True):
                    self.fail('accepted a final pass in a recreated home')

    def test_public_generation_keeps_its_id(self):
        with TemporaryDirectory() as work:
            root = Path(work)
            ledger = root / 'reservations'
            with network_ids.reserve(root / 'tn-public-fixture', root / 'keys', {3}, directory=ledger) as network:
                self.assertEqual(network, 3)
            self.assertFalse(ledger.exists())
