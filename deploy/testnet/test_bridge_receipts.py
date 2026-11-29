"""bridge_receipts: the cross-language vectors and the VR patch the Go verifier expects."""
import unittest

import bridge_receipts as br


class BridgeReceiptsTest(unittest.TestCase):
    def test_digest_and_rule_vectors_match_go_and_rust(self):
        entries = [('0x' + 'a2' * 20, 'native-recovery'), ('0x' + 'a1' * 20, 'native-vault')]
        self.assertEqual(br.digest(entries), '0x41984ee4a0cd883ec55e15ea55472ba505a47f5208de29b349459751750819b3')
        self.assertEqual(br.rule_id(), '0x56165c67754f0de35029df351bf50c2138ba2007bddfeb14004e265297773420')

    def test_address_derivations(self):
        sender = '0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0'
        self.assertEqual(br.create_address(sender, 0), '0xcd234a471b72ba2f1ccf0a70fcaba648a5eecd8d')
        self.assertEqual(br.create_address(sender, 1), '0x343c43a37d37dff08ae8c4a11544c718abb4fcf8')
        self.assertEqual(br.create2_address('0x' + '00' * 20, '0x' + '00' * 32, '0x' + br.keccak256(b'\x00').hex()),
                         '0x4d1a2e2bb4f88f0250f26ffff098b0b30b26bf38')

    def test_table_validation(self):
        for bad in ([], [('0x' + '00' * 20, 'native-vault')], [(br.TABLE, 'native-vault')], [('0x' + '01' * 20, 'nope')],
                    [('0x' + '01' * 20, 'native-vault'), ('0x' + '02' * 20, 'native-vault')],
                    [('0x' + '01' * 20, 'erc20-vault'), ('0x' + '01' * 20, 'erc20-recovery')]):
            with self.assertRaises(br.BridgeReceiptsError):
                br.table(bad)

    def test_native_plan_and_table_account(self):
        plan = br.native_plan('0x' + '11' * 20)
        self.assertEqual(plan['addresses']['NativeBridgeVault11'], br.create_address('0x' + '11' * 20, 4))
        account = br.table_account(br.emitters(plan))
        self.assertEqual(account['code'], '0xfe')
        self.assertEqual(int(account['storage']['0x' + '00' * 32], 16), 2)

    def test_erc20_plan_adds_factory_and_children(self):
        native = br.native_plan('0x' + '11' * 20)
        erc20 = br.erc20_plan({'deployer': '0x' + '11' * 20, 'factoryNonce': 5, 'tokens': ['0x' + '33' * 20],
                               'vaultInitcodeHash': '0x' + '44' * 32, 'recoveryInitcodeHash': '0x' + '55' * 32})
        roles = sorted(r for _, r in br.emitters(native, erc20))
        self.assertEqual(roles, ['erc20-factory', 'erc20-recovery', 'erc20-vault', 'native-recovery', 'native-vault'])

    def test_vr_patch(self):
        pins = {'release': '0x' + '55' * 32, 'notBeforeUcTime': 0, 'digest': '0x' + '66' * 32}
        counters = br._slot(br.SLOT_COUNTERS)
        vr = {'storage': {counters: '0x' + ('00' * 16) + '0000000000000004' + '0000000000000001'}}
        patched = br.patch_vr(vr, pins)['storage']
        self.assertEqual(int(patched[counters], 16) & (2 ** 64 - 1), 2)
        self.assertEqual((int(patched[counters], 16) >> 64) & (2 ** 64 - 1), 4, 'identityCount kept')
        self.assertEqual((int(patched[br._slot(br.SLOT_STATUS)], 16) >> 136) & 0xffffffff, 1)
        w2 = int(patched[br._activation_slot(0, 2)], 16)
        self.assertEqual((w2 & (2 ** 64 - 1), (w2 >> 128) & 0xff, (w2 >> 136) & (2 ** 64 - 1)), (1, 3, 1))
        with self.assertRaises(br.BridgeReceiptsError):
            br.patch_vr({'storage': patched}, pins)


if __name__ == '__main__':
    unittest.main()


import json as _json
import subprocess as _subprocess
import sys as _sys
import tempfile as _tempfile
from pathlib import Path as _Path

_sys.path.insert(0, str(_Path(__file__).resolve().parent / 'bridge' / 'nb2'))
_sys.path.insert(0, str(_Path(__file__).resolve().parent / 'bridge'))
import deploy_nb2  # noqa: E402


class DeploymentBindingTest(unittest.TestCase):
    """deploy_nb2 holds the manifest's bridge-receipt section to the authenticated genesis and binds every signing attempt to its nonce."""

    def generation(self, params, section):
        d = _Path(_tempfile.mkdtemp())
        (d / 'network').mkdir()
        (d / 'network/full-shard-conf.json').write_text(_json.dumps({'partitionParams': params}))
        return d, {'bridge_receipts': section} if section else {}

    def plan(self):
        native = br.native_plan('0x' + '11' * 20)
        emitters = br.emitters(native)
        pins = {'release': '0x' + '55' * 32, 'notBeforeUcTime': 0, 'digest': br.digest(emitters)}
        section = {'pins': pins, 'native': native, 'keys': 'bridge-deployer-secrets',
                   'emitters': [{'address': a, 'role': r} for a, r in emitters]}
        params = dict(p.split('=', 1) for p in br.partition_params(pins))
        return section, params, emitters

    def with_table(self, emitters):
        storage = br.table_account(emitters)['storage']
        def rpc(_gen, _target, method, address, slot, at):
            assert method == 'eth_getStorageAt' and address == br.TABLE and at == '0x0'
            return storage.get('0x' + int(slot, 16).to_bytes(32, 'big').hex(), '0x0')
        return rpc

    def test_the_section_must_agree_with_the_genesis(self):
        section, params, emitters = self.plan()
        orig = deploy_nb2.rpc
        deploy_nb2.rpc = self.with_table(emitters)
        try:
            gen, manifest = self.generation(params, section)
            self.assertEqual(deploy_nb2.authenticated_bridge(gen, manifest), section)
            # the PDR pins the rule but the manifest lost its section: the funder must not be selected
            gen, _ = self.generation(params, section)
            with self.assertRaises(SystemExit):
                deploy_nb2.authenticated_bridge(gen, {})
            # a section the PDR does not pin
            gen, manifest = self.generation({}, section)
            with self.assertRaises(SystemExit):
                deploy_nb2.authenticated_bridge(gen, manifest)
            # a swapped vault in the manifest does not hash to the pinned digest
            forged = _json.loads(_json.dumps(section))
            forged['emitters'][0]['address'] = '0x' + '99' * 20
            gen, manifest = self.generation(params, forged)
            with self.assertRaises(SystemExit):
                deploy_nb2.authenticated_bridge(gen, manifest)
            # a genesis table that is not the manifest's
            other = br.table([('0x' + '98' * 20, 'native-vault'), ('0x' + '97' * 20, 'native-recovery')])
            deploy_nb2.rpc = self.with_table(other)
            gen, manifest = self.generation(params, section)
            with self.assertRaises(SystemExit):
                deploy_nb2.authenticated_bridge(gen, manifest)
            deploy_nb2.rpc = orig
            self.assertIsNone(deploy_nb2.authenticated_bridge(*self.generation({}, None)))
        finally:
            deploy_nb2.rpc = orig

    def test_every_signing_attempt_is_bound_to_the_planned_nonce(self):
        calls, checks = [], []
        def transport(_gen, *args, capture=False):
            calls.append(args)
            if len(calls) == 1:
                raise _subprocess.CalledProcessError(1, args, output='', stderr='Error: Failed to estimate gas: ' + deploy_nb2.BOUND_PARENT_REFUSAL)
            return _json.dumps({'status': '0x1', 'contractAddress': '0x' + '22' * 20, 'blockNumber': '0x5', 'transactionHash': '0x' + '33' * 32})
        orig = deploy_nb2.time.sleep
        deploy_nb2.time.sleep = lambda _s: None
        try:
            deploy_nb2.create(None, '0x00', 'X', transport=transport, keys='bridge-deployer-secrets', nonce=3, preflight=lambda: checks.append(1))
        finally:
            deploy_nb2.time.sleep = orig
        self.assertEqual(len(calls), 2)
        self.assertEqual(len(checks), 2, 'the preflight runs again before the retry')
        for args in calls:
            self.assertEqual(args[args.index('--nonce') + 1], '3')
            self.assertIn('/gen/bridge-deployer-secrets/keystore.json', args)


class ReleaseAdmissionTest(unittest.TestCase):
    def test_the_pod_service_form_is_admitted(self):
        import release_nb2
        head = release_nb2.key_preflight()
        base = {k: None for k in release_nb2.URETH_KEYS}
        base['entrypoint'] = [*head, 'unicity-reth', 'node']
        self.assertEqual(release_nb2.effective_argv('ureth1', base), ['unicity-reth', 'node'])
        pod = {k: v for k, v in base.items() if k != 'networks'}
        pod['network_mode'] = 'service:pod1'
        self.assertEqual(release_nb2.effective_argv('ureth1', pod), ['unicity-reth', 'node'])
        pod['network_mode'] = 'host'
        with self.assertRaises(SystemExit):
            release_nb2.effective_argv('ureth1', pod)
