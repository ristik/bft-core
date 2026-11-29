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
