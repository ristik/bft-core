"""bridge_receipts: the cross-language vectors and the VR patch the Go verifier expects."""
import unittest

import bridge_receipts as br


def build_fixture():
    return {'version': 2, 'artifactKeccak': {
        name: ['0x' + f'{i:02x}' * 32, '0x' + '22' * 32] for i, name in enumerate(br.ERC20_TEMPLATES, 1)
    }}


class BridgeReceiptsTest(unittest.TestCase):
    def test_digest_and_rule_vectors_match_go_and_rust(self):
        entries = [('0x' + 'a2' * 20, 'native-recovery'), ('0x' + 'a1' * 20, 'native-vault'), ('0x' + 'a3' * 20, 'erc20-factory')]
        self.assertEqual(br.digest(entries), '0x86fe3403a2430cb07d95dfec7a0ed21c4df9dc1140c41382f41813794e825d92')
        self.assertEqual(br.rule_id(), '0x2d85a60da0b677fda77ca9bb382151be671ebc1cded123ab901e7d64d0670b94')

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
        account = br.table_account(br.emitters(plan, br.factory_plan(build_fixture(), plan['deployer'])))
        self.assertEqual(account['code'], '0xfe')
        self.assertEqual(int(account['storage']['0x' + '00' * 32], 16), 3)

    def test_factory_plan_binds_no_tokens(self):
        deployer = '0x' + '11' * 20
        inputs = build_fixture()
        plan = br.factory_plan(inputs, deployer)
        self.assertEqual(plan['factory'], br.create_address(deployer, 7))
        self.assertNotIn('children', plan)
        entries = br.emitters(br.native_plan(deployer), plan)
        self.assertEqual({role for _, role in entries}, set(br.ROLES))
        self.assertEqual(br.child_role_slot('0x' + '00' * 19 + '01'),
                         '0xada5013122d395ba3c54772283fb069b10426056ef8ca54750cb9bb552a59e7d')
        token = br.create_address(deployer, 8)
        pair = br.factory_pair(plan, token)
        self.assertTrue(set(pair.values()).isdisjoint(a for a, _ in entries))
        for bad in ({**inputs, 'version': 1}, {**inputs, 'tokenCount': 2},
                    {**inputs, 'artifactKeccak': {k: v for k, v in inputs['artifactKeccak'].items() if k != 'WUCT'}}):
            with self.assertRaises(br.BridgeReceiptsError):
                br.factory_plan(bad, deployer)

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
from unittest.mock import patch

_sys.path.insert(0, str(_Path(__file__).resolve().parent / 'bridge' / 'nb2'))
_sys.path.insert(0, str(_Path(__file__).resolve().parent / 'bridge'))
import deploy_nb2  # noqa: E402


class ERC20PriorActivationTest(unittest.TestCase):
    def test_multi_token_plan_spends_repeat_nonce_and_publishes_original_activation(self):
        deployer = '0x' + '11' * 20
        runtime = '0x' + '22' * 32
        event = '0x' + '56' * 32
        gamma = '0x1234'
        domain = deploy_nb2.digest(bytes.fromhex(gamma[2:]))
        graph = br.factory_plan(build_fixture(), deployer)
        tokens = [br.create_address(deployer, nonce) for nonce in (8, 9)]
        calls = []

        def receipt(block, tx, token=None):
            block_hash = '0x' + f'{block:02x}' * 32
            tx_hash = '0x' + f'{tx:02x}' * 32
            logs = []
            if token:
                plan = br.factory_pair(graph, token)
                topics = [event, *('0x' + '00' * 12 + a[2:] for a in (token, plan['vault'], plan['recovery']))]
                logs = [{'address': graph['factory'], 'topics': topics, 'data': domain + runtime[2:] * 2,
                         'blockNumber': hex(block), 'blockHash': block_hash, 'transactionHash': tx_hash, 'logIndex': '0x0'}]
            return {'status': '0x1', 'blockNumber': hex(block), 'blockHash': block_hash, 'transactionHash': tx_hash, 'logs': logs}

        original = receipt(12, 0x71, tokens[0])
        activation = {**original['logs'][0], 'logIndex': '0x1'}
        # A smart account can emit before calling the factory, even with the same topics.
        unrelated = {**activation, 'address': '0x' + '99' * 20, 'data': '0x', 'logIndex': '0x0'}
        repeat = receipt(13, 0x72)
        fresh = receipt(14, 0x73, tokens[1])

        def create(gen, code, name, *, nonce, preflight, **kwargs):
            preflight()
            return {**receipt(nonce + 2, nonce), 'contractAddress': br.create_address(deployer, nonce)}

        def send(gen, args, label, *, nonce, preflight, **kwargs):
            preflight()
            self.assertEqual(args[:2], (graph['factory'], 'activate(address,bytes,bytes)'))
            self.assertEqual(args[2], tokens[nonce - 10])
            return {10: repeat, 11: fresh}[nonce]

        def rpc(gen, target, method, *args):
            if method == 'eth_getLogs':
                self.assertEqual(args, ({'address': graph['factory'], 'topics': activation['topics'],
                                         'fromBlock': '0xa', 'toBlock': '0xd'},))
                return [activation]
            if method == 'eth_getBlockByNumber':
                return {'number': repeat['blockNumber'], 'hash': repeat['blockHash']} if args[0] == 'finalized' else {
                    'hash': {original['blockNumber']: original['blockHash'], repeat['blockNumber']: repeat['blockHash']}[args[0]]}
            if method == 'eth_getTransactionReceipt':
                self.assertEqual(args, (original['transactionHash'],))
                return {**original, 'logs': canonical_logs}
            self.assertEqual(method, 'eth_call')
            return gamma

        def cast(gen, method, *args):
            if method == 'abi-decode' and args[0] == 'SEAL_SPACING()(uint64)':
                return '11'
            if method == 'abi-encode':
                encoded.append(args)
            return {'abi-encode': '0x', 'keccak': event, 'sig': '0x12345678', 'abi-decode': gamma}[method]

        encoded = []

        native = {'deployer': deployer, 'descriptors': {key: runtime for key in deploy_nb2.DESCRIPTORS},
                  'contracts': {'receipts': {'address': br.create_address(deployer, 0)}, 'registry': {'runtimeCodeHash': runtime}}}
        with _tempfile.TemporaryDirectory() as tmp:
            work = _Path(tmp)
            (work / 'public/descriptors').mkdir(parents=True)
            with (patch.object(deploy_nb2, 'create', create),
                  patch.multiple(deploy_nb2, send=send, rpc=rpc, cast=cast,
                                 tools=lambda *args, **kwargs: '{}', code_hash=lambda *args: runtime,
                                 require_nonce=lambda gen, target, sender, nonce, label: calls.append((sender, nonce)))):
                def deploy():
                    calls.clear()
                    return deploy_nb2.deploy_erc20(work, None, work, {'genesis_hash': runtime}, runtime, native, graph,
                                                   {name: '0x1234' for name in br.ERC20_TEMPLATES}, 11, network_id=5, wuct_instances=2)

                for case, canonical_logs in (
                    ('missing', [unrelated]),
                    ('ambiguous', [unrelated, activation, {**activation, 'logIndex': '0x2'}]),
                ):
                    with self.subTest(case=case), self.assertRaisesRegex(SystemExit, 'exactly one matching factory event'):
                        deploy()

                canonical_logs = [unrelated, activation]
                result = deploy()
        self.assertEqual(calls, [(deployer, nonce) for nonce in range(5, 12)])
        self.assertEqual(result['assets'][tokens[0]]['activationTx'], original['transactionHash'])
        self.assertEqual(result['assets'][tokens[0]]['block'], 12)
        self.assertEqual(result['assets'][tokens[0]]['blockHash'], original['blockHash'])
        self.assertEqual(result['assets'][tokens[1]]['activationTx'], fresh['transactionHash'])
        self.assertEqual(result['block'], 14)
        # contracts#114: the factory release fixes the seal spacing of every vault it activates
        self.assertEqual(result['sealSpacing'], 11)
        factory_args = next(args for args in encoded if args[0].startswith('f((uint16'))
        self.assertTrue(factory_args[0].endswith(',uint64))'))
        self.assertEqual(factory_args[1].split(',', 1)[0], '(5')
        self.assertEqual(int(factory_args[1].removesuffix(')').rsplit(',', 1)[1]), 10 ** 27)
        self.assertTrue(factory_args[2].endswith('),11)'))


class NativeLiabilityCapTest(unittest.TestCase):
    def test_deployment_keeps_native_and_factory_caps_independent(self):
        reviewed = _json.loads((deploy_nb2.REPO / 'scripts/nb2-t7/pins.json').read_text())
        runtime = reviewed['artifactKeccak']['FlatReceipts'][1]
        genesis = '0x' + 'ab' * 32
        deployer = '0x' + '11' * 20
        native = br.native_plan(deployer)
        erc20 = br.factory_plan(build_fixture(), deployer)
        calls = {}

        def gamma_command(command, *, text):
            cap = int(command[command.index('-qmax') + 1])
            self.assertEqual(cap, expected_native)
            self.assertEqual(command[command.index('-network') + 1], str(network_id))
            gamma = '0x' + cap.to_bytes(18, 'big').hex()
            return _json.dumps({'gamma': gamma, 'domain': deploy_nb2.digest(bytes.fromhex(gamma[2:]))})

        def cast(gen, method, *args):
            if method == 'compute-address':
                return native['addresses']['NativeBridgeVault11']
            if method == 'keccak':
                return runtime
            self.assertEqual(method, 'abi-encode')
            calls[args[0]] = args[1:]
            return '0x'

        def create(gen, code, label, *, nonce, **kwargs):
            return {'contractAddress': br.create_address(deployer, nonce), 'blockHash': genesis,
                    'blockNumber': hex(nonce + 1), 'transactionHash': genesis}

        def rpc(gen, target, method, *args):
            return {'eth_chainId': '0x1', 'eth_getBlockByNumber': {'hash': genesis},
                    'eth_getTransactionCount': '0x3'}[method]

        with (
            _tempfile.TemporaryDirectory() as tmp,
            patch.object(deploy_nb2.subprocess, 'check_output', side_effect=gamma_command),
            patch.object(deploy_nb2, 'create', create),
            patch.multiple(deploy_nb2, cast=cast, rpc=rpc, artifact=lambda *a: '0x',
                           bound_deployer=lambda *a: (deployer, 'bridge-deployer-secrets'), require_nonce=lambda *a: None,
                           code_hash=lambda g, t, address, *a: reviewed['registryRuntimeKeccak'] if address == deploy_nb2.REGISTRY else runtime,
                           authenticated_bridge=lambda *a: {'native': native, 'erc20': erc20,
                                                            'emitters': [{'address': a, 'role': r} for a, r in br.emitters(native, erc20)]},
                           descriptors=lambda *a: {name: genesis for name in (*deploy_nb2.DESCRIPTORS, 'semantic-profile')},
                           hash_fields=lambda *a: genesis, tools=lambda *a, **k: '{}', factory_spacing=lambda *a: '11'),
        ):
            for network_id, cap, expected_native in ((3, deploy_nb2.NATIVE_QMAX_DEFAULT, 10 ** 27), (5, 10 ** 26, 10 ** 26)):
                with self.subTest(network=network_id):
                    calls.clear()
                    work = _Path(tmp) / str(network_id)
                    (work / 'public/descriptors').mkdir(parents=True)
                    utb = {'genesis_id': genesis, 'protocol_config_id': '0x' + 'cd' * 32, 'protocol_revision': 5,
                           'quorum_profile': 'D3-checkpoint-quality-v1'}
                    manifest = {'chain_id': 1, 'genesis_hash': genesis, 'utb': utb, 'nb2': {'seal_spacing_blocks': 11}}
                    deploy_nb2.deploy_graph(None, 'nb2-evidence', manifest,
                                            work, None, genesis, cap, None, network_id=network_id)
                    args = calls['f(bytes,address,bytes32,bytes32,uint64)']
                    self.assertEqual(int(args[0], 16), expected_native)
                    chain, _ = next(args for sig, args in calls.items() if sig.startswith('f((uint16'))
                    self.assertEqual(int(chain.removesuffix(')').rsplit(',', 1)[1]), 10 ** 27)


class FinalizedFactoryTest(unittest.TestCase):
    def test_finalized_factory_creation_and_exact_child_roles(self):
        deployer = '0x' + '11' * 20
        token = '0x' + '22' * 20
        plan = br.factory_plan(build_fixture(), deployer)
        pair = br.factory_pair(plan, token)
        factory = plan['factory']
        runtime = '0x' + '30' * 32
        block = '0x' + '41' * 32
        tx_hash = '0x' + '42' * 32
        observed = {br.child_role_slot(address): f'0x{br.CHILD_ROLES[role]:064x}' for role, address in pair.items()}
        creation = {'blockHash': block, 'from': deployer, 'to': None, 'nonce': '0x7', 'input': '0x1234'}
        receipt = {'blockHash': block, 'contractAddress': factory, 'status': '0x1'}
        graph = {
            'factory': factory, 'factoryRuntimeHash': runtime, 'sealSpacing': 11,
            'nodes': {'ERC20BridgeFactory': {'address': factory, 'runtimeCodeHash': runtime, 'block': 7,
                                              'blockHash': block, 'transaction': tx_hash, 'constructorArgs': '0x34'}},
            'assets': {token: {**pair, 'block': 7, 'blockHash': block,
                               'vaultRuntimeHash': runtime, 'recoveryRuntimeHash': runtime}},
        }

        def rpc(gen, target, method, *args):
            if method == 'eth_getBlockByNumber':
                return {'hash': block}
            if method == 'eth_getTransactionByHash':
                return creation
            if method == 'eth_getTransactionReceipt':
                return receipt
            self.assertEqual(method, 'eth_getStorageAt')
            self.assertEqual(args[0], factory)
            self.assertEqual(args[2], deploy_nb2.canonical_block(block))
            return observed[args[1]]

        with patch.multiple(deploy_nb2, rpc=rpc, artifact=lambda *args: '0x12',
                            code_hash=lambda *args: runtime, factory_spacing=lambda *args: '11'):
            def verify():
                deploy_nb2.verify_erc20(None, None, {'hash': block}, graph, plan, deployer)

            verify()
            with patch.dict(creation, {'input': '0x1235'}), self.assertRaisesRegex(SystemExit, 'constructor inputs'):
                verify()
            wrong = br.child_role_slot(pair['vault'])
            with patch.dict(observed, {wrong: f'0x{(1 << 255) + 3:064x}'}):
                with self.assertRaisesRegex(SystemExit, 'vault registry word'):
                    verify()


class DeploymentBindingTest(unittest.TestCase):
    """deploy_nb2 holds the manifest's bridge-receipt section to the authenticated genesis and binds every signing attempt to its nonce."""

    GENESIS_HASH = '0x' + 'ab' * 32

    def generation(self, params, section, table_entries=None, account=None):
        d = _Path(_tempfile.mkdtemp())
        (d / 'network').mkdir()
        (d / 'network/full-shard-conf.json').write_text(_json.dumps({'partitionParams': params}))
        alloc = {'0x' + '77' * 20: {'balance': '0x1'}}
        if table_entries is not None:
            alloc[br.TABLE] = account if account is not None else br.table_account(table_entries)
        (d / 'network/genesis.json').write_text(_json.dumps({'alloc': alloc}))
        manifest = {'genesis_hash': self.GENESIS_HASH}
        if section:
            manifest['bridge_receipts'] = section
        return d, manifest

    def plan(self):
        native = br.native_plan('0x' + '11' * 20)
        erc20 = br.factory_plan(_json.loads(br.ERC20_BUILD.read_text()), native['deployer'])
        emitters = br.emitters(native, erc20)
        pins = {'release': '0x' + '55' * 32, 'notBeforeUcTime': 0, 'digest': br.digest(emitters)}
        section = {'table': br.TABLE, 'ruleId': br.rule_id(), 'pins': pins, 'native': native, 'erc20': erc20, 'keys': 'funder-secrets',
                   'emitters': [{'address': a, 'role': r} for a, r in emitters]}
        params = dict(p.split('=', 1) for p in br.partition_params(pins))
        return section, params, emitters

    def relay(self, genesis_hash=None):
        """The VR-PoS deployment endpoint as it is: the validator wallet relay's method and parameter checks (gateway.py), then a chain
        whose block 0 has GENESIS_HASH. A request the relay refuses is its HTTP 400."""
        import gateway
        calls = []
        def rpc(_gen, _target, method, *params):
            calls.append(method)
            params = list(params)
            if method not in gateway.ExecutionHandler.methods:
                raise SystemExit(f'relay 400: {method} is not served')
            if method in gateway.EVIDENCE_PARAMS and not gateway.EVIDENCE_PARAMS[method][1](params):
                raise SystemExit(f'relay 400: {method} params must be exactly {gateway.EVIDENCE_PARAMS[method][0]}')
            assert method == 'eth_getBlockByNumber' and params == ['0x0', False], (method, params)
            return {'hash': genesis_hash or self.GENESIS_HASH}
        return rpc, calls

    def test_the_relay_refuses_the_old_storage_read(self):
        import gateway
        self.assertFalse(gateway.EVIDENCE_PARAMS['eth_getStorageAt'][1]([br.TABLE, '0x0', '0x0']))

    def setUp(self):
        # the local genesis file derives GENESIS_HASH (dnb-tool execution-genesis, tested below and in scripts/dnb-tool)
        self._local = deploy_nb2.local_genesis_hash
        deploy_nb2.local_genesis_hash = lambda _gen: self.GENESIS_HASH

    def tearDown(self):
        deploy_nb2.local_genesis_hash = self._local

    def test_the_binding_reads_the_chain_through_the_vr_pod_target(self):
        # #1389: on the VR pod layout the deployment reaches ureth on its pod's loopback (a pod network namespace), not the relay
        section, params, emitters = self.plan()
        pod = deploy_nb2.ExecutionRPC('http://127.0.0.1:8545', 'container:' + 'ab' * 32)
        seen = []
        orig = deploy_nb2.rpc
        def rpc(_gen, target, method, *params):
            seen.append(target)
            return {'hash': self.GENESIS_HASH}
        deploy_nb2.rpc = rpc
        try:
            gen, manifest = self.generation(params, section, emitters)
            self.assertEqual(deploy_nb2.authenticated_bridge(gen, manifest, pod), section)
        finally:
            deploy_nb2.rpc = orig
        self.assertEqual(seen, [pod])

    def test_the_local_genesis_must_be_the_manifests_and_the_chains(self):
        section, params, emitters = self.plan()
        orig = deploy_nb2.rpc
        deploy_nb2.rpc, _ = self.relay()
        try:
            # the manifest and the running chain agree, but the local genesis (and plan) belong to another generation
            deploy_nb2.local_genesis_hash = lambda _gen: '0x' + 'ef' * 32
            gen, manifest = self.generation(params, section, emitters)
            with self.assertRaises(SystemExit) as raised:
                deploy_nb2.authenticated_bridge(gen, manifest)
            self.assertIn('local genesis.json derives', str(raised.exception))
        finally:
            deploy_nb2.rpc = orig

    def test_the_local_genesis_hash_is_derived_by_the_tool(self):
        seen = []
        def tool(answer):
            def transport(_gen, *args, capture=False):
                seen.append(args)
                return answer
            return transport
        self.assertEqual(self._local(None, transport=tool('0x' + 'AB' * 32 + '\n')), '0x' + 'ab' * 32)
        self.assertEqual(seen[-1][:2], ('dnb-tool', 'execution-genesis'))
        self.assertIn('/gen/network/genesis.json', seen[-1])
        with self.assertRaises(SystemExit):
            self._local(None, transport=tool('not a hash'))

    def test_the_section_must_agree_with_the_genesis(self):
        section, params, emitters = self.plan()
        orig = deploy_nb2.rpc
        rpc, calls = self.relay()
        deploy_nb2.rpc = rpc
        try:
            gen, manifest = self.generation(params, section, emitters)
            self.assertEqual(deploy_nb2.authenticated_bridge(gen, manifest), section)
            self.assertEqual(calls, ['eth_getBlockByNumber'], 'the table is verified offline; the relay serves only the block-0 hash')
            # the PDR pins the rule but the manifest lost its section: the funder must not be selected
            gen, manifest = self.generation(params, None, emitters)
            with self.assertRaises(SystemExit):
                deploy_nb2.authenticated_bridge(gen, manifest)
            # a section the PDR does not pin
            gen, manifest = self.generation({}, section, emitters)
            with self.assertRaises(SystemExit):
                deploy_nb2.authenticated_bridge(gen, manifest)
            # a swapped vault in the manifest does not hash to the pinned digest
            forged = _json.loads(_json.dumps(section))
            forged['emitters'][0]['address'] = '0x' + '99' * 20
            gen, manifest = self.generation(params, forged, emitters)
            with self.assertRaises(SystemExit):
                deploy_nb2.authenticated_bridge(gen, manifest)
            # a genesis table that is not the manifest's, a missing one, and one with a balance
            other = [('0x' + '98' * 20, 'native-vault'), ('0x' + '97' * 20, 'native-recovery'),
                     ('0x' + '96' * 20, 'erc20-factory')]
            for table_entries, account in ((other, None), (None, None), (emitters, {**br.table_account(emitters), 'balance': '0x1'})):
                gen, manifest = self.generation(params, section, table_entries, account)
                with self.assertRaises(SystemExit):
                    deploy_nb2.authenticated_bridge(gen, manifest)
            with self.assertRaisesRegex(SystemExit, 'must pin bridge receipt rule v2'):
                deploy_nb2.authenticated_bridge(gen, {**manifest, 'bridge_receipts': {
                    **section, 'ruleId': '0x56165c67754f0de35029df351bf50c2138ba2007bddfeb14004e265297773420'}})
            gen, manifest = self.generation(params, section, emitters)
            genesis_path = gen / 'network/genesis.json'
            genesis = _json.loads(genesis_path.read_text())
            genesis['alloc'][section['erc20']['factory']] = {'balance': '0x0', 'code': '0xfe'}
            genesis_path.write_text(_json.dumps(genesis))
            with self.assertRaisesRegex(SystemExit, 'factory must be absent at genesis'):
                deploy_nb2.authenticated_bridge(gen, manifest)
            # a running chain that is not the generation's genesis
            deploy_nb2.rpc, _ = self.relay('0x' + 'cd' * 32)
            gen, manifest = self.generation(params, section, emitters)
            with self.assertRaises(SystemExit):
                deploy_nb2.authenticated_bridge(gen, manifest)
            deploy_nb2.rpc = orig
            with self.assertRaisesRegex(SystemExit, 'requires the genesis bridge table'):
                deploy_nb2.authenticated_bridge(*self.generation({}, None))
        finally:
            deploy_nb2.rpc = orig

    def test_the_signing_keystore_is_the_planned_deployer(self):
        section, _, _ = self.plan()
        seen = []
        def keystore(address):
            def transport(_gen, *args, capture=False):
                seen.append(args)
                return address + '\n'
            return transport
        # the manifest names the funder's keystore: ignored, the dedicated keystore is selected in code and its key checked
        deployer, keys = deploy_nb2.bound_deployer(None, section, transport=keystore('0x' + '11' * 20))
        self.assertEqual((deployer, keys), ('0x' + '11' * 20, 'bridge-deployer-secrets'))
        self.assertIn('/gen/bridge-deployer-secrets/keystore.json', seen[-1])
        # a keystore of another account is refused before signing, whatever the nonces say
        with self.assertRaises(SystemExit):
            deploy_nb2.bound_deployer(None, section, transport=keystore('0x' + '22' * 20))

    def test_the_deployment_transport_mounts_the_deployer_keystore_read_only(self):
        import deploy_bridge
        gen = _Path(_tempfile.mkdtemp())
        for d in ('network', 'bridge', 'funder-secrets', 'bridge-deployer-secrets'):
            (gen / d).mkdir()
        ran = []
        orig = (deploy_bridge.subprocess.run, deploy_bridge.validators_network, deploy_bridge.image)
        deploy_bridge.subprocess.run = lambda cmd, **kw: ran.append(cmd) or _subprocess.CompletedProcess(cmd, 0, '', '')
        deploy_bridge.validators_network = lambda _g, **kw: 'net'
        deploy_bridge.image = lambda _g: 'img'
        try:
            deploy_bridge.tools(gen, 'cast', 'wallet', 'address')
        finally:
            deploy_bridge.subprocess.run, deploy_bridge.validators_network, deploy_bridge.image = orig
        self.assertIn(f'{gen / "bridge-deployer-secrets"}:/gen/bridge-deployer-secrets:ro', ran[0])
        self.assertIn('--read-only', ran[0])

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
            self.assertEqual(args[args.index('--rpc-url') + 1], deploy_nb2.ETH.url)
            self.assertEqual(args[args.index('--nonce') + 1], '3')
            self.assertIn('/gen/bridge-deployer-secrets/keystore.json', args)


class ReleaseAdmissionTest(unittest.TestCase):
    def test_the_pod_service_form_is_admitted(self):
        # the VR-PoS ureth service form (network_mode service:podN, no networks) is admitted for the VR layout (#1389's execution_pod)
        import release_nb2
        head = release_nb2.key_preflight()
        argv = ['unicity-reth', 'node', '--http', '--http.addr', '127.0.0.1', '--http.port', '8545']
        base = {k: None for k in release_nb2.URETH_KEYS}
        base['entrypoint'] = [*head, *argv]
        self.assertEqual(release_nb2.effective_argv('ureth1', base, vr_pos=False), argv)
        pod = {k: v for k, v in base.items() if k != 'networks'}
        pod['network_mode'] = 'service:pod1'
        self.assertEqual(release_nb2.effective_argv('ureth1', pod, vr_pos=True), argv)
        for mode in ('host', 'service:pod2'):
            pod['network_mode'] = mode
            with self.assertRaises(SystemExit):
                release_nb2.effective_argv('ureth1', pod, vr_pos=True)


class SealSpacingTest(unittest.TestCase):
    """contracts#114: new generations record the vault seal spacing; older manifests deploy unpaced."""

    def test_generator_default_follows_the_certified_block_interval(self):
        import generate
        self.assertEqual(generate.nb2_spacing(None, ['--min-certified-block-interval', '1000ms']), 11)
        self.assertEqual(generate.nb2_spacing(None, ['--min-certified-block-interval', '2000ms']), 11)
        self.assertEqual(generate.nb2_spacing(None, ['--min-certified-block-interval', '500ms']), 0)
        self.assertEqual(generate.nb2_spacing(None, []), 0)
        self.assertEqual(generate.nb2_spacing(0, ['--min-certified-block-interval', '1000ms']), 0)
        self.assertEqual(generate.nb2_spacing(20, ['--min-certified-block-interval', '1000ms']), 20)
        with self.assertRaisesRegex(ValueError, 'needs the certified block interval'):
            generate.nb2_spacing(11, [])
        with self.assertRaisesRegex(ValueError, 'uint64'):
            generate.nb2_spacing(-1, ['--min-certified-block-interval', '1000ms'])

    def test_deployer_reads_the_manifest_spacing(self):
        self.assertEqual(deploy_nb2.seal_spacing({}), 0)
        self.assertEqual(deploy_nb2.seal_spacing({'nb2': {'seal_spacing_blocks': 11}}), 11)
        for bad in (-1, 2 ** 64, '11', True):
            with self.assertRaises(SystemExit):
                deploy_nb2.seal_spacing({'nb2': {'seal_spacing_blocks': bad}})
