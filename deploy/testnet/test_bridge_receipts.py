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

    def test_managed_erc20_plan_binds_all_deployments_and_activations(self):
        deployer = '0x' + '11' * 20
        inputs = {'version': 1, 'tokenCount': 2, 'artifactKeccak': {
            name: ['0x' + f'{i:02x}' * 32, '0x' + '22' * 32] for i, name in enumerate(br.ERC20_TEMPLATES, 1)
        }}
        plan = br.managed_erc20_plan(inputs, deployer)
        self.assertEqual(plan['factory'], br.create_address(deployer, 7))
        hashes = inputs['artifactKeccak']
        for i in range(2):
            token = br.create_address(deployer, 8 + i)
            vault, recovery = br.erc20_children(plan['factory'], token, hashes['ERC20BridgeVault'][0], hashes['ERC20BridgeRecovery'][0])
            self.assertEqual(plan['children'][token], {'vault': vault, 'recovery': recovery, 'tokenNonce': 8+i, 'activationNonce': 10+i})
        emitters = br.emitters(br.native_plan(deployer), plan)
        self.assertEqual(len(emitters), 7)
        self.assertEqual(br.table_account(emitters)['storage']['0x' + '00' * 32], '0x' + '00' * 31 + '07')
        for bad in (0, True, 15, '1'):
            with self.assertRaises(br.BridgeReceiptsError):
                br.managed_erc20_plan({**inputs, 'tokenCount': bad}, deployer)
        with self.assertRaises(br.BridgeReceiptsError):
            br.managed_erc20_plan({**inputs, 'artifactKeccak': {k: v for k, v in hashes.items() if k != 'WUCT'}}, deployer)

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
        graph = br.managed_erc20_plan({'version': 1, 'tokenCount': 2, 'artifactKeccak': {
            name: ['0x' + f'{i:02x}' * 32, runtime] for i, name in enumerate(br.ERC20_TEMPLATES, 1)
        }}, deployer)
        tokens = list(graph['children'])
        calls = []

        def receipt(block, tx, token=None):
            block_hash = '0x' + f'{block:02x}' * 32
            tx_hash = '0x' + f'{tx:02x}' * 32
            logs = []
            if token:
                plan = graph['children'][token]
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
                    return deploy_nb2.deploy_erc20(work, None, work, {'genesis_hash': runtime}, runtime, 100, native, graph,
                                                   {name: '0x1234' for name in br.ERC20_TEMPLATES}, 11)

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
        self.assertTrue(factory_args[2].endswith('),11)'))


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
        emitters = br.emitters(native)
        pins = {'release': '0x' + '55' * 32, 'notBeforeUcTime': 0, 'digest': br.digest(emitters)}
        section = {'pins': pins, 'native': native, 'keys': 'funder-secrets',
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
            other = [('0x' + '98' * 20, 'native-vault'), ('0x' + '97' * 20, 'native-recovery')]
            for table_entries, account in ((other, None), (None, None), (emitters, {**br.table_account(emitters), 'balance': '0x1'})):
                gen, manifest = self.generation(params, section, table_entries, account)
                with self.assertRaises(SystemExit):
                    deploy_nb2.authenticated_bridge(gen, manifest)
            # a running chain that is not the generation's genesis
            deploy_nb2.rpc, _ = self.relay('0x' + 'cd' * 32)
            gen, manifest = self.generation(params, section, emitters)
            with self.assertRaises(SystemExit):
                deploy_nb2.authenticated_bridge(gen, manifest)
            deploy_nb2.rpc = orig
            self.assertIsNone(deploy_nb2.authenticated_bridge(*self.generation({}, None)))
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
        deploy_bridge.validators_network = lambda _g: 'net'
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
