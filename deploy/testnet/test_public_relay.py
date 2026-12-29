"""Public relay regressions against controllable JSON-RPC validators."""
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import ExitStack
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch
import urllib.error
import urllib.request

from faucet import gateway as faucet_gateway, relay as faucet_relay
from gateway import ExecutionHandler, Handler, Limiter, MAX_BODY, Relay, Server, VAULT_PROOF_CONFIG, child_role_slot, guard_limits
import public_relay
import rehearse

GENESIS = '0x' + 'aa' * 32
TX = '0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347'
BLOCK = '0x' + 'cc' * 32
RAW = '0xc0'
KNOWN = {'code': -32000, 'message': 'already known'}
NONCE = {'code': -32000, 'message': 'nonce too low: next nonce 2, tx nonce 1'}


class ValidatorServer(ThreadingHTTPServer):
    # Eight readers dial the same validator after a shared refresh. Match the
    # execution guard's backlog so the fixture can accept the entire burst.
    request_queue_size = Server.request_queue_size


class Node:
    def __init__(self, *, chain='0x46', head='0x7', answers=None, trickle_method=None):
        self.answers = {
            'eth_chainId': {'result': chain},
            'eth_blockNumber': {'result': head},
            'eth_getBlockByNumber': {'result': {'hash': GENESIS}},
            **(answers or {}),
        }
        self.calls = []
        self.trickle_method = trickle_method

    def handler(self):
        node = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                method, params = req['method'], req['params']
                node.calls.append((method, params))
                answer = node.answers.get(method, {'result': None})
                if callable(answer):
                    answer = answer(params)
                try:
                    if answer is None:
                        return self.send_error(503)
                    payload = json.dumps(dict(jsonrpc='2.0', id=req['id'], **answer)).encode()
                    self.send_response(200)
                    self.send_header('Content-Length', str(len(payload)))
                    self.end_headers()
                    if method == node.trickle_method:
                        for byte in payload:
                            self.wfile.write(bytes([byte]))
                            time.sleep(.04)
                    else:
                        self.wfile.write(payload)
                except (BrokenPipeError, ConnectionResetError):
                    pass  # A test may exercise a client deadline.

            def log_message(self, *args):
                pass

        return Handler


class FakeReth:
    """One execution client's view of the faucet account: a nonce, and the transactions it took (mined at once). A raw transaction here is
    0x + the hex of its JSON {from, nonce, to}; its hash is the SHA-256 of those bytes (web3_sha3 answers the same, as reth's keccak would)."""

    def __init__(self):
        self.nonces, self.txs = {}, {}

    @staticmethod
    def raw(sender, nonce, to):
        return '0x' + json.dumps({'from': sender, 'nonce': nonce, 'to': to}).encode().hex()

    @staticmethod
    def hash(raw):
        return '0x' + hashlib.sha256(bytes.fromhex(raw[2:])).hexdigest()

    def send(self, params):
        tx = json.loads(bytes.fromhex(params[0][2:]))
        have = self.nonces.get(tx['from'], 0)
        if tx['nonce'] < have:
            return {'error': {'code': -32003, 'message': f'nonce too low: next nonce {have}, tx nonce {tx["nonce"]}'}}
        if tx['nonce'] > have:
            return {'error': {'code': -32003, 'message': 'nonce too high'}}
        self.nonces[tx['from']] = have + 1
        self.txs[self.hash(params[0])] = tx
        return {'result': self.hash(params[0])}

    def node(self):
        return Node(answers={
            'eth_sendRawTransaction': self.send,
            'web3_sha3': lambda params: {'result': self.hash(params[0])},
            'eth_getTransactionByHash': lambda params: {'result': {'hash': params[0], 'blockNumber': '0x1'} if params[0] in self.txs else None},
            'eth_getTransactionCount': lambda params: {'result': hex(self.nonces.get(params[0], 0))},
        })


class Signer(BaseHTTPRequestHandler):
    """The pinned eth-faucet signer's transfer path (chainflag/eth-faucet e7572628 internal/chain/transaction.go, internal/server/server.go): a nonce
    read once at start and counted locally, refreshed only when a send error names the nonce; a failed send answers 500 "Transaction failed: <error>"
    (the JSON-RPC message, or the HTTP status and body when the RPC answered no JSON-RPC), as its JSON field msg."""

    @staticmethod
    def rpc(server, method, params):
        body = json.dumps(dict(jsonrpc='2.0', id=1, method=method, params=params)).encode()
        try:
            with urllib.request.urlopen(urllib.request.Request(server.rpc_url, body, {'Content-Type': 'application/json'}), timeout=8) as r:
                reply = json.load(r)
        except urllib.error.HTTPError as e:
            with e:
                raise RuntimeError(f'{e.code} {e.reason}: {e.read().decode()}')
        if 'error' in reply:
            raise RuntimeError(reply['error']['message'])
        return reply['result']

    @staticmethod
    def refresh(server):
        server.nonce = int(Signer.rpc(server, 'eth_getTransactionCount', [server.account, 'pending']), 16)

    def do_POST(self):
        address = json.loads(self.rfile.read(int(self.headers['Content-Length'])))['address']
        server = self.server
        with server.lock:
            try:
                tx_hash = self.rpc(server, 'eth_sendRawTransaction', [FakeReth.raw(server.account, server.nonce, address)])
                server.nonce += 1
                code, message = 200, f'Txhash: {tx_hash}'
            except RuntimeError as error:
                if 'nonce' in str(error).lower():
                    self.refresh(server)
                code, message = 500, f'Transaction failed: {error}'
        payload = json.dumps({'msg': message}).encode()
        self.send_response(code)
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


class PublicRelayTest(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)

    def serve(self, server):
        thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .01})
        thread.start()
        self.stack.callback(server.server_close)
        self.stack.callback(thread.join)
        self.stack.callback(server.shutdown)
        return 'http://127.0.0.1:' + str(server.server_port)

    def gateway(self, *nodes, hostname=None, proof_vault_file=None):
        urls = []
        for node in nodes:
            if isinstance(node, str):
                urls.append(node)   # an execution guard (self.guard)
            elif node is None:
                # Reserve the port without listening, to exercise a refused connection.
                server = ThreadingHTTPServer(('127.0.0.1', 0), Node().handler(), bind_and_activate=False)
                server.server_bind()
                self.stack.callback(server.server_close)
                urls.append('http://127.0.0.1:' + str(server.server_address[1]))
            else:
                urls.append(self.serve(ValidatorServer(('127.0.0.1', 0), node.handler())))
        if hostname is not None:
            urls[0] = urls[0].replace('127.0.0.1', hostname)
        cfg = dict(validator_rpc_urls=urls, chain_id=70, genesis_hash=GENESIS)
        self.relay = Relay(cfg, small_body_limit=MAX_BODY)
        server = self.server = Server(('127.0.0.1', 0), Handler, self.relay, proof_vault_file=proof_vault_file)
        self.stack.callback(self.relay.close)
        self.stack.callback(server.pool.shutdown)
        self.url = self.serve(server)

    def guard(self, node, *, proof_vault_file=None):
        """One validator's execution guard (gateway.py with TN_LOCAL_EXECUTION_ALIAS): ExecutionHandler over that validator's client alone."""
        relay = Relay(dict(validator_rpc_urls=[self.serve(ThreadingHTTPServer(('127.0.0.1', 0), node.handler()))], chain_id=70, genesis_hash=GENESIS),
                      small_body_limit=MAX_BODY)
        server = Server(('127.0.0.1', 0), ExecutionHandler, relay, proof_vault_file=proof_vault_file)
        guard_limits(server)
        self.stack.callback(relay.close)
        self.stack.callback(server.pool.shutdown)
        return self.serve(server)

    def rpc(self, method, params=()):
        body = dict(jsonrpc='2.0', id='caller', method=method, params=list(params))
        req = urllib.request.Request(self.url, json.dumps(body).encode())
        try:
            response = urllib.request.urlopen(req, timeout=8)
        except urllib.error.HTTPError as e:
            response = e
        with response:
            return response.code, json.load(response)

    def assert_result(self, method, params, result):
        self.assertEqual(self.rpc(method, params), (200, dict(jsonrpc='2.0', id='caller', result=result)))

    def test_issuer_proofs_use_finalized_factory_roles_on_both_listeners(self):
        path = Path(self.stack.enter_context(tempfile.TemporaryDirectory())) / VAULT_PROOF_CONFIG
        factory, vault, recovery, foreign = ('0x' + f'{i:02x}' * 20 for i in range(1, 5))
        roles = {child_role_slot(recovery): 4, child_role_slot(foreign): (1 << 248) + 3}
        proof = {'accountProof': [], 'storageProof': []}
        header = {'hash': BLOCK, 'number': '0x7'}
        node = Node(answers={
            'eth_getProof': {'result': proof},
            'eth_getStorageAt': lambda params: {'result': f'0x{roles.get(params[1], 0):064x}'},
            'eth_getBlockByHash': {'result': header},
            'eth_getBlockByNumber': lambda params: {'result': header if params[0] == 'finalized' else {'hash': GENESIS}},
        })
        native = '0x' + '99' * 20
        path.write_text(json.dumps({'chainId': 70, 'genesisHash': GENESIS, 'vaults': [native], 'factory': factory}))
        guard = self.guard(node, proof_vault_file=path)
        self.gateway(guard, proof_vault_file=path)
        edge = self.url
        block = {'blockHash': BLOCK, 'requireCanonical': True}
        role_keys = [child_role_slot(vault), child_role_slot(recovery)]
        accounting = [f'0x{i:064x}' for i in (0, 1, 2, 5)]
        live_ids = [f'0x{i:064x}' for i in (80, 81)]

        # Late activation needs no rewrite of the shared file or restart.
        roles[role_keys[0]] = 3
        for url in (edge, guard):
            self.url = url
            self.assert_result('eth_getProof', [factory, role_keys, block, [vault, recovery]], proof)
            self.assertEqual(node.calls[-1], ('eth_getProof', [factory, role_keys, block]))
            self.assert_result('eth_getProof', [vault, accounting, block], proof)
            lookups = sum(method == 'eth_getStorageAt' for method, _ in node.calls)
            self.assert_result('eth_getProof', [vault, live_ids, block], proof)
            self.assertEqual(sum(method == 'eth_getStorageAt' for method, _ in node.calls), lookups)

        for url in (edge, guard):
            self.url = url
            for params in ([foreign, accounting, block], [recovery, accounting, block],
                           [vault, ['0x' + '99' * 32], block],
                           [factory, ['0x' + '99' * 32], block, [vault]],
                           [factory, role_keys, block], [foreign, role_keys, block, [vault, recovery]],
                           [factory, [*role_keys, child_role_slot(foreign)], block, [vault, recovery, foreign]]):
                self.assertEqual(self.rpc('eth_getProof', params)[0], 400, params)
        self.url = edge
        self.assertEqual(self.rpc('eth_getStorageAt', [factory, role_keys[0], block, vault])[0], 400)
        lookups = [params for method, params in node.calls if method == 'eth_getStorageAt']
        self.assertTrue(lookups)
        self.assertTrue(all(len(params) == 3 and params[0] == factory and params[2] == block for params in lookups))

        from gateway import Limiter
        self.server.role_limit = Limiter(0, 1, 0, 1)
        self.assertEqual(self.rpc('eth_getProof', ['0x' + '12' * 20, accounting, block])[0], 400)
        self.assertEqual(self.rpc('eth_getProof', ['0x' + '13' * 20, accounting, block])[0], 429)
        self.assert_result('eth_getProof', [vault, live_ids, block], proof)

    def test_issuer_role_lookup_skips_a_peer_behind_the_requested_block(self):
        path = Path(self.stack.enter_context(tempfile.TemporaryDirectory())) / VAULT_PROOF_CONFIG
        factory, vault, foreign = ('0x' + f'{i:02x}' * 20 for i in range(1, 4))
        path.write_text(json.dumps({'chainId': 70, 'genesisHash': GENESIS, 'vaults': [], 'factory': factory}))
        old = '0x' + 'bb' * 32
        headers = {old: {'hash': old, 'number': '0x6'}, BLOCK: {'hash': BLOCK, 'number': '0x7'}}
        older_block = {'blockHash': old, 'requireCanonical': True}
        burn_block = {'blockHash': BLOCK, 'requireCanonical': True}
        proof = {'accountProof': [], 'storageProof': []}
        vault_slot = child_role_slot(vault)
        keys = [f'0x{i:064x}' for i in (0, 1, 2)]

        def backend(finalized):
            def storage(params):
                # This peer would return zero for the old finalized state, even though it knows the burn block.
                role = 3 if params == [factory, vault_slot, burn_block] and finalized == BLOCK else 0
                return {'result': f'0x{role:064x}'}

            return Node(answers={
                'eth_getBlockByHash': lambda params: {'result': headers.get(params[0])},
                'eth_getBlockByNumber': lambda params: {'result': headers[finalized] if params[0] == 'finalized' else {'hash': GENESIS}},
                'eth_getStorageAt': storage,
                'eth_getProof': {'result': proof},
            })

        lagging, current = backend(old), backend(BLOCK)
        self.gateway(*(self.guard(node, proof_vault_file=path) for node in (lagging, current)), proof_vault_file=path)
        self.server.role_limit = Limiter(0, 4, 0, 4)
        with patch('public_relay.REQUEST_TIMEOUT', 2):
            self.assertEqual(self.rpc('eth_getProof', [vault, keys, older_block])[0], 400)
            head = current.answers['eth_getBlockByNumber']
            current.answers['eth_getBlockByNumber'] = lagging.answers['eth_getBlockByNumber']
            self.assertEqual(self.rpc('eth_getProof', [vault, keys, burn_block])[0], 503)
            current.answers['eth_getBlockByNumber'] = head
            self.assert_result('eth_getProof', [vault, keys, burn_block], proof)
            self.assertEqual(self.rpc('eth_getProof', [foreign, keys, burn_block])[0], 400)
            self.assertEqual(self.rpc('eth_getProof', [foreign, keys, burn_block])[0], 400)
            self.assertEqual(self.rpc('eth_getProof', [factory, keys, burn_block])[0], 429)
        self.assertEqual([params for method, params in lagging.calls if method == 'eth_getStorageAt'],
                         [[factory, vault_slot, older_block]])
        self.assertIn(('eth_getProof', [vault, keys, burn_block]), current.calls)
        absent = ('eth_getStorageAt', [factory, child_role_slot(foreign), burn_block])
        self.assertEqual(current.calls.count(absent), 1)

    def test_vault_proof_requires_exact_request_and_matching_generation_pins_at_both_listeners(self):
        path = Path(self.stack.enter_context(tempfile.TemporaryDirectory())) / VAULT_PROOF_CONFIG
        vault = '0x' + 'aB' * 20
        other_vault = '0x' + 'cd' * 20
        proof = {'address': vault.lower(), 'accountProof': [], 'storageProof': []}
        node = Node(answers={'eth_getProof': {'result': proof}})
        guard = self.guard(node, proof_vault_file=path)
        self.gateway(guard, proof_vault_file=path)
        edge = self.url
        slots = [f'0x{n:064x}' for n in range(3)]
        checkpoint_slots = [*slots, f'0x{5:064x}']
        block = {'blockHash': BLOCK, 'requireCanonical': True}
        request = [vault, slots, block]
        checkpoint = [vault, checkpoint_slots, block]
        pins = {'chainId': 70, 'genesisHash': GENESIS, 'vaults': [vault.lower()]}
        for url in (edge, guard):
            self.url = url
            for params in (request, checkpoint):
                self.assertEqual(self.rpc('eth_getProof', params)[0], 400)
        self.assertEqual(node.calls, [], 'no upstream calls without a pin file')

        path.write_text(json.dumps({**pins, 'genesisHash': BLOCK}))
        for url in (edge, guard):
            self.url = url
            for params in (request, checkpoint):
                self.assertEqual(self.rpc('eth_getProof', params)[0], 400)
        self.assertEqual(node.calls, [], 'another generation cannot authorize a proof')

        # Both running listeners pick up the generation's newly published pins.
        path.write_text(json.dumps(pins))
        for url in (edge, guard):
            self.url = url
            for params in (request, checkpoint):
                with self.subTest(listener=url, params=params):
                    self.assert_result('eth_getProof', params, proof)
                    self.assertEqual(node.calls[-1], ('eth_getProof', params))
            calls = len(node.calls)
            for params in (
                [other_vault, slots, block],
                [other_vault, checkpoint_slots, block],
                [vault, slots[:1], block],
                [vault, slots[:-1], block],
                [vault, [*slots, slots[-1]], block],
                [vault, slots[::-1], block],
                [vault, ['0x0', *slots[1:]], block],
                [vault, [slots[0], slots[1], f'0x{3:064x}'], block],
                [vault, [*slots, f'0x{3:064x}'], block],
                [vault, [*slots, '0x5'], block],
                [vault, [*slots[:2], checkpoint_slots[-1]], block],
                [vault, [*slots[:2], checkpoint_slots[-1], slots[-1]], block],
                [vault, [*checkpoint_slots, f'0x{6:064x}'], block],
                [vault, slots, {'blockNumber': '0x7', 'requireCanonical': True}],
                [vault, slots, {'blockHash': BLOCK}],
                [vault, slots, {**block, 'requireCanonical': False}],
                [vault, checkpoint_slots, {**block, 'requireCanonical': False}],
                [vault, slots, {**block, 'requireCanonical': 1}],
                [vault, slots, {**block, 'extra': False}],
                [vault, slots, {**block, 'blockHash': '0x1'}],
                request[:-1],
                [*request, None],
            ):
                with self.subTest(listener=url, params=params):
                    self.assertEqual(self.rpc('eth_getProof', params)[0], 400)
            self.assertEqual(len(node.calls), calls, 'invalid proofs never reach the execution client')

        # The operator can pin more than one vault. An empty set revokes all proof reads.
        path.write_text(json.dumps({**pins, 'vaults': [vault, other_vault]}))
        self.url = edge
        self.assert_result('eth_getProof', [other_vault, slots, block], proof)
        for invalid in ({**pins, 'vaults': []}, {**pins, 'vaults': [vault, 'latest']}, {**pins, 'chainId': 71}):
            path.write_text(json.dumps(invalid))
            for url in (edge, guard):
                self.url = url
                for params in (request, checkpoint):
                    self.assertEqual(self.rpc('eth_getProof', params)[0], 400)

    def test_account_and_live_vault_prefix_proofs_at_both_listeners(self):
        path = Path(self.stack.enter_context(tempfile.TemporaryDirectory())) / VAULT_PROOF_CONFIG
        vault, payer = '0x' + 'ab' * 20, '0x' + 'cd' * 20
        proof = {'accountProof': [], 'storageProof': []}
        node = Node(answers={'eth_getProof': {'result': proof}})
        guard = self.guard(node, proof_vault_file=path)
        self.gateway(guard, proof_vault_file=path)
        edge = self.url
        block = {'blockHash': BLOCK, 'requireCanonical': True}

        def slots(*values):
            return [f'0x{value:064x}' for value in values]

        account = [payer, [], block]
        live = [[vault, slots(*range(start, start + count)), block]
                for start in (16, 80) for count in (1, 63)]
        for url in (edge, guard):
            self.url = url
            self.assert_result('eth_getProof', account, proof)
            before = len(node.calls)
            for params in live:
                self.assertEqual(self.rpc('eth_getProof', params)[0], 400)
            self.assertEqual(len(node.calls), before)

        path.write_text(json.dumps({'chainId': 70, 'genesisHash': GENESIS, 'vaults': [vault]}))
        for url in (edge, guard):
            self.url = url
            for params in (account, *live):
                self.assert_result('eth_getProof', params, proof)
                self.assertEqual(node.calls[-1], ('eth_getProof', params))
            before = len(node.calls)
            for params in (
                [payer, slots(16), block],
                [vault, slots(*range(16, 80)), block],
                [vault, slots(17), block],
                [vault, slots(16, 18), block],
                [vault, slots(80, 80), block],
                [vault, slots(81, 80), block],
                [vault, slots(79, 80), block],
                [vault, ['0x10'], block],
                [vault, {}, block],
                ['0x01', [], block],
                [payer, [], 'latest'],
                [payer, [], {**block, 'requireCanonical': False}],
                [vault, slots(16), {**block, 'requireCanonical': False}],
            ):
                with self.subTest(listener=url, params=params):
                    self.assertEqual(self.rpc('eth_getProof', params)[0], 400)
            self.assertEqual(len(node.calls), before)

    def test_wallet_graph_accepts_nine_concurrent_reads(self):
        release = threading.Event()
        workers_busy = threading.Event()
        nine_accepted = threading.Event()
        workers, accepted = 0, 0
        lock = threading.Lock()

        def reply(method, params, *, max_bytes):
            nonlocal workers
            with lock:
                workers += 1
                if workers == 8:
                    workers_busy.set()
            if not release.wait(5):
                raise TimeoutError('gateway worker test barrier')
            return {'jsonrpc': '2.0', 'result': '0x46'}

        class ObservedServer(Server):
            def process_request(self, sock, address):
                nonlocal accepted
                super().process_request(sock, address)
                accepted += 1
                if accepted == 9:
                    nine_accepted.set()

        server = ObservedServer(('127.0.0.1', 0), Handler, Mock(call=reply))
        self.stack.callback(server.pool.shutdown)
        self.url = self.serve(server)
        with ThreadPoolExecutor(max_workers=9) as clients:
            futures = [clients.submit(self.rpc, 'eth_chainId') for _ in range(8)]
            try:
                self.assertTrue(workers_busy.wait(4))
                futures.append(clients.submit(self.rpc, 'eth_chainId'))
                self.assertTrue(nine_accepted.wait(4))
            finally:
                release.set()
            for future in futures:
                self.assertEqual(future.result(), (200, {'jsonrpc': '2.0', 'id': 'caller', 'result': '0x46'}))

    def test_a_wallet_burst_from_one_address_is_served_through_the_guards(self):
        """A plan's return in the demo wallet fires about fifteen eth_getCode at once, then eth_getBlockByNumber (2026-11-26: nginx's 503 and 429,
        then the gateway's fixed 10/s window). With the shipped limits every one is served, through the relay and a validator's execution guard,
        which sees all of them (and the relay's identity checks) from the one gateway address; the deploy check sends 20."""
        # The gateway, the guard and the node share this process (and its GIL), and a read costs about nine HTTP round trips: a slow runner can
        # take longer than the 1 s identity probe, which would mark the one validator down and answer 503 (CI run 45858969422). The probe's
        # deadline is not what this test is about; the limits and the sockets are.
        probe = patch('public_relay.PROBE_TIMEOUT', 8)
        probe.start()
        self.addCleanup(probe.stop)
        node = Node(answers={'eth_getCode': {'result': '0x6001'}})
        self.gateway(self.guard(node))
        for n in (15, 20):
            start = threading.Barrier(n)

            def code(i):
                start.wait(5)
                return self.rpc('eth_getCode', ['0x%040x' % i, 'latest'])

            with ThreadPoolExecutor(max_workers=n) as clients:
                answers = list(clients.map(code, range(n)))
            self.assertEqual(answers, [(200, dict(jsonrpc='2.0', id='caller', result='0x6001'))] * n, n)
            self.assert_result('eth_getBlockByNumber', ['0x0', False], {'hash': GENESIS})
        self.assertEqual(sum(1 for m, _ in node.calls if m == 'eth_getCode'), 35)

    def test_read_when_validator_is_down(self):
        self.gateway(None, Node())
        self.assert_result('eth_chainId', [], '0x46')

    def test_raw_transaction_read_requires_exact_block_hash_and_index(self):
        method = 'eth_getRawTransactionByBlockHashAndIndex'
        node = Node(answers={method: {'result': RAW}})
        self.gateway(node)
        self.assert_result(method, [BLOCK, '0x0'], RAW)
        for params in [[BLOCK, 0], [BLOCK, '0x00'], [BLOCK, '0x-1'], [BLOCK, '0x1_2'],
                       ['latest', '0x0'], [BLOCK], [BLOCK, '0x0', True]]:
            with self.subTest(params=params):
                status, body = self.rpc(method, params)
                self.assertEqual(status, 400)
                self.assertIn('[blockHash, hex transaction index]', body['error'])
        self.assertEqual([call for call in node.calls if call[0] == method], [(method, [BLOCK, '0x0'])])

    def test_send_with_acceptance_and_already_known(self):
        accepted = Node(answers={'eth_sendRawTransaction': {'result': TX}})
        duplicate = Node(answers={'eth_sendRawTransaction': {'error': KNOWN}})
        self.gateway(accepted, duplicate)
        self.assert_result('eth_sendRawTransaction', [RAW], TX)
        self.relay.close()  # Fan-out may finish after the acknowledgement.
        for node in (accepted, duplicate):
            self.assertIn(('eth_sendRawTransaction', [RAW]), node.calls)

    def test_health_tracks_outage_and_recovery(self):
        first = Node(answers={'eth_chainId': None})
        second = Node(head='0x6')
        self.gateway(first, second)
        with urllib.request.urlopen(self.url + '/healthz', timeout=4) as response:
            self.assertEqual(json.load(response), {'head': '0x6'})
        first_count = len(first.calls)
        first.answers['eth_chainId'] = {'result': '0x46'}
        self.assert_result('eth_blockNumber', [], '0x6')
        self.assertEqual(len(first.calls), first_count)
        second.answers['eth_chainId'] = None
        self.assert_result('eth_blockNumber', [], '0x7')

    def test_wrong_chain_and_wrong_genesis_never_receive_the_write(self):
        wrong_chain = Node(chain='0x47')
        wrong_genesis = Node(answers={'eth_getBlockByNumber': {'result': {'hash': BLOCK}}})
        good = Node(answers={'eth_sendRawTransaction': {'result': TX}})
        self.gateway(wrong_chain, wrong_genesis, None, good)
        self.assert_result('eth_sendRawTransaction', [RAW], TX)
        self.relay.close()
        for wrong in (wrong_chain, wrong_genesis):
            self.assertNotIn(('eth_sendRawTransaction', [RAW]), wrong.calls)

    def test_no_pinned_backend_returns_unavailable(self):
        self.gateway(Node(chain='0x47'), None)
        self.assertEqual(self.rpc('eth_chainId')[0], 503)
        self.assertEqual(self.rpc('eth_sendRawTransaction', [RAW])[0], 503)

    def test_read_survives_method_transport_failure_and_preserves_revert(self):
        error = {'code': 3, 'message': 'execution reverted', 'data': '0x1234'}
        down = Node(answers={'eth_call': None})
        good = Node(answers={'eth_call': {'error': error}, 'eth_getBalance': {'result': '0x5'}})
        self.gateway(down, good)
        self.assertEqual(self.rpc('eth_call', [{}]), (200, dict(jsonrpc='2.0', id='caller', error=error)))
        self.assert_result('eth_getBalance', [], '0x5')

    def test_reads_prefer_a_current_validator_and_share_the_finalized_probe(self):
        def backend(height, balance):
            return Node(answers={
                'eth_getBlockByNumber': lambda params: {'result': {'number': hex(height), 'hash': BLOCK}
                                                        if params[0] == 'finalized' else {'hash': GENESIS}},
                'eth_getBalance': {'result': balance},
            })

        preferred, current = backend(2, '0x1'), backend(7, '0x2')
        self.gateway(preferred, current)
        self.assert_result('eth_getBalance', [], '0x2')
        self.assert_result('eth_getBalance', [], '0x2')
        probe = ('eth_getBlockByNumber', ['finalized', False])
        self.assertEqual(preferred.calls.count(probe), 1)
        self.assertEqual(current.calls.count(probe), 1)
        self.assertNotIn(('eth_getBalance', []), preferred.calls)
        self.assert_result('eth_getBlockByNumber', ['finalized', False], {'number': '0x7', 'hash': BLOCK})

    def test_finalized_read_prefers_a_sampled_current_validator(self):
        probe = ('eth_getBlockByNumber', ['finalized', False])
        stale = {'number': '0x2', 'hash': BLOCK}
        fresh = {'number': '0x7', 'hash': BLOCK}

        def first_block(params):
            if params[0] == '0x0':
                return {'result': {'hash': GENESIS}}
            return None if first.calls.count(probe) == 1 else {'result': stale}

        first = Node(answers={'eth_getBlockByNumber': first_block})
        current = Node(answers={'eth_getBlockByNumber': lambda params: {
            'result': {'hash': GENESIS} if params[0] == '0x0' else fresh,
        }})
        self.gateway(first, current)
        self.assert_result(*probe, fresh)
        self.assertEqual(first.calls.count(probe), 1)
        self.assertEqual(current.calls.count(probe), 2)

    def test_advertising_a_higher_tip_cannot_hide_a_block_from_another_peer(self):
        def backend(height, block):
            def blocks(params):
                if params[0] == 'finalized':
                    return {'result': {'number': hex(height), 'hash': BLOCK}}
                return {'result': {'hash': GENESIS} if params[0] == '0x0' else block}
            return Node(answers={'eth_getBlockByNumber': blocks})

        block = {'number': '0x7', 'hash': BLOCK}
        honest, missing = backend(8, block), backend(250, None)
        self.gateway(honest, missing)
        self.assert_result('eth_getBlockByNumber', ['0x7', False], block)
        for node in (missing, honest):
            self.assertIn(('eth_getBlockByNumber', ['0x7', False]), node.calls)

    def test_lagging_validator_cannot_hide_receipt_or_answer_future_logs(self):
        receipt = {'transactionHash': TX, 'blockNumber': '0x7', 'blockHash': BLOCK}
        lagging = Node(head='0x6', answers={'eth_getLogs': {'result': []}})
        good = Node(answers={'eth_getTransactionReceipt': {'result': receipt}, 'eth_getLogs': {'result': [{'blockHash': BLOCK}]}})
        self.gateway(lagging, good)
        self.assert_result('eth_getTransactionReceipt', [TX], receipt)
        self.assert_result('eth_getLogs', [{'address': '0x' + 'ab' * 20, 'fromBlock': '0x6', 'toBlock': '0x7'}], [{'blockHash': BLOCK}])
        self.assertNotIn('eth_getLogs', [method for method, _ in lagging.calls])

    def test_receipt_then_latest_balance_skips_a_peer_two_blocks_behind(self):
        address = '0x' + '11' * 20
        receipt = {'transactionHash': TX, 'blockNumber': '0x8', 'blockHash': BLOCK, 'status': '0x1'}

        def backend(height, balance, tx):
            def blocks(params):
                if params[0] == '0x0':
                    return {'result': {'hash': GENESIS}}
                return {'result': {'number': hex(height), 'hash': BLOCK if height == 8 else '0x' + f'{height:02x}' * 32}}

            def balances(params):
                if params[1] != 'latest' and int(params[1], 16) > height:
                    return {'error': {'code': -32000, 'message': 'header not found'}}
                return {'result': balance}

            return Node(head=hex(height), answers={
                'eth_getBlockByNumber': blocks,
                'eth_getTransactionReceipt': {'result': tx},
                'eth_getBalance': balances,
            })

        lagging, current = backend(6, '0x0', None), backend(8, '0x1', receipt)
        self.gateway(lagging, current)
        self.assert_result('eth_getTransactionReceipt', [TX], receipt)
        self.assertIn(('eth_getTransactionReceipt', [TX]), current.calls)
        self.assert_result('eth_getBalance', [address, 'latest'], '0x1')
        self.assertNotIn(('eth_getBalance', [address, 'latest']), lagging.calls)
        self.assertIn(('eth_getBalance', [address, 'latest']), current.calls)
        self.assert_result('eth_getBalance', [address, receipt['blockNumber']], '0x1')
        self.assertIn(('eth_getBalance', [address, '0x8']), current.calls)

    def test_latest_across_gateways_and_a_warm_finalized_cache(self):
        address = '0x' + '11' * 20
        receipt = {'transactionHash': TX, 'blockNumber': '0x8', 'blockHash': BLOCK}
        methods = ['eth_getBalance', 'eth_getCode', 'eth_getTransactionCount', 'eth_call', 'eth_estimateGas']
        behind = Node(head='0x6', answers={method: {'result': '0x0'} for method in methods})
        current = Node(head='0x6', answers={method: {'result': '0x1'} for method in methods})
        self.gateway(behind, current)
        first = self.relay
        self.gateway(*first.urls)
        self.assert_result('eth_blockNumber', [], '0x6')
        current.answers['eth_blockNumber'] = {'result': '0x8'}
        current.answers['eth_getTransactionReceipt'] = {'result': receipt}
        self.assertEqual(first.call('eth_getTransactionReceipt', [TX])['result'], receipt)
        # A separate process sees the change on its next refresh.
        time.sleep(.13)
        self.assert_result('eth_blockNumber', [], '0x8')
        for method in methods:
            arg = {} if method in ('eth_call', 'eth_estimateGas') else address
            for params in ([arg], [arg, 'latest']):
                self.assert_result(method, params, '0x1')
        for tag in ('pending', 'earliest', '0x6'):
            self.assert_result('eth_getBalance', [address, tag], '0x0')
        self.assert_result('eth_getTransactionCount', [address, 'pending'], '0x1')

    def test_new_answer_supersedes_a_warm_sample(self):
        address = '0x' + '11' * 20
        receipt = {'transactionHash': TX, 'blockNumber': '0x8', 'blockHash': BLOCK}
        header = {'hash': BLOCK, 'number': '0x8'}
        for method, params, answer in [('eth_getTransactionReceipt', [TX], receipt),
                                       ('eth_getBlockByNumber', ['latest', False], header),
                                       ('eth_blockNumber', [], '0x8')]:
            with self.subTest(method=method), patch('public_relay.HEAD_TTL', 5):
                behind = Node(answers={'eth_getBalance': {'result': '0x0'}})
                current = Node(answers={'eth_getBalance': {'result': '0x1'}})
                self.gateway(behind, current)
                self.assert_result('eth_getBalance', [address, 'latest'], '0x0')
                current.answers['eth_blockNumber'] = {'result': '0x8'}
                if method == 'eth_getBlockByNumber':
                    for peer, result in [(behind, None), (current, header)]:
                        peer.answers[method] = lambda p, r=result: {'result': r if p[0] == 'latest' else {'hash': GENESIS}}
                elif method == 'eth_blockNumber':
                    behind.answers[method] = {'error': {'code': -32603, 'message': 'unavailable'}}
                else:
                    current.answers[method] = {'result': receipt}
                self.assert_result(method, params, answer)
                self.assert_result('eth_getBalance', [address, 'latest'], '0x1')

    def test_leading_internal_error_allows_fallback(self):
        for method, arg in [('eth_getBalance', '0x' + '11' * 20), ('eth_call', {}), ('eth_estimateGas', {})]:
            with self.subTest(method=method):
                broken = Node(head='0x8', answers={method: {'error': {'code': -32603, 'message': 'internal error'}}})
                other = Node(answers={method: {'result': '0x1'}})
                self.gateway(broken, other, Node())
                self.assert_result(method, [arg, 'latest'], '0x1')
                self.assertIn((method, [arg, 'latest']), broken.calls)

    def test_false_receipt_height_cannot_force_repeated_refreshes(self):
        address = '0x' + '11' * 20
        for height in ('0x8', '0xffffffffffffffff'):
            with self.subTest(height=height), patch('public_relay.HEAD_TTL', 5):
                receipt = {'transactionHash': TX, 'blockNumber': height, 'blockHash': BLOCK}
                first = Node(answers={'eth_getTransactionReceipt': {'result': receipt},
                                      'eth_getBalance': {'result': '0x1'}})
                other = Node()
                self.gateway(first, other, Node())
                self.assert_result('eth_blockNumber', [], '0x7')
                first.answers['eth_blockNumber'] = {'result': height}
                self.assert_result('eth_getTransactionReceipt', [TX], receipt)
                first.answers['eth_blockNumber'] = {'result': '0x7'}
                for _ in range(3):
                    self.assert_result('eth_getBalance', [address, 'latest'], '0x1')
                # The plausible height gets one refresh. An isolated extreme gets none.
                self.assertEqual(other.calls.count(('eth_blockNumber', [])), 2 if height == '0x8' else 1)

    def test_failed_probe_cools_down_and_rejoins(self):
        broken = Node(answers={'eth_blockNumber': {'error': {'code': -32603, 'message': 'internal'}}})
        current = Node(answers={'eth_getBalance': {'result': '0x1'}})
        self.gateway(broken, current)
        with patch('public_relay.HEAD_TTL', 0):
            self.assert_result('eth_getBalance', [], '0x1')
            self.assert_result('eth_getBalance', [], '0x1')
            self.assertEqual(broken.calls.count(('eth_blockNumber', [])), 1)
            self.relay.retry_at.clear()
            broken.answers.update(eth_blockNumber={'result': '0x8'}, eth_getBalance={'result': '0x2'})
            self.assert_result('eth_getBalance', [], '0x2')

    def test_inflight_probe_cannot_clear_a_newer_receipt_floor(self):
        old = Node(head='0x8', answers={'eth_getBalance': {'result': '0x0'}})
        new = Node(head='0x9', answers={'eth_getBalance': {'result': '0x1'}})
        self.gateway(old, new)
        relay = self.relay
        deadline = time.monotonic() + 5
        relay.head_sample = (deadline, dict.fromkeys(relay.urls, 7))
        relay.served = (deadline, 8)

        def refresh(until):
            # Block 9 arrives after the probes sampled 8, before the cache write.
            relay.note_height(relay.urls[1], 9, until)
            return dict.fromkeys(relay.urls, 8)

        with patch.object(relay, 'sample_heads', side_effect=refresh):
            relay.live_heads(deadline)
        self.assertEqual(relay.served[1], 9)
        self.assert_result('eth_getBalance', ['0x' + '11' * 20, 'latest'], '0x1')

    def test_one_extreme_height_does_not_override_a_majority_or_poison_later_reads(self):
        address = '0x' + '11' * 20
        liar = Node(head='0xffffffffffffffff', answers={'eth_getBalance': {'result': '0xbad'}})
        behind = Node(head='0x7', answers={'eth_getBalance': {'result': '0x0'}})
        current = Node(head='0x8', answers={'eth_getBalance': {'result': '0x1'}})
        self.gateway(liar, behind, current)
        self.assert_result('eth_blockNumber', [], '0x8')
        self.assert_result('eth_getBalance', [address, 'latest'], '0x1')
        self.assertNotIn(('eth_getBalance', [address, 'latest']), liar.calls)
        behind.answers['eth_blockNumber'] = {'result': '0x9'}
        time.sleep(.13)
        self.assert_result('eth_blockNumber', [], '0x9')

    def test_latest_header_and_call_use_the_head_that_served_the_height(self):
        error = {'code': 3, 'message': 'execution reverted'}
        header = {'hash': BLOCK, 'number': '0x8'}
        behind = Node(head='0x7', answers={'eth_call': {'result': '0x01'}})
        current = Node(head='0x8', answers={
            'eth_getBlockByNumber': lambda p: {'result': header if p[0] == 'latest' else {'hash': GENESIS}},
            'eth_call': {'error': error},
        })
        self.gateway(behind, current)
        self.assert_result('eth_blockNumber', [], '0x8')
        self.assert_result('eth_getBlockByNumber', ['latest', False], header)
        self.assertEqual(self.rpc('eth_call', [{}, 'latest']), (200, dict(jsonrpc='2.0', id='caller', error=error)))
        self.assertNotIn(('eth_call', [{}, 'latest']), behind.calls)

    def test_latest_falls_back_to_the_most_advanced_available_peer(self):
        address = '0x' + '11' * 20
        behind = Node(head='0x6', answers={'eth_getBalance': {'result': '0x0'}})
        current = Node(head='0x8', answers={'eth_getBalance': None})
        next_best = Node(head='0x7', answers={'eth_getBalance': {'result': '0x1'}})
        self.gateway(behind, current, next_best)
        self.assert_result('eth_blockNumber', [], '0x8')
        self.assert_result('eth_getBalance', [address, 'latest'], '0x1')
        self.assertNotIn(('eth_getBalance', [address, 'latest']), behind.calls)

    def test_slow_head_probes_share_one_short_budget(self):
        release = threading.Event()

        def stall(_):
            release.wait(3)
            return {'result': '0x8'}

        def backend(height):
            return Node(answers={
                'eth_blockNumber': stall,
                'eth_getBlockByNumber': lambda p: {'result': {'number': hex(height), 'hash': BLOCK}
                                                    if p[0] == 'finalized' else {'hash': GENESIS}},
                'eth_getBalance': {'result': hex(height)},
            })

        nodes = [backend(height) for height in (6, 6, 7, 8)]
        self.gateway(*nodes)
        try:
            with patch('public_relay.HEAD_WAIT', .12):
                start = time.monotonic()
                self.assert_result('eth_getBalance', ['0x' + '11' * 20, 'latest'], '0x8')
                self.assertLess(time.monotonic() - start, .75)
            self.assertTrue(all(('eth_blockNumber', []) in node.calls for node in nodes))
        finally:
            release.set()

    def test_latest_retries_one_leader_identity_timeout_within_the_same_slice(self):
        behind = Node(head='0x6', answers={'eth_getBalance': {'result': '0x0'}})
        current = Node(head='0x8', answers={'eth_getBalance': {'result': '0x1'}})
        self.gateway(behind, current)
        relay = self.relay
        params = ['0x' + '11' * 20, 'latest']
        identity = relay.identity
        for failures, expected in ((1, '0x1'), (2, '0x0')):
            attempts = []

            def identify(url, deadline):
                if url == relay.urls[1]:
                    attempts.append(deadline)
                    if len(attempts) <= failures:
                        with patch.object(relay, 'connect_peer', side_effect=TimeoutError):
                            return identity(url, deadline)
                return identity(url, deadline)

            with self.subTest(failures=failures), patch.object(relay, 'identity', side_effect=identify):
                self.assert_result('eth_getBalance', params, expected)
                self.assertEqual(len(attempts), 2)
                self.assertEqual(attempts[0], attempts[1])
                self.assertEqual(relay.urls[1] in relay.retry_at, failures == 2)

    def test_parallel_latest_reads_choose_the_leader_even_with_a_slow_peer(self):
        release = threading.Event()

        def stall(_):
            release.wait(3)
            return {'result': '0x9'}

        behind = Node(head='0x6', answers={'eth_getBalance': {'result': '0x0'}})
        current = Node(head='0x8', answers={'eth_getBalance': {'result': '0x1'}})
        slow = Node(answers={'eth_blockNumber': stall})
        self.gateway(slow, behind, current)
        params = ['0x' + '11' * 20, 'latest']
        try:
            with patch('public_relay.HEAD_TTL', 5), ThreadPoolExecutor(max_workers=8) as clients:
                reads = [clients.submit(self.rpc, 'eth_getBalance', params) for _ in range(8)]
                for read in reads:
                    self.assertEqual(read.result(timeout=2)[1]['result'], '0x1')
            self.assertEqual(current.calls.count(('eth_blockNumber', [])), 1)
            self.relay.head_sample = (0, {})
            self.assert_result('eth_getBalance', params, '0x1')
            self.assertEqual(slow.calls.count(('eth_blockNumber', [])), 1)
        finally:
            release.set()

    def test_first_tx_waits_for_each_named_backend_then_reads_receipt_block(self):
        address = '0x' + '11' * 20
        receipt = {'transactionHash': TX, 'blockNumber': '0x8', 'blockHash': BLOCK, 'status': '0x1'}
        r = rehearse.Rehearsal.__new__(rehearse.Rehearsal)
        r.n = 2
        r.say = Mock()
        self.gateway(Node(head='0x6', answers={'eth_getBalance': {'result': '0x0'}}))
        r.call = Mock(side_effect=lambda method, params: self.rpc(method, params)[1]['result'])
        r.send_via_gateway = Mock(return_value=json.dumps(receipt))
        probes = {1: 0, 2: 0}

        def direct(validator, method, params):
            if method == 'eth_getTransactionReceipt':
                return receipt
            if method == 'eth_getBlockByNumber':
                self.assertEqual(params, ['0x8', False])
                probes[validator] += 1
                return None if probes[validator] == 1 else {'number': '0x8', 'hash': BLOCK}
            self.assertEqual(method, 'eth_getBalance')
            self.assertEqual(params, [address, '0x8'])
            self.assertEqual(probes[validator], 2)
            return '0x1'

        r.ureth = Mock(side_effect=direct)
        with patch.object(rehearse.time, 'sleep'):
            r.first_tx()
        self.assertEqual(r.tx, receipt)
        self.assertEqual(probes, {1: 2, 2: 2})
        r.call.assert_called_once_with('eth_getBalance', [address, 'latest'])

        # A wrong value at a covered block is a failure, even if a later read might succeed.
        r.ureth = Mock(side_effect=[{'number': '0x8', 'hash': BLOCK}, '0x2'])
        with self.assertRaisesRegex(rehearse.Failure, 'backend=ureth2:8545 block=0x8.*balance=2 expected=1'):
            r.expect_receipt_balance(address, receipt, 1, 'recipient balance', validator=2)
        self.assertEqual(r.ureth.call_count, 2)

    def test_relayer_balance_uses_the_mined_transaction_hash(self):
        receipt = {'transactionHash': TX, 'blockNumber': '0x8', 'blockHash': BLOCK, 'status': '0x1'}
        r = rehearse.Rehearsal.__new__(rehearse.Rehearsal)
        r.say = Mock()
        r.call = Mock(return_value=receipt)
        for action in ('fund', 'claim', 'finalizeCandidate'):
            self.assertEqual(r.relayer_receipt(f'other log\n{action}: {TX}\n', action), receipt)
            r.call.assert_called_with('eth_getTransactionReceipt', [TX])
        self.assertEqual(r.relayer_receipt(f'close: {BLOCK}\nadvance: {TX}\nreward pool idle after 2 step(s)\n', 'advance', 'close'), receipt)
        r.call.assert_called_with('eth_getTransactionReceipt', [TX])
        with self.assertRaises(rehearse.Failure):
            r.relayer_receipt('no transaction hash', 'claim')

    def test_seal_companion_fails_over_unknown_and_pruned_results(self):
        block = {'hash': BLOCK, 'number': '0x7'}
        found = {'status': 'found', 'companion': {}}
        unknown = Node(answers={'unicity_getSealCompanionV1': {'result': {'status': 'unknown'}}})
        pruned = Node(answers={'eth_getBlockByHash': {'result': block},
                              'unicity_getSealCompanionV1': {'result': {'status': 'unavailable', 'horizon': 8}}})
        good = Node(answers={'eth_getBlockByHash': {'result': block}, 'unicity_getSealCompanionV1': {'result': found}})
        self.gateway(unknown, pruned, good)
        self.assert_result('unicity_getSealCompanionV1', [BLOCK], found)

    def test_block_history_asks_every_backend_and_prefers_not_ready_to_a_lasting_error(self):
        method = 'unicity_getBlockHistoryProofV1'
        lasting = {'error': {'code': -32603, 'message': 'block 0 is not on this node'}}
        soon = {'error': {'code': -32002, 'message': 'the block history is still being computed'}}
        found = {'epoch': 2, 'count': 40, 'siblings': []}
        self.gateway(Node(answers={method: lasting}), Node(answers={method: soon}), Node(answers={method: {'result': found}}))
        self.assert_result(method, ['0x7'], found)
        for answers in ([lasting, soon, lasting], [soon, lasting, lasting]):
            self.gateway(*(Node(answers={method: answer}) for answer in answers))
            self.assertEqual(self.rpc(method, ['0x7'])[1]['error']['code'], -32002)
        self.gateway(*(Node(answers={method: lasting}) for _ in range(3)))
        self.assertEqual(self.rpc(method, ['0x7'])[1]['error']['code'], -32603)

    def test_hash_logs_skip_backend_missing_the_block(self):
        block = {'hash': BLOCK, 'number': '0x7'}
        missing = Node(answers={'eth_getLogs': {'result': []}})
        good = Node(answers={'eth_getBlockByHash': {'result': block}, 'eth_getLogs': {'result': [{'blockHash': BLOCK}]}})
        self.gateway(missing, good)
        self.assert_result('eth_getLogs', [{'address': '0x' + 'ab' * 20, 'blockHash': BLOCK}], [{'blockHash': BLOCK}])
        self.assertNotIn('eth_getLogs', [method for method, _ in missing.calls])

    def test_exact_duplicate_is_idempotent_in_pool_and_after_inclusion(self):
        transaction = {'hash': TX, 'blockNumber': None}
        node = Node(answers={
            'eth_sendRawTransaction': {'error': KNOWN},
            'web3_sha3': lambda args: {'result': TX} if args == [RAW] else {'result': BLOCK},
            'eth_getTransactionByHash': lambda args: {'result': transaction if args == [TX] else None},
        })
        self.gateway(node)
        self.assert_result('eth_sendRawTransaction', [RAW], TX)
        node.answers['eth_sendRawTransaction'] = {'error': NONCE}
        transaction['blockNumber'] = '0x7'
        self.assert_result('eth_sendRawTransaction', [RAW], TX)
        # Another transaction took the nonce: the validator does not know this
        # hash, so its rejection is definite and reaches the client (#1287).
        self.assertEqual(self.rpc('eth_sendRawTransaction', ['0xc1']), (200, dict(jsonrpc='2.0', id='caller', error=NONCE)))
        self.assertIn(('eth_getTransactionByHash', [BLOCK]), node.calls)

    def test_no_acceptance_with_rejection_or_lost_reply_returns_503(self):
        rejected = Node(answers={'eth_sendRawTransaction': {'error': {'code': -32000, 'message': 'invalid sender'}}})
        lost = Node(answers={'eth_sendRawTransaction': None})
        self.gateway(rejected, lost)
        self.assertEqual(self.rpc('eth_sendRawTransaction', [RAW])[0], 503)
        for node in (rejected, lost):
            self.assertIn(('eth_sendRawTransaction', [RAW]), node.calls)

    def test_definite_rejection_from_every_validator_is_relayed(self):
        for message in ('insufficient funds for gas * price + value', 'replacement transaction underpriced',
                        'transaction underpriced', 'invalid sender', 'failed to decode signed transaction'):
            with self.subTest(message=message):
                self.stack.close()
                error = {'code': -32000, 'message': message}
                nodes = [Node(answers={'eth_sendRawTransaction': {'error': error}}) for _ in range(3)]
                self.gateway(*nodes)
                self.assertEqual(self.rpc('eth_sendRawTransaction', [RAW]), (200, dict(jsonrpc='2.0', id='caller', error=error)))
                self.relay.close()
                for node in nodes:
                    self.assertIn(('eth_sendRawTransaction', [RAW]), node.calls)
                    self.assertNotIn('web3_sha3', [method for method, _ in node.calls])

    def test_stale_nonce_is_relayed_once_every_validator_lacks_the_hash(self):
        def node():
            return Node(answers={'eth_sendRawTransaction': {'error': NONCE}, 'web3_sha3': {'result': TX},
                                 'eth_getTransactionByHash': {'result': None}})
        nodes = [node(), node()]
        self.gateway(*nodes)
        self.assertEqual(self.rpc('eth_sendRawTransaction', [RAW]), (200, dict(jsonrpc='2.0', id='caller', error=NONCE)))
        for n in nodes:
            self.assertIn(('eth_getTransactionByHash', [TX]), n.calls)

    def test_stale_nonce_stays_ambiguous_without_a_hash_check(self):
        lookup_down = Node(answers={'eth_sendRawTransaction': {'error': NONCE}, 'web3_sha3': {'result': TX},
                                    'eth_getTransactionByHash': None})
        self.gateway(lookup_down)
        self.assertEqual(self.rpc('eth_sendRawTransaction', [RAW])[0], 503)
        no_hash = Node(answers={'eth_sendRawTransaction': {'error': NONCE}, 'web3_sha3': None,
                                'eth_getTransactionByHash': {'result': None}})
        self.stack.close()
        self.gateway(no_hash)
        self.assertEqual(self.rpc('eth_sendRawTransaction', [RAW])[0], 503)

    def test_unrecognised_errors_stay_ambiguous(self):
        for message in ('txpool is full', 'internal error', 'nonce too high', 'Already Known: pooled'):
            with self.subTest(message=message):
                self.stack.close()
                error = {'error': {'code': -32603, 'message': message}}
                self.gateway(Node(answers={'eth_sendRawTransaction': error}), Node(answers={'eth_sendRawTransaction': error}))
                self.assertEqual(self.rpc('eth_sendRawTransaction', [RAW])[0], 503)

    def test_an_absence_seen_before_the_send_answer_does_not_confirm_it(self):
        """A lookup of a validator that has not answered the send (yet) says nothing about a later "nonce too low" from it (review of #1304, P3-1): only
        validators that already refused the nonce are recorded as lacking the hash."""
        def node():
            return Node(answers={'web3_sha3': {'result': TX}, 'eth_getTransactionByHash': {'result': None}})
        self.gateway(node(), node(), node())
        urls = list(self.relay.urls)
        absent = set()
        answers = {urls[0]: {'error': NONCE}, urls[1]: {'error': {'code': -32000, 'message': 'insufficient funds'}}}
        self.assertIsNone(self.relay.duplicate_hash([RAW], [urls[0]], time.monotonic() + 5, absent, answers))
        self.assertEqual(absent, {urls[0]})

    def test_wallets_get_definite_errors_through_the_validator_guards(self):
        """The generated topology (review of #1304, P2): the public gateway relays to every validator's execution guard, each of which relays to its own
        client. A stale nonce and a refusal reach a public /rpc wallet as the JSON-RPC error, not 503; a lost answer behind one guard stays 503."""
        reth = FakeReth()
        account = '0x' + '34' * 20
        self.gateway(self.guard(reth.node()), self.guard(reth.node()))
        stale = FakeReth.raw(account, 0, '0x' + '99' * 20)
        self.assertEqual(self.rpc('eth_sendRawTransaction', [stale])[0], 200)
        self.assertEqual(self.rpc('eth_sendRawTransaction', [stale]), (200, dict(jsonrpc='2.0', id='caller', result=FakeReth.hash(stale))),
                         'the same bytes again: the duplicate check through the guards finds the hash')
        other = FakeReth.raw(account, 0, '0x' + '98' * 20)   # another transaction for the used nonce
        status, body = self.rpc('eth_sendRawTransaction', [other])
        self.assertEqual(status, 200, body)
        self.assertTrue(body['error']['message'].startswith('nonce too low'), body)
        refused = {'error': {'code': -32003, 'message': 'insufficient funds for gas * price + value'}}
        self.stack.close()
        self.gateway(self.guard(Node(answers={'eth_sendRawTransaction': refused})), self.guard(Node(answers={'eth_sendRawTransaction': refused})))
        self.assertEqual(self.rpc('eth_sendRawTransaction', [RAW]), (200, dict(jsonrpc='2.0', id='caller', **refused)))
        self.stack.close()
        self.gateway(self.guard(Node(answers={'eth_sendRawTransaction': refused})), self.guard(Node(answers={'eth_sendRawTransaction': None})))
        self.assertEqual(self.rpc('eth_sendRawTransaction', [RAW])[0], 503)

    def test_the_guard_hashes_for_the_duplicate_check_only_internally(self):
        node = Node(answers={'web3_sha3': {'result': TX}})
        url = self.guard(node)
        big = '0x' + 'ab' * 20000
        for raw in (RAW, big):
            reply = json.load(urllib.request.urlopen(urllib.request.Request(url, json.dumps(dict(jsonrpc='2.0', id=1, method='web3_sha3', params=[raw])).encode()), timeout=8))
            self.assertEqual(reply['result'], TX)
        self.gateway(node)
        self.assertEqual(self.rpc('web3_sha3', [RAW])[0], 400, 'the public gateway does not serve it')

    def test_rejection_with_an_unanswered_or_pooled_peer_stays_ambiguous(self):
        refused = {'error': {'code': -32000, 'message': 'insufficient funds for gas * price + value'}}
        cases = (
            ('lost reply', Node(answers={'eth_sendRawTransaction': None})),
            ('wrong genesis', Node(answers={'eth_getBlockByNumber': {'result': {'hash': BLOCK}}})),
            ('in a pool', Node(answers={'eth_sendRawTransaction': {'error': KNOWN}, 'web3_sha3': {'result': TX},
                                        'eth_getTransactionByHash': {'result': None}})),
            ('nonce, hash unchecked', Node(answers={'eth_sendRawTransaction': {'error': NONCE}, 'web3_sha3': None})),
        )
        for what, other in cases:
            with self.subTest(what):
                self.stack.close()
                self.gateway(Node(answers={'eth_sendRawTransaction': refused}), other)
                self.assertEqual(self.rpc('eth_sendRawTransaction', [RAW])[0], 503)
        self.stack.close()
        self.gateway(None, Node(answers={'eth_sendRawTransaction': refused}))
        self.assertEqual(self.rpc('eth_sendRawTransaction', [RAW])[0], 503, 'a refused connection is not an answer')

    def test_faucet_recovers_after_an_out_of_band_send(self):
        """bft-core#1287: a transaction from the faucet key outside the signer makes the signer's nonce stale. The claim after it must succeed or fail
        definitely (its reservation released), and the next claim must succeed: the refusal reaches the signer, which refreshes its nonce."""
        reth = FakeReth()
        self.gateway(reth.node(), reth.node())   # two validators of one chain (they share the fake chain state)
        self.server.rpc_limit = Limiter(1000, 1000, 1000)
        account = '0x' + '34' * 20
        cfg = dict(chain_id=70, genesis_hash=GENESIS, funding_address=account, rpc_url=self.url, backend_url=None, captcha_sitekey='',
                   dev_only=True, daily_claims=10, minimum_balance_wei=1, payout='200', validator_rpc_urls=[self.url])
        relay_server = ThreadingHTTPServer(('127.0.0.1', 0), faucet_relay.Handler)
        relay_server.relay = faucet_relay.Relay(cfg)
        signer = ThreadingHTTPServer(('127.0.0.1', 0), Signer)
        signer.rpc_url, signer.account, signer.lock = self.serve(relay_server), account, threading.Lock()
        Signer.refresh(signer)   # at its start
        self.assertEqual(signer.nonce, 0)
        cfg['backend_url'] = self.serve(signer)
        state = tempfile.TemporaryDirectory()
        self.stack.callback(state.cleanup)
        guard = faucet_gateway.Guard(cfg, str(Path(state.name) / 'claims.sqlite'))
        front = ThreadingHTTPServer(('127.0.0.1', 0), faucet_gateway.Handler)
        front.guard = guard
        claim_url = self.serve(front) + '/api/claim'
        self.stack.enter_context(patch.object(guard, 'health', return_value={'status': 'ready'}))

        def claim(address):
            body = json.dumps(dict(address=address, chain_id=70, genesis_hash=GENESIS)).encode()
            try:
                with urllib.request.urlopen(urllib.request.Request(claim_url, body, {'Content-Type': 'application/json'}), timeout=15) as r:
                    return r.status, json.load(r)
            except urllib.error.HTTPError as e:
                with e:
                    return e.code, json.load(e)

        first, second = '0x' + '56' * 20, '0x' + '57' * 20
        self.assertEqual(claim(first)[0], 200)
        # The out-of-band transaction: the faucet key's next nonce, sent past the signer through the public RPC.
        status, sent = self.rpc('eth_sendRawTransaction', [FakeReth.raw(account, 1, '0x' + '99' * 20)])
        self.assertEqual((status, 'result' in sent), (200, True))
        status, answer = claim(second)
        self.assertIn(status, (200, 502), answer)
        if status == 502:
            self.assertIn('nothing was sent', answer['message'])
            with guard.db() as db:
                self.assertEqual(db.execute('SELECT count(*) FROM claims WHERE address=?', (second,)).fetchone()[0], 0, 'the refusal released the reservation')
            status, answer = claim(second)
        self.assertEqual(status, 200, answer)
        self.assertEqual(reth.nonces[account], 3)
        self.assertEqual(sorted(tx['to'] for tx in reth.txs.values()), sorted([first, second, '0x' + '99' * 20]))
        third = '0x' + '58' * 20
        self.assertEqual(claim(third)[0], 200, 'the signer keeps counting from the refreshed nonce')
        self.assertEqual(reth.nonces[account], 4)

    def test_block_receipts_by_hash_require_a_covering_head_even_for_empty_results(self):
        header = {'hash': BLOCK, 'number': '0x7'}
        lagging = Node(head='0x6', answers={
            'eth_getBlockByHash': {'result': header},
            'eth_getBlockReceipts': {'result': [{'transactionHash': TX}]},
        })
        covering = Node(answers={
            'eth_getBlockByHash': {'result': header},
            'eth_getBlockReceipts': {'result': []},
        })
        self.gateway(lagging, covering)
        self.assert_result('eth_getBlockReceipts', [BLOCK], [])
        self.assertIn(('eth_blockNumber', []), lagging.calls)
        self.assertNotIn(('eth_getBlockReceipts', [BLOCK]), lagging.calls)
        self.assertIn(('eth_blockNumber', []), covering.calls)
        self.assertIn(('eth_getBlockReceipts', [BLOCK]), covering.calls)

    def test_healthy_bridge_preflight_can_exceed_an_even_peer_slice(self):
        def preflight(_):
            time.sleep(.5)
            return {'result': '0x1234'}

        peers = [Node(answers={'eth_call': preflight, 'eth_estimateGas': preflight}) for _ in range(4)]
        self.gateway(*peers)
        with patch('public_relay.REQUEST_TIMEOUT', 1.4), patch('public_relay.METHOD_TIMEOUT', 1.1):
            for method in ('eth_call', 'eth_estimateGas'):
                with self.subTest(method=method):
                    params = [{'data': '0x' + 'a' * 20000}, 'latest']
                    self.assert_result(method, params, '0x1234')

    def test_stalled_resolution_leaves_time_to_confirm_a_duplicate_and_release_admission(self):
        resolver_started = threading.Event()
        release_resolver = threading.Event()
        resolve = socket.getaddrinfo
        blocked_host = 'validator-dns-stall.test'
        raw = '0x' + 'a' * 20000
        stalled_lookups = []

        def lookup(host, *args, **kwargs):
            if host == blocked_host:
                stalled_lookups.append(host)
                resolver_started.set()
                release_resolver.wait(4)
                host = '127.0.0.1'
            return resolve(host, *args, **kwargs)

        def duplicate(_):
            self.assertTrue(resolver_started.wait(1))
            return {'error': KNOWN}

        slow = Node()
        confirming = Node(answers={
            'eth_sendRawTransaction': duplicate,
            'web3_sha3': {'result': TX},
            'eth_getTransactionByHash': {'result': {'hash': TX}},
        })
        self.gateway(slow, confirming, hostname=blocked_host)
        with patch('socket.getaddrinfo', side_effect=lookup), \
                patch('public_relay.REQUEST_TIMEOUT', 1.8), patch('public_relay.DUPLICATE_RESERVE', .8):
            try:
                self.assert_result('eth_sendRawTransaction', [raw], TX)
                self.assertFalse(release_resolver.is_set())
                # Once the group finishes there is room for two more large writes,
                # even though the bounded resolver task still has not returned.
                # The answer can arrive before the group's last worker has finished.
                until = time.monotonic() + 1.8
                while self.relay.large_send_slots._value < public_relay.LARGE_SEND_GROUPS and time.monotonic() < until:
                    time.sleep(.01)
                self.assertFalse(release_resolver.is_set())
                confirming.answers['eth_sendRawTransaction'] = {'result': TX}
                with ThreadPoolExecutor(max_workers=2) as callers:
                    sends = [callers.submit(self.assert_result, 'eth_sendRawTransaction', [raw], TX)
                             for _ in range(2)]
                    for send in sends:
                        send.result(timeout=1.5)
            finally:
                release_resolver.set()
        self.relay.close()
        self.assertNotIn(('eth_sendRawTransaction', [raw]), slow.calls)
        self.assertEqual(stalled_lookups, [blocked_host])

    def test_connect_candidates_reuse_the_deadline_after_resolution(self):
        relay = Relay(dict(validator_rpc_urls=[], chain_id=70, genesis_hash=GENESIS), small_body_limit=MAX_BODY)
        self.addCleanup(relay.close)
        now = 10.0
        candidates = [(socket.AF_INET, socket.SOCK_STREAM, 0, '', (f'127.0.0.{i}', 8545))
                      for i in range(1, 3)]

        def resolve(address, deadline):
            nonlocal now
            now += .25
            return candidates

        def fail_connect(address):
            nonlocal now
            now += .25
            raise ConnectionRefusedError

        first, second = Mock(), Mock()
        first.connect.side_effect = fail_connect
        with patch.object(relay, 'resolve', side_effect=resolve), \
                patch('public_relay.time.monotonic', side_effect=lambda: now), \
                patch('public_relay.socket.socket', side_effect=[first, second]):
            self.assertIs(relay.connect_peer(('validator', 8545), 11), second)
        first.settimeout.assert_called_once_with(.75)
        first.close.assert_called_once()
        self.assertEqual(second.settimeout.call_args_list[0].args, (.5,))

    def test_duplicate_reply_survives_a_straggler_on_the_same_worker(self):
        duplicate = Node(answers={
            'eth_sendRawTransaction': {'error': KNOWN},
            'web3_sha3': {'result': TX},
            'eth_getTransactionByHash': {'result': {'hash': TX}},
        })
        self.gateway(duplicate, *(Node() for _ in range(4)))
        stalled = threading.Event()
        release = threading.Event()
        send_to = self.relay.send_to

        def fail_late(url, body, deadline):
            if url == self.relay.urls[-1]:
                stalled.set()
                release.wait(5)
                return None
            return send_to(url, body, deadline)

        with patch.object(self.relay, 'send_to', side_effect=fail_late), \
                patch('public_relay.REQUEST_TIMEOUT', 2.5), patch('public_relay.DUPLICATE_RESERVE', 1.5):
            try:
                self.assert_result('eth_sendRawTransaction', ['0x' + 'a' * 20000], TX)
                self.assertTrue(stalled.is_set())
                with self.relay.large_send_slots:
                    self.assertFalse(self.relay.large_send_slots.acquire(blocking=False))
            finally:
                release.set()
        self.relay.close()
        with self.relay.large_send_slots, self.relay.large_send_slots:
            self.assertFalse(self.relay.large_send_slots.acquire(blocking=False))

    def test_positive_ack_received_before_cutoff_can_publish_afterward(self):
        self.check_reply_crossing_cutoff({'result': TX})

    def test_duplicate_reply_received_before_cutoff_can_publish_afterward(self):
        self.check_reply_crossing_cutoff({'error': KNOWN})

    def check_reply_crossing_cutoff(self, reply):
        received = threading.Event()
        crossed_cutoff = threading.Event()
        release = threading.Event()
        self.gateway(Node(answers={
            'eth_sendRawTransaction': reply,
            'web3_sha3': {'result': TX},
            'eth_getTransactionByHash': {'result': {'hash': TX}},
        }))
        health = self.relay.health

        def pause_after_reply(url, available):
            if available:
                received.set()
                release.wait(4)
            health(url, available)

        def observe_cutoff(tasks, timeout=None):
            done, pending = wait(tasks, timeout=timeout)
            if timeout is not None and pending:
                crossed_cutoff.set()
            return done, pending

        with patch.object(self.relay, 'health', side_effect=pause_after_reply), \
                patch('public_relay.wait', side_effect=observe_cutoff), \
                patch('public_relay.REQUEST_TIMEOUT', 2), patch('public_relay.DUPLICATE_RESERVE', 1.5), \
                ThreadPoolExecutor(max_workers=1) as caller:
            send = caller.submit(self.rpc, 'eth_sendRawTransaction', [RAW])
            try:
                self.assertTrue(received.wait(1))
                self.assertTrue(crossed_cutoff.wait(1))
                # Leave the worker paused while the coordinator decides what
                # to do at the cutoff. The request must stay open for its reply.
                with self.assertRaises(TimeoutError):
                    send.result(timeout=.2)
            finally:
                release.set()
            self.assertEqual(send.result(timeout=1), (200, dict(jsonrpc='2.0', id='caller', result=TX)))

    def test_a_slow_peer_does_not_delay_a_confirmed_send(self):
        started = threading.Event()
        release = threading.Event()

        def slow(_):
            started.set()
            release.wait(4)
            return None

        def accept(_):
            self.assertTrue(started.wait(3))
            return {'result': TX}

        slow_peer = Node(answers={'eth_sendRawTransaction': slow})
        fast_peer = Node(answers={'eth_sendRawTransaction': accept})
        self.gateway(slow_peer, fast_peer)
        with ThreadPoolExecutor(max_workers=1) as caller:
            send = caller.submit(self.assert_result, 'eth_sendRawTransaction', [RAW], TX)
            try:
                send.result(timeout=1.5)
            finally:
                release.set()

    def test_read_can_reach_a_healthy_peer_within_one_budget(self):
        release = threading.Event()

        def slow(_):
            release.wait(4)
            return None

        slow_peers = [Node(answers={'eth_getBalance': slow}) for _ in range(5)]
        healthy = Node(answers={'eth_getBalance': {'result': '0x5'}})
        self.gateway(*slow_peers, healthy)
        with patch('public_relay.REQUEST_TIMEOUT', 1.2), ThreadPoolExecutor(max_workers=1) as caller:
            read = caller.submit(self.assert_result, 'eth_getBalance', [], '0x5')
            try:
                read.result(timeout=2)
            finally:
                release.set()
        self.assertIn(('eth_getBalance', []), healthy.calls)

    def test_unavailable_read_is_returned_within_one_budget(self):
        def slow(_):
            time.sleep(.65)
            return None

        self.gateway(*(Node(answers={'eth_getBalance': slow}) for _ in range(4)))
        with patch('public_relay.REQUEST_TIMEOUT', .8):
            start = time.monotonic()
            self.assertEqual(self.rpc('eth_getBalance')[0], 503)
            self.assertLess(time.monotonic() - start, 1.5)

    def test_a_trickling_response_cannot_keep_a_peer_slice_open(self):
        trickling = Node(answers={'eth_getBalance': {'result': '0x1'}}, trickle_method='eth_getBalance')
        healthy = Node(answers={'eth_getBalance': {'result': '0x2'}})
        self.gateway(trickling, healthy)
        with patch('public_relay.REQUEST_TIMEOUT', 1.2):
            self.assert_result('eth_getBalance', [], '0x2')
        self.assertIn(('eth_getBalance', []), trickling.calls)

    def test_slow_sends_without_acknowledgement_share_the_broadcast_budget(self):
        released = threading.Event()

        def slow(_):
            released.wait(3)
            return None

        peers = [Node(answers={'eth_sendRawTransaction': slow}) for _ in range(8)]
        self.gateway(*peers)
        with patch('public_relay.REQUEST_TIMEOUT', 1.6), patch('public_relay.DUPLICATE_RESERVE', .4):
            start = time.monotonic()
            try:
                self.assertEqual(self.rpc('eth_sendRawTransaction', [RAW])[0], 503)
                self.assertLess(time.monotonic() - start, 2)
                for peer in peers:
                    self.assertIn(('eth_sendRawTransaction', [RAW]), peer.calls)
            finally:
                released.set()

    def test_large_request_admission_returns_retry_after_without_forwarding(self):
        peer = Node(answers={'eth_sendRawTransaction': {'result': TX}})
        self.gateway(peer)
        raw = '0x' + 'a' * 20000
        acquired = 0
        try:
            while self.server.large.acquire(blocking=False):
                acquired += 1
            self.assertGreater(acquired, 0)
            request = urllib.request.Request(self.url, json.dumps(
                dict(jsonrpc='2.0', id='caller', method='eth_sendRawTransaction', params=[raw])).encode())
            with self.assertRaises(urllib.error.HTTPError) as error:
                urllib.request.urlopen(request, timeout=3).close()
            with error.exception as response:
                self.assertEqual(response.code, 429)
                self.assertEqual(response.headers['Retry-After'], '1')
                self.assertEqual(json.load(response), {'error': 'gateway busy before reading large request'})
            self.assertNotIn(('eth_sendRawTransaction', [raw]), peer.calls)
        finally:
            for _ in range(acquired):
                self.server.large.release()

    def test_acknowledged_large_sends_keep_their_background_slots(self):
        both_started = threading.Event()
        release = threading.Event()
        lock = threading.Lock()
        pending = set()

        def slow(params):
            with lock:
                pending.add(params[0][:6])
                if len(pending) == 2:
                    both_started.set()
            release.wait(4)
            return {'result': TX}

        def accept(_):
            self.assertTrue(both_started.wait(3))
            return {'result': TX}

        self.gateway(Node(answers={'eth_sendRawTransaction': slow}),
                     Node(answers={'eth_sendRawTransaction': accept}))
        raw_a, raw_b, raw_c = ('0x' + digit * 20000 for digit in ('a', 'b', 'c'))
        with ThreadPoolExecutor(max_workers=2) as callers:
            writes = [callers.submit(self.assert_result, 'eth_sendRawTransaction', [raw], TX)
                      for raw in (raw_a, raw_b)]
            try:
                for write in writes:
                    write.result(timeout=1.5)
                request = urllib.request.Request(self.url, json.dumps(
                    dict(jsonrpc='2.0', id='caller', method='eth_sendRawTransaction', params=[raw_c])).encode())
                with self.assertRaises(urllib.error.HTTPError) as error:
                    urllib.request.urlopen(request, timeout=3).close()
                with error.exception as response:
                    self.assertEqual(response.code, 429)
                    self.assertEqual(response.headers['Retry-After'], '1')
                    self.assertEqual(json.load(response), {'error': 'transaction relay busy before broadcast'})
                with lock:
                    self.assertEqual(pending, {raw_a[:6], raw_b[:6]})
            finally:
                release.set()

    def test_duplicate_lookup_rechecks_a_peer_that_recovers(self):
        self.check_recovered_duplicate(wrong_genesis=False)

    def test_duplicate_lookup_does_not_query_a_recovered_wrong_genesis_peer(self):
        self.check_recovered_duplicate(wrong_genesis=True)

    def check_recovered_duplicate(self, *, wrong_genesis):
        attempts = 0

        def recovering(_):
            nonlocal attempts
            attempts += 1
            return None if attempts == 1 else {'result': '0x46'}

        peer = Node(answers={
            'eth_chainId': recovering,
            'eth_getBlockByNumber': {'result': {'hash': BLOCK if wrong_genesis else GENESIS}},
            'eth_getTransactionByHash': {'result': {'hash': TX}},
        })
        duplicate = Node(answers={'eth_sendRawTransaction': {'error': NONCE}, 'web3_sha3': {'result': TX}})
        self.gateway(peer, duplicate)
        if wrong_genesis:
            self.assertEqual(self.rpc('eth_sendRawTransaction', [RAW])[0], 503)
            self.assertIn(('eth_getBlockByNumber', ['0x0', False]), peer.calls)
            self.assertNotIn(('eth_getTransactionByHash', [TX]), peer.calls)
        else:
            self.assert_result('eth_sendRawTransaction', [RAW], TX)
            self.assertIn(('eth_getTransactionByHash', [TX]), peer.calls)
        self.assertNotIn(('eth_sendRawTransaction', [RAW]), peer.calls)


if __name__ == '__main__':
    unittest.main()
