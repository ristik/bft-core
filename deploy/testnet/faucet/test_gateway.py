import concurrent.futures
import http.server
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

import gateway
import relay


def config():
    return dict(chain_id=31337, genesis_hash='0x' + '12' * 32,
                funding_address='0x' + '34' * 20, rpc_url='http://rpc',
                backend_url='http://signer', captcha_sitekey='site', daily_claims=10,
                minimum_balance_wei=400000000000000000000, dev_only=False, payout='200',
                validator_rpc_urls=['http://v1', 'http://v2'])


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = str(Path(self.tmp.name) / 'claims.sqlite')
        self.cfg = config()
        self.guard = gateway.Guard(self.cfg, self.state)

    def test_durable_caps_and_reset(self):
        self.assertTrue(self.guard.reserve('a', '1'))
        restarted = gateway.Guard(self.cfg, self.state)
        self.assertFalse(restarted.reserve('a', '2'))
        self.assertTrue(restarted.reserve('b', '1'))   # no per-IP limit by default: one claim per address
        self.assertFalse(restarted.reserve('b', '3'))
        changed = dict(self.cfg, genesis_hash='0x' + '99' * 32)
        with self.assertRaises(ValueError):
            gateway.Guard(changed, self.state)
        gateway.Guard(changed, str(Path(self.tmp.name) / 'reset.sqlite'))

    def test_per_ip_limit_when_configured(self):
        guard = gateway.Guard(dict(self.cfg, limit_per_ip=True), str(Path(self.tmp.name) / 'per-ip.sqlite'))
        self.assertTrue(guard.reserve('a', '1'))
        self.assertFalse(guard.reserve('b', '1'))
        self.assertFalse(guard.reserve('a', '2'))
        self.assertTrue(guard.reserve('c', '2'))
        # the setting is part of the pinned configuration: flipping it needs a fresh state volume
        with self.assertRaises(ValueError):
            gateway.Guard(dict(self.cfg, limit_per_ip=True), self.state)

    def test_payout_is_required_and_positive(self):
        for bad in (None, 200, '', '0', '0.0', '-1', '1e3', '.5', '5.', '1,5', ' 200'):
            cfg = dict(self.cfg, payout=bad)
            if bad is None:
                del cfg['payout']
            with self.assertRaises(ValueError, msg=repr(bad)):
                gateway.Guard(cfg, str(Path(self.tmp.name) / 'payout.sqlite'))
        for good, reported in (('200', '200'), ('0.01', '0.01'), ('200.0', '200'), ('1.50', '1.5')):
            gateway.Guard(dict(self.cfg, payout=good), str(Path(self.tmp.name) / f'payout-{good}.sqlite'))
            self.assertTrue(gateway.same_payout(reported, good))
        for reported in ('0.01', '2000', '', None, 200, '2e2'):
            self.assertFalse(gateway.same_payout(reported, '200'), repr(reported))

    def test_atomic_concurrent_claims(self):
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            outcomes = list(pool.map(lambda i: self.guard.reserve('same', str(i)), range(8)))
        self.assertEqual(sum(outcomes), 1)

    def test_global_budget_and_expiry(self):
        for i in range(10):
            self.assertTrue(self.guard.reserve(str(i), str(i)))
        self.assertFalse(self.guard.reserve('next', 'next'))
        with self.guard.db() as db:
            db.execute('UPDATE claims SET ts=0')
        self.assertTrue(self.guard.reserve('next', 'next'))

    def test_health_rejects_wrong_chain_genesis_balance_and_signer(self):
        def rpc(method, params):
            return {'eth_chainId': hex(31337), 'eth_getBlockByNumber': {'hash': self.cfg['genesis_hash']},
                    'eth_getBalance': hex(self.cfg['minimum_balance_wei'])}[method]
        info = {'account': self.cfg['funding_address'], 'payout': '200', 'hcaptcha_sitekey': 'site'}
        with patch.object(self.guard, 'rpc', side_effect=rpc), patch.object(gateway, 'request', return_value=info):
            self.assertEqual(self.guard.health()['status'], 'ready')
            for payout in ('0.01', '20', None):   # a signer started with another -faucet.amount (the old hard-coded 0.01) is refused
                with patch.dict(info, payout=payout), self.assertRaises(ValueError):
                    self.guard.health()
            for method, bad in [('eth_chainId', '0x1'), ('eth_getBlockByNumber', {'hash': '0x' + '99'*32}), ('eth_getBalance', '0x0')]:
                with patch.object(self.guard, 'rpc', side_effect=lambda m, p: bad if m == method else rpc(m, p)):
                    with self.assertRaises(ValueError):
                        self.guard.health()
            info['account'] = '0x' + '77'*20
            with self.assertRaises(ValueError):
                self.guard.health()

    def test_http_validation_spoofing_and_uncertain_failure(self):
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), gateway.Handler)
        server.guard = self.guard
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = f'http://127.0.0.1:{server.server_port}/api/claim'
        body = dict(address='0x' + '56'*20, chain_id=31337, genesis_hash=self.cfg['genesis_hash'])

        def claim(payload, token='captcha', forged='1.2.3.4'):
            req = urllib.request.Request(url, json.dumps(payload).encode(),
                                         {'h-captcha-response': token, 'X-Forwarded-For': forged})
            try:
                with urllib.request.urlopen(req) as response:
                    self.assertEqual(response.headers['Connection'], 'close')
                    return response.status
            except urllib.error.HTTPError as error:
                error.close()
                self.assertEqual(error.headers['Connection'], 'close')
                return error.code

        with patch.object(self.guard, 'health', return_value={'status': 'ready'}), patch.object(gateway, 'request', return_value={'msg': 'tx'}) as backend:
            self.assertEqual(claim(dict(body, address='bad')), 400)
            self.assertEqual(claim(dict(body, chain_id=1)), 409)
            self.assertEqual(claim(dict(body, genesis_hash='0x' + '99'*32)), 409)
            self.assertEqual(claim(body, token=''), 400)
            backend.assert_not_called()
            self.assertEqual(claim(body), 200)
            self.assertEqual(claim(body, forged='9.9.9.9'), 429)   # the same address again
            # another address from the same client: no per-IP limit, and the signer is told the address as its client key
            self.assertEqual(claim(dict(body, address='0x' + '57'*20), forged='9.9.9.9'), 200)
            self.assertEqual(backend.call_count, 2)
            self.assertEqual([c.args[2]['X-Forwarded-For'] for c in backend.call_args_list], ['0x' + '56'*20, '0x' + '57'*20])
            with self.guard.db() as db:
                db.execute('DELETE FROM claims')
            backend.side_effect = TimeoutError()
            self.assertEqual(claim(body), 503)
            self.assertEqual(claim(body), 429)

            def signer_status(code):
                def fail(*args):
                    raise urllib.error.HTTPError('http://signer/api/claim', code, 'signer', {}, None)
                return fail

            with self.guard.db() as db:
                db.execute('DELETE FROM claims')
            other = dict(body, address='0x' + '58'*20)
            # A definite signer refusal (captcha failed or rate limited) releases the reservation.
            backend.side_effect = signer_status(429)
            calls = backend.call_count
            self.assertEqual(claim(body), 429)
            self.assertEqual(claim(body), 429)
            self.assertEqual(backend.call_count, calls + 2)  # both reached the signer
            with self.guard.db() as db:
                self.assertEqual(db.execute('SELECT count(*) FROM claims').fetchone()[0], 0)
            # A transfer the chain refused (the signer relays the JSON-RPC error) releases the reservation too: nothing was sent (#1287).
            def signer_failed(message):
                def fail(*args):
                    raise urllib.error.HTTPError('http://signer/api/claim', 500, 'signer', {},
                                                 io.BytesIO(json.dumps({'msg': message}).encode()))
                return fail

            for refusal in ('Transaction failed: nonce too low: next nonce 8, tx nonce 1',
                            'Transaction failed: insufficient funds for gas * price + value: balance 0, tx cost 1',
                            'Transaction failed: replacement transaction underpriced'):
                backend.side_effect = signer_failed(refusal)
                self.assertEqual(claim(body), 502, refusal)
                with self.guard.db() as db:
                    self.assertEqual(db.execute('SELECT count(*) FROM claims').fetchone()[0], 0, refusal)
            # Any other signer error stays uncertain and keeps the reservation.
            for uncertain in (signer_status(500), signer_failed('Transaction failed: Post "http://relay:8545": context deadline exceeded'),
                              signer_failed('Transaction failed: 503 Service Unavailable: {"error": "RPC unavailable or identity mismatch"}'),
                              signer_failed('nonce too low'), signer_status(502)):
                with self.guard.db() as db:
                    db.execute('DELETE FROM claims')
                backend.side_effect = uncertain
                self.assertEqual(claim(body), 503)
                backend.side_effect = None
                self.assertEqual(claim(body), 429)
            self.assertEqual(claim(other), 200)
            with self.guard.db() as db:
                self.assertEqual(db.execute('SELECT count(*) FROM claims').fetchone()[0], 2)

    def test_empty_faucet_and_refill(self):
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), gateway.Handler)
        server.guard = self.guard
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = f'http://127.0.0.1:{server.server_port}'
        body = dict(address='0x' + '56'*20, chain_id=self.cfg['chain_id'], genesis_hash=self.cfg['genesis_hash'])
        claim = urllib.request.Request(url + '/api/claim', json.dumps(body).encode(), {'h-captcha-response': 'fixture-captcha'})
        rpc = {'eth_chainId': hex(self.cfg['chain_id']), 'eth_getBlockByNumber': {'hash': self.cfg['genesis_hash']},
               'eth_getBalance': '0x0'}
        info = {'account': self.cfg['funding_address'], 'payout': '200', 'hcaptcha_sitekey': 'site'}
        with patch.object(self.guard, 'rpc', side_effect=lambda method, params: rpc[method]), \
                patch.object(gateway, 'request', side_effect=[info, info, info, info, {'msg': 'tx'}]) as backend:
            for request in (url + '/healthz', claim):
                with self.assertRaises(urllib.error.HTTPError) as error:
                    urllib.request.urlopen(request, timeout=5)
                self.assertEqual(error.exception.code, 503)
                error.exception.close()
            self.assertEqual([call.args[0] for call in backend.call_args_list], ['http://signer/api/info'] * 2)
            rpc['eth_getBalance'] = hex(self.cfg['minimum_balance_wei'])
            with urllib.request.urlopen(url + '/healthz', timeout=5) as response:
                health = json.load(response)
            self.assertEqual(health['status'], 'ready')
            self.assertEqual(health['remaining_claims'], self.cfg['daily_claims'])
            with urllib.request.urlopen(claim, timeout=5) as response:
                self.assertEqual(response.status, 200)
            self.assertEqual(backend.call_args.args[0], 'http://signer/api/claim')

    def test_new_generation_advertises_new_identity_and_rejects_the_old_pin(self):
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), gateway.Handler)
        server.guard = self.guard
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = f'http://127.0.0.1:{server.server_port}'
        with urllib.request.urlopen(url + '/api/network', timeout=5) as response:
            old = json.load(response)
        new = dict(self.cfg, chain_id=31338, genesis_hash='0x' + '99'*32, funding_address='0x' + '77'*20,
                   public_rpc_url='https://pos.example.org/rpc/31338')
        server.guard = gateway.Guard(new, str(Path(self.tmp.name) / 'reset.sqlite'))
        with urllib.request.urlopen(url + '/api/network', timeout=5) as response:
            current = json.load(response)
        self.assertEqual(current['rpc_url'], new['public_rpc_url'])
        for field in ('chain_id', 'genesis_hash'):
            self.assertEqual(current[field], new[field])
            self.assertNotEqual(current[field], old[field])
        body = dict(address='0x' + '56'*20, chain_id=old['chain_id'], genesis_hash=old['genesis_hash'])
        with patch.object(gateway, 'request') as backend, self.assertRaises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(url + '/api/claim', json.dumps(body).encode(), timeout=5)
        self.assertEqual(error.exception.code, 409)
        error.exception.close()
        backend.assert_not_called()

    def test_network_page_names_payout_and_limit(self):
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), gateway.Handler)
        server.guard = self.guard
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        with urllib.request.urlopen(f'http://127.0.0.1:{server.server_port}/') as page:
            self.assertEqual(page.headers['Connection'], 'close')
        got = json.load(urllib.request.urlopen(f'http://127.0.0.1:{server.server_port}/api/network'))
        self.assertEqual(got, dict(chain_id=31337, genesis_hash=self.cfg['genesis_hash'], captcha_sitekey='site', payout='200', limit_per_ip=False))
        self.cfg['public_rpc_url'] = 'https://pos.example.org/rpc/31337'
        got = json.load(urllib.request.urlopen(f'http://127.0.0.1:{server.server_port}/api/network'))
        self.assertEqual(got['rpc_url'], self.cfg['public_rpc_url'])

    def test_claim_rejects_bad_checksum_before_reserving_and_accepts_single_case(self):
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), gateway.Handler)
        server.guard = self.guard
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = f'http://127.0.0.1:{server.server_port}/api/claim'

        def claim(address):
            body = dict(address=address, chain_id=31337, genesis_hash=self.cfg['genesis_hash'])
            request = urllib.request.Request(url, json.dumps(body).encode(), {'h-captcha-response': 'c'})
            return urllib.request.urlopen(request, timeout=5)

        mixed = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed'
        bad = mixed.replace('5aAe', '5aae')
        with patch.object(self.guard, 'health', return_value={'status': 'ready'}), patch.object(gateway, 'request', return_value={'msg': 'tx'}) as backend:
            with self.assertRaises(urllib.error.HTTPError) as caught:
                claim(bad)
            with caught.exception as response:
                self.assertEqual(response.code, 400)
                self.assertEqual(json.load(response)['code'], 'invalid_address_checksum')
            backend.assert_not_called()
            for address in (mixed, '0x' + 'ab' * 20, '0x' + 'CD' * 20):
                with claim(address) as response:
                    self.assertEqual(response.status, 200)
            self.assertEqual([call.args[1]['address'] for call in backend.call_args_list], [mixed, '0x' + 'ab' * 20, '0x' + 'CD' * 20])

    def test_per_ip_mode_names_the_client_ip_to_the_signer(self):
        guard = gateway.Guard(dict(self.cfg, limit_per_ip=True), str(Path(self.tmp.name) / 'per-ip-http.sqlite'))
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), gateway.Handler)
        server.guard = guard
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = f'http://127.0.0.1:{server.server_port}/api/claim'

        def claim(address):
            body = dict(address=address, chain_id=31337, genesis_hash=self.cfg['genesis_hash'])
            try:
                return urllib.request.urlopen(urllib.request.Request(url, json.dumps(body).encode(), {'h-captcha-response': 'c'})).status
            except urllib.error.HTTPError as error:
                error.close()
                return error.code

        with patch.object(guard, 'health', return_value={'status': 'ready'}), patch.object(gateway, 'request', return_value={'msg': 'tx'}) as backend:
            self.assertEqual(claim('0x' + '56'*20), 200)
            self.assertEqual(claim('0x' + '57'*20), 429)   # same client IP (not from the trusted proxy: the socket peer)
            self.assertEqual(backend.call_count, 1)
            self.assertEqual(backend.call_args.args[2]['X-Forwarded-For'], '127.0.0.1')


class PageTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which('node'), 'requires Node.js for the faucet page script')
    def test_browser_claim_flows(self):
        test = Path(__file__).with_name('test_index.js')
        result = subprocess.run(['node', '--test', str(test)], text=True, capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class RelayTests(unittest.TestCase):
    def test_geth_zero_argument_rpc_omits_params(self):
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), relay.Handler)
        server.relay = relay.Relay(config())
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        with patch.object(server.relay, 'call', return_value={'jsonrpc': '2.0', 'id': 1, 'result': '0x7a69'}) as call:
            body = json.dumps({'jsonrpc': '2.0', 'id': 7, 'method': 'eth_chainId'}).encode()
            with urllib.request.urlopen(f'http://127.0.0.1:{server.server_port}', body) as reply:
                self.assertEqual(reply.headers['Connection'], 'close')
                response = json.load(reply)
            self.assertEqual(response['result'], '0x7a69')
            self.assertEqual(response['id'], 7)
            call.assert_called_once_with('eth_chainId', [])

    def test_broadcast_checks_all_pins_before_any_send(self):
        cfg = config()
        calls = []

        def rpc(url, body, headers, max_bytes=None):
            calls.append((url, body['method']))
            if body['method'] == 'eth_chainId':
                return {'result': hex(cfg['chain_id'])}
            if body['method'] == 'eth_getBlockByNumber':
                return {'result': {'hash': cfg['genesis_hash'] if url.endswith('v1') else 'wrong'}}
            return {'result': '0xtransaction'}

        with patch.object(relay, 'request', side_effect=rpc):
            with self.assertRaises(ValueError):
                relay.Relay(cfg).call('eth_sendRawTransaction', ['0xraw'])
        self.assertFalse(any(m == 'eth_sendRawTransaction' for _, m in calls))
        cfg['validator_rpc_urls'] = ['http://v1', 'http://another-v1']
        calls.clear()
        with patch.object(relay, 'request', side_effect=rpc):
            relay.Relay(cfg).call('eth_sendRawTransaction', ['0xraw'])
        self.assertEqual(sum(m == 'eth_sendRawTransaction' for _, m in calls), 2)

    def test_request_reads_at_most_the_bound(self):
        body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'result': '0x' + 'ab' * 600}).encode()

        class Upstream(http.server.BaseHTTPRequestHandler):
            def do_POST(h):
                h.rfile.read(int(h.headers['Content-Length']))
                h.send_response(200)
                h.send_header('Content-Length', str(len(body)))
                h.end_headers()
                h.wfile.write(body)

            def log_message(h, *a):
                pass

        up = http.server.HTTPServer(('127.0.0.1', 0), Upstream)
        threading.Thread(target=up.serve_forever, daemon=True).start()
        self.addCleanup(up.server_close)
        self.addCleanup(up.shutdown)
        url = 'http://127.0.0.1:%d' % up.server_address[1]
        self.assertEqual(gateway.request(url, {'method': 'x'}, max_bytes=len(body))['result'], '0x' + 'ab' * 600)
        with self.assertRaises(gateway.ResponseTooLarge):
            gateway.request(url, {'method': 'x'}, max_bytes=len(body) - 1)
        self.assertEqual(gateway.request(url, {'method': 'x'})['id'], 1, 'no bound reads the whole answer')


if __name__ == '__main__':
    unittest.main()
