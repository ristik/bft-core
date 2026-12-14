import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test, { type TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { toHex } from './sdk/bytes.js';
import { HE } from './sdk/nb2/crypto.js';
import { AmbiguousBroadcast, EvmReader, RpcError, type ReceiptJson } from './sdk/nb2/rpc.js';
import { offerSaved, saveOffer } from './offer.js';

const raw = Buffer.from('02c21122', 'hex');
const hash = HE(raw);
const hexHash = '0x' + toHex(hash);
const noWait = async () => {};

function saved(t: TestContext) {
  const temp = mkdtempSync(join(tmpdir(), 't7-offer-'));
  t.after(() => rmSync(temp, { recursive: true, force: true }));
  return saveOffer(join(temp, `load-1-${hexHash}.offer`), raw);
}

test('ambiguous acknowledgement resolves a pending hash without sending again', async t => {
  const offer = saved(t);
  let sends = 0;
  const reader = {
    async receipt() { return null; },
    rpc: { async call<T>(method: string, params: unknown[]) {
      if (method === 'eth_sendRawTransaction') {
        sends++;
        assert.deepEqual(params, ['0x' + toHex(raw)]);
        assert.deepEqual(readFileSync(offer.path), raw);
        throw new AmbiguousBroadcast(hash, 'HTTP 503');
      }
      assert.equal(method, 'eth_getTransactionByHash');
      assert.deepEqual(params, [hexHash]);
      return { hash: hexHash, blockNumber: null } as T;
    } },
  };
  assert.deepEqual(await offerSaved(reader, offer, noWait), hash);
  assert.equal(sends, 1);
});

test('missing hash retries only the saved bytes, then checks the exact receipt', async t => {
  const offer = saved(t);
  const calls: string[] = [];
  let sends = 0;
  const reader = {
    async receipt() {
      calls.push('receipt');
      return sends < 2 ? null : { transactionHash: hexHash } as ReceiptJson;
    },
    rpc: { async call<T>(method: string, args: unknown[]) {
      if (method === 'eth_sendRawTransaction') {
        calls.push('send');
        assert.deepEqual(args, ['0x' + toHex(raw)]);
        if (++sends === 1) throw new AmbiguousBroadcast(hash, 'response lost');
        return hexHash as T;
      }
      assert.equal(method, 'eth_getTransactionByHash');
      calls.push('lookup');
      assert.deepEqual(args, [hexHash]);
      return null as T;
    } },
  };
  assert.deepEqual(await offerSaved(reader, offer, noWait), hash);
  assert.deepEqual(calls, ['send', 'receipt', 'lookup', 'send', 'receipt']);
});

test('reopened offer waits out an unavailable lookup and leaves the saved bytes intact', async t => {
  const initial = saved(t);
  const reopened = saveOffer(initial.path, raw);
  assert.throws(() => saveOffer(initial.path, Buffer.from('02c21123', 'hex')), /packet differs from the offer filename hash/);
  let checks = 0;
  const reader = {
    async receipt() {
      if (++checks === 1) throw new RpcError(503, 0, 'temporarily unavailable');
      return null;
    },
    rpc: { async call<T>(method: string) {
      assert.equal(method, 'eth_getTransactionByHash');
      return { hash: hexHash } as T;
    } },
  };
  assert.deepEqual(await offerSaved(reader, reopened, noWait), hash);
  assert.equal(checks, 2);
  assert.deepEqual(readFileSync(initial.path), raw);
});

test('an unresolved offer exhausts the bounded attempts without changing its bytes', async t => {
  const offer = saved(t);
  let sends = 0;
  const reader = {
    async receipt() { return null; },
    rpc: { async call<T>(method: string, params: unknown[]) {
      if (method === 'eth_sendRawTransaction') {
        sends++;
        assert.deepEqual(params, ['0x' + toHex(raw)]);
        throw new AmbiguousBroadcast(hash, 'response lost');
      }
      return null as T;
    } },
  };
  await assert.rejects(offerSaved(reader, offer, noWait), /unresolved signed offer/);
  assert.equal(sends, 5);
  assert.deepEqual(readFileSync(offer.path), raw);
});

test('changed signed bytes fail before any RPC offer', async t => {
  const offer = saved(t);
  writeFileSync(offer.path, Buffer.from('02c21123', 'hex'));
  const reader = {
    async receipt() { throw new Error('changed packet must not be looked up'); },
    rpc: { async call() { throw new Error('changed packet must not be sent'); } },
  };
  await assert.rejects(offerSaved(reader, offer, noWait), /saved offer hash changed/);
});

test('a fresh process verifies the offer file and reconciles a pending hash before any resend', async t => {
  const { path } = saved(t);
  const calls: { method: string; params: string[] }[] = [];
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk);
    const { id, method, params } = JSON.parse(Buffer.concat(chunks).toString());
    calls.push({ method, params });
    const result = method === 'eth_getTransactionByHash' ? { hash: hexHash, blockNumber: null } : null;
    res.end(JSON.stringify({ jsonrpc: '2.0', id, result }));
  });
  await new Promise<void>(ready => server.listen(0, '127.0.0.1', ready));
  t.after(() => { server.closeAllConnections(); server.close(); });
  const rpc = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const script = fileURLToPath(new URL('./reconcile-offer.ts', import.meta.url));
  const run = () => promisify(execFile)(process.execPath, [...process.execArgv, script, path, rpc], { timeout: 10_000 });

  writeFileSync(path, Buffer.from('02c21123', 'hex'));
  await assert.rejects(run(), { stderr: /saved offer hash changed/ });
  assert.deepEqual(calls, []);

  writeFileSync(path, raw);
  assert.equal((await run()).stdout.trim(), hexHash);
  assert.deepEqual(calls, [
    { method: 'eth_getTransactionReceipt', params: [hexHash] },
    { method: 'eth_getTransactionByHash', params: [hexHash] },
  ]);
});

test('a different transaction at the same nonce does not acknowledge the first offer', async t => {
  const offer = saved(t);
  const calls: string[] = [];
  const reader = new EvmReader({ async call<T>(method: string, params: unknown[]): Promise<T> {
    calls.push(method);
    if (method === 'eth_sendRawTransaction') {
      assert.deepEqual(params, ['0x' + toHex(raw)]);
      throw new RpcError(200, -32000, 'nonce too low: nonce consumed by a different transaction');
    }
    assert.deepEqual(params, [hexHash]);
    return null as T;
  } });
  await assert.rejects(offerSaved(reader, offer, noWait), /unresolved signed offer/);
  assert.equal(calls.filter(method => method === 'eth_sendRawTransaction').length, 1);
  assert.ok(calls.includes('eth_getTransactionByHash'));
  const trace = readFileSync(offer.path + '.jsonl', 'utf8');
  assert.doesNotMatch(trace, /acknowledged/);
  assert.match(trace, /nonce too low/);
});
