import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test, { type TestContext } from 'node:test';
import { toHex } from './sdk/bytes.js';
import { HE } from './sdk/nb2/crypto.js';
import { AmbiguousBroadcast, RpcError, type ReceiptJson } from './sdk/nb2/rpc.js';
import { offerSaved, saveOffer } from './offer.js';

const raw = Buffer.from('02c21122', 'hex');
const hash = HE(raw);
const hexHash = '0x' + toHex(hash);
const noWait = async () => {};

function saved(t: TestContext) {
  const temp = mkdtempSync(join(tmpdir(), 't7-offer-'));
  t.after(() => rmSync(temp, { recursive: true, force: true }));
  return saveOffer(join(temp, 'next.offer'), raw);
}

test('ambiguous acknowledgement resolves a pending hash without sending again', async t => {
  const offer = saved(t);
  let sends = 0;
  const reader = {
    async sendRaw(packet: Uint8Array) {
      sends++;
      assert.deepEqual(packet, raw);
      assert.deepEqual(readFileSync(offer.path), raw);
      throw new AmbiguousBroadcast(hash, 'HTTP 503');
    },
    async receipt() { return null; },
    rpc: { async call<T>(method: string, params: unknown[]) {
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
    async sendRaw(packet: Uint8Array) {
      calls.push('send');
      assert.deepEqual(packet, raw);
      if (++sends === 1) throw new AmbiguousBroadcast(hash, 'response lost');
      return hash;
    },
    async receipt() {
      calls.push('receipt');
      return sends < 2 ? null : { transactionHash: hexHash } as ReceiptJson;
    },
    rpc: { async call<T>(_method: string, args: unknown[]) {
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
  assert.throws(() => saveOffer(initial.path, Buffer.from('02c21123', 'hex')), /saved offer differs/);
  let checks = 0;
  const reader = {
    async sendRaw() { throw new Error('an observed hash must not be sent again'); },
    async receipt() {
      if (++checks === 1) throw new RpcError(503, 0, 'temporarily unavailable');
      return null;
    },
    rpc: { async call<T>() { return { hash: hexHash } as T; } },
  };
  assert.deepEqual(await offerSaved(reader, reopened, noWait), hash);
  assert.equal(checks, 2);
  assert.deepEqual(readFileSync(initial.path), raw);
});

test('an unresolved offer exhausts the bounded attempts without changing its bytes', async t => {
  const offer = saved(t);
  let sends = 0;
  const reader = {
    async sendRaw(packet: Uint8Array) {
      sends++;
      assert.deepEqual(packet, raw);
      throw new AmbiguousBroadcast(hash, 'response lost');
    },
    async receipt() { return null; },
    rpc: { async call<T>() { return null as T; } },
  };
  await assert.rejects(offerSaved(reader, offer, noWait), /unresolved signed offer/);
  assert.equal(sends, 5);
  assert.deepEqual(readFileSync(offer.path), raw);
});

test('changed signed bytes fail before any RPC offer', async t => {
  const offer = saved(t);
  writeFileSync(offer.path, Buffer.from('02c21123', 'hex'));
  const reader = {
    async sendRaw() { throw new Error('changed packet must not be sent'); },
    async receipt() { return null; },
    rpc: { async call<T>() { return null as T; } },
  };
  await assert.rejects(offerSaved(reader, offer, noWait), /saved offer hash changed/);
});
