import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { appendFileSync, closeSync, fsyncSync, linkSync, openSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { basename, dirname } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fromHex, toHex } from './sdk/bytes.js';
import { HE } from './sdk/nb2/crypto.js';
import { AmbiguousBroadcast, RpcError, type EvmReader } from './sdk/nb2/rpc.js';

type Reader = Pick<EvmReader, 'receipt' | 'rpc'>;
type Offer = { path: string; hash: Uint8Array; alreadySaved: boolean };
const hex = (bytes: Uint8Array) => '0x' + toHex(bytes);

function offerHash(path: string): Uint8Array {
  const name = basename(path).match(/(?:^|-)0x([0-9a-f]{64})\.offer$/);
  assert(name, 'offer filename must contain its original transaction hash');
  return fromHex(name[1])!;
}

function flushParent(path: string) {
  const parent = openSync(dirname(path), 'r');
  try {
    fsyncSync(parent);
  } finally {
    closeSync(parent);
  }
}

/** Publish immutable signed bytes before making the first RPC offer. */
export function saveOffer(path: string, raw: Uint8Array): Offer {
  const hash = offerHash(path);
  assert.equal(hex(HE(raw)), hex(hash), 'signed packet differs from the offer filename hash');
  const temporary = path + '.' + randomUUID() + '.tmp';
  writeFileSync(temporary, raw, { mode: 0o600, flag: 'wx', flush: true });
  let alreadySaved = false;
  try {
    try {
      linkSync(temporary, path);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
      assert.deepEqual(readFileSync(path), Buffer.from(raw), 'saved offer differs from the signed packet');
      alreadySaved = true;
    }
  } finally {
    unlinkSync(temporary);
  }
  flushParent(path);
  return { path, hash, alreadySaved };
}

function unavailable(error: unknown) {
  return error instanceof RpcError && error.code === 0 && [0, 429, 502, 503, 504].includes(error.status);
}

async function observe(reader: Reader, hash: Uint8Array) {
  try {
    const expected = hex(hash);
    const receipt = await reader.receipt(hash);
    if (receipt !== null) {
      assert.equal(receipt.transactionHash.toLowerCase(), expected, 'receipt belongs to another offer');
      return 'mined';
    }
    const transaction = await reader.rpc.call<{ hash: string } | null>('eth_getTransactionByHash', [expected]);
    if (transaction === null) return 'absent';
    assert.equal(transaction.hash.toLowerCase(), expected, 'lookup belongs to another offer');
    return 'known';
  } catch (error) {
    if (!unavailable(error)) throw error;
    return 'unavailable';
  }
}

/** Recover a single existing offer without the original process, signer or packet in memory. */
export function reconcileOffer(reader: Reader, path: string) {
  return offerSaved(reader, { path, hash: offerHash(path), alreadySaved: true });
}

/** Reconcile each uncertain delivery by hash. A repeat can only use the saved bytes. */
export async function offerSaved(reader: Reader, offer: Offer, delay: (ms: number) => Promise<void> = sleep) {
  const raw = readFileSync(offer.path);
  const hash = HE(raw);
  const expected = hex(hash);
  assert.equal(expected, hex(offer.hash), 'saved offer hash changed');
  const log = (result: string, started: number) => appendFileSync(offer.path + '.jsonl',
    JSON.stringify({ hash: expected, result, atMs: started, elapsedMs: Date.now() - started }) + '\n', { mode: 0o600 });
  let reconcile = offer.alreadySaved;
  let lookupOnly = false;
  let retryAfterMs = 0;
  let lastError: unknown;
  const backoff = [0, 500, 1000, 2000, 4000];
  for (const waitMs of backoff) {
    if (waitMs || retryAfterMs) await delay(Math.max(waitMs, retryAfterMs));
    retryAfterMs = 0;
    if (reconcile) {
      const started = Date.now();
      const state = await observe(reader, hash);
      log(state, started);
      if (state === 'known' || state === 'mined') return hash;
      if (state === 'unavailable' || lookupOnly) continue;
    }
    const started = Date.now();
    try {
      // Read the wire reply directly. The SDK's sendRaw also returns the local hash for certain RPC refusals.
      const ack = await reader.rpc.call<unknown>('eth_sendRawTransaction', [hex(raw)]);
      if (typeof ack !== 'string' || ack.toLowerCase() !== expected) {
        throw new AmbiguousBroadcast(hash, 'RPC reply did not acknowledge the expected transaction hash');
      }
      log('acknowledged', started);
      if (!reconcile) return hash;
      const state = await observe(reader, hash);
      log(state, started);
      if (state === 'known' || state === 'mined') return hash;
    } catch (error) {
      if (error instanceof RpcError && error.code !== 0 && /already known|nonce too low/i.test(error.message)) {
        lookupOnly = true;
        log(error.message, started);
      } else if (error instanceof AmbiguousBroadcast) {
        assert.equal(hex(error.txHash), expected);
        log(error.message, started);
      } else if (error instanceof RpcError && unavailable(error)) {
        log('HTTP ' + error.status, started);
        retryAfterMs = error.retryAfterMs ?? 0;
      } else throw error;
      lastError = error;
      reconcile = true;
      if (!Number.isFinite(retryAfterMs) || retryAfterMs > backoff.at(-1)!) break;
    }
  }
  const started = Date.now();
  const state = await observe(reader, hash);
  log(state, started);
  if (state === 'known' || state === 'mined') return hash;
  throw new Error(`unresolved signed offer ${expected} in ${offer.path}`, { cause: lastError });
}
