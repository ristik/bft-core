/** Public evidence from fresh wallet processes. Only the return backups cross the wallet boundary. */
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

import { addressWord, decodePaid, decodeStateReturn, SELECTOR } from '../../../packages/native-bridge-plugin/src/nb2/abi.js';
import { TOPIC } from '../../../packages/native-bridge-plugin/src/nb2/deposit.js';
import { PayerCertificationPendingError, SealTooSoonError } from '../../../packages/native-bridge-plugin/src/nb2/errors.js';
import { bytesOf, qty, type EvmReader } from '../../../packages/native-bridge-plugin/src/nb2/rpc.js';
import { burn, hx, resumePayout, retry, split, unhex, type GatewayAggregator, type Wallet } from '../../../wallet/core.js';
import { hasPeerComplete, publishReturnBackup, restoreReturn, type PayerPolicy } from '../../../wallet/recovery.js';
import { chainTransfers } from './lineage.js';
import { prepareLoad } from './pressure.js';
import { completeTopic, selector, type Meter } from './meter.js';

async function balance(reader: EvmReader, address: Uint8Array, block: bigint, token?: string) {
  if (!token) return reader.balance(address, block);
  const data = '0x70a08231' + hx(addressWord(address)).slice(2);
  return BigInt(await reader.rpc.call<string>('eth_call', [{ to: token, data }, qty(block)]));
}

const read = (file: string) => JSON.parse(readFileSync(file, 'utf8'));
const save = (file: string, value: unknown) => writeFileSync(file, JSON.stringify(value,
  (_, v) => typeof v === 'bigint' ? String(v) : v instanceof Uint8Array ? hx(v) : v), { mode: 0o600, flag: 'wx' });

// On an early exit the execution head may include a payment the wallet has yet to certify.
export async function recordPayment(reader: EvmReader, work: string, through?: bigint) {
  const burn = read(join(work, 'burn.json'));
  const vault = unhex(burn.vault);
  const from = BigInt(burn.start);
  const head = through ?? await reader.blockNumber();
  const paid = await reader.logs(vault, [hx(TOPIC.Paid), burn.eta], from, head);
  const last = paid.at(-1);
  const block = last?.blockNumber ?? head;
  const receipt = last ? await reader.receipt(last.transactionHash) : null;
  const recipientBalance = await balance(reader, unhex(burn.recipient), block, burn.token);
  const vaultBalance = await balance(reader, vault, block, burn.token);
  const raw = await reader.rpc.call('eth_call', [{ to: hx(vault), data: hx(SELECTOR.state) }, qty(block)]);
  const state = decodeStateReturn(bytesOf(raw, 'state'));
  const evidence = { from, head, block, eta: burn.eta, paid, receipt, recipientBalance, vaultBalance, state };
  save(join(work, 'payment.json'), evidence);
  return evidence;
}

export async function prepare(w: Wallet, agg: GatewayAggregator, reader: EvmReader, work: string, policy: PayerPolicy,
  peak: boolean, transfers: number, splits: number, waitSeals: number, token?: string) {
  const { vault, K } = w.bridge.cfg;
  const amount = BigInt(w.entry('coin').amount);
  const recipient = randomBytes(20);
  const start = await reader.blockNumber();
  const before = await balance(reader, recipient, start, token);
  const state = await reader.vaultState(vault);
  // A previous load may have stopped partway through a segment.
  assert(state.outstanding >= amount);
  assert.equal(await balance(reader, vault, start, token), state.outstanding);
  assert.equal(K, 64n);
  const load = peak ? K * BigInt(waitSeals === 1 ? 8 : waitSeals + 12) : 0n;
  if (peak) {
    await split(w, 'coin', 0, [{ label: 'main', amount: amount - load }, { label: 'load', amount: load }]);
    await prepareLoad(w, agg, work, Number(load));
  }
  let held = peak ? 'main' : 'coin';
  if (transfers) {
    await chainTransfers(w, agg, held, 'long', transfers);
    held = 'long';
  }
  for (let i = 0; i < splits; i++) {
    const child = 'child-' + i;
    await split(w, held, 0, [{ label: child, amount: BigInt(w.entry(held).amount) - 1n }, { label: 'sibling-' + i, amount: 1n }]);
    held = child;
  }
  const backup = join(work, 'return.private.json');
  const signed = await burn(w, held, recipient, undefined, policy, backup, price => console.error(price.marketFeeDisclosure));
  const rec = await w.returnRecord(held);
  assert(rec.recovery && !rec.recovery.ordinary && rec.recovery.runCuts.length > 1, 'long return must require multiple Runs');
  assert.equal(BigInt(rec.amount), amount - load - BigInt(splits));
  assert.equal(rec.eta, hx(signed.eta));
  const result = { token, vault: hx(vault), start, amount: rec.amount, load, recipient: hx(recipient), before,
    eta: rec.eta, transfers, splits, waitSeals, evidenceBytes: signed.evidenceBytes, signedStart: rec.a, runCuts: rec.recovery.runCuts,
    quotedFee: rec.recovery.totalFee, outstanding: state.outstanding, segment: state.segment, population: state.population };
  save(join(work, 'burn.json'), result);
  return result;
}

export async function relay(w: Wallet, reader: EvmReader, work: string, policy: PayerPolicy, meter: Meter,
  peak: boolean, checkpoint: boolean, execution: EvmReader) {
  const burn = read(join(work, 'burn.json'));
  const handoff = join(work, 'complete.private.json');
  const file = peak && !checkpoint ? handoff : join(work, 'return.private.json');
  const { vault } = w.bridge.cfg;
  const start = await reader.vaultState(vault);
  if (peak) assert(start.segment >= BigInt(burn.signedStart) + BigInt(burn.waitSeals), 'offline seals missing');
  const rec = await retry(() => restoreReturn(w, file, policy), undefined, 30, 1000, ['CompanionUnknown', 'Unconfirmed'], false);
  assert.equal(rec.eta, burn.eta);
  assert.equal(rec.recipient, burn.recipient);
  assert.equal(rec.amount, burn.amount);
  assert.equal(hasPeerComplete(w, rec), peak && !checkpoint);
  const consent = await w.bridge.restoredConsent(unhex(rec.returnId));
  if (consent) {
    policy.renewal = { returnId: rec.returnId, maxReplacementsPerNonce: rec.recovery!.admission!.maxReplacementsPerNonce,
      restored: { journal: consent.journal, earlierFees: consent.originalFees } };
  }
  const longIssuer = burn.token && burn.transfers === 600 && burn.splits === 1;
  const deadline = Date.now() + (longIssuer ? 76 : burn.transfers > 48 ? 38 : 12) * 60_000;
  // The checkpoint may finish just after a seal. Keep the restored return
  // open until the independent load payer seals another segment, so the
  // payout must account for a seal made during this recovery.
  if (peak && !checkpoint) {
    while ((await reader.vaultState(vault)).segment <= start.segment) {
      assert(!existsSync(join(work, 'exhausted')), 'load ran out before the next seal');
      assert(Date.now() < deadline, 'no seal during checkpoint recovery');
      await delay(1000);
    }
  }
  while (Date.now() < deadline) {
    // A visible seal may still be waiting for its child certificate. Reconcile
    // the same wallet journal again, leaving the decision to send to the wallet.
    // The vault also spaces its seals. A payout that closes a segment too early
    // is refused unsent and stays the same return, so it is tried again.
    const result = await retry(() => resumePayout(w, rec, policy, false, true), undefined,
      30, 1000, ['CompanionUnknown', 'Unconfirmed'], false).catch(error => {
      if (!(error instanceof PayerCertificationPendingError || error instanceof SealTooSoonError)) throw error;
      return { state: 'pending' } as const;
    });
    if (result.state === 'pending') {
      await delay(1000);
      continue;
    }
    if (result.state === 'retry') continue;
    if (result.state === 'checkpoint') {
      await meter.confirm(result.txHash, execution, vault, BigInt(burn.signedStart));
      if (checkpoint && (await reader.receipt(result.txHash))?.logs.some(l => l.topics[0] === completeTopic)) {
        await publishReturnBackup(w, (await w.bridge.journal.ret(rec.returnId))!, handoff);
        const rows = await meter.receipts(reader);
        assert(rows.at(-1)?.complete);
        return { segment: start.segment, rows };
      }
      continue;
    }
    assert.equal(result.state, 'paid');
    assert(!checkpoint, 'expected a portable Complete before payment');
    const { blockNumber: block, txHash } = result;
    await meter.confirm(txHash, execution, vault, BigInt(burn.signedStart));
    const rows = await meter.receipts(reader);
    assert.equal(rows.at(-1)?.tx, hx(txHash));
    assert.equal(rows.at(-1)?.method, selector('redeemRecovered'));
    const { paid, recipientBalance, vaultBalance, state } = await recordPayment(reader, work, block);
    assert.equal(paid.length, 1, 'one Paid event');
    assert.equal(hx(paid[0].transactionHash), hx(txHash));
    const event = decodePaid(paid[0]);
    assert(event);
    assert.equal(hx(event.recipient), burn.recipient);
    assert.equal(event.amount, BigInt(burn.amount));
    assert.equal(recipientBalance, BigInt(burn.before) + event.amount);
    const paidRows = await reader.logs(vault, [hx(TOPIC.Paid)], BigInt(burn.start), block);
    assert.equal(new Set(paidRows.map(l => hx(l.topics[1]))).size, paidRows.length);
    const total = paidRows.reduce((n, l) => n + decodePaid(l)!.amount, 0n);
    assert.equal(state.outstanding, BigInt(burn.outstanding) - total);
    assert.equal(vaultBalance, state.outstanding);
    const seals = await reader.logs(vault, [hx(TOPIC.SegmentSealed)], BigInt(burn.start), block);
    assert.equal(BigInt(seals.length), state.segment - BigInt(burn.segment));
    if (peak) {
      assert(state.segment > start.segment, 'no seal during checkpoint recovery');
      assert(!existsSync(join(work, 'exhausted')), 'load ran out before certification');
    }
    return { rows, block, segment: start.segment, seals: seals.map(l => l.blockNumber), paid: hx(txHash), outstanding: state.outstanding };
  }
  throw new Error('recovery did not reach a certified payment in time');
}
