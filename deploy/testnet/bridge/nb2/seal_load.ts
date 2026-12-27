/** The batch planner and receipt checks are shared by the live payer and the offline vault. */
import assert from 'node:assert/strict';
import { setTimeout as delay } from 'node:timers/promises';

export type State = { block: bigint; segment: bigint; population: bigint };
type Seal = { segment: bigint; block: bigint; tx: string };
type Offer = { tx: string; eta: string; gasLimit: bigint; maxFee: bigint };
type Receipt = {
  status: string; block: bigint; gasUsed: bigint; paid: string[]; sealed?: bigint;
  conflict?: { payerTx: string; rule: string; args: bigint[] };
};
export type LoadVault = {
  state(): Promise<State>;
  seals(start: bigint, end: bigint): Promise<Seal[]>;
  send(index: number, segment: bigint, budget: bigint): Promise<Offer>;
  receipt(offer: Offer, before: State): Promise<Receipt>;
  height(): Promise<bigint>;
  stopped(): boolean;
  ready(block: bigint): void;
};

// A failed transaction consumes a nonce and fees. Keep the retry allowance separate from the
// number of prepared claims and never release its fee reservation.
export const maxRetries = 16;

export async function runLoad(vault: LoadVault, count: number, K: bigint, start: bigint, lastSeal: bigint | undefined,
  spacing: bigint, waitSeals: number, budget: bigint, deadline: number) {
  let segment = start;
  let next = 0;
  let pending: number[] = [];
  const blocks: bigint[] = [];
  const rows = [];
  const refusals = [];
  const paid = new Set<string>();
  const ownSeals = new Map<bigint, string>();

  // Read every seal from the vault, including ones whose receipt belongs to a different payer.
  async function refresh() {
    const state = await vault.state();
    assert(state.segment >= segment && state.population < K, 'load vault state');
    for (const seal of await vault.seals(segment, state.segment)) {
      assert.equal(seal.segment, segment);
      assert(seal.block <= state.block);
      if (lastSeal !== undefined) assert(seal.block - lastSeal >= spacing, 'load seal spacing');
      if (ownSeals.has(segment)) {
        assert.equal(seal.tx, ownSeals.get(segment));
        ownSeals.delete(segment);
      }
      lastSeal = seal.block;
      blocks.push(seal.block);
      ++segment;
      if (blocks.length === waitSeals) vault.ready(seal.block);
    }
    assert.equal(segment, state.segment, 'missing load seal');
    assert.equal(ownSeals.size, 0, 'missing seal from a load receipt');
    return state;
  }

  let state = await refresh();
  while (pending.length || next < count) {
    const stopped = vault.stopped();
    if (stopped && !pending.length) break;
    assert(Date.now() < deadline, 'seal load timed out');
    const left = Number(K - state.population);
    const batch = [];
    const planned = segment;
    const size = Math.min(16, left, pending.length + (stopped ? 0 : count - next));
    for (let i = 0; i < size; ++i) {
      const index = pending.shift() ?? next++;
      if (i + 1 === left && lastSeal !== undefined && spacing > 0n) {
        while (await vault.height() + 1n < lastSeal + spacing) {
          assert(Date.now() < deadline, 'seal spacing wait timed out');
          await delay(250);
        }
      }
      const offer = await vault.send(index, segment, budget);
      budget -= offer.maxFee;
      assert(budget >= 0n, 'load payer fee budget');
      batch.push({ index, offer });
    }
    const retry: number[] = [];
    let successes = 0n;
    let requiredSegment = planned;
    let mined = state.block;
    for (const { index, offer } of batch) {
      const receipt = await vault.receipt(offer, state);
      const { status, block, gasUsed, sealed, conflict } = receipt;
      assert(block > state.block && block >= mined);
      mined = block;
      assert(gasUsed > 0n && gasUsed <= offer.gasLimit);
      const row = { ...offer, gasUsed, block };
      if (status === '0x0') {
        assert.equal(receipt.paid.length, 0);
        assert.equal(sealed, undefined);
        assert(conflict, 'unexplained load transaction refusal');
        const { rule, args, payerTx } = conflict;
        // The other Paid must have moved the last slot up by one. A stale endpoint needs
        // two seals, since the vault accepts the immediately preceding segment too.
        const early = rule === 'SealTooSoon' && lastSeal !== undefined && args[0] === lastSeal + spacing &&
          block < args[0] && state.population + successes === K - 2n;
        const stale = rule === 'StaleEndpoint' && args[0] === segment && args[1] >= segment + 2n;
        assert(early || stale, 'unexplained load transaction refusal');
        if (stale && args[1] > requiredSegment) requiredSegment = args[1];
        assert(refusals.length < maxRetries, 'load retry limit');
        refusals.push({ ...row, rule, payerTx, segment });
        retry.push(index);
        continue;
      }
      assert.equal(status, '0x1', 'load transaction');
      assert.deepEqual(receipt.paid, [offer.eta], 'one Paid event for the load claim');
      assert(!paid.has(offer.eta), 'duplicate load payment');
      paid.add(offer.eta);
      if (sealed !== undefined) {
        assert.equal(sealed, segment);
        assert(!ownSeals.has(sealed));
        ownSeals.set(sealed, offer.tx);
      }
      ++successes;
      rows.push(row);
    }
    pending = [...retry, ...pending];
    state = await refresh();
    assert(state.block >= mined, 'load state is behind its receipts');
    assert(state.segment >= requiredSegment, 'stale endpoint without the intervening seals');
    if (batch.length === left && !retry.length) assert(state.segment > planned, 'missing closing seal');
  }
  assert.equal(rows.length, next);
  return { rows, blocks, spacing, retries: refusals.length, refusals };
}
