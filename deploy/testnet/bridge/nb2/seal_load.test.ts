import assert from 'node:assert/strict';
import { test } from 'node:test';

import { maxRetries, runLoad, type LoadVault } from './seal_load.ts';

type Receipt = Awaited<ReturnType<LoadVault['receipt']>>;

// Four places per segment. The first seal was at block 10. Mine the actual batch in
// order, inserting the relay between offers and applying spacing to the actual closer.
function fixture(otherAt: number, population = 0n, spacing = 5n) {
  let segment = 1n;
  let block = 11n;
  let lastSeal = 10n;
  const seals: { segment: bigint; block: bigint; tx: string }[] = [];
  const ready: bigint[] = [];
  const offers: { index: number; segment: bigint }[] = [];
  const receipts = new Map<string, Receipt>();
  function pay(tx: string) {
    if (++population !== 4n) return;
    assert(block >= lastSeal + spacing);
    lastSeal = block;
    population = 0n;
    seals.push({ segment, tx, block });
    return segment++;
  }
  const vault: LoadVault = {
    async state() { return { segment, population, block }; },
    async seals(start, end) { return seals.filter(s => s.segment >= start && s.segment < end); },
    async height() { return ++block; },
    stopped: () => false,
    ready: b => ready.push(b),
    async send(index, history, budget) {
      assert(budget >= 1n, 'load payer fee budget');
      const tx = 'load-' + offers.length;
      const eta = 'claim-' + index;
      offers.push({ index, segment: history });
      block++;
      if (offers.length === otherAt) pay('relay');
      if (population === 3n && block < lastSeal + spacing) {
        receipts.set(tx, { status: '0x0', block, gasUsed: 1n, paid: [],
          conflict: { rule: 'SealTooSoon', args: [lastSeal + spacing], payerTx: 'relay' } });
      } else {
        receipts.set(tx, { status: '0x1', block, gasUsed: 1n, paid: [eta], sealed: pay(tx) });
      }
      return { tx, eta, gasLimit: 2n, maxFee: 1n };
    },
    async receipt(offer) { return receipts.get(offer.tx)!; },
  };
  const run = (count = 4, budget = 20n) => runLoad(vault, count, 4n, 1n, 10n, spacing, 1, budget, Date.now() + 5000);
  return { vault, run, offers, ready };
}

test('an earlier closer waits for new history and pays the same claim once', async () => {
  const { run, offers, ready } = fixture(2);
  const result = await run();
  assert.deepEqual(offers.map(o => o.index), [0, 1, 2, 3, 2]);
  assert.deepEqual(offers.map(o => o.segment), [1n, 1n, 1n, 1n, 2n]);
  assert.equal(result.retries, 1);
  assert.equal(result.refusals[0].payerTx, 'relay');
  assert.equal(result.refusals[0].eta, result.rows.at(-1)?.eta);
  assert.equal(new Set(result.rows.map(r => r.eta)).size, 4);
  assert.deepEqual(ready, result.blocks);
  assert(result.blocks[0] >= 15n);
});

test('the relay closes the segment and its log advances the next batch', async () => {
  const { run, offers, ready } = fixture(2, 2n, 0n);
  const result = await run();
  assert.equal(result.retries, 0);
  assert.deepEqual(offers.map(o => o.segment), [1n, 1n, 2n, 2n]);
  assert.deepEqual(result.blocks, [13n]);
  assert.deepEqual(ready, [13n]);
});

test('a refusal without a competing payment or with a different rule fails', async () => {
  for (const conflict of [undefined, { rule: 'AlreadyPaid', args: [], payerTx: 'relay' }]) {
    const first = fixture(-1);
    first.vault.receipt = async () => ({ status: '0x0', gasUsed: 1n, block: 12n, paid: [], conflict });
    await assert.rejects(first.run(1), /unexplained load transaction refusal/);
    assert.equal(first.offers.length, 1);
  }
});

test('the failed attempt still consumes the fee allowance', async () => {
  const { run, offers } = fixture(2);
  await assert.rejects(run(4, 4n), /load payer fee budget/);
  assert.equal(offers.length, 4);
});

test('a foreign seal must meet the same spacing as a load seal', async () => {
  const { vault, run } = fixture(-1);
  vault.state = async () => ({ block: 12n, segment: 2n, population: 0n });
  vault.seals = async () => [{ segment: 1n, block: 12n, tx: 'relay' }];
  await assert.rejects(run(), /load seal spacing/);
});

test('a later seal cannot excuse a different failure or a one-segment-old endpoint', async () => {
  for (const [rule, args] of [['SealTooSoon', [14n]], ['StaleEndpoint', [1n, 2n]]] as const) {
    const { vault, run } = fixture(-1);
    vault.receipt = async () => ({ status: '0x0', gasUsed: 1n, block: 12n, paid: [],
      conflict: { rule, args: [...args], payerTx: 'relay' } });
    await assert.rejects(run(1), /unexplained load transaction refusal/);
  }
});

test('a stop during a batch still drains the refused claim', async () => {
  const { vault, run, offers } = fixture(2);
  vault.stopped = () => offers.length > 0;
  const result = await run(8);
  assert.equal(result.retries, 1);
  assert.equal(result.rows.length, 4);
  assert.deepEqual(offers.map(o => o.index), [0, 1, 2, 3, 2]);
});

test('a stale endpoint needs both intervening logs and a fresh offer', async () => {
  const { vault, run, offers } = fixture(-1, 0n, 0n);
  vault.state = async () => offers.length ? { block: BigInt(11 + offers.length), segment: 3n, population: 0n }
    : { block: 11n, segment: 1n, population: 3n };
  vault.seals = async (start, end) => start === end ? [] : [
    { segment: 1n, block: 12n, tx: 'relay' }, { segment: 2n, block: 12n, tx: 'another' },
  ];
  const receipt = vault.receipt;
  vault.receipt = async (offer, before) => offers.length === 1 ?
    { status: '0x0', gasUsed: 1n, block: 12n, paid: [], conflict: { rule: 'StaleEndpoint', args: [1n, 3n], payerTx: 'relay' } }
    : receipt(offer, before);
  const result = await run(1);
  assert.deepEqual(offers, [{ index: 0, segment: 1n }, { index: 0, segment: 3n }]);
  assert.deepEqual(result.blocks, [12n, 12n]);
  assert.equal(result.retries, 1);
});

test('retry allowance is finite', async () => {
  const { vault, run, offers } = fixture(-1, 0n, 0n);
  vault.state = async () => ({ block: BigInt(11 + offers.length), segment: 1n + 2n * BigInt(offers.length), population: 0n });
  vault.seals = async (start, end) => start === end ? [] : [
    { segment: start, block: BigInt(11 + offers.length), tx: 'relay' },
    { segment: start + 1n, block: BigInt(11 + offers.length), tx: 'another' },
  ];
  vault.receipt = async (_offer, before) => ({ status: '0x0', gasUsed: 1n, block: before.block + 1n, paid: [],
    conflict: { rule: 'StaleEndpoint', args: [before.segment, before.segment + 2n], payerTx: 'relay' } });
  await assert.rejects(run(1), /load retry limit/);
  assert.equal(offers.length, maxRetries + 1);
});
