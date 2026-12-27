/** Pay real split outputs independently of the recovering payer. The vault, not a timer, decides when the next seal is legal. */
import assert from 'node:assert/strict';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

import { redeemCalldata } from '../../../packages/native-bridge-plugin/src/nb2/abi.js';
import type { EvmReader } from '../../../packages/native-bridge-plugin/src/nb2/rpc.js';
import { HU } from '../../../packages/native-bridge-plugin/src/nb2/crypto.js';
import { TOPIC } from '../../../packages/native-bridge-plugin/src/nb2/deposit.js';
import { signTx } from '../../../packages/native-bridge-plugin/src/nb2/evm.js';
import { burnIndex } from '../../../packages/native-bridge-plugin/src/nb2/rules.js';
import { buildHistory, checkSegmentLog, type Segment } from '../../../packages/native-bridge-plugin/src/nb2/segment.js';
import { burnPredicate, decodeToken } from '../../../packages/native-bridge-plugin/src/nb2/token.js';
import { appendTransfer, childMint, freshMask, mintRequest, splitPlan, tokenOfChild, transferRequest } from '../../../packages/native-bridge-plugin/src/nb2/tokenops.js';
import { encodeReturnData, verifyPart, verifySplit } from '../../../packages/native-bridge-plugin/src/nb2/verify.js';
import { hx, unhex, type GatewayAggregator, type Wallet } from '../../../wallet/core.js';
import type { PayerPolicy } from '../../../wallet/recovery.js';
import { certifyBatch } from './lineage.js';
import { packet } from './meter.js';

// Preparing and sealing a large load outlasts the release's trust freshness window in one process.
function trustKeeper(w: Wallet) {
  let synced = Date.now();
  return async () => {
    if (Date.now() - synced < 5 * 60_000) return;
    synced = Date.now();
    await w.bridge.syncTrust();
  };
}

// One split and two batches of independent requests, following the T7 load driver.
export async function prepareLoad(w: Wallet, agg: GatewayAggregator, work: string, count: number) {
  const { cfg, domain } = w.bridge;
  const source = w.token('load');
  const owner = w.owner(w.entry('load').owner);
  const plan = splitPlan(decodeToken(source), Array.from({ length: count }, () =>
    ({ ownerKey: owner.publicKey, amount: 1n, salt: freshMask() })), cfg.ty, cfg.aid, freshMask());
  const request = await transferRequest(source, owner, plan.burn);
  const parent = appendTransfer(source, request.tx, await agg.certify(request.cd));
  const split = await w.bridge.verifyWithTrust(t => verifySplit(cfg, domain, t, decodeToken(parent)));
  const children = plan.children.map(child => {
    const { mint, allocation } = childMint(split.link, plan.tree, child);
    return { ...mintRequest(mint), allocation };
  });
  const proofs = await certifyBatch(agg, children);
  const tokens = children.map((c, i) => tokenOfChild(parent, c.allocation, c.tx, proofs[i]));
  const seal = await w.bridge.newestSealReceipt();
  const { a, startHead } = burnIndex(cfg, domain, seal?.receipt ?? null);
  const recipient = w.signer.address;
  const data = encodeReturnData({ d: domain, asset: cfg.asset, recipient, amount: 1n, minIndex: a });
  const burns = await Promise.all(tokens.map(token => transferRequest(token, owner,
    { recipient: burnPredicate(HU(data)), data, mask: freshMask(), deadline: null })));
  const certified = await certifyBatch(agg, burns);
  const evidence = tokens.map((t, i) => appendTransfer(t, burns[i].tx, certified[i]));
  const ids = new Set<string>();
  await w.bridge.syncTrust();
  const keepTrust = trustKeeper(w);
  for (const token of evidence) {
    await keepTrust();
    const v = await w.bridge.verifyWithTrust(t => verifyPart(cfg, domain, t, decodeToken(token)));
    assert.equal(v.amount, 1n);
    assert.equal(hx(v.recipient), hx(recipient));
    ids.add(hx(v.eta));
  }
  assert.equal(ids.size, count);
  writeFileSync(join(work, 'load.private.json'), JSON.stringify({ start: String(a), head: hx(startHead),
    from: String(seal?.receipt.blockNumber ?? w.pins.deploymentBlock), evidence: evidence.map(hx) }), { mode: 0o600, flag: 'wx' });
}

export async function sealLoad(w: Wallet, evm: EvmReader, work: string, policy: PayerPolicy, waitSeals: number) {
  const { cfg, domain } = w.bridge;
  const { start, head, from, evidence } = JSON.parse(readFileSync(join(work, 'load.private.json'), 'utf8'));
  const a = BigInt(start);
  const startHead = unhex(head);
  const seals: Segment[] = [];
  const blocks: bigint[] = [];
  const rows = [];
  const spacing = BigInt(w.pins.sealSpacingBlocks ?? 0);
  let nonce = await evm.nonce(w.signer.address);
  policy.maxNonce = nonce + BigInt(evidence.length) - 1n;
  let budget = policy.feeBudget;
  let next = 0;
  let lastSeal = a ? (await evm.newestSeal(cfg.vault, BigInt(from)))!.blockNumber : undefined;
  const deadline = Date.now() + (waitSeals > 1 ? 38 : 14) * 60_000;
  const stopped = () => existsSync(join(work, 'stop'));
  const keepTrust = trustKeeper(w);
  while (!stopped() && next < evidence.length) {
    assert(Date.now() < deadline, 'seal load timed out');
    await keepTrust();
    const state = await evm.vaultState(cfg.vault);
    const segment = a + BigInt(seals.length);
    assert.equal(state.segment, segment);
    const left = Number(cfg.K - state.population);
    const count = Math.min(16, left, evidence.length - next);
    const closes = count === left;
    const { baseFee, priority } = await evm.fees();
    const batch = [];
    for (let i = 0; i < count; ++i) {
      const token = unhex(evidence[next++]);
      const current = await w.bridge.verifyWithTrust(t => w.bridge.withCurrentSeals(token, t));
      const { eta } = await w.bridge.verifyWithTrust(t => verifyPart(cfg, domain, t, decodeToken(current)));
      const { history, paid } = buildHistory(seals, eta, a, segment, startHead);
      assert.equal(paid, null);
      const tx = await signTx(w.signer, { chainId: cfg.chainId, nonce: nonce++, gas: 12_000_000n,
        maxFeePerGas: 2n * baseFee + priority, maxPriorityFeePerGas: priority, to: cfg.vault, value: 0n,
        data: redeemCalldata(current, eta, a, history) });
      const offer = packet(tx.raw, policy);
      budget -= offer.maxFee;
      assert(budget >= 0n, 'load payer fee budget');
      if (closes && i === count - 1 && lastSeal !== undefined) {
        while (await evm.blockNumber() + 1n < lastSeal + spacing) {
          assert(Date.now() < deadline, 'seal spacing wait timed out');
          await delay(250);
        }
      }
      assert.equal(hx(await evm.sendRaw(tx.raw)), offer.tx);
      batch.push({ offer, eta });
    }
    for (const { offer, eta } of batch) {
      let receipt = await evm.receipt(unhex(offer.tx));
      while (!receipt) {
        assert(Date.now() < deadline, 'load receipt timed out');
        await delay(500);
        receipt = await evm.receipt(unhex(offer.tx));
      }
      assert.equal(receipt.status, '0x1', 'load transaction');
      const gasUsed = BigInt(receipt.gasUsed!);
      assert(gasUsed > 0n && gasUsed <= offer.gasLimit);
      const block = BigInt(receipt.blockNumber);
      const paid = receipt.logs.filter(l => l.topics[0] === hx(TOPIC.Paid));
      assert.equal(paid.length, 1);
      assert.equal(paid[0].topics[1], hx(eta));
      const sealed = receipt.logs.find(l => l.topics[0] === hx(TOPIC.SegmentSealed));
      if (sealed) {
        assert.equal(BigInt(sealed.topics[1]), segment);
        if (lastSeal !== undefined) assert(block - lastSeal >= spacing);
        lastSeal = block;
        const before = seals.at(-1)?.after ?? startHead;
        seals.push(checkSegmentLog(domain, cfg.K, segment, before, unhex(sealed.data)));
        blocks.push(block);
        if (blocks.length === waitSeals) writeFileSync(join(work, 'sealed'), String(block), { flag: 'wx' });
      }
      rows.push({ ...offer, gasUsed, block });
    }
    if (closes) assert.equal(BigInt(seals.length), segment + 1n - a);
  }
  if (!stopped()) writeFileSync(join(work, 'exhausted'), '', { flag: 'wx' });
  return { rows, blocks, spacing };
}
