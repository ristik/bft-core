/** Pay real split outputs independently of the recovering payer. The vault, not a timer, decides when the next seal is legal. */
import assert from 'node:assert/strict';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

import { addressWord, decodeRevert, decodeStateReturn, redeemCalldata, SELECTOR } from '../../../packages/native-bridge-plugin/src/nb2/abi.js';
import { bytesOf, qty, revertDataOf, RpcError, type EvmReader, type ReceiptJson } from '../../../packages/native-bridge-plugin/src/nb2/rpc.js';
import { HU } from '../../../packages/native-bridge-plugin/src/nb2/crypto.js';
import { TOPIC } from '../../../packages/native-bridge-plugin/src/nb2/deposit.js';
import { signTx, type TxRequest } from '../../../packages/native-bridge-plugin/src/nb2/evm.js';
import { burnIndex } from '../../../packages/native-bridge-plugin/src/nb2/rules.js';
import { buildHistory, checkSegmentLog, type Segment } from '../../../packages/native-bridge-plugin/src/nb2/segment.js';
import { burnPredicate, decodeToken } from '../../../packages/native-bridge-plugin/src/nb2/token.js';
import { appendTransfer, childMint, freshMask, mintRequest, splitPlan, tokenOfChild, transferRequest } from '../../../packages/native-bridge-plugin/src/nb2/tokenops.js';
import { encodeReturnData, verifyPart, verifySplit } from '../../../packages/native-bridge-plugin/src/nb2/verify.js';
import { hx, unhex, type GatewayAggregator, type Wallet } from '../../../wallet/core.js';
import type { PayerPolicy } from '../../../wallet/recovery.js';
import { certifyBatch } from './lineage.js';
import { packet } from './meter.js';
import { maxRetries, runLoad, type State } from './seal_load.js';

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
    from: String(seal?.receipt.blockNumber ?? w.pins.deploymentBlock), recipient: hx(recipient), ids: [...ids], evidence: evidence.map(hx) }), { mode: 0o600, flag: 'wx' });
}

// A block-end replay alone can see a later transaction. Require the relay's actual Paid
// log after the planning snapshot and before the failed offer, even within a shared block.
async function interference(evm: EvmReader, request: TxRequest, from: Uint8Array, otherEta: string,
  before: State, receipt: ReceiptJson) {
  const block = BigInt(receipt.blockNumber);
  const logs = await evm.logs(request.to, [hx(TOPIC.Paid), otherEta], before.block + 1n, block);
  assert.equal(logs.length, 1, 'unexplained load transaction refusal');
  const other = logs[0];
  const payment = await evm.receipt(other.transactionHash);
  assert(payment && payment.status === '0x1' && payment.blockHash === hx(other.blockHash));
  assert(other.blockNumber < block ||
    (payment.blockHash === receipt.blockHash && BigInt(payment.transactionIndex) < BigInt(receipt.transactionIndex)),
    'competing payment did not precede the refusal');
  const [seal] = await evm.logs(request.to, [hx(TOPIC.SegmentSealed)], before.block + 1n, other.blockNumber);
  assert(!seal || (seal.blockNumber === other.blockNumber && other.logIndex < seal.logIndex),
    'competing payment was in a later segment');
  const call = { type: '0x2', from: hx(from), to: hx(request.to), data: hx(request.data),
    gas: qty(request.gas), value: qty(request.value), maxFeePerGas: qty(request.maxFeePerGas),
    maxPriorityFeePerGas: qty(request.maxPriorityFeePerGas) };
  try {
    await evm.rpc.call('eth_call', [call, qty(block)]);
  } catch (error) {
    if (!(error instanceof RpcError)) throw error;
    const raw = revertDataOf(error);
    const decoded = raw && decodeRevert(raw);
    if (decoded && decoded.args.every(arg => typeof arg === 'bigint')) {
      return { rule: decoded.rule, args: decoded.args as bigint[], payerTx: hx(other.transactionHash) };
    }
    throw error;
  }
  throw new Error('unexplained load transaction refusal');
}

export async function sealLoad(w: Wallet, evm: EvmReader, work: string, policy: PayerPolicy, waitSeals: number) {
  const { cfg, domain } = w.bridge;
  const { start, head, from, recipient, ids, evidence } = JSON.parse(readFileSync(join(work, 'load.private.json'), 'utf8'));
  const { eta: otherEta } = JSON.parse(readFileSync(join(work, 'burn.json'), 'utf8'));
  const a = BigInt(start);
  const startHead = unhex(head);
  const seals: Segment[] = [];
  const spacing = BigInt(w.pins.sealSpacingBlocks ?? 0);
  let nonce = await evm.nonce(w.signer.address);
  policy.maxNonce = nonce + BigInt(evidence.length + maxRetries) - 1n;
  // prepareLoad recorded the block of the authenticated seal immediately preceding a.
  const lastSeal = a ? BigInt(from) : undefined;
  const deadline = Date.now() + (waitSeals > 1 ? 38 : 14) * 60_000;
  const keepTrust = trustKeeper(w);
  const requests = new Map<string, TxRequest>();
  const result = await runLoad({
    async state() {
      await keepTrust();
      const block = await evm.blockNumber();
      const raw = await evm.rpc.call('eth_call', [{ to: hx(cfg.vault), data: hx(SELECTOR.state) }, qty(block)]);
      const { segment, population } = decodeStateReturn(bytesOf(raw, 'eth_call'));
      return { block, segment, population };
    },
    async seals(start, end) {
      const logs = await evm.segmentLogs(cfg.vault, BigInt(from), start, end);
      return logs.map(log => {
        const segment = BigInt(hx(log.topics[1]));
        const before = seals.at(-1)?.after ?? startHead;
        seals.push(checkSegmentLog(domain, cfg.K, segment, before, log.data));
        return { segment, block: log.blockNumber, tx: hx(log.transactionHash) };
      });
    },
    async send(index, segment, budget) {
      const token = unhex(evidence[index]);
      const current = await w.bridge.verifyWithTrust(t => w.bridge.withCurrentSeals(token, t));
      const { eta } = await w.bridge.verifyWithTrust(t => verifyPart(cfg, domain, t, decodeToken(current)));
      assert.equal(hx(eta), ids[index]);
      const { history, paid } = buildHistory(seals, eta, a, segment, startHead);
      assert.equal(paid, null);
      const { baseFee, priority } = await evm.fees();
      const tx = await signTx(w.signer, { chainId: cfg.chainId, nonce: nonce++, gas: 12_000_000n,
        maxFeePerGas: 2n * baseFee + priority, maxPriorityFeePerGas: priority, to: cfg.vault, value: 0n,
        data: redeemCalldata(current, eta, a, history) });
      const offer = packet(tx.raw, policy);
      assert(offer.maxFee <= budget, 'load payer fee budget');
      assert.equal(hx(await evm.sendRaw(tx.raw)), offer.tx);
      requests.set(offer.tx, tx.request);
      return { ...offer, eta: hx(eta) };
    },
    async receipt(offer, before) {
      let receipt = await evm.receipt(unhex(offer.tx));
      while (!receipt) {
        assert(Date.now() < deadline, 'load receipt timed out');
        await delay(500);
        receipt = await evm.receipt(unhex(offer.tx));
      }
      assert.equal(receipt.transactionHash, offer.tx);
      const request = requests.get(offer.tx)!;
      requests.delete(offer.tx);
      const paid = receipt.logs.filter(l => l.topics[0] === hx(TOPIC.Paid));
      for (const log of paid) {
        assert.equal(log.address, hx(cfg.vault));
        assert.equal(log.topics[2], hx(addressWord(unhex(recipient))));
        assert.equal(BigInt(log.data), 1n);
      }
      const sealed = receipt.logs.filter(l => l.topics[0] === hx(TOPIC.SegmentSealed));
      assert(sealed.length <= 1);
      if (sealed.length) assert.equal(sealed[0].address, hx(cfg.vault));
      const conflict = receipt.status === '0x0' ?
        await interference(evm, request, w.signer.address, otherEta, before, receipt) : undefined;
      return { status: receipt.status, gasUsed: BigInt(receipt.gasUsed!), block: BigInt(receipt.blockNumber),
        paid: paid.map(l => l.topics[1]), sealed: sealed.length ? BigInt(sealed[0].topics[1]) : undefined, conflict };
    },
    height: () => evm.blockNumber(),
    stopped: () => existsSync(join(work, 'stop')),
    ready: block => writeFileSync(join(work, 'sealed'), String(block), { flag: 'wx' }),
  }, evidence.length, cfg.K, a, lastSeal, spacing, waitSeals, policy.feeBudget, deadline);
  if (!existsSync(join(work, 'stop'))) writeFileSync(join(work, 'exhausted'), '', { flag: 'wx' });
  return result;
}
