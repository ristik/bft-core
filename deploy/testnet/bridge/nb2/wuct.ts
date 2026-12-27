/** Disposable, genesis-epoch WUCT fixture. No issuer or public wallet profile is published. */
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { toHex } from '../../../packages/native-bridge-plugin/src/bytes.js';
import { addressWord } from '../../../packages/native-bridge-plugin/src/nb2/abi.js';
import { HE } from '../../../packages/native-bridge-plugin/src/nb2/crypto.js';
import { NativeBridgeV2, TrustInput, signTx, type Erc20ReturnRecovery } from '../../../packages/native-bridge-plugin/src/nb2/index.js';
import type { EvmReader } from '../../../packages/native-bridge-plugin/src/nb2/rpc.js';
import { FileJournalStore, GatewayAggregator, Wallet, hx, pinsOf, retry, unhex } from '../../../wallet/core.js';
import { readOrdinaryRanges, readRecoveryRelease } from '../../../wallet/recovery.js';
import { checkBooks, unit } from './wuct-books.js';

const selector = (name: string) => HE(new TextEncoder().encode(name)).slice(0, 4);
const quantity = (n: bigint) => '0x' + n.toString(16);
const word = (n: bigint) => n.toString(16).padStart(64, '0');

export async function wuct(work: string, pub: string, rpc: string, reader: EvmReader, aggregator: GatewayAggregator,
                           secret: Uint8Array, native: Wallet['release'], releaseSha256: string) {
  const graph = JSON.parse(readFileSync(join(pub, 'erc20-deployment.json'), 'utf8'));
  assert.equal(graph.fundingQualified, false);
  assert.equal(native.status, 'testnet-provisional');
  assert.equal(native.realValueAuthorized, false);
  assert.equal(await reader.chainId(), 31337n);
  assert.equal(Object.keys(graph.assets).length, 1);
  const [token] = Object.keys(graph.assets);
  const asset = graph.assets[token];
  const vault = unhex(asset.vault);
  const pins = pinsOf(native, undefined, releaseSha256, releaseSha256);
  assert.equal(pins.b1Admission, undefined);
  pins.gamma = unhex(asset.gamma);
  pins.vaultRuntimeCodeHash = unhex(asset.vaultRuntimeHash);
  pins.deploymentBlock = BigInt(asset.block);
  pins.erc20 = {
    factory: unhex(graph.factory), factoryRuntimeHash: unhex(graph.factoryRuntimeHash),
    vaultInitcodeHash: HE(unhex(readFileSync(join(pub, 'erc20-vault.initcode'), 'utf8').trim())),
    recoveryInitcodeHash: HE(unhex(readFileSync(join(pub, 'erc20-recovery.initcode'), 'utf8').trim())),
    activationTx: unhex(asset.activationTx), payoutLogs: [{ topics: 3, dataLength: 32 }],
  };
  const trustBundle = join(pub, 'trust-base.bundle.cbor');
  const trustPin = join(pub, 'trust-base.genesis.entryid');
  const trust = await TrustInput.fromBundle(readFileSync(trustBundle), unhex(readFileSync(trustPin, 'utf8').trim()));
  const wallet = new Wallet(join(work, 'wuct'), secret, {
    release: join(pub, 'nb2-release.json'), releaseSha256, trustBundle, trustPin, rpc,
  });
  const signer = wallet.signer;
  // The SDK's local fixture path authenticates the factory activation and vault
  // against the shipped genesis bundle. This is a single epoch with no live trust source.
  const bridge = await NativeBridgeV2.open({
    pins, trust, rpc: reader.rpc, aggregator, unsafeTestTrust: true,
    journal: new FileJournalStore(join(work, 'wuct-journal.json')), bridgeKey: randomBytes(32),
    backup: async intents => writeFileSync(join(work, 'wuct-intents.json'), JSON.stringify(intents), { mode: 0o600 }),
    receiptTimeoutMs: 180_000, pollMs: 1000,
  });
  assert.equal(hx(bridge.cfg.erc20!.token), token);
  assert.equal(hx(bridge.cfg.vault), asset.vault);
  const release = { ...native, recovery: { ...native.recovery as object, salt: graph.generation,
    pins: hx(await reader.call(vault, selector('RECOVERY_PINS()'))), address: asset.recovery,
    runtimeHash: asset.recoveryRuntimeHash } };
  const { deployment, calibration, backlog } = readRecoveryRelease(release, pins.vaultRuntimeCodeHash, bridge.domain);
  const limits = { signedBytes: Number(pins.maxEncodedTxBytes), calldataBytes: 393216, gas: 24_000_000n,
    maxNonce: 1000n, maxFeePerGas: 4_000_000_000n, maxPriorityFeePerGas: 2_000_000_000n,
    feeBudget: 10n * unit, balance: 20n * unit };
  const recovery: Erc20ReturnRecovery = {
    deployment, calibration, limits, backlog, ordinaryRanges: readOrdinaryRanges(release),
    signingBounds: { feeWindowMs: backlog.qualifiedForMs, progressWindowMs: 120_000n, maxRunCalls: 2,
      advanceWindowMs: backlog.receiptP99Ms },
    ordinaryAttempts: { attemptsBeforeFallback: 1n, inclusionMs: 60_000n },
  };
  const holder = hx(signer.address);
  const rows: unknown[] = [];
  let fees = 0n;
  let previous = 0n;
  let opening = 0n;
  async function snapshot(phase: Parameters<typeof checkBooks>[0], height: bigint, count: number) {
    // Use the receipt block, including the SDK's separate approval transaction.
    const tag = quantity(height);
    const call = (data: string) => reader.rpc.call<string>('eth_call', [{ to: token, data }, tag]).then(BigInt);
    const [native, held, locked, supply, backing] = await Promise.all([
      reader.balance(signer.address, height), call('0x70a08231' + toHex(addressWord(signer.address))),
      call('0x70a08231' + toHex(addressWord(vault))), call('0x18160ddd'), reader.balance(unhex(token), height),
    ]);
    const receipts = [];
    for (let h = previous + 1n; h <= height; ++h) {
      const block = await reader.rpc.call<{ transactions: { from: string; hash: string }[] }>(
        'eth_getBlockByNumber', [quantity(h), true]);
      for (const tx of block.transactions) {
        if (tx.from.toLowerCase() !== holder) continue;
        const receipt = await reader.receipt(unhex(tx.hash));
        assert.equal(receipt?.status, '0x1');
        const gasUsed = BigInt(receipt!.gasUsed!), price = BigInt(receipt!.effectiveGasPrice!);
        fees += gasUsed * price;
        receipts.push({ tx: tx.hash, gasUsed, price, fee: gasUsed * price });
      }
    }
    assert.equal(receipts.length, count, phase + ' payer transactions');
    if (phase === 'opening') opening = native;
    const state = { native, holder: held, vault: locked, supply, backing };
    checkBooks(phase, state, opening, fees);
    rows.push({ phase, height, ...state, fees, receipts });
    previous = height;
  }

  async function change(phase: 'wrap' | 'unwrap', amount: bigint) {
    const data = phase === 'wrap' ? selector('deposit()') : unhex('0x2e1a7d4d' + word(amount));
    const { baseFee, priority } = await reader.fees();
    const tx = await signTx(signer, { chainId: bridge.cfg.chainId, nonce: await reader.nonce(signer.address),
      maxPriorityFeePerGas: priority, maxFeePerGas: 2n * baseFee + priority, gas: 150_000n, to: unhex(token),
      value: phase === 'wrap' ? amount : 0n, data });
    await reader.sendRaw(tx.raw);
    for (let i = 0; i < 90; ++i) {
      const receipt = await reader.receipt(tx.hash);
      if (receipt && await reader.isFinalizedBlock(BigInt(receipt.blockNumber), unhex(receipt.blockHash))) {
        assert.equal(receipt.status, '0x1');
        const event = phase === 'wrap' ? 'Deposit' : 'Withdrawal';
        const topic = hx(HE(new TextEncoder().encode(event + '(address,uint256)')));
        const log = receipt.logs.find(l => l.address.toLowerCase() === token && l.topics[0] === topic);
        assert.equal(log?.topics[1], hx(addressWord(signer.address)));
        assert.equal(BigInt(log!.data), amount);
        await snapshot(phase, BigInt(receipt.blockNumber), 1);
        return;
      }
      await delay(2000);
    }
    throw new Error(phase + ' receipt did not finalize');
  }

  let openingHead = await retry(() => bridge.certifiedHead());
  for (let i = 0; i < 30 && await reader.balance(signer.address, openingHead.header.number) < 20n * unit; i++) {
    await delay(2000);
    openingHead = await retry(() => bridge.certifiedHead());
  }
  previous = openingHead.header.number;
  await snapshot('opening', previous, 0);
  assert(opening >= 20n * unit, 'funded disposable holder');
  const amount = 5n * unit;
  await change('wrap', amount);
  const plan = await bridge.planDeposit(amount, wallet.ownerPub(0), amount);
  const deposit = await retry(() => bridge.submitDeposit(plan, signer), undefined, 30, 2000, ['Unconfirmed'], false);
  await snapshot('lock', deposit.blockNumber, 2);
  const proof = await retry(() => bridge.collectDepositProof(plan.intent));
  assert.equal(proof.depositNumber, deposit.depositNumber);
  const held = await bridge.mint(plan.intent);
  assert.equal((await bridge.verifyToken(held)).amount, amount);
  await snapshot('mint', deposit.blockNumber, 0);
  const admission = { erc20Recovery: recovery };
  const returned = await retry(() => bridge.planReturn(held, signer.address, signer.address, { admission }));
  await bridge.burn(returned.returnId, wallet.owner(0), admission, signer.address);
  await snapshot('burn', (await bridge.certifiedHead()).header.number, 0);
  const paid = await bridge.submitRedeem(returned.returnId, signer, {
    erc20Policy: limits, erc20Recovery: recovery, recovery: deployment.recovery,
    admit: async tx => { assert(tx.gas * tx.maxFeePerGas <= limits.feeBudget); },
  });
  for (let i = 0; i < 90; ++i) {
    const result = paid.state === 'paid' ? paid : await bridge.reconcile(returned.returnId);
    if (result.state === 'paid') {
      await snapshot('return', result.blockNumber, 1);
      await change('unwrap', 2n * unit);
      return { stage: 'wuct', token, vault: asset.vault, holder, rows };
    }
    assert.equal(result.state, 'pending');
    await delay(2000);
  }
  throw new Error('WUCT payout did not certify');
}
