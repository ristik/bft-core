/** Exercise the pinned reference wallet through the package gateway using disposable test value. */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

import { toHex } from '../../../packages/native-bridge-plugin/src/bytes.js';
import { addressWord, decodeStateReturn, SELECTOR } from '../../../packages/native-bridge-plugin/src/nb2/abi.js';
import { ascii } from '../../../packages/native-bridge-plugin/src/nb2/cbor.js';
import { HE } from '../../../packages/native-bridge-plugin/src/nb2/crypto.js';
import { PayerCertificationPendingError } from '../../../packages/native-bridge-plugin/src/nb2/errors.js';
import { LocalKeySigner } from '../../../packages/native-bridge-plugin/src/nb2/evm.js';
import { bytesOf, EvmReader, HttpJsonRpc } from '../../../packages/native-bridge-plugin/src/nb2/rpc.js';
import {
  burn, GatewayAggregator, mint, planDeposit, planReturn, redeem, resumePayout, sendDeposit, split, transfer, readRetrying, retry, Wallet,
} from '../../../wallet/core.js';
import type { PayerPolicy } from '../../../wallet/recovery.js';
import { wuct } from './wuct.js';
import { Meter } from './meter.js';
import { prepare, recordPayment, relay } from './proof.js';
import { sealLoad } from './pressure.js';

const [phase, work, rpc, authority, releaseSha256, profileSha256, asset, scenario, role,
  transfers = '48', splits = '0', waitSeals = '1'] = process.argv.slice(2);
const hex = (bytes: Uint8Array) => '0x' + toHex(bytes);
const key = join(work, role ? role + '-key' : 'test-key');
const pub = '/work/nb2/public';
const releasePath = join(pub, 'nb2-release.json');
const releaseBytes = readFileSync(releasePath);
assert.equal(createHash('sha256').update(releaseBytes).digest('hex'), releaseSha256);
const deployment = JSON.parse(releaseBytes.toString('utf8'));
assert.equal(deployment.status, 'testnet-provisional');
assert.equal(deployment.realValueAuthorized, false);
assert.equal(deployment.pins.erc20, undefined);
if (deployment.admissionEnvelope !== undefined) {
  assert.equal(deployment.admissionEnvelope.qualification, 'unqualified');
  assert.equal(deployment.admissionEnvelope.bounds, null);
  assert.equal(deployment.admissionEnvelope.binding.token, null);
  assert.equal(deployment.admissionEnvelope.binding.tokenRuntime, null);
}

if (phase === 'key') {
  if (!existsSync(key)) writeFileSync(key, randomBytes(32), { mode: 0o600, flag: 'wx' });
  console.log(hex(new LocalKeySigner(readFileSync(key)).address));
} else {
  assert(['mint', 'return', 'issuer', 'wuct', 'prepare', 'checkpoint', 'relay', 'pressure'].includes(phase), 'wallet smoke phase');
  const result = await walk(phase);
  console.log(JSON.stringify(result, (_, value) => typeof value === 'bigint' ? String(value) : value));
}

/**
 * The package gateway rate-limits each client, and since native-bridge-plugins#93 the transport retries a 429 only briefly. The wallet
 * waits out its own reads (nbp#97 `readRetrying`, also on the payer policy's archive readers) and never repeats a send. The smoke's own
 * reader is wrapped the same way; the wallet's RPC is not wrapped again here.
 */
async function walk(stage: string) {
  const reader = new EvmReader(readRetrying(new HttpJsonRpc(rpc), (why) => console.error('rpc waiting:', why)));
  const operator = new HttpJsonRpc(authority);
  const genesis = await operator.call<{ hash: string }>('eth_getBlockByNumber', ['0x0', false]);
  assert.equal(genesis.hash.toLowerCase(), deployment.package.genesisHash.toLowerCase());
  const aggregator = rpc.replace(/\/$/, '') + '/aggregator';
  const gatewayAgg = new GatewayAggregator(aggregator);
  const secret = readFileSync(key);
  if (stage === 'wuct') return wuct(work, pub, rpc, reader, gatewayAgg, secret, deployment, releaseSha256);
  if (stage === 'issuer') return issuerReturn(reader, gatewayAgg, aggregator, secret);
  if (scenario) return live(stage, reader, gatewayAgg, aggregator, secret, operator);
  const releasePin = { releaseSha256 };
  const wallet = new Wallet(join(work, 'wallet'), secret, {
    release: releasePath, trustBundle: join(pub, 'trust-base.bundle.cbor'),
    trustPin: join(pub, 'trust-base.genesis.entryid'), rpc, aggregator, ...releasePin,
  });
  await wallet.open({ aggregator: gatewayAgg, trustFreshnessMs: deployment.trust.freshnessMs });

  const vault = wallet.bridge.cfg.vault;
  if (stage === 'mint') {
    const before = await reader.balance(vault);
    assert.equal(before, 0n, 'fresh vault');
    await planDeposit(wallet, 'coin', 10n ** 17n);
    const deposit = await sendDeposit(wallet, 'coin');
    const issued = await mint(wallet, 'coin', (why) => console.error('mint waiting:', why));
    assert.equal(issued.amount, 10n ** 17n);
    assert.equal(await reader.balance(vault), issued.amount);
    return { stage, deposit: { ...deposit, txHash: hex(deposit.txHash) },
      mint: { ...issued, tokenId: hex(issued.tokenId) } };
  }

  const first = 6n * 10n ** 16n, second = 4n * 10n ** 16n;
  const recipient = randomBytes(20);
  const balance = await reader.balance(recipient);
  const policy = payerPolicy(wallet);
  await split(wallet, 'coin', 0, [{ label: 'keep', amount: first }, { label: 'back', amount: second }]);
  await transfer(wallet, 'keep', 'moved', 1);
  const payouts = [];
  for (const [label, amount] of [['moved', first], ['back', second]] as const) {
    await planReturn(wallet, label, recipient, undefined, policy);
    const signed = await burn(wallet, label, recipient, undefined, policy, join(work, `${label}.private.json`));
    const route = label === 'back' ? 'recovery' : 'ordinary';
    const checkpoints = new Set<string>();
    let paid: Awaited<ReturnType<typeof redeem>> | Awaited<ReturnType<typeof resumePayout>> | undefined;
    if (route === 'ordinary') {
      paid = await redeem(wallet, label, 60, 3000, (why) => console.error('redeem waiting:', why), undefined, policy);
    } else {
      const record = await wallet.returnRecord(label);
      for (let attempt = 0; attempt < 120; ++attempt) {
        paid = await resumePayout(wallet, record, policy, false, true);
        if (paid.state === 'paid') break;
        if (paid.state === 'checkpoint') checkpoints.add(hex(paid.txHash));
        else if (paid.state !== 'pending' && paid.state !== 'retry') break;
        await delay(2000);
      }
      assert(checkpoints.size > 0, 'certified recovery checkpoint');
    }
    assert(paid?.state === 'paid', `${label}: ${paid?.state}`);
    const receipt = await reader.receipt(paid.txHash);
    assert.equal(receipt?.status, '0x1', label);
    const tx = await reader.rpc.call<{ input: string }>('eth_getTransactionByHash', [hex(paid.txHash)]);
    const signature = route === 'recovery' ? 'redeemRecovered(bytes)' : 'redeem(bytes,bytes32,uint64,bytes)';
    assert.equal(tx.input.slice(0, 10), hex(HE(ascii(signature)).subarray(0, 4)), label);
    payouts.push({ label, route, amount, eta: hex(signed.eta), tx: hex(paid.txHash), gasUsed: BigInt(receipt!.gasUsed!),
      checkpoints: [...checkpoints] });
    // The wallet has certified this payout. A gateway peer answering latest can still be behind it.
    assert.equal(await reader.balance(recipient, paid.blockNumber), balance + payouts.reduce((n, p) => n + p.amount, 0n));
    if (label === 'back') {
      assert.equal(await reader.balance(vault, paid.blockNumber), 0n);
      const state = await reader.rpc.call('eth_call', [{ to: hex(vault), data: hex(SELECTOR.state) }, `0x${paid.blockNumber.toString(16)}`]);
      assert.equal(decodeStateReturn(bytesOf(state, 'eth_call')).outstanding, 0n);
    }
  }
  assert.notEqual(payouts[0].eta, payouts[1].eta);
  return { stage, recipient: hex(recipient), split: [first, second], transfer: 'keep -> moved', payouts,
    liability: '0', vaultBalance: '0' };
}

async function live(stage: string, reader: EvmReader, agg: GatewayAggregator, aggregator: string, secret: Uint8Array, operator: HttpJsonRpc) {
  assert(scenario === 'restore' || scenario === 'peak');
  assert(asset === 'native' || asset === 'issuer');
  const issuer = asset === 'issuer';
  const issuing = stage === 'prepare';
  const profile = { path: join(pub, 'issuer-network-batches.json'), sha256: profileSha256 };
  const release = issuer ? join(work, 'issuer-deployment.json') : releasePath;
  const policy = payerPolicyLimits();
  const meter = new Meter(policy);
  if (issuer && issuing) await issue(aggregator, secret);
  const wallet = new Wallet(join(work, stage), secret, {
    release, ...(issuer ? { issuerProfile: profile } : { releaseSha256 }),
    trustBundle: join(pub, 'trust-base.bundle.cbor'), trustPin: join(pub, 'trust-base.genesis.entryid'), rpc, aggregator,
  });
  await retry(() => wallet.open({ aggregator: agg, wrapRpc: issuing ? undefined : meter.wrap, allowReturnsOnly: !issuing }),
    undefined, 30, 2000, ['CompanionUnknown', 'Unconfirmed']);
  policy.gas = wallet.pins.userGasLimit;
  policy.signedBytes = Number(wallet.pins.maxEncodedTxBytes);
  try {
    if (issuing) {
      const amount = issuer ? 10n ** 18n : 10n ** 17n;
      await planDeposit(wallet, 'coin', amount, issuer ? amount : undefined);
      await retry(() => sendDeposit(wallet, 'coin'), undefined, 30, 2000, ['Unconfirmed'], false);
      assert.equal((await mint(wallet, 'coin')).amount, amount);
      const token = issuer ? JSON.parse(readFileSync(release, 'utf8')).token : undefined;
      return await prepare(wallet, agg, reader, work, policy, scenario === 'peak', Number(transfers), Number(splits), Number(waitSeals), token);
    }
    // Keep the wallet on the gateway. The load driver uses the package's local
    // execution RPC so unrelated public read throttling cannot pace the seals.
    if (stage === 'pressure') return await sealLoad(wallet, new EvmReader(operator), work, policy, Number(waitSeals));
    const execution = new EvmReader(operator);
    try {
      return await relay(wallet, reader, work, policy, meter, scenario === 'peak', stage === 'checkpoint', execution);
    } catch (error) {
      if (!existsSync(join(work, 'payment.json'))) {
        await recordPayment(execution, work).catch(failure => console.error('Payment evidence unavailable', failure));
      }
      throw error;
    }
  } finally {
    wallet.close();
  }
}

function payerPolicyLimits(): PayerPolicy {
  return {
    signedBytes: 524288, calldataBytes: 393216, gas: 24_000_000n,
    maxNonce: 1000n, maxFeePerGas: 4_000_000_000n, maxPriorityFeePerGas: 2_000_000_000n,
    feeBudget: 16n * 10n ** 18n, archives: [rpc],
  };
}

function payerPolicy(wallet: Wallet): PayerPolicy {
  return {
    signedBytes: Number(wallet.pins.maxEncodedTxBytes), calldataBytes: 393216, gas: wallet.pins.userGasLimit,
    maxNonce: 1000n, maxFeePerGas: 4_000_000_000n, maxPriorityFeePerGas: 2_000_000_000n,
    feeBudget: 10n ** 18n, archives: [rpc],
  };
}

/** Issue to the funded smoke account. Only the CLI's public transaction locators cross the process boundary. */
async function issue(aggregator: string, secret: Uint8Array) {
  const profile = { path: join(pub, 'issuer-network-batches.json'), sha256: profileSha256 };
  const amount = 10n ** 18n;
  const holder = new LocalKeySigner(secret).address;
  const cli = (command: string, ...args: string[]) => execFileSync(process.execPath, [
    '--import', 'tsx', 'wallet/nb2-wallet.ts', command, '--network', profile.path,
    '--network-sha256', profile.sha256, '--rpc', rpc, '--aggregator', aggregator, ...args,
  ], { encoding: 'utf8', env: { ...process.env, ISSUER_KEY: hex(secret) }, timeout: 180_000 });
  const created = cli('issuer-deploy', '--template', 'FixedSupplyToken', '--name', 'Bridge smoke',
    '--symbol', 'SMOKE', '--holder', hex(holder), '--supply', String(amount));
  const locator = created.match(/--token (0x[0-9a-fA-F]{40}) --creation-tx (0x[0-9a-fA-F]{64})/);
  assert(locator, 'issuer creation locator');
  const [, token, creationTx] = locator;
  const hints = ['--token', token, '--creation-tx', creationTx];
  cli('issuer-activate', ...hints);
  // Finality alone does not supply the child block carrying the activation certificate.
  const exported = JSON.parse(cli('issuer-export', ...hints));
  assert.equal(exported.token.toLowerCase(), token.toLowerCase());
  assert.equal(exported.creationTx, creationTx);
  const release = join(work, 'issuer-deployment.json');
  writeFileSync(release, JSON.stringify({ schema: 'unicity-nb2-issuer-wallet-v1', issuerProfileSha256: profile.sha256,
    token: exported.token.toLowerCase(), creationTx: exported.creationTx, activationTx: exported.activationTx }), { flag: 'wx', mode: 0o600 });
  return { profile, release, token, exported, amount, holder };
}

async function issuerReturn(reader: EvmReader, gatewayAgg: GatewayAggregator, aggregator: string, secret: Uint8Array) {
  const { profile, release, token, exported, amount, holder } = await issue(aggregator, secret);
  const wallet = new Wallet(join(work, 'issuer'), secret, {
    release, issuerProfile: profile, trustBundle: join(pub, 'trust-base.bundle.cbor'),
    trustPin: join(pub, 'trust-base.genesis.entryid'), rpc, aggregator,
  });
  // A different gateway reader can still be catching up to the certified export.
  await retry(() => wallet.open({ aggregator: gatewayAgg }), undefined, 30, 2000, ['CompanionUnknown', 'Unconfirmed']);
  await planDeposit(wallet, 'coin', amount, amount);
  // Resume only the journaled deposit intent if its approval or deposit receipt is still pending.
  const deposit = await retry(() => sendDeposit(wallet, 'coin'), undefined, 30, 2000, ['Unconfirmed'], false);
  assert.equal((await mint(wallet, 'coin')).amount, amount);
  const recipient = randomBytes(20);
  const policy = payerPolicy(wallet);
  await burn(wallet, 'coin', recipient, undefined, policy, join(work, 'issuer.private.json'), price => {
    console.error(price.marketFeeDisclosure);
  });
  const record = await wallet.returnRecord('coin');
  const ordinary = record.recovery?.ordinary;
  assert(ordinary, 'the immediate return must fit the batch profile');
  const before = await reader.nonce(holder, deposit.blockNumber);
  for (let attempt = 0; attempt < 120; ++attempt) {
    const paid = await resumePayout(wallet, record, policy).catch(error => {
      if (!(error instanceof PayerCertificationPendingError)) throw error;
      return { state: 'pending' } as const;
    });
    if (paid.state === 'pending') {
      await delay(2000);
      continue;
    }
    assert.equal(paid.state, 'paid', 'expected one ordinary payout');
    const tx = hex(paid.txHash);
    const receipt = await reader.receipt(paid.txHash);
    assert.equal(receipt?.status, '0x1');
    const call = await reader.rpc.call<{ input: string; to: string }>('eth_getTransactionByHash', [tx]);
    assert.equal(call.to.toLowerCase(), hex(wallet.bridge.cfg.vault));
    assert.equal(call.input.slice(0, 10), hex(SELECTOR.redeem));
    const transactions = (await reader.nonce(holder, paid.blockNumber)) - before;
    assert.equal(transactions, 1n, 'only one transaction since the deposit');
    const data = '0x70a08231' + toHex(addressWord(recipient));
    const balance = await reader.rpc.call<string>('eth_call', [{ to: token, data }, '0x' + paid.blockNumber.toString(16)]);
    assert.equal(BigInt(balance), amount, 'recipient token balance at the paid block');
    const gasUsed = BigInt(receipt!.gasUsed!);
    assert(gasUsed > 0n && gasUsed < BigInt(ordinary.gas), `ERC20 gas ${gasUsed} outside quote ${ordinary.gas}`);
    return { stage: 'issuer', token, activation: exported.activationTx, deposit: hex(deposit.txHash), recipient: hex(recipient),
      amount, transactions: Number(transactions), tx, gasUsed, gasLimit: ordinary.gas };
  }
  throw new Error('ordinary issuer payout did not certify');
}
