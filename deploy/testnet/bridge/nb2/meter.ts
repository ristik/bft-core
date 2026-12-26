import assert from 'node:assert/strict';
import { SELECTOR } from '../../../packages/native-bridge-plugin/src/nb2/abi.js';
import { ascii, beInt } from '../../../packages/native-bridge-plugin/src/nb2/cbor.js';
import { HE } from '../../../packages/native-bridge-plugin/src/nb2/crypto.js';
import { decodeSignedTx } from '../../../packages/native-bridge-plugin/src/nb2/evm.js';
import { bytesOf, type EvmReader, type HttpJsonRpc } from '../../../packages/native-bridge-plugin/src/nb2/rpc.js';
import { hx, unhex } from '../../../wallet/core.js';
import type { PayerPolicy } from '../../../wallet/recovery.js';

export const selector = (name: string) => hx(HE(ascii(name + '(bytes)')).subarray(0, 4));
export const completeTopic = hx(HE(ascii('NB2Complete11(bytes32,uint64,bytes32,bytes32,uint64,bytes32,address,uint256)')));

// Count actual signed offers, not estimates or RPC acknowledgements. Never persist signed bytes in evidence.
export function packet(raw: Uint8Array, policy: PayerPolicy) {
  const { hash, request: { data, gas, nonce, maxFeePerGas } } = decodeSignedTx(raw);
  assert(raw.length <= policy.signedBytes && raw.length <= 524288, 'signed transaction limit');
  assert(data.length <= policy.calldataBytes && data.length <= 393216, 'calldata limit');
  assert(gas <= policy.gas && gas <= 24_000_000n, 'gas limit');
  assert(maxFeePerGas <= policy.maxFeePerGas && nonce <= policy.maxNonce, 'payer limits');
  const method = hx(data.subarray(0, 4));
  let gaps = 0;
  if (method === selector('advanceGaps') || method === selector('redeemRecovered')) {
    // ABI bytes, then the 42-byte session header, kind and length-prefixed receipt.
    const at = 115 + Number(beInt(data.subarray(111, 115)));
    assert(at + 2 <= data.length);
    gaps = Number(beInt(data.subarray(at, at + 2)));
    assert(gaps <= 1024, 'gap limit');
  } else if (method === hx(SELECTOR.redeem)) {
    const at = 4 + Number(beInt(data.subarray(100, 132)));
    const size = Number(beInt(data.subarray(at, at + 32)));
    gaps = size ? (size - 32) / 257 : 0;
    assert(Number.isInteger(gaps) && gaps <= 1024);
  } else assert.equal(method, selector('run'));
  return { tx: hx(hash), method, nonce, signedBytes: raw.length, calldataBytes: data.length, gasLimit: gas, gaps,
    maxFee: gas * maxFeePerGas };
}

export class Meter {
  private readonly offers = new Map<string, ReturnType<typeof packet> & { sent: number; proofMs?: number; backlog?: bigint }>();
  private covered = 0n;
  constructor(private readonly policy: PayerPolicy) {}
  wrap = (rpc: HttpJsonRpc) => ({
    call: async <T>(method: string, params: unknown[]) => {
      if (method === 'eth_sendRawTransaction') {
        const offer = packet(bytesOf(params[0], method), this.policy);
        if (!this.offers.has(offer.tx)) this.offers.set(offer.tx, { ...offer, sent: performance.now() });
      }
      return rpc.call<T>(method, params);
    },
  });
  // Only a wallet-confirmed checkpoint or payment makes this proof usable.
  async confirm(tx: Uint8Array, execution: EvmReader, vault: Uint8Array, start: bigint) {
    const offer = this.offers.get(hx(tx));
    assert(offer, 'missing offer for certified transaction');
    if (offer.proofMs !== undefined) return;
    offer.proofMs = Math.round(performance.now() - offer.sent);
    this.covered += BigInt(offer.gaps);
    const { segment } = await execution.vaultState(vault);
    offer.backlog = segment - start - this.covered;
    assert(offer.backlog >= 0n);
  }
  async receipts(reader: EvmReader) {
    const rows = [];
    for (const { sent, ...offer } of this.offers.values()) {
      const r = await reader.receipt(unhex(offer.tx));
      assert(r?.gasUsed && r.effectiveGasPrice, 'missing recovery receipt or gas price');
      const gasUsed = BigInt(r.gasUsed);
      assert(gasUsed > 0n && gasUsed <= offer.gasLimit);
      const feeWei = gasUsed * BigInt(r.effectiveGasPrice);
      assert(feeWei <= offer.maxFee);
      const complete = r.logs.some(l => l.topics[0] === completeTopic);
      rows.push({ ...offer, complete, block: BigInt(r.blockNumber), gasUsed, feeWei, status: r.status });
    }
    return rows;
  }
}
