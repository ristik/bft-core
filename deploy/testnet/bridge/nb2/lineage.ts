/** Sign the linked states locally, submit in batches, then verify the real certified lineage. */
import { appendTransfer, freshMask, transferRequest } from '../../../packages/native-bridge-plugin/src/nb2/tokenops.js';
import { decodeToken, encodeProof, signaturePredicate } from '../../../packages/native-bridge-plugin/src/nb2/token.js';
import type { GatewayAggregator, Wallet } from '../../../wallet/core.js';

export async function certifyBatch(agg: GatewayAggregator, requests: readonly { cd: Uint8Array }[]) {
  const proofs: Uint8Array[] = [];
  for (let i = 0; i < requests.length; i += 16) {
    await Promise.all(requests.slice(i, i + 16).map(({ cd }) => agg.submit(cd)));
  }
  for (let i = 0; i < requests.length; i += 16) {
    proofs.push(...await Promise.all(requests.slice(i, i + 16).map(({ cd }) => agg.proof(cd))));
  }
  return proofs;
}

export async function chainTransfers(w: Wallet, agg: GatewayAggregator, from: string, to: string, n: number, rounds = false, groups?: number) {
  let token = w.token(from);
  let owner = w.entry(from).owner;
  const pending: { tx: Uint8Array; cd: Uint8Array }[] = [];
  // build every request against the token as it will be: the source state of transfer k+1 is the result state of transfer k
  let virt = token;
  const placeholder = encodeProof(decodeToken(token).mintProof);
  for (let k = 0; k < n; k++) {
    const next = (owner + 1) % 4;
    const req = await transferRequest(virt, w.owner(owner), { recipient: signaturePredicate(w.ownerPub(next)), mask: freshMask(), data: null, deadline: null });
    pending.push(req);
    // a placeholder proof is never verified: only the transfers' states matter for building the next request
    virt = appendTransfer(virt, req.tx, placeholder);
    owner = next;
    if (rounds) {
      const proof = await agg.certify(req.cd);
      token = appendTransfer(token, req.tx, proof);
      virt = token;
    }
  }
  if (!rounds) {
    const g = groups === undefined ? 1 : Math.min(groups, pending.length);
    for (let j = 0, at = 0; j < g; j++) {
      const group = pending.slice(at, (at = Math.round((pending.length * (j + 1)) / g)));
      const proofs = await certifyBatch(agg, group);
      for (const [i, p] of group.entries()) token = appendTransfer(token, p.tx, proofs[i]);
    }
  }
  const v = await w.bridge.verifyToken(token);
  w.keep(to, token, owner, { amount: v.amount.toString() });
  return token;
}
