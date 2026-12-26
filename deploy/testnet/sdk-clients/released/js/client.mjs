import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';
import { AggregatorClient } from '@unicitylabs/state-transition-sdk/lib/api/AggregatorClient.js';
import { CertificationData } from '@unicitylabs/state-transition-sdk/lib/api/CertificationData.js';
import { NetworkId } from '@unicitylabs/state-transition-sdk/lib/api/NetworkId.js';
import { StateId } from '@unicitylabs/state-transition-sdk/lib/api/StateId.js';
import { JsonRpcNetworkError } from '@unicitylabs/state-transition-sdk/lib/api/json-rpc/JsonRpcNetworkError.js';
import { RootTrustBase } from '@unicitylabs/state-transition-sdk/lib/api/bft/RootTrustBase.js';
import { UnicityCertificateVerifier } from '@unicitylabs/state-transition-sdk/lib/api/bft/verification/UnicityCertificateVerifier.js';
import { VerifiedSealCache } from '@unicitylabs/state-transition-sdk/lib/api/bft/verification/VerifiedSealCache.js';
import { UnicitySealQuorumSignaturesVerificationRule } from '@unicitylabs/state-transition-sdk/lib/api/bft/verification/rule/UnicitySealQuorumSignaturesVerificationRule.js';
import { Secp256k1SignatureVerifier } from '@unicitylabs/state-transition-sdk/lib/crypto/secp256k1/Secp256k1SignatureVerifier.js';
import { SigningService } from '@unicitylabs/state-transition-sdk/lib/crypto/secp256k1/SigningService.js';
import { SignaturePredicate } from '@unicitylabs/state-transition-sdk/lib/predicate/builtin/SignaturePredicate.js';
import { SignaturePredicateUnlockScript } from '@unicitylabs/state-transition-sdk/lib/predicate/builtin/SignaturePredicateUnlockScript.js';
import { PredicateVerifierService } from '@unicitylabs/state-transition-sdk/lib/predicate/verification/PredicateVerifierService.js';
import { StateTransitionClient } from '@unicitylabs/state-transition-sdk/lib/StateTransitionClient.js';
import { MintTransaction } from '@unicitylabs/state-transition-sdk/lib/transaction/MintTransaction.js';
import { TransferTransaction } from '@unicitylabs/state-transition-sdk/lib/transaction/TransferTransaction.js';
import { StateMask } from '@unicitylabs/state-transition-sdk/lib/transaction/StateMask.js';
import { Token } from '@unicitylabs/state-transition-sdk/lib/transaction/Token.js';
import { TokenType } from '@unicitylabs/state-transition-sdk/lib/transaction/TokenType.js';
import { MintJustificationVerifierService } from '@unicitylabs/state-transition-sdk/lib/transaction/verification/MintJustificationVerifierService.js';
import { TokenIssuanceVerifierService } from '@unicitylabs/state-transition-sdk/lib/transaction/verification/TokenIssuanceVerifierService.js';
import { VerificationContext } from '@unicitylabs/state-transition-sdk/lib/transaction/verification/VerificationContext.js';
import { VerificationStatus } from '@unicitylabs/state-transition-sdk/lib/verification/VerificationStatus.js';

const [url, epoch, previous] = process.argv.slice(2);
const client = new StateTransitionClient(new AggregatorClient(url));
const base = JSON.parse(readFileSync('/trust-base.json'));
const result = {};
const predicates = PredicateVerifierService.create();
const certificates = new UnicityCertificateVerifier(
  new UnicitySealQuorumSignaturesVerificationRule(new Secp256k1SignatureVerifier(), new VerifiedSealCache(256)),
);
let trust, context;

async function receive(bytes) {
  const token = await Token.fromCBOR(bytes);
  assert.equal((await token.verify(context)).status, VerificationStatus.OK);
  return token;
}

async function certify(step, tx, data) {
  assert.equal((await client.submitCertificationRequest(data)).status, 'SUCCESS');
  result[step] = 'submitted';
  const id = await StateId.fromTransaction(tx);
  for (let attempt = 0; attempt < 90; attempt++) {
    const { inclusionProof } = await client.getInclusionProof(id).catch(error => {
      if (error instanceof JsonRpcNetworkError && error.status === 404) return {};
      throw error;
    });
    if (inclusionProof) {
      const seal = inclusionProof.unicityCertificate.unicitySeal;
      result[step] = String(seal.epoch);
      assert.equal(result[step], epoch);
      // A decoded proof alone is diagnostic evidence. Only the SDK may certify it.
      if (trust) return tx.toCertifiedTransaction(trust, predicates, certificates, inclusionProof);
      return;
    }
    await sleep(1000);
  }
  throw new Error('inclusion proof timeout');
}

try {
  trust = RootTrustBase.fromJSON(base);
  context = new VerificationContext(trust, predicates, certificates,
    new MintJustificationVerifierService(), new TokenIssuanceVerifierService(false));
  result.trust = String(trust.epoch);
  if (previous) {
    await receive(Buffer.from(previous, 'hex'));
    result.reverified = true;
  }
} catch (error) {
  result[trust ? 'reverifyError' : 'trustError'] = error.message;
}

try {
  const alice = SigningService.generate();
  const bob = SignaturePredicate.fromSigningService(SigningService.generate());
  const mint = await MintTransaction.create(NetworkId.fromId(base.networkId),
    SignaturePredicate.fromSigningService(alice), { tokenType: TokenType.generate() });
  const certified = await certify('mint', mint, await CertificationData.fromMintTransaction(mint));
  if (certified) {
    const token = await receive((await Token.mint(certified, context)).toCBOR());
    const transfer = await TransferTransaction.create(token, bob, StateMask.generate());
    const unlock = await SignaturePredicateUnlockScript.create(transfer, alice);
    const sent = await certify('transfer', transfer, await CertificationData.fromTransaction(transfer, unlock));
    const received = await receive((await token.transfer(sent, context)).toCBOR());
    assert.deepEqual(SignaturePredicate.fromPredicate(received.latestTransaction.recipient).publicKey, bob.publicKey);
    result.token = Buffer.from(received.toCBOR()).toString('hex');
  }
} catch (error) {
  result.error = error.message;
}
console.log(JSON.stringify(result));
