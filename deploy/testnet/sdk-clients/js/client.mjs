// The public JS SDK's trust-base acceptance client (bft-core #430 row 2): the SDK's own TrustBaseSession + FileTrustBaseStore against a live aggregator.
// With --token mint, verify a transfer and return its CBOR in hex. With --token HEX, verify the earlier token. One JSON object on stdout.
//   node client.mjs --agg-url URL --network-id N --genesis-pin HEX --genesis FILE --store DIR --mode cold|warm|restart [--negatives DIR]
//   node client.mjs --negatives DIR   (the offline negatives alone)
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const SDK = process.env.SDK_DIR ?? '/sdk';
const SDK_COMMIT = process.env.SDK_COMMIT ?? 'unknown';
const load = (p) => import(pathToFileURL(join(SDK, 'lib', p)).href);
const { TrustBaseSession } = await load('api/bft/trustbase/TrustBaseSession.js');
const { MemoryTrustBaseStore } = await load('api/bft/trustbase/TrustBaseStore.js');
const { FileTrustBaseStore } = await load('api/bft/trustbase/node/FileTrustBaseStore.js');
const { TrustBaseBundle } = await load('api/bft/trustbase/TrustBaseBundle.js');
const { TrustBaseHistory } = await load('api/bft/trustbase/TrustBaseHistory.js');
const { RootTrustBaseV2 } = await load('api/bft/trustbase/RootTrustBaseV2.js');
const E = await load('api/bft/trustbase/TrustBaseError.js');
const { AggregatorClient } = await load('api/AggregatorClient.js');
const { HexConverter } = await load('util/HexConverter.js');
const LIMITS = { maxBytes: 16 * 1024 * 1024, maxEntries: 4096 };

function args() {
  const a = {};
  for (let i = 2; i < process.argv.length; i += 2) a[process.argv[i].replace(/^--/, '')] = process.argv[i + 1];
  return a;
}
const hex = (b) => HexConverter.encode(b);
const idsOf = async (history) => Object.fromEntries(await Promise.all(history.entries.map(async (e) => [String(e.epoch), hex(await e.entryId())])));
const readBytes = (p) => new Uint8Array(readFileSync(p));

async function tokens(aggregator, session, input, stale) {
  const { StateTransitionClient } = await load('StateTransitionClient.js');
  const { CertificationData } = await load('api/CertificationData.js');
  const { Token } = await load('transaction/Token.js');
  const { MintTransaction } = await load('transaction/MintTransaction.js');
  const { TransferTransaction } = await load('transaction/TransferTransaction.js');
  const { StateMask } = await load('transaction/StateMask.js');
  const { SigningService } = await load('crypto/secp256k1/SigningService.js');
  const { SignaturePredicate } = await load('predicate/builtin/SignaturePredicate.js');
  const { SignaturePredicateUnlockScript } = await load('predicate/builtin/SignaturePredicateUnlockScript.js');
  const { PredicateVerifierService } = await load('predicate/verification/PredicateVerifierService.js');
  const { VerificationContext } = await load('transaction/verification/VerificationContext.js');
  const { MintJustificationVerifierService } = await load('transaction/verification/MintJustificationVerifierService.js');
  const { TokenIssuanceVerifierService } = await load('transaction/verification/TokenIssuanceVerifierService.js');
  const { UnicityCertificateVerifier } = await load('api/bft/verification/UnicityCertificateVerifier.js');
  const { UnicitySealQuorumSignaturesVerificationRule } = await load('api/bft/verification/rule/UnicitySealQuorumSignaturesVerificationRule.js');
  const { Secp256k1SignatureVerifier } = await load('crypto/secp256k1/Secp256k1SignatureVerifier.js');
  const { VerifiedSealCache } = await load('api/bft/verification/VerifiedSealCache.js');
  const { waitInclusionProof } = await load('util/InclusionProofUtils.js');
  const { VerificationStatus } = await load('verification/VerificationStatus.js');
  const client = new StateTransitionClient(aggregator);
  const predicates = PredicateVerifierService.create();
  const certificates = new UnicityCertificateVerifier(
    new UnicitySealQuorumSignaturesVerificationRule(new Secp256k1SignatureVerifier(), new VerifiedSealCache(256)),
  );
  const contextFor = history => new VerificationContext(history, predicates, certificates,
    new MintJustificationVerifierService(), new TokenIssuanceVerifierService(false));
  const context = contextFor(session.history);
  async function certify(tx, data) {
    assert.equal((await client.submitCertificationRequest(data)).status, 'SUCCESS');
    const proof = await waitInclusionProof(client, session.history, predicates, certificates, tx);
    return tx.toCertifiedTransaction(session.history, predicates, certificates, proof);
  }
  async function receive(bytes) {
    const token = await Token.fromCBOR(bytes);
    assert.equal((await token.verify(context)).status, VerificationStatus.OK);
    return token;
  }
  if (input !== 'mint') {
    await receive(HexConverter.decode(input));
    if (!stale) return { reverified: true };
    // A fresh certificate from the successor must first fail on the genesis-only history.
    const fresh = await tokens(aggregator, session, 'mint');
    const token = await Token.fromCBOR(HexConverter.decode(fresh.token));
    const { verifyWithUpdate } = await load('api/bft/verification/verifyWithUpdate.js');
    const { findNoTrustBaseEntry } = await load('api/bft/verification/TrustBaseEntryResult.js');
    const verify = () => token.verify(contextFor(stale));
    const missing = findNoTrustBaseEntry(await verify());
    assert.equal(Number(missing.epoch), fresh.mintEpoch);
    assert.equal(missing.tipEpoch, stale.tip.epoch);
    const calls = [];
    const source = { getTrustBasePage(request, opts) {
      calls.push(Number(request.fromEpoch));
      return aggregator.getTrustBasePage(request, opts);
    } };
    assert.equal((await verifyWithUpdate(stale, [source], verify)).status, VerificationStatus.OK);
    assert.equal(calls[0], Number(missing.tipEpoch) + 1);
    assert.deepEqual(await idsOf(stale), await idsOf(session.history));
    const fetched = calls.length;
    assert.equal((await verifyWithUpdate(stale, [source], verify)).status, VerificationStatus.OK);
    assert.equal(calls.length, fetched);
    return { reverified: true, retry: { missing: Number(missing.epoch), calls, tip: Number(stale.tip.epoch) } };
  }
  const alice = SigningService.generate();
  const bob = SignaturePredicate.fromSigningService(SigningService.generate());
  const mint = await MintTransaction.create(session.networkId, SignaturePredicate.fromSigningService(alice));
  const issued = await Token.mint(await certify(mint, await CertificationData.fromMintTransaction(mint)), context);
  const transfer = await TransferTransaction.create(issued, bob, StateMask.generate());
  const unlock = await SignaturePredicateUnlockScript.create(transfer, alice);
  const sent = await issued.transfer(await certify(transfer, await CertificationData.fromTransaction(transfer, unlock)), context);
  const received = await receive(sent.toCBOR());
  assert.deepEqual(SignaturePredicate.fromPredicate(received.latestTransaction.recipient).publicKey, bob.publicKey);
  const epoch = tx => Number(tx.inclusionProof.unicityCertificate.unicitySeal.epoch);
  return { token: hex(sent.toCBOR()), mintEpoch: epoch(received.genesis), transferEpoch: epoch(received.transactions[0]) };
}

async function live(a, out) {
  const genesisBundle = readBytes(a.genesis);
  const store = new FileTrustBaseStore(a.store);
  if (a.mode === 'cold' && existsSync(a.store) && readdirSync(a.store).length) throw new Error('cold needs an empty store');
  if (a.mode === 'warm') {
    // seed the store through the SDK's own store API with the epoch-1 entry alone (the shipped genesis bundle); the session reopened below must load it
    const probe = await TrustBaseSession.openLocal(genesisBundle, store);
    const seeded = await store.compareAndSwap(probe.session.key, null, genesisBundle);
    if (seeded !== 'written') throw new Error(`the warm seed was not written: ${seeded}`);
  }
  const { session, diagnostics } = await TrustBaseSession.openLocal(genesisBundle, store);
  const genesis = session.history.entries[0];
  out.genesisEpoch = Number(genesis.epoch);
  if (session.networkId.id !== Number(a['network-id'])) throw new Error(`the genesis is of network ${session.networkId.id}, not ${a['network-id']}`);
  if (hex(await genesis.entryId()) !== a['genesis-pin'].toLowerCase().replace(/^0x/, '')) throw new Error('the shipped genesis is not the pinned EntryID');
  out.heldAtOpen = session.history.entries.length;
  if (a.mode === 'offline') {
    out.entryIds = await idsOf(session.history);
    Object.assign(out, await tokens(null, session, a.token));
    return;
  }
  out.diagnostics = diagnostics.map((d) => d.code + (d.reason ? `:${d.reason}` : ''));
  const aggregator = new AggregatorClient(a['agg-url']);
  const { appended, flush } = await session.refresh([aggregator]);
  out.fetched = appended;
  out.flush = flush.status === 'saved' ? { status: 'saved', wrote: flush.wrote } : { status: 'pending', error: String(flush.error) };
  out.tipEpoch = Number(session.tip.epoch);
  out.entryIds = await idsOf(session.history);
  // what the store holds now, re-verified strictly from the pin by the SDK's own decoder
  const stored = await store.read(session.key, LIMITS.maxBytes);
  const reloaded = await TrustBaseHistory.fromBundle(await TrustBaseBundle.decode(stored.bytes, LIMITS), await genesis.entryId());
  out.persisted = reloaded.entries.length === session.history.entries.length && hex(await reloaded.tip.entryId()) === hex(await session.tip.entryId());
  if (a.token) {
    const stale = a.mode === 'cold' && a.token !== 'mint'
      ? await TrustBaseHistory.fromBundle(await TrustBaseBundle.decode(genesisBundle, LIMITS), await genesis.entryId())
      : null;
    Object.assign(out, await tokens(aggregator, session, a.token, stale));
  }
}

async function negatives(dir) {
  const f = (n) => readBytes(join(dir, n));
  const entry = (n) => RootTrustBaseV2.decode(f(n));
  const open = async (bundle) => (await TrustBaseSession.openLocal(bundle, new MemoryTrustBaseStore())).session;
  const name = (e) => e?.constructor?.name ?? String(e);
  const tried = async (fn, expected) => {
    try {
      await fn();
      return { refused: false };
    } catch (e) {
      return { refused: true, error: name(e), errorClass: e?.errorClass ?? null, typed: expected.some((c) => e instanceof c), message: String(e?.message).slice(0, 160) };
    }
  };
  const control = async (fn) => {
    try {
      return { accepted: true, outcome: await fn() };
    } catch (e) {
      return { accepted: false, error: name(e), message: String(e?.message).slice(0, 160) };
    }
  };
  const res = {};
  // 1. missing middle, nothing fetched: the session holds the genesis only and is offered the epoch-3 entry
  let s = await open(f('genesis.bundle.cbor'));
  res.missingMiddle = { ...(await tried(() => s.append(entry('entry-3.cbor')), [E.TrustBaseGapError])), tipAfter: Number(s.tip.epoch) };
  s = await open(f('genesis.bundle.cbor'));
  res.missingMiddle.control = await control(async () => [await s.append(entry('entry-2.cbor')), await s.append(entry('entry-3.cbor')), Number(s.tip.epoch)]);
  // 2. entry 2 with its signatures reduced below the predecessor's quorum
  s = await open(f('genesis.bundle.cbor'));
  res.belowQuorum = { ...(await tried(() => s.append(entry('entry-2.weak.cbor')), [E.TrustBaseSignatureError])), tipAfter: Number(s.tip.epoch) };
  s = await open(f('genesis.bundle.cbor'));
  res.belowQuorum.control = await control(async () => [await s.append(entry('entry-2.cbor')), Number(s.tip.epoch)]);
  // 3. a session of another network than the entries' (its genesis is the real genesis with another network id)
  s = await open(f('genesis.othernet.bundle.cbor'));
  res.wrongNetwork = { ...(await tried(() => s.append(entry('entry-2.cbor')), [E.TrustBaseNetworkError])), tipAfter: Number(s.tip.epoch) };
  s = await open(f('genesis.bundle.cbor'));
  res.wrongNetwork.control = await control(async () => [await s.append(entry('entry-2.cbor')), Number(s.tip.epoch)]);
  return res;
}

const a = args();
const out = { sdk: 'js', commit: SDK_COMMIT, mode: a.mode ?? null };
try {
  if (a.mode) await live(a, out);
  if (a.negatives) out.negatives = await negatives(a.negatives);
  console.log(JSON.stringify(out));
} catch (e) {
  console.log(JSON.stringify({ sdk: 'js', commit: SDK_COMMIT, mode: a.mode ?? null, error: e?.constructor?.name ?? 'Error', message: String(e?.message ?? e) }));
  process.exit(1);
}
