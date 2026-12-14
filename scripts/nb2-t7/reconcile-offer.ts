import assert from 'node:assert/strict';
import { toHex } from './sdk/bytes.js';
import { EvmReader, HttpJsonRpc } from './sdk/nb2/rpc.js';
import { reconcileOffer } from './offer.js';

const [path, rpc, ...extra] = process.argv.slice(2);
assert(path && rpc && extra.length === 0, 'usage: reconcile-offer.ts OFFER_PATH RPC_URL');
const hash = await reconcileOffer(new EvmReader(new HttpJsonRpc(rpc)), path);
console.log('0x' + toHex(hash));
