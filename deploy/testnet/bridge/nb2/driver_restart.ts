import { IMPORTED_TIP_PROFILE_HASH } from '../../../packages/native-bridge-plugin/src/nb2/bridge.js';
/** Offline fixture for the driver container restart check. Both commands use the same
 * wallet directory and the real wallet open path, with the pinned plug-in's simulated chain. */
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { HttpJsonRpc } from '../../../packages/native-bridge-plugin/src/nb2/rpc.js';
import { key, setup } from '../../../packages/native-bridge-plugin/test/nb2/world.js';
import { hx } from '../../../wallet/core.js';
import { publishTable } from '../../../wallet/table-fixture.js';

const work = process.env.NB2_WORK!;
const { cfg, chain, root, pins } = await setup(Buffer.from(IMPORTED_TIP_PROFILE_HASH, 'hex'), true);
const recovery = new Uint8Array(20).fill(7);
const factory = new Uint8Array(20).fill(8);
await publishTable(chain, cfg.vault, recovery, factory);
const lane = {
  rpc: 'http://127.0.0.1:9', agg: 'http://127.0.0.1:9', direct: 'http://127.0.0.1:9',
  unit: '1', release: join(work, 'release.json'), trustPin: join(work, 'pin'), trustBundle: join(work, 'bundle'),
};
writeFileSync(lane.trustPin, hx(root.pin));
writeFileSync(lane.trustBundle, root.bundle);
writeFileSync(lane.release, JSON.stringify({
  pins: { gamma: hx(pins.gamma), vaultAddress: hx(cfg.vault), build: pins.build, vaultRuntimeCodeHash: hx(pins.vaultRuntimeCodeHash),
    maxEncodedTxBytes: 524288, userGasLimit: '60000000', gasReserve: '500000', returnReserveSegments: 64, deploymentBlock: 1, stateReadOnly: false },
  deployment: { contracts: { recovery: { address: hx(recovery) } }, erc20: { factory: hx(factory) } },
}));
writeFileSync(join(work, 'lane.json'), JSON.stringify(lane));
process.env.NB2_KEY_MAIN = hx(key('driver restart fixture'));
HttpJsonRpc.prototype.call = chain.call.bind(chain);
if (process.argv[2] === 'hold') setInterval(() => {}, 1000);
process.argv[2] = 'gamma-check';
await import('./driver.js');
