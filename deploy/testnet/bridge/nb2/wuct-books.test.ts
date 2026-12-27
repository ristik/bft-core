import assert from 'node:assert/strict';
import test from 'node:test';
import { checkBooks, unit } from './wuct-books.ts';

test('WUCT moves through wrap, lock, mint, burn, return and partial unwrap with exact gas', () => {
  const opening = 20n * unit;
  let fees = 0n;
  for (const [phase, holder, vault, supply] of [
    ['opening', 0n, 0n, 0n], ['wrap', 5n, 0n, 5n], ['lock', 0n, 5n, 5n],
    ['mint', 0n, 5n, 5n], ['burn', 0n, 5n, 5n], ['return', 5n, 0n, 5n], ['unwrap', 3n, 0n, 3n],
  ] as const) {
    fees += 29n;
    const state = { native: opening - supply * unit - fees, holder: holder * unit, vault: vault * unit,
      supply: supply * unit, backing: supply * unit };
    checkBooks(phase, state, opening, fees);
    for (const key of Object.keys(state) as (keyof typeof state)[]) {
      assert.throws(() => checkBooks(phase, { ...state, [key]: state[key] + 1n }, opening, fees));
    }
  }
});
