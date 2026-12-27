import assert from 'node:assert/strict';

export const unit = 10n ** 18n;
export type Books = { native: bigint; holder: bigint; vault: bigint; supply: bigint; backing: bigint };

const amounts = {
  opening: [0n, 0n], wrap: [5n, 0n], lock: [0n, 5n], mint: [0n, 5n],
  burn: [0n, 5n], return: [5n, 0n], unwrap: [3n, 0n],
} as const;

export function checkBooks(phase: keyof typeof amounts, actual: Books, opening: bigint, fees: bigint) {
  const [holder, vault] = amounts[phase];
  const supply = (holder + vault) * unit;
  assert.deepEqual(actual, {
    native: opening - supply - fees, holder: holder * unit, vault: vault * unit, supply, backing: supply,
  }, phase + ' WUCT balances and native backing');
}
