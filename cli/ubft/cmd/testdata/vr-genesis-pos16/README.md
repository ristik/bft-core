Each `custody-runtimes*.json.gz` contains the deployed StakeCustody and CustodyGenesis
bytecode of a `script/vr-pos-genesis.sh` run. The two JSON fields are `custody` and
`writer`. Their hashes are the custody pair `vr_genesis_pos.go` pins for one PoS-capable
VR build. The regression uses the authentic custody runtime because it contains both
the writer hash and unrelated protocol digests.

- `custody-runtimes-governed.json.gz` (current plain and standing builds).
  The standalone PoS genesis at contracts `b2df2a9777fd7ea06d816720a5c84c6331e70a45`
  pins StakeCustody `0x3e29c939…` and CustodyGenesis `0xc7c7af19…`.
  The four public fixture identities each bond one unit.
- `custody-runtimes-98bd8b8.json.gz` (historical build `pos16`). It was taken from the alloc of a
  `vr-pos-genesis.sh` run at unicity-pos-contracts
  `98bd8b8cf37f12c976aff756708a0baa8f029863`, whose `src/` is the standing-consent merge
  of #120 (`cc8766734`). That run used the testnet package's sample input
  (`deploy/testnet/vr_genesis.py` `pos_sample_deployment`) and foundry 1.8.1 on the dev
  host. Its custody runtime is `0xebf7d9ab…` (23,978 bytes) and its writer is
  `0x55acc85c…` (24,103 bytes), as the run's `deployment.json` reports.
- `custody-runtimes.json.gz` (build `pos16-legacy`). It was taken from
  `../vr-genesis-pos/alloc.json` at unicity-pos-contracts
  `e5d6bb779348bdaf88c904eb7f0a72e082b7f6a8` (PR #111). The runtimes are unchanged to
  `e54a0225`.
