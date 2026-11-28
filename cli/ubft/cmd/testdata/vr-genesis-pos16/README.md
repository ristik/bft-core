`custody-runtimes.json.gz` contains the deployed StakeCustody and CustodyGenesis
bytecode from `../vr-genesis-pos/alloc.json`, produced by `script/vr-pos-genesis.sh`
at unicity-pos-contracts `e5d6bb779348bdaf88c904eb7f0a72e082b7f6a8` (PR #111).
The two JSON fields are `custody` and `writer`. Their hashes match the PoS16
genesis pins. The regression uses the authentic custody runtime because it
contains both the writer hash and unrelated protocol digests.
