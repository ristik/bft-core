# The new Unicity testnet is open

Use fresh keys and test UCT only. Balances, contracts and validator seats start anew.

Release directory `{{RELEASE}}`

- Release `SHA256SUMS` SHA-256 `{{RELEASE_DIGEST}}`
- Validator container `SHA256SUMS` SHA-256 `{{BUNDLE_DIGEST}}`

**Testers** can open the [demo wallet]({{ORIGIN}}/demo/) and [faucet]({{ORIGIN}}/faucet/). For proof verification use the SDK version on the [release page](RELEASE.md).

**Validator operators** should keep serving the old network until their duties end. Check both inventories, then follow the [upgrade guide](UPGRADE.md#validator-operators) with a fresh identity and volume. New operators can join from their own machines using the same guide.
