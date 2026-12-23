# NB2 continuation v1.2 holder terms

> [Draft native successor for #1702](nb2-recent-v1.md) awaits the owner’s decision. This version remains unchanged.

These terms govern returns admitted under `unicity-nb2-admission-v2` and take precedence over conflicting holder or wallet requirements in the [v1.1 protocol](nb2-continuation-v1.1.md) and its [holder amendment](nb2-continuation-v1.1-holder-commitment.md). For these returns the approved asset route and the release’s counts of extra seals and retries replace the old route preference, fixed reserve, arrival-rate formula, payout windows and pre-funded rebids. All compatible protocol, backup and release-qualification requirements continue to apply.

## Payment and time

The vault pays the signed recipient at most once per redemption ID. A signed return burn that has been recorded cannot be undone. There is no promised payout time. Higher fees, competing seals, missing proofs, or an exhausted fee budget can delay payment, with no upper limit. The principal stays in the vault for this return until it is paid. The payer may wait or approve higher caps or a larger budget. Another payer may fund the same return under their own consent.

## Fee consent

Before asking the holder to sign the burn, the wallet must show the maximum fee for the quoted route at the payer’s caps, including fallback calls, the reserve for extra seals and allowed retries. It must explain that fees can use up the budget while the principal is still in the vault.

It must refuse the burn if the certified balance, approved budget, or nonce limit cannot cover the route.

Before asking the payer to sign any fee-bearing transaction, the wallet must durably reserve its maximum fee against one budget for this return across both routes. Count the highest exposure at each nonce once and add it across nonces, carrying prior exposure forward on renewal. If another payer settles after signing, the wallet must reconcile certified payment and suppress its own broadcast. The signed nonce stays reserved until certified account state shows it was consumed.

A mined revert costs its transaction fee and consumes its nonce, even when it makes no payment.

## Restore

A restored copy can check for certified payment immediately. Before signing or rebroadcasting with incomplete fee history, it needs fresh payer consent bound to that copy. Reopening the same intact journal preserves its existing authorization.

If earlier fees are unknown, the wallet can bound only the additional spend authorized on that copy. Use one writer per wallet directory. Keep the private backup and preserve signed attempts until certified evidence resolves them.

## Assets and funding

For a native UCT return, the wallet must prove at the certified admission block that the signed recipient account has empty code and a nonzero nonce before it signs the burn. ERC20 returns use the recovered route only.

Real-value use requires the owner’s separate approval. An admission envelope or a wallet quote does not give that approval.
