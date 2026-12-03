# NB2 continuation v1.2 holder terms

These terms apply to returns admitted under `unicity-nb2-admission-v2`. They replace the holder commitment in sections 7–9 of the [v1.1 holder amendment](nb2-continuation-v1.1-holder-commitment.md) and supersede any requirement in that amendment that depends on a payout deadline, service horizon, or pre-funded rebids. The [v1.1 protocol](nb2-continuation-v1.1.md) and the other requirements of the amendment continue to apply, including authenticated deployment and asset data, certified evidence, and reviewed execution limits.

## Payment and time

The vault pays the signed recipient at most once per redemption ID. A signed return burn that has been recorded cannot be undone. There is no promised payout time. Higher fees, competing seals, missing proofs, or an exhausted fee budget can delay payment, with no upper limit. The principal stays in the vault for this return until it is paid. The payer may wait or approve higher caps or a larger budget. Another payer may fund the same return under their own consent.

## Fee consent

Before the burn, the wallet must show the reserve for a route through payout at the payer’s caps, including fallback calls and allowed retries. It must refuse the burn if the certified balance, approved budget, or nonce limit cannot cover the route. The wallet must account for prior fees and outstanding signed attempts before asking for another signature. It may authorize fees only within the approved budget and caps. A mined revert costs its transaction fee and consumes its nonce, even when it makes no payment.

## Restore

Each restored copy needs fresh, copy-bound consent. If earlier fees are unknown, the wallet can bound only the additional spend authorized on that copy. Use one writer per wallet directory. Keep the private backup and preserve signed attempts until certified evidence resolves them.

## Assets and funding

For a native UCT return, the wallet must prove at the certified admission block that the signed recipient account has empty code and a nonzero nonce before it signs the burn. ERC20 returns use the recovered route only.

Real-value use requires the owner’s separate approval. An admission envelope or a wallet quote does not give that approval.
