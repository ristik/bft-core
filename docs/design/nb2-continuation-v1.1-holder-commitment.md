# NB2 continuation v1.1 amendment · Holder commitment

The owner approved this normative amendment on 2026-12-01 for native UCT and qualified ERC20 returns.

A B1 release adopts this amendment by binding the path and SHA-256 of this document in its release build descriptor alongside the [base v1.1 specification](nb2-continuation-v1.1.md). The replacements below apply to releases with that binding. Regen8 continues to use its published specification and wallet profile.

## §7 · Execution and forwarding

Replace the final sentence of the execution/forwarding paragraph with the following text.

Pre-fund permitted rebids through the §8.2 horizon. Outside it the payer may authorize a rebid or top-up.

## §8.2 · Replace item 2

2. **Before signing the irreversible burn.** Verify deployment, historical authority and release envelopes. Record admission time and certified head `c₀`. Sign from the newest authenticated seal available, or genesis (start `a`). Display both deadlines. Resume by the earlier of `W` after admission and the 64th new seal after `c₀`, allowing for observation lag, polling and reaction. Back up the signed burn, journal and private provenance before broadcast (§8.3).

   Prefer ordinary settlement when it fits. Price the exact return and worst permitted terminal proof through payout, including fallback, predecessor, pages, witnesses, retries and final scan/seal. Cover backlog `c₀ − a`, 64 new segments and arrivals during recovery. Show calls, maximum fee, funding and service assumptions. If any bound fails or is unknown, refuse before signing with `CapacityPreflight`. The token stays spendable.

## §8.5 · Replace item 5

5. **Holder service and live qualification.** The holder or authorized payer must resume by the §8.2 deadline and remain available to restore, verify, refresh endpoints and resubmit. Use an earlier certified checkpoint if needed. Reconcile ambiguous payment against certified `Paid(η)` before retry. With no relayer, backing remains in custody and only the signed recipient can be paid, at most once. A late holder may continue the same burn outside the quoted guarantee.

   Demonstrate late second-device restore with the primary archive down, shrinking backlog under qualified load and certified payment after any bounded refresh. Exercise archive-only and both-axes oversized histories. Report peak arrivals and submit-to-usable-proof p50/p95/p99 including retries. The returning holder may complete settlement.

## §9 · Cost and recovery

In the “Cost and recovery” row, replace “paid once under peak load” with “paid once under the qualified §8.5 load and holder window”.

## ERC20 continuation admission

The corresponding reserve paragraph in the ERC20 gas model reads as follows.

Let `A(t)` bound new seals in any interval of duration `t`. Require `A(W) ≤ 64`. Let `P` bound restore, burn certification, import, allowed ordinary attempts and all Run waits. Set `D = c₀ − a + 64 + A(P)`. For batch `q` and maximum Advance-to-usable-proof time `τ` including retries, require `b = A(τ) < q`. Budget `ceil(D/(q−b))` Advances and every terminal suffix below `q`, including zero. Both service and fee horizons must cover `W + P + ceil(D/(q−b)) × τ` plus bounded final inclusion and refresh. Allow at most one new seal through inclusion from a current endpoint, zero from a previous endpoint.
