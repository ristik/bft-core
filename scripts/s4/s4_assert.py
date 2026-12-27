"""Independent penalty accounting for the governed rehearsal."""

BPS = 10_000
POLICY_FIELDS = ["penaltyBps", "lifetimeCapBps", "bountyBps", "bountyCap", "evidenceWindow", "suffixEvidenceWindow", "holdNormal", "holdSuffix", "holdRetirement", "timeFloor", "minTopUp"]


def expected_settlement(policy, lots, frozen_principal):
    """The debits, bounties and treasury credits StakeCustody.applyPenalty produces for the lots in ascending order.

    policy: dict(penaltyBps, lifetimeCapBps, bountyBps, bountyCap); lots: list of dict(initial, remaining, penalized, capBps) in the exposure's order.
    budget = floor(frozen principal * penaltyBps / 10000); per lot debit = min(budget left, initial*capBps/10000 - penalized); the bounty is the increment of
    min(cumulative debit * bountyBps / 10000, bountyCap); the treasury gets the rest of the debit.
    """
    budget = frozen_principal * policy["penaltyBps"] // BPS
    left, cum, paid_bounty, rows = budget, 0, 0, []
    for l in lots:
        cap_room = l["initial"] * l["capBps"] // BPS - l["penalized"]
        debit = min(left, cap_room) if cap_room > 0 else 0
        bounty = treasury = 0
        if debit:
            cum += debit
            total_bounty = min(cum * policy["bountyBps"] // BPS, policy["bountyCap"])
            bounty = total_bounty - paid_bounty
            paid_bounty = total_bounty
            treasury = debit - bounty
        left -= debit
        rows.append({"debit": debit, "bounty": bounty, "treasury": treasury,
                     "remaining": l["remaining"] - debit, "penalized": l["penalized"] + debit})
    return {"budget": budget, "rows": rows, "debit": sum(r["debit"] for r in rows), "bounty": sum(r["bounty"] for r in rows),
            "treasury": sum(r["treasury"] for r in rows)}
