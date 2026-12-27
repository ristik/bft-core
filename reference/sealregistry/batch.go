package b1ref

import (
	"bytes"
	"fmt"
)

// evalBatch is the staged evaluator of a scanned and decoded CERT_BATCH_V2 request. It
// returns the batch's false reason (nil when valid) or an infrastructure error, in the contract's precedence:
//
//  1. the common words (Registry/Host first); then phase 1 is false, with no epoch read;
//  2. every requested epoch in [lo, I] (lo is g, or with the fresh flag max(g, I-1)), in first-use order, read and validated once with its keys parsed (Registry/Host first);
//  3. every distinct claim, in first-use order: binding and folds, and conflict with an earlier different claim for the same
//     (partition, shard) under the same seal;
//  4. every distinct complete seal, in first-use order: network, epoch admissibility, start <= r, r < end when closed, then
//     every supplied signature and the weighted quorum.
//
// All of 3 and 4 is evaluated, so the work done depends on the request and state, not on which check fails first; the reason is
// the first failing claim, else the first failing seal. Only successes would ever be reused, and nothing outlives the call.
func evalBatch(pl *plan, claims []claim, st State, pins Pins) (error, error) {
	c, err := readCommon(st, pins)
	if err != nil {
		return nil, err
	}
	if c.phase == 1 {
		return ErrPhase, nil
	}
	lo := c.g
	if pl.fresh && c.tip > c.g {
		lo = c.tip - 1 // g <= I-1
	}
	epochs := make(map[uint64]*epochAuth, pl.e)
	for i := uint64(0); i < pl.k; i++ {
		e := pl.occ[i].epoch
		if _, seen := epochs[e]; seen || e < lo || e > c.tip {
			continue
		}
		auth, err := loadEpoch(st, c, e)
		if err != nil {
			return nil, err
		}
		epochs[e] = auth
	}

	var claimWhy error
	for i := uint64(0); i < pl.k; i++ {
		o := &pl.occ[i]
		if !o.newClaim {
			continue
		}
		why := claimRelation(claims, pl, i)
		if why != nil && claimWhy == nil {
			claimWhy = fmt.Errorf("claim %d: %w", i, why)
		}
	}
	var sealWhy error
	for i := uint64(0); i < pl.k; i++ {
		if !pl.occ[i].newSeal {
			continue
		}
		why := sealRelation(&claims[i], c, lo, epochs)
		if why != nil && sealWhy == nil {
			sealWhy = fmt.Errorf("seal of claim %d: %w", i, why)
		}
	}
	if claimWhy != nil {
		return claimWhy, nil
	}
	return sealWhy, nil
}

// claimRelation checks distinct claim i: its binding and folds, and that no earlier different claim names the same partition and
// shard under the same seal (exact repeats were folded away by the grouping).
func claimRelation(claims []claim, pl *plan, i uint64) error {
	work("claim")
	if err := ucFolds(&claims[i]); err != nil {
		return err
	}
	if conflicts(claims, pl, i) {
		return ErrClaimConflict
	}
	return nil
}

// conflicts reports whether an earlier distinct claim names the same partition and shard under the same complete seal. Binding
// and folds take precedence (contract section 7a.1): two different claims that both fold to one seal need a collision, so this is
// defence in depth.
func conflicts(claims []claim, pl *plan, i uint64) bool {
	for j := uint64(0); j < i; j++ {
		if pl.occ[j].newClaim && pl.occ[j].sealGroup == pl.occ[i].sealGroup && claims[j].partition == claims[i].partition &&
			bytes.Equal(claims[j].shardBytes, claims[i].shardBytes) {
			return true
		}
	}
	return false
}

// sealRelation checks one complete seal against its epoch's authority. A seal of an epoch in [lo, I] is valid while start_e <= r
// and, for a closed epoch, r < end_e. Without the fresh flag lo is g and there is no certificate-age window.
func sealRelation(c *claim, cm *common, lo uint64, epochs map[uint64]*epochAuth) error {
	seal := c.uc.UnicitySeal
	if uint64(seal.NetworkID) != uint64(cm.network) {
		return ErrNetwork
	}
	if seal.Epoch < cm.g {
		return ErrEpochBeforeGenesis
	}
	if seal.Epoch > cm.tip {
		return ErrEpochNotUsable
	}
	if seal.Epoch < lo {
		return ErrEpochNotFresh
	}
	auth := epochs[seal.Epoch]
	r := seal.RootChainRoundNumber
	if r < auth.entry.Start {
		return ErrBeforeStart
	}
	if auth.entry.End != nil && r >= *auth.entry.End {
		return ErrAfterEnd
	}
	return verifySignatures(c, auth)
}

// verifySignatures sums the weight of the supplied signatures that are valid and checks the weighted quorum. A signature that does not count - an
// unknown signer ID, a width or recovery ID that is not canonical, a scalar out of range, a high s, a recovery that fails or yields another key -
// contributes zero and does not fail the seal: an extra cannot poison an honest quorum. Every supplied signature is still charged (gas is by
// request), and the loop does not stop early.
func verifySignatures(c *claim, auth *epochAuth) error {
	sigBytes, err := c.uc.UnicitySeal.SigBytes()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrFold, err)
	}
	work("quorum")
	good := uint64(0)
	for _, kv := range c.sigs.pairs() {
		work("signature") // one evaluation per supplied signature, whatever its outcome (gas is by request)
		m, ok := auth.members[string(kv[0])]
		if !ok {
			continue
		}
		if err := checkSignature(&m, kv[1], sigBytes); err != nil {
			continue
		}
		good += m.weight
	}
	if good < auth.threshold {
		return ErrQuorum
	}
	return nil
}
