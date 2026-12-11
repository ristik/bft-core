package consensus

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	basetypes "github.com/unicitynetwork/bft-go-base/types"
)

// SuffixSource serves the duty replay inputs of a root position range: every certified EVM observation a root that committed that range
// derived, in commit order and with repeats, as the archive's own object (storage.ReplayInputs). The object is the one
// `POST /api/v1/checkpoint/observations` answers with, so a source is the export a checkpoint archive already consumes, and its observations
// are judged here the way the import judges them: each one against the shard certificate it carries, under the authenticated entry of the
// epoch that issued it.
type SuffixSource interface {
	// SuffixObservations returns the observations of the inclusive range (fromEpoch, fromRound)..(toEpoch, toRound). A source that cannot
	// answer the whole range answers nothing: a shortened set would leave a hole the observer would read as history.
	SuffixObservations(fromEpoch, fromRound, toEpoch, toRound uint64) (storage.ReplayInputs, error)
}

// SetSuffixSources installs the sources a checkpoint follower reconstructs the rounds a QC jump passed over from. Off by default: a follower
// without sources behaves as before - it installs the head it was carried to, and the gap stays reported and unfilled.
func (x *ConsensusManager) SetSuffixSources(sources ...SuffixSource) {
	x.backfillMu.Lock()
	x.backfillSources = slices.Clone(sources)
	x.backfillMu.Unlock()
}

// backfillErr reports the local outcome of the last reconstruction attempt: empty when the follower has not tried or the last attempt
// staged every round.
func (x *ConsensusManager) backfillAttempt() string {
	x.backfillMu.Lock()
	defer x.backfillMu.Unlock()
	return x.backfillErr
}

func (x *ConsensusManager) setBackfillAttempt(detail string) {
	x.backfillMu.Lock()
	x.backfillErr = detail
	x.backfillMu.Unlock()
}

func (x *ConsensusManager) suffixSources() []SuffixSource {
	x.backfillMu.Lock()
	defer x.backfillMu.Unlock()
	return slices.Clone(x.backfillSources)
}

// suffixRange is the round range a jump left unexecuted: from the round after the last block this root executed to the head a peer's commit
// QC installed, and the epochs those positions belong to (for the export's own bounds).
type suffixRange struct {
	fromEpoch, from, toEpoch, to uint64
}

func (r suffixRange) String() string {
	return fmt.Sprintf("(%d,%d)..(%d,%d)", r.fromEpoch, r.from, r.toEpoch, r.to)
}

// suffixOwed names the rounds this install still owes the observer: from the round after the last one the reconstruction covers, or after
// the last block this root executed when nothing was reconstructed yet, to the head the install is about to commit. An install that executes
// the round it installs and owes nothing returns false.
//
// The range always continues from where the reconstruction stops, never from the last installed round: a failed attempt leaves the record
// where it was, so the next install retries the whole range it still owes instead of skipping the rounds the failure left behind. Rounds
// installed one at a time above the covered range are owed again - they were not reconstructed, and staging them from certificates is what
// makes the history whole rather than the accident that the install happened to stage its own head.
func (x *ConsensusManager) suffixOwed(belowEpoch, below uint64, head *abdrc.CommittedBlock) (suffixRange, bool, error) {
	if head == nil || head.Block == nil {
		return suffixRange{}, false, nil
	}
	fromEpoch, from := belowEpoch, below+1
	store := x.blockStore()
	replay, err := store.SuffixReplay()
	if err != nil {
		return suffixRange{}, false, err
	}
	switch gap := store.CheckpointReplayGap(); {
	case replay != nil && (gap == nil || replay.Below == gap.Below):
		// The reconstruction of this gap continues, or already reaches the head this install commits: the range owed starts after what it
		// covers, not after the last round installed. A round installed one at a time above the covered range is owed again.
		fromEpoch, from = replay.ToEpoch, replay.To+1
	case head.Block.Round <= below+1:
		// An adjacent install executed the round it installed, and nothing was reconstructed yet: no round is owed.
		return suffixRange{}, false, nil
	}
	if head.Block.Epoch < fromEpoch || (head.Block.Epoch == fromEpoch && head.Block.Round < from) {
		return suffixRange{}, false, nil
	}
	return suffixRange{fromEpoch: fromEpoch, from: from, toEpoch: head.Block.Epoch, to: head.Block.Round}, true, nil
}

// backfillSuffix reconstructs the observer's history for the rounds a peer's commit QC carried this root over, immediately before the head
// that QC certifies is installed. It is bounded by the gap on both sides and additive: it stages observations into the observer's own durable
// queue, in commit order, and touches no consensus state. A failure stages nothing, records nothing, and does not stop the install - the
// follower advances as before and the duty stays backfilling on the range, with the reason reported.
//
// Why the rounds are reconstructed and not executed: a root prunes each committed block at the next commit, so no peer retains the blocks
// between this follower's position and its head, and no request in the root protocol serves a round range. What a live root derives from
// those blocks, and the only thing the observer's duty needs, is the observed shard's certified block at every root round. That set is
// reconstructable and judgeable here: the range starts at the round after this root's own last executed block, ends at the head its commit
// QC proves, may not skip a round, and every observation in it must be proved by the shard certificate it carries. Within those bounds a
// source can neither omit a round nor substitute one.
func (x *ConsensusManager) backfillSuffix(ctx context.Context, belowEpoch, below uint64, head *abdrc.CommittedBlock) error {
	if !x.IsCheckpointFollower() {
		return nil
	}
	rng, owed, err := x.suffixOwed(belowEpoch, below, head)
	if err != nil {
		return err
	}
	if !owed {
		return nil
	}
	store := x.blockStore()
	fail := func(detail string, err error) error {
		x.setBackfillAttempt(detail)
		return err
	}
	sources := x.suffixSources()
	if len(sources) == 0 {
		return fail(fmt.Sprintf("rounds [%d,%d] were reached over unexecuted blocks and no suffix source is configured",
			rng.from, rng.to), nil)
	}
	key, ok := store.ObservedShard()
	if !ok {
		return fail("the store designates no observed shard: a jump's rounds cannot be reconstructed",
			errors.New("the store designates no observed shard: a jump's rounds cannot be reconstructed"))
	}
	shard, want, err := suffixHeadShard(head, key)
	if err != nil {
		return fail(err.Error(), err)
	}
	target, err := x.suffixProofTarget(shard)
	if err != nil {
		return fail(err.Error(), err)
	}
	var failures []string
	for _, source := range sources {
		set, err := source.SuffixObservations(rng.fromEpoch, rng.from, rng.toEpoch, rng.to)
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", sourceName(source), err))
			continue
		}
		if err := x.judgeSuffixReplay(set, rng, want, target); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", sourceName(source), err))
			continue
		}
		staged, err := store.StageSuffixReplay(rng.fromEpoch, rng.from-1, rng.toEpoch, rng.to, set.Inputs)
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: staging the replay: %v", sourceName(source), err))
			continue
		}
		x.setBackfillAttempt("")
		x.log.InfoContext(ctx, "reconstructed the rounds a peer's commit QC carried this root over",
			"from", rng.from, "to", rng.to, "observations", staged, "source", sourceName(source))
		return nil
	}
	detail := fmt.Sprintf("rounds [%d,%d] were reached over unexecuted blocks and no suffix source could reconstruct them: %v",
		rng.from, rng.to, failures)
	x.log.WarnContext(ctx, "the rounds a peer's commit QC carried this root over are not reconstructed", "from", rng.from, "to", rng.to,
		"failures", failures)
	return fail(detail, fmt.Errorf("%s", detail))
}

// judgeSuffixReplay holds a source's set to the range it must cover and to the head this root installed: the set starts exactly at the round
// after the last block this root executed, ends exactly at the head, carries one observation per round in commit order, proves each of them
// with its shard certificate, and ends in the state the installed head certifies. Those bounds are what make the set a reconstruction of
// this root's observation history rather than a claim about it.
func (x *ConsensusManager) judgeSuffixReplay(set storage.ReplayInputs, rng suffixRange, head storage.ObservationInput,
	target storage.ObservationProofTarget,
) error {
	if err := set.Validate(); err != nil {
		return err
	}
	first, last := set.Inputs[0], set.Inputs[len(set.Inputs)-1]
	if first.RootEpoch != rng.fromEpoch || first.RootRound != rng.from || last.RootEpoch != rng.toEpoch || last.RootRound != rng.to {
		return fmt.Errorf("%w: the set covers (%d,%d)..(%d,%d), the jump left (%d,%d)..(%d,%d) unexecuted", storage.ErrSuffixReplay,
			first.RootEpoch, first.RootRound, last.RootEpoch, last.RootRound, rng.fromEpoch, rng.from, rng.toEpoch, rng.to)
	}
	var certEpoch, certRound uint64
	for i, o := range set.Inputs {
		if o.Proof == nil || o.Proof.UC == nil || o.Proof.UC.UnicitySeal == nil {
			return fmt.Errorf("%w: observation (%d,%d) of block %x", storage.ErrObservationUnproven, o.RootEpoch, o.RootRound, o.BlockHash)
		}
		seal := o.Proof.UC.UnicitySeal
		entry, err := x.suffixEntry(seal.Epoch)
		if err != nil {
			return err
		}
		if err := storage.VerifyObservationProof(o, entry, target); err != nil {
			return err
		}
		if err := x.checkSuffixShardConf(o, target); err != nil {
			return err
		}
		// The certificates come in commit order too: one issued later than its successor's would let a round be proved by a certificate the
		// chain issued after it had already moved on.
		if i > 0 && (seal.Epoch < certEpoch || (seal.Epoch == certEpoch && seal.RootChainRoundNumber < certRound)) {
			return fmt.Errorf("%w: observation (%d,%d) carries a certificate of (%d,%d), after (%d,%d)", storage.ErrObservationProof,
				o.RootEpoch, o.RootRound, seal.Epoch, seal.RootChainRoundNumber, certEpoch, certRound)
		}
		certEpoch, certRound = seal.Epoch, seal.RootChainRoundNumber
		if i == 0 {
			continue
		}
		prev := set.Inputs[i-1]
		// The set's own order, as the import holds an archive's: root commit time never runs backwards, and a new block is a later shard round
		// than the one it replaced. A quiet shard repeats one block, whose repeats keep the same shard round.
		if o.RootUCTime < prev.RootUCTime {
			return fmt.Errorf("%w: (%d,%d) is observed at %d, after %d", storage.ErrSuffixReplay,
				o.RootEpoch, o.RootRound, o.RootUCTime, prev.RootUCTime)
		}
		if o.BlockHash != prev.BlockHash && o.ShardRound <= prev.ShardRound {
			return fmt.Errorf("%w: (%d,%d) names a new block at shard round %d, after %d", storage.ErrSuffixReplay,
				o.RootEpoch, o.RootRound, o.ShardRound, prev.ShardRound)
		}
	}
	// The end of the set is anchored by the head this root is about to install: an authenticated position whose certified shard state the
	// last observation has to be.
	if last.BlockHash != head.BlockHash || last.StateRoot != head.StateRoot || last.ShardRound != head.ShardRound {
		return fmt.Errorf("%w: the replay ends at block %x, the installed head certifies block %x", storage.ErrSuffixReplay,
			last.BlockHash, head.BlockHash)
	}
	return nil
}

// suffixProofTarget names the shard and the network a source's certificates are accepted under. The shard's identifier comes from the head's
// own shard state, which its commit QC authenticated; the configuration each certificate names is checked separately, against the
// configurations this root holds for that shard (checkSuffixShardConf), so a certificate issued under a configuration this root does not hold
// is refused rather than believed.
func (x *ConsensusManager) suffixProofTarget(si *abdrc.ShardInfo) (storage.ObservationProofTarget, error) {
	trust := x.trustBase.Load()
	if trust == nil {
		return storage.ObservationProofTarget{}, errors.New("no verified trust base: an observation's certificate cannot be judged")
	}
	return storage.ObservationProofTarget{Partition: si.Partition, Shard: si.Shard, Network: uint64(trust.GetNetworkID())}, nil
}

// checkSuffixShardConf refuses a certificate whose configuration is not one this root holds for the observed shard: an issue of the shard
// under rules the chain itself never applied is not evidence about it.
func (x *ConsensusManager) checkSuffixShardConf(o storage.ObservationInput, target storage.ObservationProofTarget) error {
	if x.orchestration == nil {
		return nil
	}
	conf, err := x.orchestration.ShardConfigByHash(target.Partition, target.Shard, o.Proof.UC.ShardConfHash, x.params.HashAlgorithm)
	if err != nil || conf == nil {
		return fmt.Errorf("%w: observation (%d,%d) names the shard configuration %x, which this root does not hold for that shard: %v",
			storage.ErrObservationProof, o.RootEpoch, o.RootRound, o.Proof.UC.ShardConfHash, err)
	}
	return nil
}

// suffixEntry is the authenticated trust-base entry of the epoch that issued an observation's certificate. It is the seal's own epoch, never
// the successor's: a quiet shard's certificate may have been issued several epochs before the round that repeated it.
func (x *ConsensusManager) suffixEntry(epoch uint64) (basetypes.RootTrustBase, error) {
	if x.utbStore == nil {
		return nil, fmt.Errorf("%w: this deployment holds no authenticated trust-base history", storage.ErrObservationUnproven)
	}
	entry, err := x.utbStore.Entry(epoch)
	if err != nil || entry == nil {
		return nil, fmt.Errorf("%w: the certificate's epoch %d is not an authenticated entry: %v", storage.ErrObservationUnproven, epoch, err)
	}
	return entry, nil
}

// suffixHeadShard is the head's own state of the observed shard, and the observation the replay's last round must be: the certified block the
// head's commit QC authenticated. A set that ends somewhere else cannot call the rest history.
func suffixHeadShard(head *abdrc.CommittedBlock, key basetypes.PartitionShardID) (*abdrc.ShardInfo, storage.ObservationInput, error) {
	out := storage.ObservationInput{}
	if head == nil || head.Block == nil {
		return nil, out, errors.New("the head is not a block")
	}
	for i := range head.ShardInfo {
		si := &head.ShardInfo[i]
		if si.Partition != key.PartitionID || si.Shard.Key() != key.ShardID {
			continue
		}
		if si.IR == nil || len(si.IR.BlockHash) != 32 || len(si.IR.Hash) != 32 {
			return nil, out, fmt.Errorf("the head carries no certified block of the observed shard %s - %s", key.PartitionID, key.ShardID)
		}
		out = storage.ObservationInput{RootEpoch: head.Block.Epoch, RootRound: head.Block.Round, ParentRound: head.Block.GetParentRound(),
			RootUCTime: head.Block.Timestamp, BlockHash: [32]byte(si.IR.BlockHash), StateRoot: [32]byte(si.IR.Hash), ShardRound: si.IR.RoundNumber}
		return si, out, nil
	}
	return nil, out, fmt.Errorf("the head names no state of the observed shard %s - %s", key.PartitionID, key.ShardID)
}

// sourceName names a source in a report without trusting it to have a name.
func sourceName(source SuffixSource) string {
	if named, ok := source.(interface{ Name() string }); ok {
		if name := named.Name(); name != "" {
			return name
		}
	}
	return fmt.Sprintf("%T", source)
}
