package seed

import (
	"bytes"
	"crypto"
	"fmt"

	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/proof"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/trustbase"
)

// RestorePin is the exact input `shard-node restore` consumes from a seed: the checkpoint's canonical UC and TR bytes and the BodyID of the
// checkpoint epoch's trust base.
type RestorePin struct {
	UC, TR    []byte
	RootEpoch uint64
	BodyID    [32]byte
	// Protocol is the deployment's protocol tuple the pin was verified under (HistoryProtocol).
	Protocol q3format.ProtocolConfig
}

// HistoryProtocol is the protocol tuple to verify a seed's activation bundles under: the deployment's, provisioned independently of the evidence,
// as a root selects it (#1511 final review B4). pinned is the tuple the operator pins (--utb-protocol-config-id); zero selects the same default a
// root started without a pin takes, the genesis's UTB tuple (the final-handoff rule). The genesis trust base does not commit the tuple, so the
// bundles never select it: every activation body carries the chain's tuple (q3format.BodyV3.Config), and the newest one must be the selected
// tuple, or the seed is refused. A deployment of any other profile (protocol revision 4) must pin it.
func HistoryProtocol(genesis *types.RootTrustBaseV1, pinned q3format.ProtocolConfig, bundles [][]byte) (q3format.ProtocolConfig, error) {
	var none q3format.ProtocolConfig
	if genesis == nil {
		return none, refuse("the genesis trust base (epoch 1) is required")
	}
	protocol := pinned
	if protocol == none {
		def, err := q3format.ConfigOf(genesis, q3format.Q3ConfigUTBFinal)
		if err != nil {
			return none, err
		}
		protocol = def
	}
	if len(bundles) == 0 {
		return protocol, nil // no activation is verified: every UTB tuple checks the genesis entry alike
	}
	_, env, err := activationproof.DecodeBundle(bundles[0])
	if err != nil {
		return none, refuse("activation bundle 1: %v", err)
	}
	if named := env.Links[len(env.Links)-1].Body.Config; named != protocol {
		how := "the deployment pins"
		if pinned == none {
			how = "pin the deployment's tuple with --utb-protocol-config-id; without a pin it is the default"
		}
		return none, refuse("the activation history is of protocol tuple %x (revision %d, vote codec %d), %s %x (revision %d, vote codec %d)",
			named.Identity(), named.Revision, named.VoteCodec, how, protocol.Identity(), protocol.Revision, protocol.VoteCodec)
	}
	return protocol, nil
}

// ResolveRestorePin resolves the restore pin of a verified seed BEFORE any validator state is touched. The BodyID of the checkpoint's root epoch is
// derived from authenticated history, never from a file the seed carries and never assumed to be epoch 1's:
//
//   - epoch 1: the hash of the genesis trust base (the node's own V1 pin rule), after checking that the genesis trust base is the one the pinned UTB
//     genesis entry was built from, if the pinned protocol tuple is one of a UTB deployment;
//   - a later epoch: the activation bundles (the roots' q3/bundle encoding, untrusted bytes) are verified from the genesis trust base by the same
//     lineage a signing authority builds, and the epoch's entry BodyID is that lineage's. The lineage's trust base for the epoch must also be the
//     one the seed's UTB history names (same members and weights), so the two authenticated histories agree. On a chain of the checkpoint profile
//     every activation is opened against its verified state at H (activationproof.OpenCheckpoint), and the seed's entry of the epoch must be the
//     opened history's, byte for byte.
//
// bundles must cover epochs 2..RootEpoch in order. protocol is the deployment's pinned tuple, or zero for the default (HistoryProtocol). On a chain of the
// checkpoint profile shardConf, this node's own full shard configuration, is required.
func ResolveRestorePin(v *Verified, genesis *types.RootTrustBaseV1, protocol q3format.ProtocolConfig, bundles [][]byte, shardConf *types.PartitionDescriptionRecord) (*RestorePin, error) {
	if uint64(len(bundles))+1 > v.UC.GetRootEpoch() {
		return nil, refuse("unexpected activation beyond the checkpoint epoch")
	}
	return resolveRestorePin(v, genesis, protocol, func(epoch uint64) ([]byte, error) {
		if epoch-2 >= uint64(len(bundles)) {
			return nil, refuse("missing activation for epoch %d", epoch)
		}
		return bundles[epoch-2], nil
	}, shardConf, nil, nil)
}

func resolveRestorePin(v *Verified, genesis *types.RootTrustBaseV1, protocol q3format.ProtocolConfig, source activationSource, shardConf *types.PartitionDescriptionRecord, save func(uint64, []byte) error, prefix *verifiedPrefix) (*RestorePin, error) {
	epoch := v.UC.GetRootEpoch()
	if genesis == nil || genesis.Epoch != 1 {
		return nil, refuse("the genesis trust base (epoch 1) is required")
	}
	var current [][]byte
	if epoch > 1 {
		raw, err := source(epoch)
		if err != nil {
			return nil, err
		}
		current = [][]byte{raw}
	}
	protocol, err := HistoryProtocol(genesis, protocol, current)
	if err != nil {
		return nil, err
	}
	if uint64(genesis.NetworkID) != uint64(v.Bundle.Network) {
		return nil, refuse("the genesis trust base is of network %d, the seed's is %d", genesis.NetworkID, v.Bundle.Network)
	}
	// in a UTB deployment the genesis trust base must be the one the pinned UTB genesis entry was built from
	if protocol.UTB() {
		want, err := utb.BuildUnsigned(nil, utb.FromProjection(genesis))
		if err != nil {
			return nil, refuse("the genesis trust base does not build a UTB genesis entry: %v", err)
		}
		wantID, err := want.EntryID()
		if err != nil {
			return nil, err
		}
		gotID, err := v.Bundle.Entries[0].EntryID()
		if err != nil {
			return nil, err
		}
		if wantID != gotID {
			return nil, refuse("the genesis trust base is not the one the pinned UTB genesis entry was built from")
		}
	}
	trEpoch := v.TR.Epoch
	// on a chain of the checkpoint profile every activation is opened against this node's own shard leaf: the local configuration names it, never the
	// seed's certificate, and the certificate must be of that shard
	if protocol.Checkpoint() {
		if shardConf == nil {
			return nil, refuse("a checkpoint of protocol revision 4 needs this node's own shard configuration (--full-shard-conf)")
		}
		if err := checkShardConf(shardConf, v.Bundle.Network, v.UC.GetPartitionID(), v.UC.GetShardID(), trEpoch, v.UC.ShardConfHash); err != nil {
			return nil, err
		}
	}
	if shardConf != nil && trEpoch > shardConf.Epoch && epoch == 1 {
		return nil, refuse("supply the configuration for shard epoch %d: the checkpoint is of root epoch 1, so no activation can lead from epoch %d to it", trEpoch, shardConf.Epoch)
	}
	pin := &RestorePin{UC: bytes.Clone(v.Files[TipUCFile]), TR: bytes.Clone(v.Files[TipTRFile]), RootEpoch: epoch, Protocol: protocol}
	if epoch == 1 {
		// whatever the deployment's profile, the checkpoint must verify against the supplied native genesis trust base itself
		if err := quorumweight.VerifyUC(v.UC, genesis, crypto.SHA256, v.UC.GetPartitionID(), v.UC.GetShardID(), v.UC.ShardConfHash); err != nil {
			return nil, refuse("the checkpoint does not verify against the supplied genesis trust base: %v", err)
		}
		raw, err := genesis.Hash(crypto.SHA256)
		if err != nil {
			return nil, err
		}
		copy(pin.BodyID[:], raw)
		return pin, nil
	}
	lin, err := activationproof.NewPinnedLineage(genesis, protocol)
	if err != nil {
		return nil, refuse("starting the history from the genesis trust base: %v", err)
	}
	var path *shardPath
	if shardConf != nil && trEpoch > shardConf.Epoch {
		path, err = newShardPath(shardConf, trEpoch)
		if err != nil {
			return nil, err
		}
	}
	partition, shard := v.UC.GetPartitionID(), v.UC.GetShardID()
	if protocol.Checkpoint() {
		partition, shard = shardConf.PartitionID, shardConf.ShardID // checked against the certificate above
	}
	if prefix != nil && protocol.Checkpoint() {
		lin, path = prefix.resume(v, lin, path)
	}
	var pending *verifiedPrefix
	for e := lin.Tip() + 1; e <= epoch; e++ {
		raw := current[0]
		if e < epoch {
			raw, err = source(e)
			if err != nil {
				return nil, err
			}
		}
		prev := lin
		next, step, err := lin.Extend(raw)
		if err != nil {
			return nil, refuse("activation bundle %d does not verify from the genesis: %v", e-1, err)
		}
		if step.Epoch != e || step.Replay {
			return nil, refuse("expected activation for epoch %d, got %d", e, step.Epoch)
		}
		lin = next
		// every amended handoff the restore relies on is opened, whether or not it changes the shard's configuration
		if err := activationproof.OpenCheckpoint(prev, step, partition, shard); err != nil {
			return nil, refuse("activation bundle %d: %v", e-1, err)
		}
		if path != nil && !path.done {
			err := path.advance(func(active []byte) ([]byte, *types.PartitionDescriptionRecord, error) {
				tr, err := activationproof.ShardTransition(prev, step, partition, shard, active)
				if err != nil {
					return nil, nil, err
				}
				return tr.NextConfHash, tr.Conf, nil
			})
			if err != nil {
				return nil, err
			}
		}
		if save != nil && e < epoch {
			if err := save(e, raw); err != nil {
				return nil, fmt.Errorf("saving verified activation for epoch %d: %w", e, err)
			}
		}
		if prefix != nil && protocol.Checkpoint() && e+1 == epoch {
			pending = rememberPrefix(lin, path)
		}
		if e == epoch {
			pin.BodyID = step.Entry.BodyID()
		}
	}
	// the shard configuration the checkpoint's technical record names: carried from the supplied configuration through every verified activation
	// (the old committee's commit, the committed checkpoint against the active configuration, the committed candidate), and compared with the UC
	if path != nil {
		h, err := path.result()
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(h, v.UC.ShardConfHash) {
			return nil, refuse("the checkpoint certifies another shard configuration than the one the verified activations lead to at shard epoch %d", trEpoch)
		}
	}
	// the two authenticated histories must agree on the committee of the checkpoint's epoch
	tb, err := lin.Trust(epoch)
	if err != nil {
		return nil, err
	}
	var entry *types.RootTrustBaseV2
	for _, e := range v.Bundle.Entries {
		if e.Epoch == epoch {
			entry = e
		}
	}
	if entry == nil {
		return nil, refuse("the seed's history has no entry for epoch %d", epoch)
	}
	if err := sameCommittee(tb, entry); err != nil {
		return nil, err
	}
	// on a chain of the checkpoint profile the seed's signed entry of the epoch must be exactly the one the opened history holds, commitment included
	if protocol.Checkpoint() {
		have, err := lin.History().UTBEntry(epoch)
		if err != nil {
			return nil, err
		}
		want, err := have.SigBytes()
		if err != nil {
			return nil, err
		}
		got, err := entry.SigBytes()
		if err != nil || !bytes.Equal(want, got) {
			return nil, refuse("the seed's trust-base entry of epoch %d is not the one the opened activation history holds", epoch)
		}
	}
	if pending != nil && (prefix.lineage == nil || pending.lineage.Tip() > prefix.lineage.Tip()) {
		*prefix = *pending
	}
	return pin, nil
}

// A watch run may reuse only a previously opened prefix of the same signed
// UTB chain. Always re-open the activation inside the new snapshot itself.
type verifiedPrefix struct {
	lineage *activationproof.Lineage
	path    *shardPath
}

func rememberPrefix(lin *activationproof.Lineage, path *shardPath) *verifiedPrefix {
	p := &verifiedPrefix{lineage: lin}
	if path != nil {
		copy := *path
		p.path = &copy
	}
	return p
}

func (p *verifiedPrefix) resume(v *Verified, lin *activationproof.Lineage, path *shardPath) (*activationproof.Lineage, *shardPath) {
	if p.lineage == nil || p.lineage.Tip() >= v.UC.GetRootEpoch() ||
		p.lineage.History().Protocol() != lin.History().Protocol() {
		return lin, path
	}
	epoch := p.lineage.Tip()
	if epoch > uint64(len(v.Bundle.Entries)) {
		return lin, path
	}
	entry, err := p.lineage.History().UTBEntry(epoch)
	if err != nil {
		return lin, path
	}
	id, err := entry.EntryID()
	if err != nil {
		return lin, path
	}
	got, err := v.Bundle.Entries[epoch-1].EntryID()
	if err != nil || got != id {
		return lin, path
	}
	if path != nil {
		if p.path == nil || p.path.target > path.target {
			return lin, path
		}
		path.active = p.path.active
		path.done = p.path.done && path.target == p.path.target
	}
	return p.lineage, path
}

func sameCommittee(tb *types.RootTrustBaseV1, e *types.RootTrustBaseV2) error {
	if len(tb.RootNodes) != len(e.RootNodes) || tb.QuorumThreshold != e.QuorumThreshold {
		return refuse("the activation history and the seed's trust-base history disagree on the committee of epoch %d", e.Epoch)
	}
	for _, a := range tb.RootNodes {
		ok := false
		for _, b := range e.RootNodes {
			if a.NodeID == b.NodeID && a.Stake == b.Stake && bytes.Equal(a.SigKey, b.SigKey) {
				ok = true
			}
		}
		if !ok {
			return refuse("the activation history and the seed's trust-base history disagree on member %s of epoch %d", a.NodeID, e.Epoch)
		}
	}
	return nil
}

// confStep is one verified activation, as the shard sees it: given the configuration hash active before it, the hash certified from it and the
// activated configuration of a coupled change (nil for a root-only change, which keeps the configuration).
type confStep func(active []byte) (next []byte, conf *types.PartitionDescriptionRecord, err error)

// shardPath consumes each transition while its proof is in hand. Keeping
// callbacks for a later pass would retain every historical snapshot.
type shardPath struct {
	active        []byte
	start, target uint64
	done          bool
}

func newShardPath(supplied *types.PartitionDescriptionRecord, target uint64) (*shardPath, error) {
	active, err := supplied.Hash(crypto.SHA256)
	if err != nil {
		return nil, refuse("hashing the supplied shard configuration: %v", err)
	}
	return &shardPath{active: active, start: supplied.Epoch, target: target}, nil
}

func (p *shardPath) advance(step confStep) error {
	next, conf, err := step(p.active)
	if err != nil {
		return refuse("the shard transition does not verify: %v", err)
	}
	p.active = next
	p.done = conf != nil && conf.Epoch == p.target
	return nil
}

func (p *shardPath) result() ([]byte, error) {
	if p.done {
		return p.active, nil
	}
	return nil, refuse("supply the configuration for shard epoch %d: the verified activations lead from the supplied epoch %d to no such epoch", p.target, p.start)
}
