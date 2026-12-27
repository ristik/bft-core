// Package archivewiring publishes journal-certified execution records to the
// bounded archive store and configured replica peers.
package archivewiring

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
	"github.com/unicitynetwork/bft-core/evm/engineapi"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	"github.com/unicitynetwork/bft-go-base/types"
)

var ErrUncertified = errors.New("archive wiring: no certified association")
var ErrBinding = errors.New("archive wiring: certified block binding invalid")

// ContextFrom binds archive keys to the node's checked deployment and complete
// canonical execution configuration bytes, never to a peer-supplied identity.
func ContextFrom(c configuredprogress.Context, identity []byte) (archive.Context, error) {
	proof := c.Record.Registry
	var out archive.Context
	out.NetworkID, out.PartitionID, out.ShardID = c.Record.NetworkID, c.Record.PartitionID, c.Record.ShardID
	out.ShardEpoch, out.RootEpoch = proof.ShardEpoch, proof.RootEpoch
	if len(c.Record.FullShardConfHash) != 32 {
		return archive.Context{}, archive.ErrInvalid
	}
	copy(out.FullShardConfHash[:], c.Record.FullShardConfHash)
	copy(out.RegistryAddress[:], proof.RegistryAddress[:])
	copy(out.RegistryCodeHash[:], proof.RegistryCodeHash[:])
	copy(out.GenesisCommitment[:], proof.GenesisCommitment[:])
	copy(out.EVMGenesisHash[:], proof.EVMGenesisHash[:])
	return archive.WithIdentity(out, archive.RawIdentity(identity))
}

// FromJournal rechecks the two certificate roles and reconstructs the exact
// execution bytes. With an adapter it also rechecks the parent witness and
// canonical root input before local publication. A replica may omit that
// time-limited witness read: its own journal admitted the candidate through
// CheckBlockBinding before certification. It still compares every archive byte
// with the authenticated local journal association.
func FromJournal(ctx context.Context, c configuredprogress.Context, subject archive.Context, adapter *engineapi.Adapter, e configuredprogress.JournalEntry) (archive.Request, *archive.Record, error) {
	if !e.Certified || e.ResultingUC == nil || e.ResultingTR == nil || e.Candidate.AuthorizingUC == nil || e.Candidate.AuthorizingTR == nil {
		return archive.Request{}, nil, ErrUncertified
	}
	// The resulting pair the archive representation carries: the selected one if this journal adopted another valid representation of the block (bft-core#876: the journal's own
	// association is untouched), else the association itself. Both go through the same checks below.
	resultUC, resultTR := e.ResultingUC, e.ResultingTR
	if e.Archive != nil {
		resultUC, resultTR = e.Archive.UC, e.Archive.TR
	}
	b := e.Candidate
	if len(b.Hash) != 32 || len(b.StateRoot) != 32 || len(b.ParentHash) != 32 || len(b.ParentState) != 32 {
		return archive.Request{}, nil, ErrBinding
	}
	verifiedOriginal, err := rootinput.AuthenticateHistoricalObservationV2(ctx, c.Observation, b.AuthorizingUC, b.AuthorizingTR)
	if err != nil {
		return archive.Request{}, nil, fmt.Errorf("%w: original pair: %v", ErrBinding, err)
	}

	verifiedResult, err := rootinput.AuthenticateHistoricalObservationV2(ctx, c.Observation, resultUC, resultTR)
	if err != nil {
		return archive.Request{}, nil, fmt.Errorf("%w: resulting pair: %v", ErrBinding, err)
	}

	if resultUC.InputRecord.RoundNumber != b.Round || !bytes.Equal(resultUC.InputRecord.BlockHash, b.Hash) || !bytes.Equal(resultUC.InputRecord.Hash, b.StateRoot) || rootinput.CheckEpochCertificates(b.AuthorizingUC, resultUC) != nil || b.AuthorizingUC.GetRootEpoch() == resultUC.GetRootEpoch() && b.AuthorizingUC.GetRootRoundNumber() >= resultUC.GetRootRoundNumber() {
		return archive.Request{}, nil, ErrBinding
	}
	seal, err := shardnode.SealHash(b.AuthorizingUC)
	if err != nil {
		return archive.Request{}, nil, fmt.Errorf("%w: authorizing seal: %v", ErrBinding, err)
	}
	block := shardnode.Block{Number: b.Number, Hash: b.Hash, StateRoot: b.StateRoot, ParentHash: b.ParentHash, Raw: b.Raw, BlockSize: b.BlockSize, StateSize: b.StateSize}
	p := shardnode.RoundParams{Round: b.Round, Epoch: b.AuthorizingTR.Epoch, Timestamp: b.AuthorizingUC.UnicitySeal.Timestamp, SealHash: seal, Leader: b.AuthorizingTR.Leader, Parent: shardnode.BlockRef{Number: b.ParentNumber, Hash: b.ParentHash, StateRoot: b.ParentState}, AuthorizingCertificate: b.AuthorizingUC, AuthorizingTechnicalRecord: b.AuthorizingTR}
	if adapter != nil {
		if err := shardnode.RetryBlockBinding(adapter.HistoricalContext(ctx), func(ctx context.Context) error {
			return adapter.CheckBlockBinding(ctx, block, p)
		}); err != nil {
			if errors.Is(err, shardnode.ErrBlockBindingUnavailable) {
				return archive.Request{}, nil, err
			}
			return archive.Request{}, nil, fmt.Errorf("%w: %v", ErrBinding, err)
		}
	}
	header, body, root, companion, err := engineapi.ArchiveParts(block, b.AuthorizingUC.GetRootRoundNumber(), b.Round)
	if err != nil {
		return archive.Request{}, nil, fmt.Errorf("%w: %v", ErrBinding, err)
	}
	originalUC, err := types.Cbor.Marshal(b.AuthorizingUC)
	if err != nil {
		return archive.Request{}, nil, err
	}
	originalTR, err := types.Cbor.Marshal(b.AuthorizingTR)
	if err != nil {
		return archive.Request{}, nil, err
	}
	resultingUC, err := types.Cbor.Marshal(resultUC)
	if err != nil {
		return archive.Request{}, nil, err
	}
	resultingTR, err := types.Cbor.Marshal(resultTR)
	if err != nil {
		return archive.Request{}, nil, err
	}
	q := archive.Request{Context: subject}
	copy(q.BlockHash[:], b.Hash)
	rec := &archive.Record{Header: header, Body: body, CanonicalRootInput: root, OriginalUC: originalUC, OriginalTR: originalTR, ResultingUC: resultingUC, ResultingTR: resultingTR, Companion: companion}
	// Presence is fixed with the journal association. A late repair of a
	// missing preimage must not silently change a published archive manifest.
	originalQuality, resultingQuality := e.AuthorizingQuality, e.ResultingQuality
	if e.Archive != nil {
		originalQuality, resultingQuality = e.Archive.OriginalQuality, e.Archive.ResultingQuality
	}
	for _, field := range []struct {
		present bool
		key     string
		raw     []byte
	}{
		{originalQuality, archive.OriginalQualityPairKey, verifiedOriginal.TechnicalRecord().QualityPair},
		{resultingQuality, archive.ResultingQualityPairKey, verifiedResult.TechnicalRecord().QualityPair},
	} {
		if !field.present {
			continue
		}
		if len(field.raw) == 0 {
			return archive.Request{}, nil, archive.ErrUnavailable
		}
		if rec.Extensions == nil {
			rec.Extensions = make(map[string][]byte)
		}
		rec.Extensions[field.key] = bytes.Clone(field.raw)
	}
	var archivedBody gethtypes.Body
	if rlp.DecodeBytes(body, &archivedBody) != nil {
		return archive.Request{}, nil, ErrBinding
	}
	// Empty receipt tries are fully determined by the certified empty body, so
	// they can be retained without an RPC round trip. Nonempty lists are always
	// captured through ReceiptSource at publication time.
	if len(archivedBody.Transactions) == 0 {
		rec, err = WithReceiptList(rec, nil)
		if err != nil {
			return archive.Request{}, nil, err
		}
	}
	if _, err := archive.ManifestDigest(q, rec); err != nil {
		return archive.Request{}, nil, fmt.Errorf("%w: manifest: %v", ErrBinding, err)
	}
	return q, rec, nil
}
