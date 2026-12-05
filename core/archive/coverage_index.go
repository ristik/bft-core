package archive

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-go-base/types"
	bolt "go.etcd.io/bbolt"
)

const (
	coverageVersion = 2
	coverageRowSize = 32 + 8 + 32 + 1 // parent hash, height, record location hash and format
)

var ErrHistoryUnknown = errors.New("archive history unknown")

var (
	coverageMeta   = []byte("coverage-meta")
	coverageBlocks = []byte("coverage-blocks")
	coverageState  = []byte("state")
	coverageDirty  = []byte("dirty")
)

// CoverageView holds the selected immutable record and the coverage of its EVM
// ancestry from the same observation of the archive and its provenance.
type CoverageView struct {
	Request Request
	Record  *Record
	Height  uint64
	Missing uint64 // first missing height below or at the tip, zero for full coverage
	Partial bool   // positively marked as a certified-base archive
}

type coverageTip struct {
	Request []byte // canonical archived request, including the block hash
	Deploy  [32]byte
	Parent  [32]byte
	Seal    [32]byte // digest of the resulting UC, which binds the TR
	Height  uint64
	Epoch   uint64
	Round   uint64
	V2      bool
}

type coverageSummary struct {
	Version int
	Stamp   [32]byte
	Legacy  bool
	Tip     coverageTip
	Gap     [32]byte
	Missing uint64
}

// deploymentKey keeps coverage scoped across handoffs without mixing records
// from different deployments. The two epochs and shard configuration can rotate.
func deploymentKey(q Request) [32]byte {
	q.Context.RootEpoch, q.Context.ShardEpoch = 0, 0
	q.Context.FullShardConfHash = [32]byte{1}
	q.BlockHash = [32]byte{1}
	b, _ := EncodeRequest(q) // only called with a validated archive request
	return sha256.Sum256(b)
}

func coverageBlockKey(deploy, hash [32]byte) [64]byte {
	var key [64]byte
	copy(key[:32], deploy[:])
	copy(key[32:], hash[:])
	return key
}

// describeCoverageRecord requires the stored result to name this header and
// its technical record. The seed then authenticates the selected tip and its
// linked header ancestry independently of the order the files arrived in.
func describeCoverageRecord(q Request, rec *Record) (coverageTip, error) {
	var h gethtypes.Header
	if rlp.DecodeBytes(rec.Header, &h) != nil || h.Number == nil || !h.Number.IsUint64() || h.Number.Sign() == 0 {
		return coverageTip{}, nil
	}
	var uc types.UnicityCertificate
	var tr certification.TechnicalRecord
	if types.Cbor.Unmarshal(rec.ResultingUC, &uc) != nil || uc.InputRecord == nil || uc.UnicitySeal == nil ||
		uc.UnicityTreeCertificate == nil || !bytes.Equal(uc.InputRecord.BlockHash, q.BlockHash[:]) ||
		len(uc.TRHash) != 32 || len(uc.ShardConfHash) != 32 ||
		uc.UnicitySeal.NetworkID != q.Context.NetworkID || uc.GetPartitionID() != q.Context.PartitionID ||
		!bytes.Equal(uc.GetShardID().Bytes(), q.Context.ShardID.Bytes()) ||
		types.Cbor.Unmarshal(rec.ResultingTR, &tr) != nil || tr.IsValid() != nil || tr.HashMatches(uc.TRHash) != nil {
		return coverageTip{}, nil
	}
	raw, err := EncodeRequest(q)
	return coverageTip{Request: raw, Deploy: deploymentKey(q), Parent: h.ParentHash, Seal: sha256.Sum256(rec.ResultingUC),
		Height: h.Number.Uint64(), Epoch: uc.GetRootEpoch(), Round: uc.GetRootRoundNumber(), V2: HasReceiptList(rec)}, err
}

func indexCoverageRecord(blocks *bolt.Bucket, q Request, rec *Record) (coverageTip, error) {
	tip, err := describeCoverageRecord(q, rec)
	if err != nil || len(tip.Request) == 0 {
		return tip, err
	}
	key := coverageBlockKey(tip.Deploy, q.BlockHash)
	return tip, blocks.Put(key[:], coverageRow(tip.Parent, tip.Height, tip.Request, tip.V2))
}

func coverageRow(parent [32]byte, height uint64, request []byte, v2 bool) []byte {
	row := make([]byte, coverageRowSize)
	copy(row, parent[:])
	binary.BigEndian.PutUint64(row[32:40], height)
	location := sha256.Sum256(request)
	copy(row[40:], location[:])
	if v2 {
		row[coverageRowSize-1] = 1
	}
	return row
}

func parentLocation(tx *bolt.Tx, s coverageSummary) (string, error) {
	if s.Missing != 0 || s.Tip.Height <= 1 {
		return "", nil
	}
	key := coverageBlockKey(s.Tip.Deploy, s.Tip.Parent)
	row := tx.Bucket(coverageBlocks).Get(key[:])
	if len(row) != coverageRowSize || binary.BigEndian.Uint64(row[32:40]) != s.Tip.Height-1 {
		return "", ErrHistoryUnknown
	}
	name := hex.EncodeToString(row[40 : coverageRowSize-1])
	if row[coverageRowSize-1] == 1 {
		name = "v2-" + name
	}
	return name, nil
}

func (tip coverageTip) newerThan(other coverageTip) bool {
	switch {
	case len(tip.Request) == 0:
		return false
	case len(other.Request) == 0:
		return true
	case tip.V2 != other.V2:
		return tip.V2
	case tip.Epoch != other.Epoch:
		return tip.Epoch > other.Epoch
	case tip.Round != other.Round:
		return tip.Round > other.Round
	default:
		// Prefer a stable representation when rank ties.
		return bytes.Compare(tip.Request, other.Request) < 0
	}
}

// extendCoverage follows only index rows. The usual append carries forward the
// previous tip's result. Filling a gap starts the lookup at that gap.
func (s *coverageSummary) extendCoverage(blocks *bolt.Bucket, q Request, hash [32]byte, height uint64, previous coverageSummary) {
	for height > 0 {
		if height == previous.Tip.Height && previous.Tip.Deploy == s.Tip.Deploy && len(previous.Tip.Request) >= len(hash) &&
			bytes.Equal(previous.Tip.Request[len(previous.Tip.Request)-len(hash):], hash[:]) {
			if previous.Missing == 0 || previous.Gap == ([32]byte{}) {
				s.Gap, s.Missing = previous.Gap, previous.Missing
				return
			}
			hash, height = previous.Gap, previous.Missing
		}
		key := coverageBlockKey(s.Tip.Deploy, hash)
		row := blocks.Get(key[:])
		if len(row) != coverageRowSize || binary.BigEndian.Uint64(row[32:40]) != height {
			s.Gap, s.Missing = hash, height
			return
		}
		copy(hash[:], row[:32])
		height--
	}
	if hash != q.Context.EVMGenesisHash {
		s.Gap, s.Missing = [32]byte{}, 1
		return
	}
	s.Gap, s.Missing = [32]byte{}, 0
}

func updateCoverage(tx *bolt.Tx, s *coverageSummary, items []staged) error {
	previous := *s
	blocks := tx.Bucket(coverageBlocks)
	var tipHash [32]byte
	for _, it := range items {
		if !it.index {
			continue
		}
		candidate, err := indexCoverageRecord(blocks, it.q, it.rec)
		if err != nil {
			return err
		}
		if candidate.newerThan(s.Tip) {
			s.Tip, tipHash = candidate, it.q.BlockHash
		}
	}
	if len(s.Tip.Request) == 0 {
		return nil
	}
	q, err := DecodeRequest(s.Tip.Request)
	if err != nil {
		return err
	}
	if tipHash != ([32]byte{}) {
		s.extendCoverage(blocks, q, tipHash, s.Tip.Height, previous)
	} else if s.Missing != 0 && s.Gap != ([32]byte{}) {
		s.extendCoverage(blocks, q, s.Gap, s.Missing, coverageSummary{})
	}
	return nil
}

func makeCoverageBuckets(tx *bolt.Tx) error {
	if _, err := tx.CreateBucketIfNotExists(coverageMeta); err != nil {
		return err
	}
	_, err := tx.CreateBucketIfNotExists(coverageBlocks)
	return err
}

func readCoverageSummary(tx *bolt.Tx) (coverageSummary, error) {
	var s coverageSummary
	m := tx.Bucket(coverageMeta)
	if m == nil || m.Get(coverageDirty) != nil || tx.Bucket(coverageBlocks) == nil {
		return s, ErrHistoryUnknown
	}
	data := m.Get(coverageState)
	if len(data) > 2*MaxRequestBytes || json.Unmarshal(data, &s) != nil || s.Version != coverageVersion {
		return coverageSummary{}, ErrHistoryUnknown
	}
	return s, nil
}

func writeCoverageSummary(tx *bolt.Tx, s coverageSummary) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	m := tx.Bucket(coverageMeta)
	if err := m.Put(coverageState, data); err != nil {
		return err
	}
	return m.Delete(coverageDirty)
}

func verifyIndexedTip(s coverageSummary, q Request, rec *Record) error {
	tip, err := describeCoverageRecord(q, rec)
	if err != nil || tip.Height != s.Tip.Height || tip.Parent != s.Tip.Parent || tip.Deploy != s.Tip.Deploy || tip.Seal != s.Tip.Seal ||
		tip.V2 != s.Tip.V2 || s.Missing > s.Tip.Height {
		return fmt.Errorf("%w: indexed tip does not match the stored record", ErrHistoryUnknown)
	}
	return nil
}
