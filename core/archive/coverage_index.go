package archive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-go-base/types"
	bolt "go.etcd.io/bbolt"
)

const (
	coverageVersion = 3
	coverageRowSize = 32 + 8 + 32 + 1 // parent hash, height, record location hash and format
	tipRankSize     = 1 + 8 + 8       // record format, root epoch and root round
	tipValueSize    = 8 + 32 + 32     // height, parent hash and resulting UC digest
)

var ErrHistoryUnknown = errors.New("archive history unknown")

var (
	coverageMeta   = []byte("coverage-meta")
	coverageBlocks = []byte("coverage-blocks")
	coverageTips   = []byte("coverage-tips")
	coverageState  = []byte("state")
	coverageDirty  = []byte("dirty")
)

// Coverage maintains and reads the archive's ancestry index. The caller
// supplies the decoder for the execution header format carried by the records.
type Coverage struct {
	DecodeHeader func([]byte) (height uint64, parent [32]byte, err error)
}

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

// describeRecord requires the stored result to name this header and
// its technical record. The seed then authenticates the selected tip and its
// linked header ancestry independently of the order the files arrived in.
func (c Coverage) describeRecord(q Request, rec *Record) (coverageTip, error) {
	height, parent, err := c.DecodeHeader(rec.Header)
	if err != nil || height == 0 {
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
	return coverageTip{Request: raw, Deploy: deploymentKey(q), Parent: parent, Seal: sha256.Sum256(rec.ResultingUC),
		Height: height, Epoch: uc.GetRootEpoch(), Round: uc.GetRootRoundNumber(), V2: HasReceiptList(rec)}, err
}

func (c Coverage) indexRecord(tx *bolt.Tx, q Request, rec *Record) (coverageTip, error) {
	tip, err := c.describeRecord(q, rec)
	if err != nil || len(tip.Request) == 0 {
		return tip, err
	}
	key := coverageBlockKey(tip.Deploy, q.BlockHash)
	if err := tx.Bucket(coverageBlocks).Put(key[:], coverageRow(tip.Parent, tip.Height, tip.Request, tip.V2)); err != nil {
		return coverageTip{}, err
	}
	var value [tipValueSize]byte
	binary.BigEndian.PutUint64(value[:8], tip.Height)
	copy(value[8:40], tip.Parent[:])
	copy(value[40:], tip.Seal[:])
	return tip, tx.Bucket(coverageTips).Put(tip.rankKey(), value[:])
}

// rankKey sorts in the same order as newerThan. A bounded publisher can skip
// records above its height limit without opening them or scanning old heights.
func (tip coverageTip) rankKey() []byte {
	key := make([]byte, tipRankSize, tipRankSize+len(tip.Request))
	if !tip.V2 {
		key[0] = 1
	}
	binary.BigEndian.PutUint64(key[1:9], ^tip.Epoch)
	binary.BigEndian.PutUint64(key[9:17], ^tip.Round)
	return append(key, tip.Request...)
}

func bestTipInRange(ctx context.Context, tips *bolt.Bucket, minHeight, maxHeight uint64) (coverageTip, error) {
	cursor := tips.Cursor()
	for key, value := cursor.First(); key != nil; key, value = cursor.Next() {
		if err := ctx.Err(); err != nil {
			return coverageTip{}, err
		}
		if len(key) <= tipRankSize || key[0] > 1 || len(value) != tipValueSize {
			return coverageTip{}, ErrHistoryUnknown
		}
		height := binary.BigEndian.Uint64(value[:8])
		if height < minHeight || height > maxHeight {
			continue
		}
		return coverageTip{
			Request: bytes.Clone(key[tipRankSize:]), Height: height,
			Parent: [32]byte(value[8:40]), Seal: [32]byte(value[40:]),
			V2: key[0] == 0, Epoch: ^binary.BigEndian.Uint64(key[1:9]), Round: ^binary.BigEndian.Uint64(key[9:17]),
		}, nil
	}
	return coverageTip{}, ErrUnavailable
}

func (s *coverageSummary) selectTip(ctx context.Context, tx *bolt.Tx, minHeight, maxHeight uint64) error {
	if len(s.Tip.Request) == 0 || minHeight > maxHeight {
		return ErrUnavailable
	}
	if s.Tip.Height >= minHeight && s.Tip.Height <= maxHeight {
		return nil
	}
	tip, err := bestTipInRange(ctx, tx.Bucket(coverageTips), minHeight, maxHeight)
	if err != nil {
		return err
	}
	q, err := DecodeRequest(tip.Request)
	if err != nil {
		return ErrHistoryUnknown
	}
	tip.Deploy = deploymentKey(q)
	blocks := tx.Bucket(coverageBlocks)
	if tip.Deploy == s.Tip.Deploy && tip.Height < s.Tip.Height && tip.Height > s.Missing {
		// If the selected tip is an ancestor above the summary's first gap,
		// inherit that coverage after walking back only to the selected height.
		hash := s.Tip.Parent
		for height := s.Tip.Height - 1; height > tip.Height; height-- {
			if err := ctx.Err(); err != nil {
				return err
			}
			hash, _ = indexedParent(blocks, tip.Deploy, hash, height)
			if hash == ([32]byte{}) {
				break
			}
		}
		if hash == q.BlockHash {
			s.Tip = tip
			return nil
		}
	}
	s.Tip = tip
	return s.extendCoverage(ctx, blocks, q, q.BlockHash, tip.Height, coverageSummary{})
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

func indexedParent(blocks *bolt.Bucket, deploy, hash [32]byte, height uint64) ([32]byte, bool) {
	key := coverageBlockKey(deploy, hash)
	row := blocks.Get(key[:])
	if len(row) != coverageRowSize || binary.BigEndian.Uint64(row[32:40]) != height {
		return [32]byte{}, false
	}
	return [32]byte(row[:32]), true
}

// extendCoverage follows only index rows. The usual append carries forward the
// previous tip's result. Filling a gap starts the lookup at that gap.
func (s *coverageSummary) extendCoverage(ctx context.Context, blocks *bolt.Bucket, q Request, hash [32]byte, height uint64, previous coverageSummary) error {
	for height > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		if height == previous.Tip.Height && previous.Tip.Deploy == s.Tip.Deploy && len(previous.Tip.Request) >= len(hash) &&
			bytes.Equal(previous.Tip.Request[len(previous.Tip.Request)-len(hash):], hash[:]) {
			if previous.Missing == 0 || previous.Gap == ([32]byte{}) {
				s.Gap, s.Missing = previous.Gap, previous.Missing
				return nil
			}
			hash, height = previous.Gap, previous.Missing
		}
		parent, ok := indexedParent(blocks, s.Tip.Deploy, hash, height)
		if !ok {
			s.Gap, s.Missing = hash, height
			return nil
		}
		hash = parent
		height--
	}
	if hash != q.Context.EVMGenesisHash {
		s.Gap, s.Missing = [32]byte{}, 1
		return nil
	}
	s.Gap, s.Missing = [32]byte{}, 0
	return nil
}

func (c Coverage) update(tx *bolt.Tx, s *coverageSummary, items []staged) error {
	previous := *s
	blocks := tx.Bucket(coverageBlocks)
	var tipHash [32]byte
	for _, it := range items {
		if !it.index {
			continue
		}
		candidate, err := c.indexRecord(tx, it.q, it.rec)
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
		return s.extendCoverage(context.Background(), blocks, q, tipHash, s.Tip.Height, previous)
	} else if s.Missing != 0 && s.Gap != ([32]byte{}) {
		return s.extendCoverage(context.Background(), blocks, q, s.Gap, s.Missing, coverageSummary{})
	}
	return nil
}

func makeCoverageBuckets(tx *bolt.Tx) error {
	for _, name := range [][]byte{coverageMeta, coverageBlocks, coverageTips} {
		if _, err := tx.CreateBucketIfNotExists(name); err != nil {
			return err
		}
	}
	return nil
}

func readCoverageSummary(tx *bolt.Tx) (coverageSummary, error) {
	var s coverageSummary
	m := tx.Bucket(coverageMeta)
	if m == nil || m.Get(coverageDirty) != nil || tx.Bucket(coverageBlocks) == nil || tx.Bucket(coverageTips) == nil {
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

func (c Coverage) verifyIndexedTip(s coverageSummary, q Request, rec *Record) error {
	tip, err := c.describeRecord(q, rec)
	if err != nil || tip.Height != s.Tip.Height || tip.Parent != s.Tip.Parent || tip.Deploy != s.Tip.Deploy || tip.Seal != s.Tip.Seal ||
		tip.V2 != s.Tip.V2 || tip.Epoch != s.Tip.Epoch || tip.Round != s.Tip.Round || s.Missing > s.Tip.Height {
		return fmt.Errorf("%w: indexed tip does not match the stored record", ErrHistoryUnknown)
	}
	return nil
}
