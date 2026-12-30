package storage

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"slices"

	"go.etcd.io/bbolt"

	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The output of a final handoff record H (#1511, ruling 5) is what its installation derives: the successor epoch's genesis and the configurations
// in effect at the activation round. The final check of H derives it before any root votes for the block. It is staged by branch, under
// the successor epoch and the state root of H's block, and promoted with H's canonical checkpoint, which the store captures only when H is
// final. The installation derives the output again and compares it with what this root derived for the H state root it installs, which the
// old committee's commit authenticates: the promoted output, or, where this root never captured H (it missed H's finality, restarted, and
// installs a peer's package), the one it staged for that root. A difference is a local conflict (the configurations changed between the vote
// and the install, or a derivation is not deterministic), and the root stops there.
//
// The genesis names H's state root, its record and the successor body, so the staged output of one root is the output of every branch with
// that root. An output staged for another root is a branch that did not commit, and checks nothing. A root that never executed H (a fresh
// joiner) has nothing for the root, and its installation is checked as before.
var (
	keyHandoffOutputStaged = []byte("handoff/output-staged/")
	keyHandoffOutput       = []byte("handoff/output/")
)

// SuccessorOutput is the digest of an installation's output: the genesis ID and, by partition and shard, each configuration in effect at the
// activation round.
func SuccessorOutput(genesisID []byte, configs map[types.PartitionShardID]*types.PartitionDescriptionRecord, hashAlg crypto.Hash) ([]byte, error) {
	if len(genesisID) != 32 || len(configs) == 0 {
		return nil, ErrHandoffRecord
	}
	keys := make([]types.PartitionShardID, 0, len(configs))
	for k := range configs {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b types.PartitionShardID) int {
		return cmp.Or(cmp.Compare(a.PartitionID, b.PartitionID), cmp.Compare(a.ShardID, b.ShardID))
	})
	h := sha256.New()
	h.Write([]byte("UNICITY_HANDOFF_OUTPUT\x00\x01"))
	h.Write(genesisID)
	var n [8]byte
	for _, k := range keys {
		conf := configs[k]
		if conf == nil {
			return nil, ErrHandoffRecord
		}
		digest, err := trust.CanonicalPDR(conf).Hash(hashAlg)
		if err != nil {
			return nil, err
		}
		binary.BigEndian.PutUint64(n[:], uint64(k.PartitionID))
		h.Write(n[:])
		binary.BigEndian.PutUint64(n[:], uint64(len(k.ShardID)))
		h.Write(n[:])
		h.Write([]byte(k.ShardID))
		h.Write(digest)
	}
	return h.Sum(nil), nil
}

func outputKey(prefix []byte, epoch uint64, root []byte) []byte {
	key := make([]byte, 0, len(prefix)+8+len(root))
	key = append(key, prefix...)
	key = binary.BigEndian.AppendUint64(key, epoch)
	return append(key, root...)
}

// StageHandoffOutput stages the output the final check derived for the block with state root `root` that orders the handoff into `epoch`.
// The same root with another output is a local conflict. After the promotion nothing more is staged for the epoch.
func (db BoltDB) StageHandoffOutput(epoch uint64, root, output []byte) error {
	if epoch < 2 || len(root) != 32 || len(output) != 32 {
		return ErrHandoffRecord
	}
	return db.updateBoundaryValue(bucketMetadata, outputKey(keyHandoffOutputStaged, epoch, root), func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketMetadata)
		if b == nil {
			return ErrHandoffRecord
		}
		if b.Get(outputKey(keyHandoffOutput, epoch, nil)) != nil {
			return nil
		}
		key := outputKey(keyHandoffOutputStaged, epoch, root)
		if existing := b.Get(key); existing != nil && !bytes.Equal(existing, output) {
			return fmt.Errorf("%w: the handoff into epoch %d derives two outputs from one state", ErrHandoffRecord, epoch)
		}
		return b.Put(key, output)
	})
}

// HandoffOutput is the promoted output of the handoff into epoch and the state root of the H it was promoted with, or nil.
func (db BoltDB) HandoffOutput(epoch uint64) (root, output []byte, err error) {
	err = db.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketMetadata)
		if b == nil {
			return ErrHandoffRecord
		}
		if v := b.Get(outputKey(keyHandoffOutput, epoch, nil)); v != nil {
			if len(v) != 64 {
				return fmt.Errorf("%w: a promoted handoff output of %d bytes", ErrHandoffRecord, len(v))
			}
			root, output = bytes.Clone(v[:32]), bytes.Clone(v[32:])
		}
		return nil
	})
	return root, output, err
}

// StagedHandoffOutput is the output staged for the handoff into epoch from the H state root `root`, or nil.
func (db BoltDB) StagedHandoffOutput(epoch uint64, root []byte) ([]byte, error) {
	if len(root) != 32 {
		return nil, ErrHandoffRecord
	}
	var out []byte
	err := db.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketMetadata)
		if b == nil {
			return ErrHandoffRecord
		}
		out = bytes.Clone(b.Get(outputKey(keyHandoffOutputStaged, epoch, root)))
		return nil
	})
	return out, err
}

// promoteHandoffOutput runs in the transaction that stores the checkpoint of the handoff into epoch, whose block has state root `root`: the
// output staged for that root becomes the epoch's, kept with the root, and every other staged output of the epoch, from branches that did not
// commit, goes.
func promoteHandoffOutput(b metadataBucket, epoch uint64, root []byte) error {
	prefix := outputKey(keyHandoffOutputStaged, epoch, nil)
	var staged []byte
	var drop [][]byte
	c := b.Cursor()
	for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
		if bytes.Equal(k[len(prefix):], root) {
			staged = bytes.Clone(v)
		}
		drop = append(drop, bytes.Clone(k))
	}
	for _, k := range drop {
		if err := b.Delete(k); err != nil {
			return err
		}
	}
	if staged == nil || len(root) != 32 || b.Get(outputKey(keyHandoffOutput, epoch, nil)) != nil {
		return nil
	}
	return b.Put(outputKey(keyHandoffOutput, epoch, nil), append(bytes.Clone(root), staged...))
}

// handoffOutputs is the store of what this root derived at H.
type handoffOutputs interface {
	HandoffOutput(uint64) ([]byte, []byte, error)
	StagedHandoffOutput(uint64, []byte) ([]byte, error)
}

// checkInstalledOutput compares the output an installation derived with the one this root derived for the authenticated H state root `root`:
// the promoted one, which must be of that root, or else the one staged for it. With neither this root derived nothing for that H.
func (x *BlockStore) checkInstalledOutput(genesisID []byte, epoch, start uint64, root []byte) error {
	store, ok := x.storage.(handoffOutputs)
	if !ok {
		return nil
	}
	promotedRoot, derived, err := store.HandoffOutput(epoch)
	if err != nil {
		return err
	}
	if derived != nil && !bytes.Equal(promotedRoot, root) {
		return fmt.Errorf("%w: this root captured the handoff into epoch %d at state root %X, the installation's is %X", ErrHandoffRecord, epoch,
			promotedRoot, root)
	}
	if derived == nil {
		if derived, err = store.StagedHandoffOutput(epoch, root); err != nil || derived == nil {
			return err
		}
	}
	configs, err := x.orchestration.ShardConfigs(start)
	if err != nil {
		return err
	}
	installed, err := SuccessorOutput(genesisID, configs, x.hash)
	if err != nil {
		return err
	}
	if !bytes.Equal(installed, derived) {
		return fmt.Errorf("%w: the installation of epoch %d derives another output than the one this root voted for at H", ErrHandoffRecord, epoch)
	}
	return nil
}
