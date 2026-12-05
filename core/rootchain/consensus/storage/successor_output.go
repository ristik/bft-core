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

	"github.com/unicitynetwork/bft-go-base/types"
)

// The output of a final handoff record H (#1511, ruling 5) is what its installation derives: the successor epoch's genesis and the configurations
// in effect at the activation round. The final check of H derives it before any root votes for the block. It is staged by branch, under
// the successor epoch and the state root of H's block, and promoted with H's canonical checkpoint, which the store captures only when H is
// final. The installation derives the output again from H's committed bytes and must find the promoted one: a difference is a local
// conflict (the configurations changed between the vote and the install, or a derivation is not deterministic), and the root stops there.
//
// The genesis names H's state root, its record and the successor body, so the staged output of one root is the output of every branch with
// that root. A root that never executed H (it took a peer's checkpoint) has nothing staged, and its installation is checked as before.
var (
	keyHandoffOutputStaged = []byte("handoff/output-staged/")
	keyHandoffOutput       = []byte("handoff/output/")
)

// successorOutput is the digest of an installation's output: the genesis ID and, by partition and shard, each configuration in effect at the
// activation round.
func successorOutput(genesisID []byte, configs map[types.PartitionShardID]*types.PartitionDescriptionRecord, hashAlg crypto.Hash) ([]byte, error) {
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
		digest, err := conf.Hash(hashAlg)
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
	return db.db.Update(func(tx *bbolt.Tx) error {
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

// HandoffOutput is the promoted output of the handoff into epoch, or nil.
func (db BoltDB) HandoffOutput(epoch uint64) ([]byte, error) {
	var out []byte
	err := db.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketMetadata)
		if b == nil {
			return ErrHandoffRecord
		}
		out = bytes.Clone(b.Get(outputKey(keyHandoffOutput, epoch, nil)))
		return nil
	})
	return out, err
}

// promoteHandoffOutput runs in the transaction that stores the checkpoint of the handoff into epoch, whose block has state root `root`: the
// output staged for that root becomes the epoch's, and every other staged output of the epoch, from branches that did not commit, goes.
func promoteHandoffOutput(b *bbolt.Bucket, epoch uint64, root []byte) error {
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
	if staged == nil || b.Get(outputKey(keyHandoffOutput, epoch, nil)) != nil {
		return nil
	}
	return b.Put(outputKey(keyHandoffOutput, epoch, nil), staged)
}

// checkInstalledOutput compares the output an installation derived with the one this root promoted for the epoch, when it has one.
func (x *BlockStore) checkInstalledOutput(genesisID []byte, epoch, start uint64) error {
	store, ok := x.storage.(interface{ HandoffOutput(uint64) ([]byte, error) })
	if !ok {
		return nil
	}
	promoted, err := store.HandoffOutput(epoch)
	if err != nil || promoted == nil {
		return err
	}
	configs, err := x.orchestration.ShardConfigs(start)
	if err != nil {
		return err
	}
	installed, err := successorOutput(genesisID, configs, x.hash)
	if err != nil {
		return err
	}
	if !bytes.Equal(installed, promoted) {
		return fmt.Errorf("%w: the installation of epoch %d derives another output than the one this root voted for at H", ErrHandoffRecord, epoch)
	}
	return nil
}
