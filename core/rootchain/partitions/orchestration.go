package partitions

import (
	"bytes"
	"crypto"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"time"

	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/logger"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/zkverifier"
	"github.com/unicitynetwork/bft-core/core/weightvalidation"
	"github.com/unicitynetwork/bft-go-base/types"
	bolt "go.etcd.io/bbolt"
)

var rootBucketName = []byte("root")

// derivedBucketName records the provenance of configurations derived from
// committed root handoff history. It is a sibling of rootBucketName, because
// every child bucket of the latter is read as a partition.
var derivedBucketName = []byte("derived")

// genesisIdentitiesBucketName holds the authenticated genesis committee identity records of each shard: the incumbent baseline of the
// first election. A missing baseline is an invalid configuration, never a no-recovery operating mode.
var genesisIdentitiesBucketName = []byte("genesis-identities")

var (
	// ErrDerivedOnly refuses an external write of a designated EVM shard
	// configuration after genesis: only verified committed history may change it.
	ErrDerivedOnly = errors.New("orchestration: shard configuration changes only through a committed root handoff")
	// ErrDerivedConflict reports an existing entry that differs from the one
	// derived from committed history. It is corruption and refuses startup.
	ErrDerivedConflict = errors.New("orchestration: conflicting derived shard configuration")
)

type (
	Orchestration struct {
		networkID       types.NetworkID
		db              *bolt.DB
		log             *slog.Logger
		reserveControl  bool
		governedGenesis bool
		batchWrites     bool
	}
)

func (o *Orchestration) EnableHandoffProfile() { o.reserveControl = true }

// EnableGovernedGenesis is selected by the root's verified deployment tuple
// before seeding the immutable genesis EVM configuration.
func (o *Orchestration) EnableGovernedGenesis() { o.governedGenesis = true }

/*
NewOrchestration creates new boltDB implementation of shard validator orchestration.
  - dbFile is filename (full path) to the Bolt DB file to use for storage,
    if the file does not exist it will be created;
*/
// StoreOption configures the database opened by NewOrchestration.
type StoreOption func(*Orchestration)

// WithNoSync opens the orchestration database without syncing each commit to disk (bbolt's NoSync).
// For throwaway test stores only; see storage.WithNoSync in rootchain/consensus/storage for why it
// exists (#127). Production callers never pass it, and TestNewOrchestration_Sync pins that the default syncs.
func WithNoSync() StoreOption { return func(o *Orchestration) { o.db.NoSync = true } }

// WithBatchedWrites groups concurrent writes while keeping the database synced.
func WithBatchedWrites() StoreOption {
	return func(o *Orchestration) {
		o.batchWrites = true
		o.db.MaxBatchDelay = 2 * time.Millisecond
	}
}

func NewOrchestration(networkID types.NetworkID, dbFile string, log *slog.Logger, opts ...StoreOption) (*Orchestration, error) {
	db, err := bolt.Open(dbFile, 0600, &bolt.Options{Timeout: 3 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("opening bolt DB: %w", err)
	}
	o := &Orchestration{networkID: networkID, db: db, log: log}
	for _, opt := range opts {
		opt(o)
	}

	// ensure root bucket exists
	err = db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(rootBucketName)
		if err != nil {
			return fmt.Errorf("creating %q bucket: %w", rootBucketName, err)
		}
		if _, err = tx.CreateBucketIfNotExists(derivedBucketName); err != nil {
			return fmt.Errorf("creating %q bucket: %w", derivedBucketName, err)
		}
		if _, err = tx.CreateBucketIfNotExists(genesisIdentitiesBucketName); err != nil {
			return fmt.Errorf("creating %q bucket: %w", genesisIdentitiesBucketName, err)
		}
		return nil
	})
	if err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return o, nil
}

func (o *Orchestration) NetworkID() types.NetworkID {
	return o.networkID
}

// ShardConfig returns ShardConf for the given root round.
func (o *Orchestration) ShardConfig(partitionID types.PartitionID, shardID types.ShardID, rootRound uint64) (*types.PartitionDescriptionRecord, error) {
	var shardConf *types.PartitionDescriptionRecord
	err := o.db.View(func(tx *bolt.Tx) error {
		var err error
		shardConf, err = getShardConf(tx, partitionID, shardID, rootRound)
		if err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("failed to load shard conf for shard %s_%s: %w", partitionID, shardID.String(), err)
	}
	if shardConf == nil {
		return nil, fmt.Errorf("shard conf missing for shard %s_%s", partitionID, shardID.String())
	}
	if shardConf.NetworkID != o.networkID {
		return nil, fmt.Errorf("shard conf loaded from database has wrong networkID %d, expected %d", shardConf.NetworkID, o.networkID)
	}
	return shardConf, nil
}

/*
ShardConfigs returns shard confs active in the given root round.
*/
func (o *Orchestration) ShardConfigs(rootRound uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error) {
	var shardConfs map[types.PartitionShardID]*types.PartitionDescriptionRecord
	err := o.db.View(func(tx *bolt.Tx) error {
		var err error
		shardConfs, err = shardConfigsTx(tx, rootRound)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("failed to read shard confs: %w", err)
	}
	return shardConfs, nil
}

// shardConfigsTx is ShardConfigs in a transaction.
func shardConfigsTx(tx *bolt.Tx, rootRound uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error) {
	shardConfs := make(map[types.PartitionShardID]*types.PartitionDescriptionRecord)
	err := func() error {
		rootBucket := tx.Bucket(rootBucketName)
		if rootBucket == nil {
			return fmt.Errorf("bucket %q does not exist", rootBucketName)
		}

		// check all partitions
		return rootBucket.ForEachBucket(func(partitionID []byte) error {
			partitionBucket := rootBucket.Bucket(partitionID)

			// check all shards
			return partitionBucket.ForEachBucket(func(shardID []byte) error {
				shardBucket := partitionBucket.Bucket(shardID)

				// check if there is an active shard conf for the given root round
				c := shardBucket.Cursor()
				for k, v := c.Last(); k != nil; k, v = c.Prev() {
					epochStartRound := keyToUint64(k)
					if epochStartRound > rootRound {
						continue
					}

					var shardConf *types.PartitionDescriptionRecord
					if err := json.Unmarshal(v, &shardConf); err != nil {
						return fmt.Errorf("failed to unmarshal shard conf: %w", err)
					}
					ps := types.PartitionShardID{
						PartitionID: shardConf.PartitionID,
						ShardID:     shardConf.ShardID.Key(),
					}
					shardConfs[ps] = shardConf

					// active shard conf found, look no further for this shard
					break
				}
				return nil
			})
		})
	}()
	if err != nil {
		return nil, err
	}
	return shardConfs, nil
}

// AddShardConfig verifies and stores the given shard conf.
//
// Validation rules:
//   - The network ID must match
//   - The partition ID must match one of the existing partitions
//   - The shard ID must be 0x80 (CBOR encoding of the empty bitstring)
//   - The new epoch number must be one greater than the current epoch of the only shard in the specified partition
//   - The activation round number must be strictly greater than the current round of the only shard in the specified partition
//   - The node identifiers must match their authentication keys
func (o *Orchestration) AddShardConfig(shardConf *types.PartitionDescriptionRecord) error {
	if shardConf == nil {
		return fmt.Errorf("missing shard configuration")
	}
	if o.reserveControl && rctypes.ReservedPartition(shardConf.PartitionID) {
		return rctypes.ErrControlPartition
	}
	if shardConf.NetworkID != o.networkID {
		return fmt.Errorf("invalid networkID %d, expected %d", shardConf.NetworkID, o.networkID)
	}
	// Under the handoff profile the genesis set is fixed once and every later shard configuration comes from committed handoff
	// history: see InitGenesisShardConfigs.
	if o.reserveControl {
		return o.InitGenesisShardConfigs(shardConf)
	}
	err := o.update(func(tx *bolt.Tx) error {
		if err := verifyShardConf(tx, shardConf); err != nil {
			return fmt.Errorf("verify shard conf: %w", err)
		}
		if err := storeShardConf(tx, shardConf); err != nil {
			return fmt.Errorf("store shard conf: %w", err)
		}
		return nil
	})
	if err != nil {
		o.log.Error(fmt.Sprintf("Failed to add shard config for partition %d, epoch %d",
			shardConf.PartitionID, shardConf.Epoch), logger.Error(err))
		return err
	}
	o.log.Info(fmt.Sprintf("Added shard config for partition %d, epoch %d, epoch start %d",
		shardConf.PartitionID, shardConf.Epoch, shardConf.EpochStart), logger.Error(err))
	return err
}

// InitGenesisShardConfigs writes the genesis shard configurations under the handoff profile, in one transaction. Into an empty
// orchestration it stores every entry; afterwards it accepts only entries byte-equal to the stored genesis entry of an existing
// shard (an idempotent reload), and refuses everything else: another epoch, other keys or activation round, a new partition or
// shard. Every later configuration is derived from committed handoff history, so a local file can neither add nor edit one.
func (o *Orchestration) InitGenesisShardConfigs(confs ...*types.PartitionDescriptionRecord) error {
	if !o.reserveControl {
		return fmt.Errorf("orchestration: genesis initialization requires the handoff profile")
	}
	for _, conf := range confs {
		if conf == nil {
			return fmt.Errorf("missing shard configuration")
		}
		if rctypes.ReservedPartition(conf.PartitionID) {
			return rctypes.ErrControlPartition
		}
		if conf.NetworkID != o.networkID {
			return fmt.Errorf("invalid networkID %d, expected %d", conf.NetworkID, o.networkID)
		}
		if conf.Epoch != 0 {
			return ErrDerivedOnly
		}
	}
	err := o.update(func(tx *bolt.Tx) error {
		rootBucket := tx.Bucket(rootBucketName)
		if rootBucket == nil {
			return fmt.Errorf("bucket %q does not exist", rootBucketName)
		}
		empty := true
		_ = rootBucket.ForEach(func(_, v []byte) error {
			if v == nil { // a partition bucket
				empty = false
			}
			return nil
		})
		for _, conf := range confs {
			profile, err := assignment.QualityProfile(conf)
			if err != nil {
				return err
			}
			if profile != 0 {
				if !o.governedGenesis || conf.PartitionTypeID != epochtrust.EVMPartitionTypeID {
					return fmt.Errorf("orchestration: governed genesis requires the pinned profile")
				}
				if err := validDerived(conf); err != nil {
					return err
				}
				if err := verifyProofConfig(conf); err != nil {
					return err
				}
			} else if err := verifyShardConf(tx, conf); err != nil {
				return fmt.Errorf("verify shard conf: %w", err)
			}
			bucket := getShardBucket(tx, conf.PartitionID, conf.ShardID)
			if bucket == nil {
				if !empty {
					return fmt.Errorf("%w: partition %d shard %s is not part of the genesis configuration", ErrDerivedOnly, conf.PartitionID, conf.ShardID)
				}
				if err := storeShardConf(tx, conf); err != nil {
					return fmt.Errorf("store shard conf: %w", err)
				}
				continue
			}
			if err := equalsGenesisEntry(bucket, conf); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		o.log.Error("Refused genesis shard configuration", logger.Error(err))
	}
	return err
}

// equalsGenesisEntry requires conf to be byte-equal (same activation round, same hash) to the stored epoch-0 entry of the shard.
func equalsGenesisEntry(bucket *bolt.Bucket, conf *types.PartitionDescriptionRecord) error {
	c := bucket.Cursor()
	k, raw := c.First() // the genesis entry has the lowest activation round
	if k == nil {
		return ErrDerivedConflict
	}
	var genesis *types.PartitionDescriptionRecord
	if err := json.Unmarshal(raw, &genesis); err != nil || genesis == nil || genesis.Epoch != 0 {
		return ErrDerivedConflict
	}
	a, err := confHash(genesis)
	if err != nil {
		return err
	}
	b, err := confHash(conf)
	if err != nil {
		return err
	}
	if genesis.EpochStart != conf.EpochStart || !bytes.Equal(a, b) {
		return fmt.Errorf("%w: the configuration differs from the stored genesis entry", ErrDerivedConflict)
	}
	return nil
}

func confHash(conf *types.PartitionDescriptionRecord) ([]byte, error) {
	return epochtrust.CanonicalPDR(conf).Hash(crypto.SHA256)
}

// sameStoredShardConf fails when an entry already stored at the configuration's
// activation key differs from it.
func sameStoredShardConf(tx *bolt.Tx, conf *types.PartitionDescriptionRecord) error {
	bucket := getShardBucket(tx, conf.PartitionID, conf.ShardID)
	if bucket == nil {
		return nil
	}
	raw := bucket.Get(uint64ToKey(conf.EpochStart))
	if raw == nil {
		return nil
	}
	var existing *types.PartitionDescriptionRecord
	if err := json.Unmarshal(raw, &existing); err != nil {
		return fmt.Errorf("failed to unmarshal shard conf: %w", err)
	}
	a, err := confHash(existing)
	if err != nil {
		return err
	}
	b, err := confHash(conf)
	if err != nil {
		return err
	}
	if !bytes.Equal(a, b) {
		return ErrDerivedConflict
	}
	return nil
}

func derivedKey(conf *types.PartitionDescriptionRecord) []byte {
	key := append([]byte(nil), conf.PartitionID.Bytes()...)
	key = append(key, conf.ShardID.Bytes()...)
	return append(key, uint64ToKey(conf.Epoch)...)
}

// InstallDerivedShardConfig installs a configuration derived from verified,
// committed root handoff history at its activation round. It is idempotent: the
// identical entry with the identical provenance is a no-op, and any other entry
// at the same activation key, or a gap in the epoch chain, is corruption.
// Provenance (the committed record and candidate digests) is never an authority
// by itself; the caller derived the configuration from committed data.
func (o *Orchestration) InstallDerivedShardConfig(conf *types.PartitionDescriptionRecord, provenance []byte) error {
	return o.InstallDerivedShardConfigs([]*types.PartitionDescriptionRecord{conf}, provenance)
}

// InstallDerivedShardConfigs installs every configuration one committed handoff derives (the EVM assignment, any aggregator
// validator replacements and, on a validator-registry chain, the configurations of its AddPartition and UpdatePartition changes) in a
// single transaction: a crash leaves all of them or none, never a partial batch. A configuration extends its shard's last one, except the
// first configuration of a partition a committed AddPartition adds (VT-06d): an epoch-0 configuration of a non-EVM, non-reserved
// partition with no stored shard, starting at the activation round.
func (o *Orchestration) InstallDerivedShardConfigs(confs []*types.PartitionDescriptionRecord, provenance []byte) error {
	if err := o.checkDerived(confs, provenance); err != nil {
		return err
	}
	return o.update(func(tx *bolt.Tx) error { return installDerivedTx(tx, confs, provenance) })
}

// errPreview rolls back the transaction of a preview.
var errPreview = errors.New("orchestration: preview")

// PreviewDerivedShardConfigs is the set of configurations in effect at round once confs are installed, with every check of
// InstallDerivedShardConfigs, and nothing written: the installation runs in a transaction that is rolled back. The executor calls it over the
// final state of the block that orders a handoff, before any root votes for it (storage.DerivedPreview, #1511 ruling 5).
func (o *Orchestration) PreviewDerivedShardConfigs(confs []*types.PartitionDescriptionRecord, provenance []byte, round uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error) {
	if err := o.checkDerived(confs, provenance); err != nil {
		return nil, err
	}
	var out map[types.PartitionShardID]*types.PartitionDescriptionRecord
	err := o.db.Update(func(tx *bolt.Tx) error {
		if err := installDerivedTx(tx, confs, provenance); err != nil {
			return err
		}
		var err error
		if out, err = shardConfigsTx(tx, round); err != nil {
			return err
		}
		return errPreview
	})
	if !errors.Is(err, errPreview) {
		return nil, err
	}
	return out, nil
}

// checkDerived is the part of an installation that needs no stored state.
func (o *Orchestration) checkDerived(confs []*types.PartitionDescriptionRecord, provenance []byte) error {
	if len(confs) == 0 {
		return ErrDerivedConflict
	}
	if _, err := assignment.DecodeProvenance(provenance); err != nil {
		return ErrDerivedConflict
	}
	for _, conf := range confs {
		if conf == nil || conf.EpochStart == 0 || rctypes.ReservedPartition(conf.PartitionID) {
			return ErrDerivedConflict
		}
		if conf.NetworkID != o.networkID {
			return fmt.Errorf("invalid networkID %d, expected %d", conf.NetworkID, o.networkID)
		}
		if err := validDerived(conf); err != nil {
			return err
		}
	}
	return nil
}

func installDerivedTx(tx *bolt.Tx, confs []*types.PartitionDescriptionRecord, provenance []byte) error {
	derived := tx.Bucket(derivedBucketName)
	if derived == nil {
		return fmt.Errorf("bucket %q does not exist", derivedBucketName)
	}
	for _, conf := range confs {
		if err := installDerived(tx, derived, conf, provenance); err != nil {
			return err
		}
	}
	return nil
}

// validDerived is the validity of a configuration a committed handoff derived. An aggregator configuration is the unit rule, as
// always. A designated EVM assignment may carry the bounded weights of a coupled Q3 activation: the derivation that produced it
// (storage.deriveActivatedPDR, under the weighted rules, from a verified V3 body) is the only way one reaches this store, because
// every other path (genesis, AddShardConfig) keeps go-base's unit validity.
func validDerived(conf *types.PartitionDescriptionRecord) error {
	if conf.PartitionTypeID != epochtrust.EVMPartitionTypeID {
		return weightvalidation.PDR(conf, weightvalidation.RoleAggregator, weightvalidation.ModeUnit)
	}
	return weightvalidation.PDR(conf, weightvalidation.RoleEVM, weightvalidation.ModeWeighted)
}

func installDerived(tx *bolt.Tx, derived *bolt.Bucket, conf *types.PartitionDescriptionRecord, provenance []byte) error {
	key := derivedKey(conf)
	if bucket := getShardBucket(tx, conf.PartitionID, conf.ShardID); bucket != nil && bucket.Get(uint64ToKey(conf.EpochStart)) != nil {
		if err := sameStoredShardConf(tx, conf); err != nil {
			return err
		}
		if prior := derived.Get(key); prior != nil && !bytes.Equal(prior, provenance) {
			return ErrDerivedConflict
		}
		return derived.Put(key, provenance)
	}
	last, err := getShardConf(tx, conf.PartitionID, conf.ShardID, math.MaxUint64)
	if err != nil {
		return err
	}
	if derived.Get(key) != nil {
		return ErrDerivedConflict
	}
	if last == nil {
		// only a new partition starts without a predecessor, as one unsplit shard at epoch 0 (FD-30): never another shard of an existing
		// partition, never the EVM partition
		if conf.Epoch != 0 || conf.ShardID.Length() != 0 || !newPartition(tx, conf.PartitionID) || conf.PartitionTypeID == epochtrust.EVMPartitionTypeID {
			return ErrDerivedConflict
		}
		if err := conf.IsValid(); err != nil {
			return errors.Join(ErrDerivedConflict, err)
		}
	} else if conf.Verify(last) != nil {
		return ErrDerivedConflict
	}
	if err := storeShardConf(tx, conf); err != nil {
		return err
	}
	return derived.Put(key, provenance)
}

// newPartition reports a partition with no stored shard configuration.
func newPartition(tx *bolt.Tx, partitionID types.PartitionID) bool {
	rootBucket := tx.Bucket(rootBucketName)
	return rootBucket != nil && rootBucket.Bucket(partitionID.Bytes()) == nil
}

// ShardConfigByEpoch returns the stored configuration with the given shard
// epoch, or nil.
func (o *Orchestration) ShardConfigByEpoch(partitionID types.PartitionID, shardID types.ShardID, epoch uint64) (*types.PartitionDescriptionRecord, error) {
	var found *types.PartitionDescriptionRecord
	err := o.db.View(func(tx *bolt.Tx) error {
		bucket := getShardBucket(tx, partitionID, shardID)
		if bucket == nil {
			return nil
		}
		// Keys sort by epoch start and epochs increase with it, so the last entry holds the newest epoch: a later epoch is a miss decided by
		// decoding that one entry. Epochs are sequential from zero, so the stored configuration of epoch e is the (e+1)-th entry: step to it
		// without decoding the ones before. Only a store whose entry at that position is not epoch e (not contiguous) is scanned.
		c := bucket.Cursor()
		lastKey, lastVal := c.Last()
		if lastKey == nil {
			return nil
		}
		decode := func(v []byte) (*types.PartitionDescriptionRecord, error) {
			var conf *types.PartitionDescriptionRecord
			if err := json.Unmarshal(v, &conf); err != nil {
				return nil, fmt.Errorf("failed to unmarshal shard conf: %w", err)
			}
			return conf, nil
		}
		last, err := decode(lastVal)
		if err != nil {
			return err
		}
		if epoch > last.Epoch {
			return nil
		}
		k, v := c.First()
		for i := uint64(0); k != nil && i < epoch; i++ {
			k, v = c.Next()
		}
		if k != nil {
			conf, err := decode(v)
			if err != nil {
				return err
			}
			if conf.Epoch == epoch {
				found = conf
				return nil
			}
		}
		return bucket.ForEach(func(_, v []byte) error {
			conf, err := decode(v)
			if err != nil {
				return err
			}
			if conf.Epoch == epoch {
				found = conf
			}
			return nil
		})
	})
	return found, err
}

// ShardConfigByHash returns the stored configuration of the shard that hashes to hash under hashAlg. Every stored entry is canonical
// and immutable (sequential epochs, see AddShardConfig), so a match is the one configuration the hash names; no match, and a hash
// that two stored entries share, are errors: a missing or ambiguous history is never read as "unchanged".
func (o *Orchestration) ShardConfigByHash(partitionID types.PartitionID, shardID types.ShardID, hash []byte, hashAlg crypto.Hash) (*types.PartitionDescriptionRecord, error) {
	var found *types.PartitionDescriptionRecord
	ambiguous := false
	err := o.db.View(func(tx *bolt.Tx) error {
		bucket := getShardBucket(tx, partitionID, shardID)
		if bucket == nil {
			return nil
		}
		return bucket.ForEach(func(_, v []byte) error {
			var conf *types.PartitionDescriptionRecord
			if err := json.Unmarshal(v, &conf); err != nil {
				return fmt.Errorf("failed to unmarshal shard conf: %w", err)
			}
			h, err := conf.Hash(hashAlg)
			if err != nil {
				return err
			}
			if bytes.Equal(h, hash) {
				if found != nil {
					ambiguous = true
				}
				found = conf
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	if ambiguous {
		return nil, fmt.Errorf("configuration hash %x names more than one stored configuration of shard %s-%s", hash, partitionID, shardID)
	}
	if found == nil {
		return nil, fmt.Errorf("no stored configuration of shard %s-%s hashes to %x", partitionID, shardID, hash)
	}
	return found, nil
}

// DerivedChain returns the configurations derived from committed handoffs for
// the shard with a shard epoch above afterEpoch, oldest first, with their
// provenance. Together with the acknowledged base it is the committed
// supersession chain.
func (o *Orchestration) DerivedChain(partitionID types.PartitionID, shardID types.ShardID, afterEpoch uint64) ([]assignment.ChainStep, error) {
	var steps []assignment.ChainStep
	err := o.db.View(func(tx *bolt.Tx) error {
		derived := tx.Bucket(derivedBucketName)
		if derived == nil {
			return nil
		}
		prefix := append(append([]byte(nil), partitionID.Bytes()...), shardID.Bytes()...)
		c := derived.Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			if len(k) != len(prefix)+8 {
				continue
			}
			epoch := binary.BigEndian.Uint64(k[len(prefix):])
			if epoch <= afterEpoch {
				continue
			}
			p, err := assignment.DecodeProvenance(v)
			if err != nil {
				return ErrDerivedConflict
			}
			conf, err := o.confAtEpochTx(tx, partitionID, shardID, epoch)
			if err != nil {
				return err
			}
			if conf == nil {
				return ErrDerivedConflict
			}
			h, err := confHash(conf)
			if err != nil {
				return err
			}
			steps = append(steps, assignment.ChainStep{ShardEpoch: epoch, ConfHash: h, RecordID: p.RecordID,
				CandidateDigest: p.CandidateDigest, RootEpoch: p.RootEpoch, Kind: p.Kind, Preimage: p.Preimage})
		}
		return nil
	})
	return steps, err
}

func (o *Orchestration) confAtEpochTx(tx *bolt.Tx, partitionID types.PartitionID, shardID types.ShardID, epoch uint64) (*types.PartitionDescriptionRecord, error) {
	bucket := getShardBucket(tx, partitionID, shardID)
	if bucket == nil {
		return nil, nil
	}
	var found *types.PartitionDescriptionRecord
	err := bucket.ForEach(func(_, v []byte) error {
		var conf *types.PartitionDescriptionRecord
		if err := json.Unmarshal(v, &conf); err != nil {
			return err
		}
		if conf.Epoch == epoch {
			found = conf
		}
		return nil
	})
	return found, err
}

// DerivedProvenance returns the provenance recorded for a derived entry, or nil.
func (o *Orchestration) DerivedProvenance(conf *types.PartitionDescriptionRecord) ([]byte, error) {
	var out []byte
	err := o.db.View(func(tx *bolt.Tx) error {
		if b := tx.Bucket(derivedBucketName); b != nil {
			out = bytes.Clone(b.Get(derivedKey(conf)))
		}
		return nil
	})
	return out, err
}

func (o *Orchestration) Close() error {
	return o.db.Close()
}

func getShardConf(tx *bolt.Tx, partitionID types.PartitionID, shardID types.ShardID, rootRound uint64) (*types.PartitionDescriptionRecord, error) {
	shardBucket := getShardBucket(tx, partitionID, shardID)
	if shardBucket == nil {
		return nil, nil
	}

	c := shardBucket.Cursor()
	for k, v := c.Last(); k != nil; k, v = c.Prev() {
		epochStartRound := keyToUint64(k)
		if epochStartRound > rootRound {
			continue
		}

		var shardConf *types.PartitionDescriptionRecord
		if err := json.Unmarshal(v, &shardConf); err != nil {
			return nil, fmt.Errorf("failed to unmarshal shard conf: %w", err)
		}
		return shardConf, nil
	}

	return nil, nil
}

func storeShardConf(tx *bolt.Tx, shardConf *types.PartitionDescriptionRecord) error {
	shardConfBytes, err := json.Marshal(epochtrust.CanonicalPDR(shardConf))
	if err != nil {
		return fmt.Errorf("failed to marshal shard conf to json: %w", err)
	}

	roundToShardConfBucket, err := createShardBuckets(tx, shardConf.PartitionID, shardConf.ShardID)
	if err != nil {
		return err
	}

	if err = roundToShardConfBucket.Put(uint64ToKey(shardConf.EpochStart), shardConfBytes); err != nil {
		return fmt.Errorf("storing shard conf: %w", err)
	}
	return nil
}

func verifyShardConf(tx *bolt.Tx, shardConf *types.PartitionDescriptionRecord) error {
	if shardConf.Epoch == 0 {
		if err := shardConf.IsValid(); err != nil {
			return err
		}
		return verifyProofConfig(shardConf)
	}

	lastShardConf, err := getShardConf(tx, shardConf.PartitionID, shardConf.ShardID, math.MaxUint64)
	if err != nil {
		return fmt.Errorf("failed to get previous shard conf: %w", err)
	}
	if lastShardConf == nil {
		return fmt.Errorf("previous shard conf not found")
	}
	if err = shardConf.Verify(lastShardConf); err != nil {
		return fmt.Errorf("shard conf does not extend previous shard conf: %w", err)
	}
	return verifyProofConfig(shardConf)
}

// verifyProofConfig validates the ZK proof configuration in partition params.
// Returns error if:
// - proof_type is specified but not available (FFI not built)
// - SP1 proof_type is specified but vkey_path is missing
func verifyProofConfig(shardConf *types.PartitionDescriptionRecord) error {
	proofType := zkverifier.ParseProofTypeFromParams(shardConf.PartitionParams)

	// Empty/none proof type is always valid (m-of-n mode)
	if proofType == zkverifier.ProofTypeNone || proofType == "" {
		return nil
	}

	// Check if proof type is available in current build
	if !zkverifier.IsProofTypeAvailable(proofType) {
		return fmt.Errorf("proof type %q not available (build with -tags zkverifier_ffi to enable)", proofType)
	}

	// SP1 requires verification key path and chain_id
	if proofType == zkverifier.ProofTypeSP1 {
		vkeyPath := zkverifier.ParseVKeyPathFromParams(shardConf.PartitionParams)
		if vkeyPath == "" {
			return fmt.Errorf("vkey_path required for SP1 proof type")
		}
		if _, ok := zkverifier.ParseChainIDFromParams(shardConf.PartitionParams); !ok {
			return fmt.Errorf("chain_id required for SP1 proof type")
		}
	}

	// LightClient requires chain_id
	if proofType == zkverifier.ProofTypeLightClient {
		if _, ok := zkverifier.ParseChainIDFromParams(shardConf.PartitionParams); !ok {
			return fmt.Errorf("chain_id required for light_client proof type")
		}
	}

	return nil
}

// schema:
// root bucket (root bucket)
//
//	multiple partition buckets (partition id to partition bucket)
//	  multiple shard buckets (shard id to shard bucket)
func createShardBuckets(tx *bolt.Tx, partitionID types.PartitionID, shardID types.ShardID) (*bolt.Bucket, error) {
	rootBucket := tx.Bucket(rootBucketName)
	if rootBucket == nil {
		return nil, fmt.Errorf("bucket %q does not exist", rootBucketName)
	}
	partitionBucket, err := rootBucket.CreateBucketIfNotExists(partitionID.Bytes())
	if err != nil {
		return nil, fmt.Errorf("creating partition 0x%x bucket: %w", partitionID.Bytes(), err)
	}
	shardBucket, err := partitionBucket.CreateBucketIfNotExists(shardID.Bytes())
	if err != nil {
		return nil, fmt.Errorf("creating shard 0x%x bucket: %w", shardID.Bytes(), err)
	}
	return shardBucket, nil
}

func getShardBucket(tx *bolt.Tx, partitionID types.PartitionID, shardID types.ShardID) *bolt.Bucket {
	rootBucket := tx.Bucket(rootBucketName)
	if rootBucket == nil {
		return nil
	}
	partitionBucket := rootBucket.Bucket(partitionID.Bytes())
	if partitionBucket == nil {
		return nil
	}
	return partitionBucket.Bucket(shardID.Bytes())
}

func uint64ToKey(n uint64) []byte {
	key := make([]byte, 8)
	binary.BigEndian.PutUint64(key, n)
	return key
}

func keyToUint64(key []byte) uint64 {
	return binary.BigEndian.Uint64(key)
}

// ErrNoBaseline reports an incumbent baseline that was never recorded for a shard, or one that cannot be reconstructed.
var ErrNoBaseline = errors.New("orchestration: no authenticated incumbent baseline")

func baselineKey(partitionID types.PartitionID, shardID types.ShardID) []byte {
	return append(append([]byte(nil), partitionID.Bytes()...), shardID.Bytes()...)
}

// SetGenesisIdentities records the genesis committee identity records of a shard once. Recording the same set again is a no-op and
// a different set is a conflict.
func (o *Orchestration) SetGenesisIdentities(partitionID types.PartitionID, shardID types.ShardID, ids []assignment.Identity) error {
	raw, err := types.Cbor.Marshal(ids)
	if err != nil || len(ids) == 0 {
		return ErrNoBaseline
	}
	return o.update(func(tx *bolt.Tx) error {
		b := tx.Bucket(genesisIdentitiesBucketName)
		key := baselineKey(partitionID, shardID)
		if prior := b.Get(key); prior != nil && !bytes.Equal(prior, raw) {
			return ErrDerivedConflict
		}
		return b.Put(key, raw)
	})
}

// ParameterEpoch tells whether the shard epoch was started by the registry's own result for a timing record. That result changes neither
// the committee nor what the roots have observed about it.
func (o *Orchestration) ParameterEpoch(partitionID types.PartitionID, shardID types.ShardID, epoch uint64) (parameters bool, err error) {
	conf, err := o.ShardConfigByEpoch(partitionID, shardID, epoch)
	if err != nil || conf == nil {
		return false, errors.Join(ErrNoBaseline, err)
	}
	raw, err := o.DerivedProvenance(conf)
	if err != nil || raw == nil {
		return false, err
	}
	p, err := assignment.DecodeProvenance(raw)
	if err != nil {
		return false, ErrDerivedConflict
	}
	c, err := assignment.DecodeCommittedCandidate(p.Preimage)
	if err != nil {
		return false, ErrDerivedConflict
	}
	return c.Parameters, nil
}

// AcknowledgedIdentities returns the identity records of the acknowledged assignment of the shard at shard epoch epoch, with that
// assignment's hash: from the retained committed candidate when the epoch was derived by a handoff, otherwise from the genesis
// baseline when epoch is the genesis one.
func (o *Orchestration) AcknowledgedIdentities(partitionID types.PartitionID, shardID types.ShardID, epoch uint64) ([]assignment.Identity, [32]byte, error) {
	var none [32]byte
	conf, err := o.ShardConfigByEpoch(partitionID, shardID, epoch)
	if err != nil || conf == nil {
		return nil, none, errors.Join(ErrNoBaseline, err)
	}
	var ids []assignment.Identity
	err = o.db.View(func(tx *bolt.Tx) error {
		if raw := tx.Bucket(derivedBucketName).Get(derivedKey(conf)); raw != nil {
			p, err := assignment.DecodeProvenance(raw)
			if err != nil {
				return ErrDerivedConflict
			}
			// the committed codec of the provenance: a standing-consent primary is not an evmassign v5 encoding
			c, err := assignment.DecodeCommittedCandidate(p.Preimage)
			if err != nil {
				return ErrDerivedConflict
			}
			ids = c.Identities
			return nil
		}
		raw := tx.Bucket(genesisIdentitiesBucketName).Get(baselineKey(partitionID, shardID))
		if raw == nil || types.Cbor.Unmarshal(raw, &ids) != nil {
			return ErrNoBaseline
		}
		return nil
	})
	if err != nil {
		return nil, none, err
	}
	digest, err := assignment.IdentitiesDigest(ids)
	if err != nil {
		return nil, none, err
	}
	hash, err := assignment.AssignmentHash(conf, digest)
	return ids, hash, err
}

func (o *Orchestration) update(write func(*bolt.Tx) error) error {
	if o.batchWrites {
		return o.db.Batch(write)
	}
	return o.db.Update(write)
}
