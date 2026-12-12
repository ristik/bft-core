package trustbase

import (
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/util"
	"golang.org/x/sync/singleflight"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb"
	"github.com/unicitynetwork/bft-core/core/logger"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
)

var trustBasePrefix = []byte("trust_base_") // append version and epoch number bytes

var (
	ErrNotFound      = errors.New("trust base not found")
	ErrAlreadyExists = errors.New("trust base already exists")
)

type TrustBaseStore struct {
	db      keyvaluedb.KeyValueDB
	mu      sync.RWMutex
	log     *slog.Logger
	cache   map[uint64]*types.RootTrustBaseV1
	loads   singleflight.Group
	writeMu sync.Mutex // serializes trust-base installs without locking cache readers during DB I/O
	// genesis identifies the local genesis quorum certificate, the only round-1 QC the verifiers accept without signatures.
	genesis *GenesisPin
	// signing is the history of the epochs that activated the domain-bound signing scheme (signing.go).
	signing signingRegistry
	// leaderPolicy is the history of the epochs that activated a leader selection policy (leader_policy.go).
	leaderPolicy leaderPolicyRegistry
	// verifyGen and certCacheP: the verified-certificate cache and the generation that invalidates it (cert_cache.go)
	verifyGen  atomic.Uint64
	certCacheP atomic.Pointer[certCache]
	// certObserver is the optional measurement hook of cert_observer.go
	certObserver atomic.Pointer[certObserverBox]
}

// GenesisPin identifies the local genesis quorum certificate by the hash of its vote info and the signed bytes of its commit info. It is
// plain data so that this package, which the QC types import, does not have to import them.
type GenesisPin struct {
	VoteInfoHash []byte
	CommitInfo   []byte
}

// SetGenesisPin records the local genesis QC the verifiers that take this store compare a round-1 QC with.
func (s *TrustBaseStore) SetGenesisPin(p *GenesisPin) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.genesis = p
	s.bumpVerifyGeneration()
}

// GenesisPin is the pin recorded by SetGenesisPin, or nil: with none, no round-1 QC verifies.
func (s *TrustBaseStore) GenesisPin() *GenesisPin {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.genesis
}

func NewTrustBaseStore(db keyvaluedb.KeyValueDB, log *slog.Logger) (*TrustBaseStore, error) {
	if err := verifyDB(db, log); err != nil {
		return nil, fmt.Errorf("failed to verify shard conf store: %w", err)
	}

	return &TrustBaseStore{
		db:    db,
		log:   log,
		cache: make(map[uint64]*types.RootTrustBaseV1),
	}, nil
}

// GetByEpoch returns trust base for the given epoch.
func (s *TrustBaseStore) GetByEpoch(epoch uint64) (*types.RootTrustBaseV1, error) {
	if tb := s.cached(epoch); tb != nil {
		return tb, nil
	}
	value, err, _ := s.loads.Do(strconv.FormatUint(epoch, 10), func() (any, error) {
		if tb := s.cached(epoch); tb != nil {
			return tb, nil
		}
		tb, err := s.load(epoch)
		if err == nil {
			sort.Slice(tb.RootNodes, func(i, j int) bool {
				return tb.RootNodes[i].NodeID < tb.RootNodes[j].NodeID
			})
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if installed := s.cache[epoch]; installed != nil {
			return installed, nil
		}
		if err != nil {
			return nil, err
		}
		s.cache[epoch] = tb
		return tb, nil
	})
	if err != nil {
		return nil, err
	}
	return value.(*types.RootTrustBaseV1), nil
}

func (s *TrustBaseStore) cached(epoch uint64) *types.RootTrustBaseV1 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cache[epoch]
}

// GetByRound returns the trust base for the given root round.
func (s *TrustBaseStore) GetByRound(round uint64) (*types.RootTrustBaseV1, error) {
	trustBase, err := s.LoadFirst()
	if err != nil {
		return nil, err
	}

	if trustBase.EpochStart > round {
		return nil, fmt.Errorf("trust base not found for round %d", round)
	}
	for {
		nextTrustBase, err := s.GetByEpoch(trustBase.Epoch + 1)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return nil, err
		}
		if errors.Is(err, ErrNotFound) || round < nextTrustBase.EpochStart {
			// We reached a not yet active trustBase
			break
		}
		trustBase = nextTrustBase
	}
	return trustBase, nil
}

// LoadFirst returns trust base for the very first epoch.
func (s *TrustBaseStore) LoadFirst() (*types.RootTrustBaseV1, error) {
	// The iterator holds a bolt read transaction: close it before GetByEpoch can read the db, or a writer waiting to remap deadlocks the two.
	dbIt := s.db.First()
	if !dbIt.Valid() {
		if err := dbIt.Close(); err != nil {
			s.log.Warn("closing DB iterator", logger.Error(err))
		}
		return nil, fmt.Errorf("empty trust base db")
	}
	_, epoch := fromDBKey(dbIt.Key())
	if err := dbIt.Close(); err != nil {
		s.log.Warn("closing DB iterator", logger.Error(err))
	}
	return s.GetByEpoch(epoch)
}

// LoadLast returns trust base for the latest epoch.
func (s *TrustBaseStore) LoadLast() (*types.RootTrustBaseV1, error) {
	// The iterator holds a bolt read transaction: close it before GetByEpoch can read the db, or a writer waiting to remap deadlocks the two.
	dbIt := s.db.Last()
	if !dbIt.Valid() {
		if err := dbIt.Close(); err != nil {
			s.log.Warn("closing DB iterator", logger.Error(err))
		}
		return nil, fmt.Errorf("empty trust base db")
	}
	_, epoch := fromDBKey(dbIt.Key())
	if err := dbIt.Close(); err != nil {
		s.log.Warn("closing DB iterator", logger.Error(err))
	}
	return s.GetByEpoch(epoch)
}

// Store saves CBOR encoded trust base to db, indexed by the version and epoch.
func (s *TrustBaseStore) Store(trustBase types.RootTrustBase) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	epoch := trustBase.GetEpoch()
	version := uint64(trustBase.GetVersion())
	mappedVersion := s.GetVersion(epoch)
	if version != mappedVersion {
		return fmt.Errorf("trust base version mismatch: got %d expected %d", version, mappedVersion)
	}

	// check if trust base already exists
	existingTrustBase, err := s.GetByEpoch(epoch)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("failed to load existing trust base for epoch %d: %w", epoch, err)
	}
	if existingTrustBase != nil {
		return ErrAlreadyExists
	}

	// verify trust base extends previous trust base
	var previousTrustBase *types.RootTrustBaseV1
	if epoch > 1 {
		var err error
		previousTrustBase, err = s.GetByEpoch(epoch - 1)
		if err != nil {
			return fmt.Errorf("previous trust base not found for epoch %d: %w", epoch-1, err)
		}
	}
	trustBaseV1, ok := trustBase.(*types.RootTrustBaseV1)
	if !ok {
		return fmt.Errorf("failed to cast provided trust base to version 1 for epoch %d", epoch)
	}
	if err := quorumweight.VerifyTrustBase(trustBaseV1, previousTrustBase); err != nil {
		return fmt.Errorf("failed to verify trust base: %w", err)
	}

	if err := s.db.Write(toDBKey(version, epoch), trustBase); err != nil {
		return fmt.Errorf("failed to store trust base for epoch %d: %w", epoch, err)
	}
	s.bumpVerifyGeneration()
	s.log.Info(fmt.Sprintf("Added trust base epoch %d, epoch start %d", epoch, trustBase.GetEpochStart()))
	return nil
}

// GetVersion returns trust base version based on epoch
func (s *TrustBaseStore) GetVersion(epoch uint64) uint64 {
	return 1
}

func (s *TrustBaseStore) load(epoch uint64) (*types.RootTrustBaseV1, error) {
	version := s.GetVersion(epoch)
	dbKey := toDBKey(version, epoch)
	if version == 1 {
		var tb *types.RootTrustBaseV1
		ok, err := s.db.Read(dbKey, &tb)
		if err != nil {
			return nil, fmt.Errorf("failed to read trust base for version %d and epoch %d: %w", version, epoch, err)
		}
		if !ok {
			return nil, ErrNotFound
		}
		return tb, nil
	} else {
		return nil, fmt.Errorf("trust base version %d not implemented", version)
	}
}

func toDBKey(version, epoch uint64) []byte {
	var trustBaseKey []byte
	trustBaseKey = append(trustBaseKey, trustBasePrefix...)
	trustBaseKey = append(trustBaseKey, util.Uint64ToBytes(version)...)
	trustBaseKey = append(trustBaseKey, util.Uint64ToBytes(epoch)...)
	return trustBaseKey
}

func fromDBKey(dbKey []byte) (version, epoch uint64) {
	versionStart := len(trustBasePrefix)
	epochStart := len(trustBasePrefix) + 8
	return util.BytesToUint64(dbKey[versionStart : versionStart+8]), util.BytesToUint64(dbKey[epochStart : epochStart+8])
}

func verifyDB(db keyvaluedb.KeyValueDB, log *slog.Logger) error {
	dbIt := db.First()
	defer func() {
		if err := dbIt.Close(); err != nil {
			log.Warn("closing DB iterator", logger.Error(err))
		}
	}()

	var prevTrustBase *types.RootTrustBaseV1
	for ; dbIt.Valid(); dbIt.Next() {
		version, epoch := fromDBKey(dbIt.Key())
		if version == 1 {
			var trustBase types.RootTrustBaseV1
			if err := dbIt.Value(&trustBase); err != nil {
				return fmt.Errorf("failed to read trust base for epoch %d: %w", epoch, err)
			}
			if prevTrustBase == nil {
				prevTrustBase = &trustBase
			}
			if prevTrustBase.NetworkID != trustBase.NetworkID {
				return fmt.Errorf("inconsistent network id in trust base for epoch %d, got %d expected %d",
					epoch, trustBase.NetworkID, prevTrustBase.NetworkID)
			}
		} else {
			return fmt.Errorf("unknown trust base version %d in db", version)
		}
	}
	return nil
}
