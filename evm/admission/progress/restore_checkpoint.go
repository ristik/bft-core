package configuredprogress

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"
)

const (
	restoreCheckpointKind uint64 = 13
	// A certified base's request has its own kind at the same key. A binary that knows only replayed restores therefore refuses the journal
	// (ErrVersion) before it opens it for anything, whether the base is finished or not.
	certifiedBaseCheckpointKind uint64 = 14
)

var (
	restoreCheckpointKey    = []byte("archive-restore-checkpoint/v1")
	crossEpochCheckpointKey = []byte("archive-restore-checkpoint/v2")
)

const maxCrossEpochCheckpointBytes = MaxPairBytes + 4096

// RestoreCheckpoint identifies the operator's restore request and the exact
// archive target selected for it. The journal descriptor identifies the chain.
type RestoreCheckpoint struct {
	Pin            [32]byte
	Target         [32]byte
	VerifiedHeight uint64
	VerifiedPrefix [32]byte
	Finalizing     bool
	// Only cross-epoch restores carry these fields. The strings hold the exact
	// canonical CBOR bytes and keep the checkpoint comparable for CAS.
	UC, TR     string
	Scope      [32]byte
	Descriptor [32]byte
	// CertifiedBase says that the journal starts at the pinned block itself, next to an execution client that imported its state
	// (InstallCertifiedBase). Nothing up to that block was replayed. Always in the cross-epoch form.
	CertifiedBase bool
}

func (c RestoreCheckpoint) CrossEpoch() bool { return c.UC != "" }

func (c RestoreCheckpoint) MatchesRequest(request RestoreCheckpoint) bool {
	return c.CertifiedBase == request.CertifiedBase && c.Pin == request.Pin && c.Scope == request.Scope && c.UC == request.UC && c.TR == request.TR
}

// CheckDescriptor verifies the intent against independently checked startup
// configuration before the caller can resume installing handoffs.
func (c RestoreCheckpoint) CheckDescriptor(context Context) error {
	_, expected, err := encodeDescriptor(context.Origin, context.ExecutionConfigV2)
	if err != nil {
		return err
	}
	if expected != c.Descriptor {
		return ErrContext
	}
	return nil
}

func (c RestoreCheckpoint) names(anchor RestoreAnchor) bool {
	return c.CertifiedBase == anchor.CertifiedBase && c.Pin != ([32]byte{}) && c.Finalizing && c.Target == anchor.Hash && c.VerifiedHeight == anchor.Height
}

type crossEpochCheckpointWire struct {
	_                                              struct{} `cbor:",toarray"`
	Pin, UC, TR, Scope, Descriptor, Target, Prefix []byte
	Height                                         uint64
	Finalizing                                     bool
}

func (c RestoreCheckpoint) validCrossEpoch() bool {
	return c.Pin != ([32]byte{}) && c.Descriptor != ([32]byte{}) &&
		len(c.UC) > 0 && len(c.TR) > 0 && len(c.UC)+len(c.TR) <= MaxPairBytes &&
		(c.VerifiedHeight == 0) == (c.VerifiedPrefix == ([32]byte{})) &&
		(c.VerifiedHeight == 0 || c.Target != ([32]byte{})) &&
		(!c.Finalizing || c.VerifiedHeight != 0) &&
		(!c.CertifiedBase || c.Finalizing == (c.Target != ([32]byte{}))) // a base is only requested or finished; it has no progress in between
}

func readRestoreCheckpoint(b *bolt.Bucket) (RestoreCheckpoint, error) {
	var c RestoreCheckpoint
	if b == nil {
		return c, nil
	}
	value := b.Get(restoreCheckpointKey)
	if cross := b.Get(crossEpochCheckpointKey); cross != nil {
		if value != nil {
			return c, ErrUntrusted
		}
		return readCrossEpochCheckpoint(b, cross)
	}
	if value == nil {
		return c, nil
	}
	raw, err := decodeEnvelope(value, restoreCheckpointKind, 256)
	if err != nil {
		return c, err
	}
	if len(raw) != 105 || raw[104] > 1 {
		return c, ErrUntrusted
	}
	copy(c.Pin[:], raw[:32])
	copy(c.Target[:], raw[32:64])
	c.VerifiedHeight = binary.BigEndian.Uint64(raw[64:72])
	copy(c.VerifiedPrefix[:], raw[72:104])
	c.Finalizing = raw[104] == 1
	if c.Pin == ([32]byte{}) || c.Target == ([32]byte{}) ||
		(c.VerifiedHeight == 0) != (c.VerifiedPrefix == ([32]byte{})) || c.Finalizing && c.VerifiedHeight == 0 {
		return RestoreCheckpoint{}, ErrUntrusted
	}
	return c, nil
}

func readCrossEpochCheckpoint(b *bolt.Bucket, raw []byte) (RestoreCheckpoint, error) {
	var c RestoreCheckpoint
	payload, certified, err := decodeReplayedOrCertified(raw, restoreCheckpointKind, certifiedBaseCheckpointKind, maxCrossEpochCheckpointBytes)
	if err != nil {
		return c, err
	}
	var w crossEpochCheckpointWire
	if err := decodePayload(payload, &w); err != nil {
		return c, err
	}
	for _, hash := range [][]byte{w.Pin, w.Scope, w.Descriptor, w.Target, w.Prefix} {
		if len(hash) != sha256.Size {
			return c, ErrUntrusted
		}
	}
	c = RestoreCheckpoint{
		Pin: [32]byte(w.Pin), UC: string(w.UC), TR: string(w.TR), Scope: [32]byte(w.Scope),
		Descriptor: [32]byte(w.Descriptor), Target: [32]byte(w.Target), VerifiedPrefix: [32]byte(w.Prefix),
		VerifiedHeight: w.Height, Finalizing: w.Finalizing, CertifiedBase: certified,
	}
	if !c.validCrossEpoch() {
		return RestoreCheckpoint{}, ErrUntrusted
	}
	desc, err := decodeEnvelope(b.Get(descriptorKey), kindDescriptor, MaxDescriptorBytes)
	if err != nil {
		return RestoreCheckpoint{}, err
	}
	if sha256.Sum256(desc) != c.Descriptor {
		return RestoreCheckpoint{}, ErrContext
	}
	return c, nil
}

// ReadRestoreCheckpoint checks an existing file without initializing or
// modifying it. The restore command uses this before it opens any BFT stores.
func ReadRestoreCheckpoint(path string) (RestoreCheckpoint, error) {
	c, _, err := ReadArchiveRestoreState(path)
	return c, err
}

// ReadArchiveRestoreState is ReadRestoreCheckpoint that also returns the
// recovery anchor of an archive restore that completed into the file (nil
// while none did). The anchor is written in the same transaction as the
// replayed tip (InstallReplayedTip, InstallSameEpochReplayedTip), so a present
// anchor is a completed restore; it is decoded here, and a malformed one is an
// error, never "complete". Its binding to the journal's certified body is
// checked when the journal is loaded.
func ReadArchiveRestoreState(path string) (RestoreCheckpoint, *RestoreAnchor, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return RestoreCheckpoint{}, nil, err
	}
	if !fi.Mode().IsRegular() {
		return RestoreCheckpoint{}, nil, ErrSettings
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{ReadOnly: true, Timeout: 3 * time.Second})
	if err != nil {
		return RestoreCheckpoint{}, nil, err
	}
	defer db.Close()
	var c RestoreCheckpoint
	var anchor *RestoreAnchor
	err = db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		if c, err = readRestoreCheckpoint(b); err != nil {
			return err
		}
		if b == nil {
			return nil
		}
		if anchor, err = decodeRestoreAnchor(b.Get(restoreAnchorKey)); err != nil {
			return err
		}
		return checkBaseKinds(c, anchor)
	})
	if err != nil {
		return RestoreCheckpoint{}, nil, err
	}
	return c, anchor, nil
}

// decodeRestoreAnchor decodes a stored recovery anchor's shape (nil for none). readRestoreAnchor also binds it to the journal descriptor
// and its certified body.
func decodeRestoreAnchor(raw []byte) (*RestoreAnchor, error) {
	if raw == nil {
		return nil, nil
	}
	w, certified, err := decodeRestoreAnchorWire(raw)
	if err != nil {
		return nil, err
	}
	if w.Version != journalVersion || w.Height == 0 || w.RootRound == 0 || len(w.Hash) != 32 || len(w.StateRoot) != 32 {
		return nil, fmt.Errorf("%w: malformed restore anchor", ErrUntrusted)
	}
	out := &RestoreAnchor{Height: w.Height, RootRound: w.RootRound, CertifiedBase: certified}
	copy(out.Hash[:], w.Hash)
	copy(out.StateRoot[:], w.StateRoot)
	return out, nil
}

func (s *Store) RestoreCheckpoint() (RestoreCheckpoint, error) {
	var c RestoreCheckpoint
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		c, err = readRestoreCheckpoint(tx.Bucket(bucketName))
		return err
	})
	return c, err
}

// CreateCrossEpochRestore publishes a fresh journal with its descriptor and
// unresolved intent already durable. A restart cannot see an empty journal
// between allocating the file and committing the intent.
func CreateCrossEpochRestore(ctx context.Context, path string, settings Settings, c Context, intent RestoreCheckpoint) (RestoreCheckpoint, error) {
	if !intent.CrossEpoch() || intent.Target != ([32]byte{}) || intent.VerifiedHeight != 0 ||
		intent.VerifiedPrefix != ([32]byte{}) || intent.Finalizing {
		return RestoreCheckpoint{}, ErrSettings
	}
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".restore-intent-*")
	if err != nil {
		return RestoreCheckpoint{}, err
	}
	defer os.Remove(file.Name())
	if err := file.Close(); err != nil {
		return RestoreCheckpoint{}, err
	}
	store, err := OpenConfiguredV2(file.Name(), settings)
	if err != nil {
		return RestoreCheckpoint{}, err
	}
	state, _, err := store.initialize(ctx, c, intent)
	if err := errors.Join(err, store.Close()); err != nil {
		return RestoreCheckpoint{}, err
	}
	if err := os.Link(file.Name(), path); err != nil {
		return RestoreCheckpoint{}, err
	}
	if err := syncDirectory(dir); err != nil {
		return RestoreCheckpoint{}, err
	}
	intent.Descriptor = state.i.descriptorDigest
	return intent, nil
}

// BeginArchiveRestore records intent before the first archive or EL write.
// The caller must have authenticated the pin and checked the fresh EL state.
func (s *Store) BeginArchiveRestore(ctx context.Context, c Context, limits JournalLimits, checkpoint RestoreCheckpoint) error {
	if !s.journal || checkpoint.Pin == ([32]byte{}) || checkpoint.Target == ([32]byte{}) ||
		checkpoint.VerifiedHeight != 0 || checkpoint.VerifiedPrefix != ([32]byte{}) || checkpoint.Finalizing || checkpoint.CertifiedBase {
		return ErrSettings
	}
	state, _, err := s.Load(ctx, c)
	if err != nil {
		return err
	}
	if state.i.control.Revision != 0 {
		return ErrConflict
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		if !imageMatches(b, state.i) {
			return ErrStale
		}
		if err := readJournalMeta(b, state.i.descriptorDigest, limits); err != nil {
			return err
		}
		old, err := readRestoreCheckpoint(b)
		if err != nil {
			return err
		}
		if old != (RestoreCheckpoint{}) {
			return fmt.Errorf("%w: archive restore checkpoint already exists", ErrConflict)
		}
		count, observed, _, err := journalCount(b)
		if err != nil {
			return err
		}
		if count != 0 || observed != 0 || b.Get(restoreAnchorKey) != nil || b.Get(journalCoverageBaseKey) != nil {
			return ErrConflict
		}
		if checkpoint.CrossEpoch() {
			checkpoint.Descriptor = state.i.descriptorDigest
		}
		return writeRestoreCheckpoint(b, checkpoint)
	})
}

// BindArchiveRestoreTarget resolves a cross-epoch intent after the pin and
// target have been authenticated. An unresolved intent authorizes no EL work.
func (s *Store) BindArchiveRestoreTarget(before RestoreCheckpoint, target [32]byte) (RestoreCheckpoint, error) {
	if !s.journal || !before.CrossEpoch() || before.Target != ([32]byte{}) || target == ([32]byte{}) {
		return before, ErrSettings
	}
	next := before
	next.Target = target
	return s.updateRestoreCheckpoint(before, next, nil)
}

// AdvanceArchiveRestore records the next verified block before forkchoice can
// make it the EL head. The prefix binds the exact archive representations
// that passed paired verification. Compare-and-swap prevents stale writers.
func (s *Store) AdvanceArchiveRestore(before RestoreCheckpoint, prefix [32]byte) (RestoreCheckpoint, error) {
	return s.advanceArchiveRestore(before, prefix, nil)
}

type restoreManifest struct{ block, digest [32]byte }

func restoreManifestKey(block [32]byte) []byte {
	return append([]byte("archive-restore-manifest/v2/"), block[:]...)
}

// AdvanceCrossEpochArchiveRestore also records the exact manifest locator
// for this block, atomically with the prefix that authenticates it on retry.
func (s *Store) AdvanceCrossEpochArchiveRestore(before RestoreCheckpoint, prefix, block, digest [32]byte) (RestoreCheckpoint, error) {
	if block == ([32]byte{}) || digest == ([32]byte{}) {
		return before, ErrSettings
	}
	return s.advanceArchiveRestore(before, prefix, &restoreManifest{block: block, digest: digest})
}

// ArchiveRestoreManifest returns a locator for an already verified record.
// Earlier checkpoints may lack locators. The cumulative prefix still governs
// acceptance in either case.
func (s *Store) ArchiveRestoreManifest(block [32]byte) ([32]byte, error) {
	var digest [32]byte
	err := s.db.View(func(tx *bolt.Tx) error {
		if b := tx.Bucket(bucketName); b != nil {
			if raw := b.Get(restoreManifestKey(block)); raw != nil {
				if len(raw) != len(digest) || [32]byte(raw) == ([32]byte{}) {
					return ErrUntrusted
				}
				digest = [32]byte(raw)
			}
		}
		return nil
	})
	return digest, err
}

func (s *Store) advanceArchiveRestore(before RestoreCheckpoint, prefix [32]byte, manifest *restoreManifest) (RestoreCheckpoint, error) {
	next := before
	next.VerifiedHeight++
	next.VerifiedPrefix = prefix
	if !s.journal || before.CrossEpoch() != (manifest != nil) || before.Pin == ([32]byte{}) || before.Target == ([32]byte{}) ||
		before.Finalizing || next.VerifiedHeight == 0 || prefix == ([32]byte{}) {
		return before, ErrSettings
	}
	return s.updateRestoreCheckpoint(before, next, manifest)
}

// AuthorizeRestoreFinality records intent before committing the execution
// target. The EL can persist a finalized prefix of that target on restart.
func (s *Store) AuthorizeRestoreFinality(before RestoreCheckpoint) (RestoreCheckpoint, error) {
	if !s.journal || before.Pin == ([32]byte{}) || before.VerifiedHeight == 0 || before.Finalizing {
		return before, ErrSettings
	}
	next := before
	next.Finalizing = true
	return s.updateRestoreCheckpoint(before, next, nil)
}

func (s *Store) updateRestoreCheckpoint(before, next RestoreCheckpoint, manifest *restoreManifest) (RestoreCheckpoint, error) {
	if before.CertifiedBase || next.CertifiedBase {
		return before, fmt.Errorf("%w: a certified base has no replay to record", ErrSettings)
	}
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		current, err := readRestoreCheckpoint(b)
		if err != nil {
			return err
		}
		if current != before || b.Get(restoreAnchorKey) != nil {
			return ErrStale
		}
		if manifest != nil {
			key := restoreManifestKey(manifest.block)
			if b.Get(key) != nil {
				return ErrConflict
			}
			if err := b.Put(key, manifest.digest[:]); err != nil {
				return err
			}
		}
		return writeRestoreCheckpoint(b, next)
	})
	if err != nil {
		return before, err
	}
	return next, nil
}

func writeRestoreCheckpoint(b *bolt.Bucket, checkpoint RestoreCheckpoint) error {
	if checkpoint.CertifiedBase && !checkpoint.CrossEpoch() {
		return ErrSettings
	}
	if checkpoint.CrossEpoch() {
		if !checkpoint.validCrossEpoch() {
			return ErrSettings
		}
		w := crossEpochCheckpointWire{
			Pin: checkpoint.Pin[:], UC: []byte(checkpoint.UC), TR: []byte(checkpoint.TR), Scope: checkpoint.Scope[:],
			Descriptor: checkpoint.Descriptor[:], Target: checkpoint.Target[:], Prefix: checkpoint.VerifiedPrefix[:],
			Height: checkpoint.VerifiedHeight, Finalizing: checkpoint.Finalizing,
		}
		payload, err := marshal(w)
		if err != nil {
			return err
		}
		kind := restoreCheckpointKind
		if checkpoint.CertifiedBase {
			kind = certifiedBaseCheckpointKind
		}
		raw, err := encodeEnvelope(kind, payload, maxCrossEpochCheckpointBytes)
		if err != nil {
			return err
		}
		return b.Put(crossEpochCheckpointKey, raw)
	}
	var raw [105]byte
	copy(raw[:32], checkpoint.Pin[:])
	copy(raw[32:64], checkpoint.Target[:])
	binary.BigEndian.PutUint64(raw[64:72], checkpoint.VerifiedHeight)
	copy(raw[72:104], checkpoint.VerifiedPrefix[:])
	if checkpoint.Finalizing {
		raw[104] = 1
	}
	encoded, err := encodeEnvelope(restoreCheckpointKind, raw[:], 256)
	if err != nil {
		return err
	}
	return b.Put(restoreCheckpointKey, encoded)
}

// CheckArchiveRestoreComplete keeps ordinary shard startup from adopting
// the stores of an unfinished restore.
func (s *Store) CheckArchiveRestoreComplete() error {
	return s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		checkpoint, err := readRestoreCheckpoint(b)
		if err != nil {
			return err
		}
		if b == nil {
			return nil
		}
		anchor, err := decodeRestoreAnchor(b.Get(restoreAnchorKey))
		if err != nil {
			return err
		}
		if err := checkBaseKinds(checkpoint, anchor); err != nil {
			return err
		}
		if checkpoint.CertifiedBase && anchor == nil {
			return fmt.Errorf("%w: certified base not finished; repeat shard-node restore --certified-base with the same pin and paths", ErrUnavailable)
		}
		if checkpoint != (RestoreCheckpoint{}) && anchor == nil {
			return fmt.Errorf("%w: archive restore interrupted; repeat shard-node restore with the same pin and paths", ErrUnavailable)
		}
		if checkpoint.CrossEpoch() && !checkpoint.names(*anchor) {
			return ErrConflict
		}
		return nil
	})
}
