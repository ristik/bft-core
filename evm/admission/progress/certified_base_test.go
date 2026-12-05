package configuredprogress

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
)

// baseIntent is a request in the form the command writes it (the journal layer only compares the pin's bytes).
func baseIntent(certified bool) RestoreCheckpoint {
	return RestoreCheckpoint{Pin: [32]byte{1}, UC: "uc", TR: "tr", Scope: [32]byte{2}, CertifiedBase: certified}
}

func openBaseRequest(t *testing.T, certified bool) (*Store, Context, RestoreCheckpoint, string) {
	t.Helper()
	f := newFixture(t, 1)
	path := t.TempDir() + "/journal.db"
	intent, err := CreateCrossEpochRestore(context.Background(), path, Settings{Retain: 4}, f.ctx, baseIntent(certified))
	require.NoError(t, err)
	s, err := OpenConfiguredV2(path, Settings{Retain: 4})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	require.NoError(t, s.EnableJournal(context.Background(), f.ctx, JournalLimits{Candidates: 3, Observations: 4, Bytes: 16 << 20}))
	return s, f.ctx, intent, path
}

// readersBeforeCertifiedBase are the decoders of the last version without certified bases (9a72ee457), frozen: the first thing a start reads
// of a restored journal, for `shard-node run` (CheckArchiveRestoreComplete), `shard-node restore` (ReadArchiveRestoreState) and every load.
func readersBeforeCertifiedBase(b *bolt.Bucket) error {
	const oldCheckpointKind, oldAnchorKind = 13, 9
	var errs []error
	if raw := b.Get([]byte("archive-restore-checkpoint/v2")); raw != nil {
		_, err := decodeEnvelope(raw, oldCheckpointKind, maxCrossEpochCheckpointBytes)
		errs = append(errs, err)
	}
	if raw := b.Get([]byte("journal/restore-anchor")); raw != nil {
		_, err := decodeEnvelope(raw, oldAnchorKind, 4096)
		errs = append(errs, err)
	}
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return errors.Join(errs...)
}

func putAnchor(t *testing.T, s *Store, c Context, a RestoreAnchor) {
	t.Helper()
	state, _, err := s.Load(context.Background(), c)
	require.NoError(t, err)
	raw, err := encodeRestoreAnchor(state.i.descriptorDigest, a)
	require.NoError(t, err)
	require.NoError(t, s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucketName).Put(restoreAnchorKey, raw) }))
}

func putCheckpoint(t *testing.T, s *Store, c RestoreCheckpoint) {
	t.Helper()
	require.NoError(t, s.db.Update(func(tx *bolt.Tx) error { return writeRestoreCheckpoint(tx.Bucket(bucketName), c) }))
}

func TestCertifiedBaseKindIsDurableAndExplicit(t *testing.T) {
	s, c, intent, path := openBaseRequest(t, true)
	base, requested, err := s.CertifiedBase()
	require.NoError(t, err)
	require.True(t, requested)
	require.Nil(t, base)
	require.ErrorIs(t, s.CheckArchiveRestoreComplete(), ErrUnavailable)
	require.ErrorContains(t, s.CheckArchiveRestoreComplete(), "--certified-base")
	require.ErrorIs(t, s.db.View(func(tx *bolt.Tx) error { return readersBeforeCertifiedBase(tx.Bucket(bucketName)) }), ErrVersion, "an older binary refuses the request")

	// none of a replay's steps applies to it
	_, err = s.BindArchiveRestoreTarget(intent, [32]byte{3})
	require.ErrorIs(t, err, ErrSettings)
	bound := intent
	bound.Target = [32]byte{3}
	_, err = s.AdvanceCrossEpochArchiveRestore(bound, [32]byte{4}, [32]byte{5}, [32]byte{6})
	require.ErrorIs(t, err, ErrSettings)
	bound.VerifiedHeight, bound.VerifiedPrefix = 1, [32]byte{4}
	_, err = s.AuthorizeRestoreFinality(bound)
	require.ErrorIs(t, err, ErrSettings)
	require.ErrorIs(t, s.BeginArchiveRestore(context.Background(), c, JournalLimits{Candidates: 3, Observations: 4, Bytes: 16 << 20}, bound), ErrSettings)
	require.Error(t, s.db.Update(func(tx *bolt.Tx) error { return writeRestoreCheckpoint(tx.Bucket(bucketName), bound) }), "a base has no progress in between")

	replay := intent
	replay.CertifiedBase = false
	require.False(t, intent.MatchesRequest(replay), "the same pin and paths, another kind")
	require.False(t, replay.MatchesRequest(intent))

	// finished: both records, both of their own kinds
	anchor := RestoreAnchor{Height: 7, Hash: [32]byte{3}, StateRoot: [32]byte{8}, RootRound: 9, CertifiedBase: true}
	done := intent
	done.Target, done.VerifiedHeight, done.VerifiedPrefix, done.Finalizing = anchor.Hash, 7, [32]byte{4}, true
	putCheckpoint(t, s, done)
	putAnchor(t, s, c, anchor)
	require.NoError(t, s.CheckArchiveRestoreComplete())
	base, requested, err = s.CertifiedBase()
	require.NoError(t, err)
	require.True(t, requested)
	require.Equal(t, &anchor, base)
	require.ErrorIs(t, s.db.View(func(tx *bolt.Tx) error { return readersBeforeCertifiedBase(tx.Bucket(bucketName)) }), ErrVersion, "an older binary refuses the base")
	_, err = s.LoadJournal(context.Background(), c, JournalLimits{Candidates: 3, Observations: 4, Bytes: 16 << 20})
	require.ErrorIs(t, err, ErrUntrusted, "an anchor without its block and coverage base is no base")

	require.NoError(t, s.Close())
	checkpoint, got, err := ReadArchiveRestoreState(path)
	require.NoError(t, err)
	require.Equal(t, done, checkpoint)
	require.Equal(t, &anchor, got)
}

// The kind cannot be lost by changing one record: a journal whose two records disagree is refused wherever it is read.
func TestCertifiedBaseRecordsMustAgree(t *testing.T) {
	finished := func(c RestoreCheckpoint) RestoreCheckpoint {
		c.Target, c.VerifiedHeight, c.VerifiedPrefix, c.Finalizing = [32]byte{3}, 7, [32]byte{4}, true
		return c
	}
	for name, tt := range map[string]struct {
		request bool // the kind of the request in the file
		done    bool
		anchor  *bool // the kind of the anchor, nil for none
		ok      bool
	}{
		"a base request with a replay's anchor":  {true, true, new(bool), false},
		"a replay's request with a base anchor":  {false, true, ptr(true), false},
		"an unfinished base request and an base": {true, false, ptr(true), false},
		"a finished base request without a base": {true, true, nil, false},
		"a base":                                 {true, true, ptr(true), true},
		"a replay":                               {false, true, new(bool), true},
	} {
		t.Run(name, func(t *testing.T) {
			s, c, intent, path := openBaseRequest(t, tt.request)
			if tt.done {
				putCheckpoint(t, s, finished(intent))
			}
			if tt.anchor != nil {
				putAnchor(t, s, c, RestoreAnchor{Height: 7, Hash: [32]byte{3}, StateRoot: [32]byte{8}, RootRound: 9, CertifiedBase: *tt.anchor})
			}
			_, requested, err := s.CertifiedBase()
			complete := s.CheckArchiveRestoreComplete()
			require.NoError(t, s.Close())
			_, _, read := ReadArchiveRestoreState(path)
			if tt.ok {
				require.NoError(t, errors.Join(err, complete, read))
				require.Equal(t, tt.request, requested)
				return
			}
			for _, err := range []error{err, complete, read} {
				require.ErrorIs(t, err, ErrUntrusted)
			}
		})
	}
	t.Run("a base anchor alone", func(t *testing.T) {
		f := newFixture(t, 1)
		s, _ := f.open(3)
		_, _, err := s.Initialize(context.Background(), f.ctx)
		require.NoError(t, err)
		putAnchor(t, s, f.ctx, RestoreAnchor{Height: 7, Hash: [32]byte{3}, StateRoot: [32]byte{8}, RootRound: 9, CertifiedBase: true})
		_, _, err = s.CertifiedBase()
		require.ErrorIs(t, err, ErrUntrusted)
		require.ErrorIs(t, s.CheckArchiveRestoreComplete(), ErrUntrusted)
	})
}

func ptr[T any](v T) *T { return &v }

// The records of a replayed restore keep their exact bytes, so binaries with and without certified bases open each other's replay journals.
func TestReplayRecordsKeepTheirBytes(t *testing.T) {
	s, c, intent, _ := openBaseRequest(t, false)
	require.NoError(t, s.db.View(func(tx *bolt.Tx) error { return readersBeforeCertifiedBase(tx.Bucket(bucketName)) }))
	putAnchor(t, s, c, RestoreAnchor{Height: 7, Hash: [32]byte{3}, StateRoot: [32]byte{8}, RootRound: 9})
	require.NoError(t, s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		// the encodings of 9a72ee457, written out
		payload, err := marshal(crossEpochCheckpointWire{Pin: intent.Pin[:], UC: []byte("uc"), TR: []byte("tr"), Scope: intent.Scope[:], Descriptor: intent.Descriptor[:],
			Target: make([]byte, 32), Prefix: make([]byte, 32)})
		if err != nil {
			return err
		}
		want, err := encodeEnvelope(13, payload, maxCrossEpochCheckpointBytes)
		if err != nil || !bytes.Equal(want, b.Get(crossEpochCheckpointKey)) {
			return fmt.Errorf("the request's bytes changed: %w", err)
		}
		anchor := RestoreAnchor{Height: 7, Hash: [32]byte{3}, StateRoot: [32]byte{8}, RootRound: 9}
		if payload, err = marshal(restoreAnchorWire{Version: 1, Descriptor: intent.Descriptor[:], Height: 7, Hash: anchor.Hash[:], StateRoot: anchor.StateRoot[:], RootRound: 9}); err != nil {
			return err
		}
		if want, err = encodeEnvelope(9, payload, 4096); err != nil || !bytes.Equal(want, b.Get(restoreAnchorKey)) {
			return fmt.Errorf("the anchor's bytes changed: %w", err)
		}
		return readersBeforeCertifiedBase(b)
	}))
	// and the envelope itself, so that this test does not follow a change of the codec
	raw, err := encodeEnvelope(9, []byte{0x80}, 4096)
	require.NoError(t, err)
	digest := sha256.Sum256([]byte{0x80})
	require.Contains(t, hex.EncodeToString(raw), "0209", "version 2, kind 9")
	require.Contains(t, hex.EncodeToString(raw), hex.EncodeToString(digest[:]))
}
