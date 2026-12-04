package cmd

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	observation "github.com/unicitynetwork/bft-core/core/epoch/observation"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
	"github.com/unicitynetwork/bft-core/evm/archive/wiring"
	"github.com/unicitynetwork/bft-core/evm/certifiedrecords/store"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/util"
)

type baseClient struct{ ref shardnode.BlockRef }

func (c baseClient) Head(context.Context) (shardnode.BlockRef, error)      { return c.ref, nil }
func (c baseClient) Finalized(context.Context) (shardnode.BlockRef, error) { return c.ref, nil }

// realPin is a genuine epoch-1 pin of the EVM shard of a recorded UTB generation, the activation after it, and a client at its block.
func realPin(t *testing.T) (basePinCheck, q3active.Bundle) {
	t.Helper()
	const dir = "../../../core/epoch/proof/testdata/"
	tb, err := util.ReadJsonFile(dir+"utb-generation-trust-base.json", &types.RootTrustBaseV1{})
	require.NoError(t, err)
	raw, err := os.ReadFile(dir + "utb-generation-bundle-2.cbor")
	require.NoError(t, err)
	activation, _, err := q3active.DecodeBundle(raw)
	require.NoError(t, err)
	body, err := tb.Hash(crypto.SHA256)
	require.NoError(t, err)
	c := basePinCheck{Genesis: tb, UTB: true, BodyID: fmt.Sprintf("0x%x", body), Self: rootTestID(t), Sources: []libp2ppeer.ID{rootTestID(t)},
		Fetch: func(context.Context, libp2ppeer.ID, uint64) (q3active.Bundle, error) {
			t.Error("a pin of the genesis epoch needs no activation")
			return q3active.Bundle{}, errors.New("not served")
		}}
	for _, si := range activation.Snapshot.ShardInfo {
		if si.Partition == 8 {
			c.UC, c.TR = si.UC, si.TR
			c.Shard = archivewiring.PinShard{Network: tb.NetworkID, Partition: 8, ConfHash: si.ShardConfHash}
		}
	}
	require.NotNil(t, c.UC)
	c.Client = baseClient{shardnode.BlockRef{Number: 9, Hash: shardnode.Hash(c.UC.InputRecord.BlockHash), StateRoot: shardnode.Hash(c.UC.InputRecord.Hash)}}
	return c, activation
}

// baseJournalContext is a journal context over a prepared genesis.
func baseJournalContext(t *testing.T) configuredprogress.Context {
	t.Helper()
	full, path, _ := preparedGenesisFixture(t, 1337)
	origin, _, err := loadGenesisOrigin(full, path, "", 1)
	require.NoError(t, err)
	trust, confHash := staticTrustBases{}, origin.FullShardConfHash().Bytes()
	return configuredprogress.Context{Origin: origin,
		Observation: observation.ObservationContextV2{NetworkID: full.NetworkID, PartitionID: full.PartitionID, ShardID: full.ShardID,
			ShardConfHash: confHash, RootEpoch: 1, TrustBases: trust},
		Record: certifiedstore.Context{NetworkID: full.NetworkID, PartitionID: full.PartitionID, ShardID: full.ShardID,
			FullShardConfHash: confHash, Registry: origin.ProofContext(), TrustBases: trust}}
}

// A pin that the node's own verification refuses leaves no journal, so the right pin works next, with the same paths and nothing removed.
func TestARefusedBasePinLeavesNothingBehind(t *testing.T) {
	ctx := context.Background()
	good, activation := realPin(t)
	journalCtx, scope := baseJournalContext(t), [32]byte{7}
	dir := t.TempDir()
	journal := filepath.Join(dir, "journal.db")
	request := func(c basePinCheck) (configuredprogress.RestoreCheckpoint, error) {
		return requestCertifiedBase(ctx, journal, journalCtx, c.UC, c.TR, scope, func(ctx context.Context) error { return checkCertifiedBasePin(ctx, c) })
	}
	clone := func() *types.UnicityCertificate {
		raw, err := types.Cbor.Marshal(good.UC)
		require.NoError(t, err)
		uc := &types.UnicityCertificate{}
		require.NoError(t, types.Cbor.Unmarshal(raw, uc))
		return uc
	}
	for name, change := range map[string]func(*basePinCheck){
		"another block": func(c *basePinCheck) { c.UC = clone(); c.UC.InputRecord.BlockHash[0] ^= 1 },
		"too few signatures": func(c *basePinCheck) {
			c.UC = clone()
			for id := range c.UC.UnicitySeal.Signatures {
				if len(c.UC.UnicitySeal.Signatures) > 1 {
					delete(c.UC.UnicitySeal.Signatures, id)
				}
			}
		},
		"another technical record": func(c *basePinCheck) { tr := *c.TR; tr.Round++; c.TR = &tr },
		"another trust body":       func(c *basePinCheck) { c.BodyID = strings.Repeat("ab", 32) },
		"a malformed trust body":   func(c *basePinCheck) { c.BodyID = "0x12" },
		"another shard": func(c *basePinCheck) {
			for _, si := range activation.Snapshot.ShardInfo {
				if si.Partition == 7 {
					c.UC, c.TR = si.UC, si.TR
				}
			}
		},
		"a client at another block": func(c *basePinCheck) {
			c.Client = baseClient{shardnode.BlockRef{Number: 9, Hash: make([]byte, 32), StateRoot: shardnode.Hash(c.UC.InputRecord.Hash)}}
		},
		"an epoch nobody can show": func(c *basePinCheck) {
			c.UC = clone()
			c.UC.UnicitySeal.Epoch = 2
			c.Fetch = func(context.Context, libp2ppeer.ID, uint64) (q3active.Bundle, error) {
				return q3active.Bundle{}, errors.New("not served")
			}
		},
		"an activation of another shard configuration": func(c *basePinCheck) {
			c.UC = clone()
			c.UC.UnicitySeal.Epoch = 2
			c.Shard.ConfHash = make([]byte, 32)
			c.Fetch = func(context.Context, libp2ppeer.ID, uint64) (q3active.Bundle, error) { return activation, nil }
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := good
			change(&c)
			_, err := request(c)
			require.Error(t, err)
			left, err := os.ReadDir(dir)
			require.NoError(t, err)
			require.Empty(t, left, "nothing was written")
		})
	}
	intent, err := request(good)
	require.NoError(t, err)
	require.True(t, intent.CertifiedBase)
	held, anchor, err := configuredprogress.ReadArchiveRestoreState(journal)
	require.NoError(t, err)
	require.Nil(t, anchor)
	require.Equal(t, intent, held)
}

// The activations come from the configured sources and the genesis validators of the shard, never from the pinned roots, and the pin is
// checked with the history they verify.
func TestABasePinsHistoryComesFromFollowSources(t *testing.T) {
	c, activation := realPin(t)
	root := rootTestID(t)
	c.Boot = []libp2ppeer.AddrInfo{{ID: root}}
	mirror := c.Sources[0]
	var asked []libp2ppeer.ID
	c.Fetch = func(_ context.Context, id libp2ppeer.ID, epoch uint64) (q3active.Bundle, error) {
		asked = append(asked, id)
		if id == mirror && epoch == 2 {
			return activation, nil
		}
		return q3active.Bundle{}, errors.New("not served")
	}
	// The epoch-1 certificate with a claim of epoch 2: the history is verified up to epoch 2, and then the certificate is refused.
	raw, err := types.Cbor.Marshal(c.UC)
	require.NoError(t, err)
	c.UC = &types.UnicityCertificate{}
	require.NoError(t, types.Cbor.Unmarshal(raw, c.UC))
	c.UC.UnicitySeal.Epoch = 2
	err = checkCertifiedBasePin(context.Background(), c)
	require.ErrorIs(t, err, archivewiring.ErrPin)
	require.ErrorContains(t, err, "--trust-body-id", "epoch 2 is verified, and the genesis body is not its body")
	require.Contains(t, asked, mirror)
	require.NotContains(t, asked, root)
}

// A whole pin as an operator has it, from a private testnet generation (testdata/certified-base-pin): the release's trust base and shard
// configuration, the activation of root epoch 2, and the certificate, technical record and BodyID that `seed restore-pin` verified.
func TestARealEpochTwoPinIsAccepted(t *testing.T) {
	const dir = "testdata/certified-base-pin/"
	tb, err := util.ReadJsonFile(dir+"trust-base.json", &types.RootTrustBaseV1{})
	require.NoError(t, err)
	conf, err := util.ReadJsonFile(dir+"full-shard-conf.json", &types.PartitionDescriptionRecord{})
	require.NoError(t, err)
	raw, err := os.ReadFile(dir + "activation-2.cbor")
	require.NoError(t, err)
	activation, _, err := q3active.DecodeBundle(raw)
	require.NoError(t, err)
	info, err := util.ReadJsonFile(dir+"info.json", &struct {
		Body   string `json:"body"`
		Hash   string `json:"hash"`
		Number uint64 `json:"number"`
	}{})
	require.NoError(t, err)
	uc, tr, err := loadRestorePin(dir+"pin.uc.cbor", dir+"pin.tr.cbor")
	require.NoError(t, err)
	require.EqualValues(t, 2, uc.GetRootEpoch())
	hash, err := hexToHash(info.Hash)
	require.NoError(t, err)
	shard, err := archivewiring.PinShardOf(conf)
	require.NoError(t, err)

	served := 0
	check := func() basePinCheck {
		return basePinCheck{Genesis: tb, UTB: true, Shard: shard, UC: uc, TR: tr, BodyID: info.Body, Self: rootTestID(t), Boot: []libp2ppeer.AddrInfo{{ID: rootTestID(t)}},
			Client: baseClient{shardnode.BlockRef{Number: info.Number, Hash: hash, StateRoot: shardnode.Hash(uc.InputRecord.Hash)}},
			Fetch: func(_ context.Context, id libp2ppeer.ID, epoch uint64) (q3active.Bundle, error) {
				require.EqualValues(t, 2, epoch)
				served++
				return activation, nil
			}}
	}
	require.NoError(t, checkCertifiedBasePin(context.Background(), check()))
	require.Positive(t, served, "the activation came from a validator of the shard configuration, with no other source configured")

	// the epoch-2 certificate does not pass as one of the genesis epoch, and the genesis BodyID not as epoch 2's
	c := check()
	raw, err = types.Cbor.Marshal(uc)
	require.NoError(t, err)
	c.UC = &types.UnicityCertificate{}
	require.NoError(t, types.Cbor.Unmarshal(raw, c.UC))
	c.UC.UnicitySeal.Epoch = 1
	require.ErrorIs(t, checkCertifiedBasePin(context.Background(), c), archivewiring.ErrPin)
	c = check()
	body, err := tb.Hash(crypto.SHA256)
	require.NoError(t, err)
	c.BodyID = fmt.Sprintf("0x%x", body)
	require.ErrorIs(t, checkCertifiedBasePin(context.Background(), c), archivewiring.ErrPin)
	// a history without the signed trust-base entries the release demands
	c = check()
	c.UTB = false
	require.ErrorIs(t, checkCertifiedBasePin(context.Background(), c), archivewiring.ErrPin)
}

func TestCertifiedBaseFlagAndResume(t *testing.T) {
	ctx := context.Background()
	base := &baseFlags{HomeDir: t.TempDir()}
	require.NotNil(t, shardNodeRestoreCmd(base).Flags().Lookup("certified-base"))
	require.Nil(t, shardNodeRunCmd(base).Flags().Lookup("certified-base"), "`shard-node run` learns it from the journal")

	f := newRestoreFixture(t, 3, "")
	require.NoError(t, os.Remove(f.flags.ExecutionJournal))
	f.flags.CertifiedBase = true
	_, err := restoreStart(f.flags)
	require.ErrorContains(t, err, "--q3-lane")
	f.flags.Q3Lane = true

	replay := *f.flags
	replay.CertifiedBase = false
	baseScope, err := restoreResumeScope(f.flags)
	require.NoError(t, err)
	replayScope, err := restoreResumeScope(&replay)
	require.NoError(t, err)
	require.NotEqual(t, baseScope, replayScope)

	intent, err := requestCertifiedBase(ctx, f.flags.ExecutionJournal, baseJournalContext(t), f.uc, f.tr, baseScope, func(context.Context) error { return nil })
	require.NoError(t, err)
	start, err := restoreStart(f.flags)
	require.NoError(t, err, "the same command resumes")
	require.False(t, start.completed)
	require.Equal(t, intent, start.checkpoint)

	_, err = restoreStart(&replay)
	require.ErrorContains(t, err, "another pin or restore path")
	require.ErrorContains(t, err, "holds the request of a certified base (--certified-base)")
	otherPin := *f.flags
	f.tr.Round++
	f.writePin(t)
	_, err = restoreStart(&otherPin)
	require.ErrorContains(t, err, "another pin or restore path")

	// and the other way round: an unfinished replay is not turned into a base
	g := newRestoreFixture(t, 3, "intent")
	g.flags.CertifiedBase, g.flags.Q3Lane = true, true
	_, err = restoreStart(g.flags)
	require.ErrorContains(t, err, "holds the request of a replay from genesis")
}

type followOnlyRecorder struct{ reason string }

func (n *followOnlyRecorder) SetFollowOnly(reason string) { n.reason = reason }

// The journal alone decides that a node only follows: from the request on, after every reopening, whatever the flags say, with an activation
// that names it, and with the signing authority's key or the local one. A journal that started in another way changes nothing.
func TestANodeThatStartedFromABaseFollowsOnlyAfterEveryRestart(t *testing.T) {
	f := newJoinerFixture(t, true)
	path := filepath.Join(t.TempDir(), "journal.db")
	_, err := requestCertifiedBase(context.Background(), path, baseJournalContext(t), &types.UnicityCertificate{Version: 1, InputRecord: &types.InputRecord{Version: 1}, UnicitySeal: &types.UnicitySeal{Version: 1, Epoch: 2}},
		&certification.TechnicalRecord{Round: 1}, [32]byte{1}, func(context.Context) error { return nil })
	require.NoError(t, err)

	for _, start := range []string{"first start", "restart", "another restart"} {
		t.Run(start, func(t *testing.T) {
			journal, err := configuredprogress.OpenConfiguredV2(path, configuredprogress.Settings{Retain: 128})
			require.NoError(t, err)
			defer journal.Close()
			role, signing, node := newShardRole(1, true, func() uint64 { return 2 }), deferredSigning(t, f.self), &followOnlyRecorder{}
			require.True(t, role.active(), "the genesis configuration names it")
			changed := 0
			role.subscribe(func() { changed++ })

			_, err = followCertifiedBase(journal, false, role, signing, node, nil)
			require.ErrorContains(t, err, "--q3-lane")
			followOnly, err := followCertifiedBase(journal, true, role, signing, node, nil)
			require.NoError(t, err)
			require.True(t, followOnly)
			require.Contains(t, node.reason, "certified base")
			require.False(t, role.active())
			require.Equal(t, 1, changed, "subscribers learn it")

			// the replay of the persisted activations, and then a live one, name the node
			require.NoError(t, noteJoinerStep(signing, f.bundle, f.step, installedHash(f)))
			require.NoError(t, finishJoinerKey(signing))
			require.NoError(t, bindLiveJoinerKey(signing))
			require.False(t, signing.deferred.Bound(), "no key is bound")
			require.True(t, signing.stagingOnly)
			role.assignmentInstalled(true)
			role.activationCompleted(2, true)
			token, active := role.Lease()
			require.False(t, active)
			require.EqualValues(t, 2<<1, token, "the token still names the epoch")

			local := &certificationSigning{} // the local key has no joiner binding: the round's signer gate covers it (core/shardnode)
			_, err = followCertifiedBase(journal, true, newShardRole(1, true, nil), local, node, nil)
			require.NoError(t, err)
			require.True(t, local.followOnly)
		})
	}

	for _, checkpoint := range []string{"intent", "finalizing"} {
		g := newRestoreFixture(t, 3, checkpoint)
		journal, err := configuredprogress.OpenConfiguredV2(g.flags.ExecutionJournal, configuredprogress.Settings{Retain: 128})
		require.NoError(t, err)
		role, signing, node := newShardRole(1, true, nil), deferredSigning(t, f.self), &followOnlyRecorder{}
		followOnly, err := followCertifiedBase(journal, false, role, signing, node, nil)
		require.NoError(t, err)
		require.False(t, followOnly, "a replay restores the vote")
		require.True(t, role.active())
		require.Empty(t, node.reason)
		require.False(t, signing.followOnly)
		require.NoError(t, journal.Close())
	}
}

func TestStatusSummaryNamesACertifiedBase(t *testing.T) {
	s := archivewiring.OperatorStatus{StartedFrom: archivewiring.StartedFromCertifiedBase, HistoryFrom: 104, FollowOnly: true, RestoreBase: &archivewiring.BlockPin{Height: 104, Hash: "0xaa"}}
	require.Contains(t, operatorStatusSummary(s), "STARTED FROM A CERTIFIED BASE h=104 0xaa: follows only, no history below it")
	s.StartedFrom = archivewiring.StartedFromReplay
	require.Contains(t, operatorStatusSummary(s), "restore base h=104")
	require.NotContains(t, operatorStatusSummary(s), "CERTIFIED BASE")
}
