package cmd

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	observation "github.com/unicitynetwork/bft-core/core/epoch/observation"
	epochrules "github.com/unicitynetwork/bft-core/core/epoch/rules"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	q3shard "github.com/unicitynetwork/bft-core/core/epoch/shard"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
	"github.com/unicitynetwork/bft-core/evm/archive/wiring"
	"github.com/unicitynetwork/bft-core/evm/certifiedrecords/store"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/util"
)

// headerAt is an imported client whose own header of the block has another height than its head and finality.
type headerAt struct {
	*importedClient
	number uint64
}

func (c headerAt) Header(ctx context.Context, hash shardnode.Hash) (shardnode.BlockRef, shardnode.Hash, error) {
	ref, parent, err := c.importedClient.Header(ctx, hash)
	ref.Number = c.number
	return ref, parent, err
}

// realPin is a genuine epoch-1 pin of the EVM shard of a recorded UTB generation and the activation after it. The epoch
// still runs: no source has the activation that ends it.
// utbTuple is the protocol tuple of a deployment of the committing-vote rule over the genesis tb, the one the recorded generations run.
func utbTuple(t *testing.T, tb *types.RootTrustBaseV1) q3format.ProtocolConfig {
	t.Helper()
	cfg, err := q3format.ConfigOf(tb, q3format.Q3ConfigUTB)
	require.NoError(t, err)
	return cfg
}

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
	c := basePinCheck{Genesis: tb, Protocol: utbTuple(t, tb), BodyID: fmt.Sprintf("0x%x", body), Self: rootTestID(t), Sources: []libp2ppeer.ID{rootTestID(t)},
		Fetch: func(_ context.Context, _ libp2ppeer.ID, epoch uint64) (q3active.Bundle, error) {
			if epoch != 2 {
				t.Errorf("a pin of the genesis epoch asks at most what ends that epoch, not for epoch %d", epoch)
			}
			return q3active.Bundle{}, errors.New("not served")
		}}
	for _, si := range activation.Snapshot.ShardInfo {
		if si.Partition == 8 {
			c.UC, c.TR = si.UC, si.TR
			c.Shard = archivewiring.PinShard{Network: tb.NetworkID, Partition: 8, ConfHash: si.ShardConfHash}
		}
	}
	require.NotNil(t, c.UC)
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
	check, _ := realEpochTwoPin(t)
	good := check()
	activation, err := good.Fetch(ctx, "", 2)
	require.NoError(t, err)
	rawActivation, err := q3active.EncodeBundle(activation)
	require.NoError(t, err)
	good.Seed = &baseActivations{bundles: [][]byte{rawActivation}}
	journalCtx, scope := baseJournalContext(t), [32]byte{7}
	dir := t.TempDir()
	journal := filepath.Join(dir, "journal.db")
	request := func(c basePinCheck) (configuredprogress.RestoreCheckpoint, error) {
		return requestCertifiedBase(ctx, journal, "", journalCtx, c.UC, c.TR, scope, func(ctx context.Context) error { return checkCertifiedBasePin(ctx, c) })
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
			client := newImportedClient(t)
			client.header["hash"] = hex0x(make([]byte, 32))
			c.Client = client
		},
		"a client whose header is of another height": func(c *basePinCheck) {
			c.Client = headerAt{newImportedClient(t), 141}
		},
		"an epoch nobody can show": func(c *basePinCheck) {
			c.UC = clone()
			c.UC.UnicitySeal.Epoch = 3
		},
		"an activation of another shard configuration": func(c *basePinCheck) {
			c.Shard.ConfHash = make([]byte, 32)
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

// realEpochTwoPin is a whole pin as an operator has it, from a private testnet generation (testdata/certified-base-pin): the release's trust base and shard
// configuration, the activation of root epoch 2, and the certificate, technical record and BodyID that `seed restore-pin` verified.
// The client holds its block
// (newImportedClient). The pin's epoch still runs: the sources have its activation and no later one. served counts the activations that were taken from a source.
func realEpochTwoPin(t *testing.T) (check func() basePinCheck, served *int) {
	t.Helper()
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
		Body             string `json:"body"`
		Hash             string `json:"hash"`
		Number           uint64 `json:"number"`
		ExecutionGenesis string `json:"executionGenesis"`
	}{})
	require.NoError(t, err)
	uc, tr, err := loadRestorePin(dir+"pin.uc.cbor", dir+"pin.tr.cbor")
	require.NoError(t, err)
	require.EqualValues(t, 2, uc.GetRootEpoch())
	hash, err := hexToHash(info.Hash)
	require.NoError(t, err)
	require.Equal(t, []byte(uc.InputRecord.BlockHash), []byte(hash))
	origin, err := hexToHash(info.ExecutionGenesis)
	require.NoError(t, err)
	client := newImportedClient(t)
	shard, err := archivewiring.PinShardOf(conf)
	require.NoError(t, err)

	served = new(int)
	return func() basePinCheck {
		return basePinCheck{Genesis: tb, Protocol: utbTuple(t, tb), Shard: shard, UC: uc, TR: tr, BodyID: info.Body, Self: rootTestID(t), Boot: []libp2ppeer.AddrInfo{{ID: rootTestID(t)}},
			Client: client, Origin: [32]byte(origin),
			Fetch: func(_ context.Context, id libp2ppeer.ID, epoch uint64) (q3active.Bundle, error) {
				if epoch != 2 {
					require.EqualValues(t, 3, epoch)
					return q3active.Bundle{}, errors.New("the epoch still runs")
				}
				*served++
				return activation, nil
			}}
	}, served
}

func TestARealEpochTwoPinIsAccepted(t *testing.T) {
	check, served := realEpochTwoPin(t)
	require.NoError(t, checkCertifiedBasePin(context.Background(), check()))
	require.Positive(t, *served, "the activation came from a validator of the shard configuration, with no other source configured")

	// the epoch-2 certificate does not pass as one of the genesis epoch, and the genesis BodyID not as epoch 2's
	c := check()
	raw, err := types.Cbor.Marshal(c.UC)
	require.NoError(t, err)
	c.UC = &types.UnicityCertificate{}
	require.NoError(t, types.Cbor.Unmarshal(raw, c.UC))
	c.UC.UnicitySeal.Epoch = 1
	require.ErrorIs(t, checkCertifiedBasePin(context.Background(), c), archivewiring.ErrPin)
	c = check()
	body, err := c.Genesis.Hash(crypto.SHA256)
	require.NoError(t, err)
	c.BodyID = fmt.Sprintf("0x%x", body)
	require.ErrorIs(t, checkCertifiedBasePin(context.Background(), c), archivewiring.ErrPin)
	// a history without the signed trust-base entries the release demands
	c = check()
	plain, err := q3format.ConfigOf(c.Genesis, q3format.Q3Config)
	require.NoError(t, err)
	c.Protocol = plain
	rawActivation, err := os.ReadFile("testdata/certified-base-pin/activation-2.cbor")
	require.NoError(t, err)
	c.Seed = &baseActivations{bundles: [][]byte{rawActivation}}
	require.ErrorIs(t, checkCertifiedBasePin(context.Background(), c), archivewiring.ErrPin)
}

func TestCertifiedBaseUsesItsSeedForRequiredActivations(t *testing.T) {
	check, _ := realEpochTwoPin(t)
	c := check()
	c.Fetch = func(_ context.Context, _ libp2ppeer.ID, epoch uint64) (q3active.Bundle, error) {
		require.EqualValues(t, 3, epoch, "only the optional epoch-end proof can use the network")
		return q3active.Bundle{}, errors.New("the epoch still runs")
	}
	raw, err := os.ReadFile("testdata/certified-base-pin/activation-2.cbor")
	require.NoError(t, err)
	c.Seed = &baseActivations{bundles: [][]byte{raw}}
	require.NoError(t, checkCertifiedBasePin(t.Context(), c))
	history, err := archivewiring.NewPinHistory(c.Genesis, c.Protocol, c.Shard, c.Limits)
	require.NoError(t, err)
	install := &inactiveBaseRuntime{Q3Activator: history}
	follower := &q3shard.Q3Follower{AnchorEpoch: c.Genesis.GetEpoch(), Runtime: install}
	require.NoError(t, c.Seed.catchUp(t.Context(), follower, c.UC.GetRootEpoch()))
	require.EqualValues(t, 2, install.ActiveEpoch())
	c.Seed = &baseActivations{}
	require.ErrorContains(t, checkCertifiedBasePin(t.Context(), c), "checkpoint seed is missing activation for epoch 2")
	c.Seed = &baseActivations{bundles: [][]byte{{1}}}
	require.ErrorContains(t, checkCertifiedBasePin(t.Context(), c), "decoding checkpoint seed activation for epoch 2")
}

// An empty install journal has no active runtime epoch yet, even though its
// genesis history already anchors the first successor.
type inactiveBaseRuntime struct{ q3shard.Q3Activator }

func (r *inactiveBaseRuntime) ActiveEpoch() uint64 {
	if epoch := r.Q3Activator.ActiveEpoch(); epoch > 1 {
		return epoch
	}
	return 0
}

func TestDirectCertifiedBaseChecksConfirmationForVerifiedEpochTwoEntry(t *testing.T) {
	ctx := context.Background()
	check, _ := realEpochTwoPin(t)
	c := check()
	history, err := archivewiring.NewPinHistory(c.Genesis, c.Protocol, c.Shard, c.Limits)
	require.NoError(t, err)
	activation, err := c.Fetch(ctx, "", 2)
	require.NoError(t, err)
	require.NoError(t, history.Activate(ctx, activation))
	entries, err := history.Verified().UTBUnsigned()
	require.NoError(t, err)
	entry := entries[1]
	id, err := entry.EntryID()
	require.NoError(t, err)
	require.NotEqual(t, c.BodyID, hex0x(id[:]))

	const warning = "checkpoint pin has no recent independent confirmation"
	var log bytes.Buffer
	c.Log = slog.New(slog.NewTextHandler(&log, nil))
	require.NoError(t, checkCertifiedBasePin(ctx, c))
	require.Contains(t, log.String(), warning)
	require.Contains(t, log.String(), "--expect-id "+hex0x(id[:]))

	c.PinPolicy = checkpointFetchPolicy{maxPinAge: 7 * 24 * time.Hour, confirmation: filepath.Join(t.TempDir(), "pin.json")}
	genesisID, err := entries[0].EntryID()
	require.NoError(t, err)
	require.NoError(t, writeUTBConfirmation(c.PinPolicy.confirmation, entry.NetworkID, entries[0].Epoch, genesisID))
	require.ErrorContains(t, checkCertifiedBasePin(ctx, c), warning)

	require.NoError(t, writeUTBConfirmation(c.PinPolicy.confirmation, entry.NetworkID, entry.Epoch, id))
	log.Reset()
	require.NoError(t, checkCertifiedBasePin(ctx, c))
	require.NotContains(t, log.String(), warning)
}

// A genuine pin whose history this binary or this deployment cannot follow is refused before the request takes the journal's place.
func TestAPinTheRuntimeWouldRefuseLeavesNothingBehind(t *testing.T) {
	ctx := context.Background()
	check, _ := realEpochTwoPin(t)
	journalCtx, dir := baseJournalContext(t), t.TempDir()
	unsupported := errors.New("this binary has no such upgrade")
	request := func(c basePinCheck) error {
		_, err := requestCertifiedBase(ctx, filepath.Join(dir, "journal.db"), "", journalCtx, c.UC, c.TR, [32]byte{7},
			func(ctx context.Context) error { return checkCertifiedBasePin(ctx, c) })
		return err
	}
	for name, tt := range map[string]struct {
		limits archivewiring.PinLimits
		want   error
	}{
		"a committee above the ceiling": {archivewiring.PinLimits{MemberCeiling: 1}, q3active.ErrMemberCeiling},
		"an upgrade it does not have":   {archivewiring.PinLimits{Fence: func(uint64, []epochrules.Activation) error { return unsupported }}, unsupported},
	} {
		t.Run(name, func(t *testing.T) {
			c := check()
			raw, err := os.ReadFile("testdata/certified-base-pin/activation-2.cbor")
			require.NoError(t, err)
			c.Seed = &baseActivations{bundles: [][]byte{raw}}
			c.Limits = tt.limits
			require.ErrorContains(t, request(c), tt.want.Error())
			left, err := os.ReadDir(dir)
			require.NoError(t, err)
			require.Empty(t, left, "nothing was written")
		})
	}
	c := check()
	c.Limits = archivewiring.PinLimits{MemberCeiling: 16, Fence: func(uint64, []epochrules.Activation) error { return nil }}
	require.NoError(t, request(c))
}

// The end of the pin's epoch is learned from the sources if it has ended, and from the node's own history if that goes on. In a running epoch
// there is none, and that is no error.
func TestRootIntervalsLearnTheEndOfThePinsEpoch(t *testing.T) {
	ctx := context.Background()
	c, activation := realPin(t)
	history, err := archivewiring.NewPinHistory(c.Genesis, c.Protocol, c.Shard, archivewiring.PinLimits{})
	require.NoError(t, err)
	asked := 0
	follower := func(serves bool) func(q3shard.Q3Activator) *q3shard.Q3Follower {
		return func(rt q3shard.Q3Activator) *q3shard.Q3Follower {
			return shardQ3Follower(rt, 1, nil, func() []libp2ppeer.ID { return c.Sources }, func() bool { return true }, knownRoots(1, history.ActiveEpoch, history.GetByEpoch),
				func(context.Context, libp2ppeer.ID, uint64) (q3active.Bundle, error) {
					asked++
					if !serves {
						return q3active.Bundle{}, errors.New("the epoch still runs")
					}
					return activation, nil
				})
		}
	}
	const far = 1 << 40
	running := rootIntervals(ctx, history.Verified(), 1, follower(false), nil)
	require.Positive(t, asked)
	require.NoError(t, running.Ordinary(1, far))
	ended := rootIntervals(ctx, history.Verified(), 1, follower(true), nil)
	require.ErrorIs(t, ended.Ordinary(1, far), q3format.ErrOutsideInterval)
	require.NoError(t, ended.Ordinary(1, c.UC.GetRootRoundNumber()))
	require.EqualValues(t, 1, history.ActiveEpoch(), "nothing is installed")

	require.NoError(t, history.Activate(ctx, activation))
	asked = 0
	known := rootIntervals(ctx, history.Verified(), 1, follower(false), nil)
	require.Zero(t, asked)
	require.ErrorIs(t, known.Ordinary(1, far), q3format.ErrOutsideInterval)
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

	intent, err := requestCertifiedBase(ctx, f.flags.ExecutionJournal, "", baseJournalContext(t), f.uc, f.tr, baseScope, func(context.Context) error { return nil })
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

func TestCertifiedBaseFollowerWithNoAuthority(t *testing.T) {
	ctx := context.Background()
	f := newRestoreFixture(t, 3, "")
	require.NoError(t, os.Remove(f.flags.ExecutionJournal))
	f.flags.Restore, f.flags.Q3Lane = true, true
	f.flags.SigningAuthoritySocket = ""
	_, err := restoreStart(f.flags)
	require.ErrorContains(t, err, "surviving --signing-authority-socket")
	f.flags.CertifiedBase = true
	_, err = restoreStart(f.flags)
	require.NoError(t, err)
	withoutSigner, err := certifiedBaseWithoutSigner(f.flags, configuredprogress.RestoreCheckpoint{})
	require.NoError(t, err)
	require.True(t, withoutSigner)
	scope, err := restoreResumeScope(f.flags)
	require.NoError(t, err)
	_, err = requestCertifiedBase(ctx, f.flags.ExecutionJournal, "", baseJournalContext(t), f.uc, f.tr, scope, func(context.Context) error { return nil })
	require.NoError(t, err)
	f.flags.Restore, f.flags.CertifiedBase = false, false
	withoutSigner, err = certifiedBaseWithoutSigner(f.flags, configuredprogress.RestoreCheckpoint{})
	require.NoError(t, err)
	require.True(t, withoutSigner, "ordinary restart takes its signer restriction from the durable journal")
	f.flags.SigningAuthorityCredential = "a-credential-without-a-socket"
	withoutSigner, err = certifiedBaseWithoutSigner(f.flags, configuredprogress.RestoreCheckpoint{})
	require.NoError(t, err)
	require.False(t, withoutSigner, "an inconsistent authority configuration is still validated")
}

func (n *followOnlyRecorder) SetFollowOnly(reason string) { n.reason = reason }

// The journal alone decides that a node only follows: from the request on, after every reopening, whatever the flags say, with an activation
// that names it, and with the signing authority's key or the local one. A journal that started in another way changes nothing.
func TestANodeThatStartedFromABaseFollowsOnlyAfterEveryRestart(t *testing.T) {
	f := newJoinerFixture(t, true)
	path := filepath.Join(t.TempDir(), "journal.db")
	_, err := requestCertifiedBase(context.Background(), path, "", baseJournalContext(t), &types.UnicityCertificate{Version: 1, InputRecord: &types.InputRecord{Version: 1}, UnicitySeal: &types.UnicitySeal{Version: 1, Epoch: 2}},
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

			_, err = followCertifiedBase(journal, false, false, role, signing, node, nil)
			require.ErrorContains(t, err, "--q3-lane")
			_, err = followCertifiedBase(journal, true, true, role, signing, node, nil)
			require.ErrorContains(t, err, "installed certified base")
			certifiedBase, err := followCertifiedBase(journal, true, false, role, signing, node, nil)
			require.NoError(t, err)
			require.True(t, certifiedBase)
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
			_, err = followCertifiedBase(journal, true, false, newShardRole(1, true, nil), local, node, nil)
			require.NoError(t, err)
			require.True(t, local.followOnly)
		})
	}

	for _, checkpoint := range []string{"intent", "finalizing"} {
		g := newRestoreFixture(t, 3, checkpoint)
		journal, err := configuredprogress.OpenConfiguredV2(g.flags.ExecutionJournal, configuredprogress.Settings{Retain: 128})
		require.NoError(t, err)
		role, signing, node := newShardRole(1, true, nil), deferredSigning(t, f.self), &followOnlyRecorder{}
		certifiedBase, err := followCertifiedBase(journal, false, false, role, signing, node, nil)
		require.NoError(t, err)
		require.False(t, certifiedBase, "a replay restores the vote")
		require.True(t, role.active())
		require.Empty(t, node.reason)
		require.False(t, signing.followOnly)
		require.NoError(t, journal.Close())
	}
}

func TestCheckpointVoterNeedsVerifiedHeadAndCurrentTrust(t *testing.T) {
	hash := [32]byte{1}
	status := archivewiring.OperatorStatus{CurrentRootEpoch: 3, UTBEpoch: 3, CertifiedTipVerified: true,
		CertifiedTip: &archivewiring.BlockPin{Height: 8, Hash: fmt.Sprintf("0x%x", hash), RootEpoch: 3}}
	binding := shardnode.Binding{ShardConfHash: "installed", History: []shardnode.HistoryEntry{{Epoch: 3}}}
	require.NoError(t, checkCheckpointVoterHead(status, binding, hash, 8))
	require.ErrorContains(t, checkCheckpointVoterHead(status, binding, hash, 7), "verified certified tip")
	require.ErrorContains(t, checkCheckpointVoterHead(status, binding, [32]byte{2}, 8), "verified certified tip")
	status.CertifiedTipVerified = false
	require.ErrorContains(t, checkCheckpointVoterHead(status, binding, hash, 8), "verified certified tip")
	status.CertifiedTipVerified = true
	status.CertifiedTip.RootEpoch--
	require.NoError(t, checkCheckpointVoterHead(status, binding, hash, 8), "a returning node can resume from the verified terminal tip")
	status.CertifiedTip.RootEpoch = status.CurrentRootEpoch + 1
	require.ErrorContains(t, checkCheckpointVoterHead(status, binding, hash, 8), "verified certified tip")
	status.CertifiedTip.RootEpoch = status.CurrentRootEpoch
	status.UTBEpoch--
	require.ErrorContains(t, checkCheckpointVoterHead(status, binding, hash, 8), "finalized UTB")
	status.UTBEpoch++
	binding.History[0].Epoch--
	require.ErrorContains(t, checkCheckpointVoterHead(status, binding, hash, 8), "installed shard configuration")
}

func TestStatusSummaryNamesACertifiedBase(t *testing.T) {
	s := archivewiring.OperatorStatus{StartedFrom: archivewiring.StartedFromCertifiedBase, HistoryFrom: 104, FollowOnly: true, RestoreBase: &archivewiring.BlockPin{Height: 104, Hash: "0xaa"}}
	require.Contains(t, operatorStatusSummary(s), "STARTED FROM A CERTIFIED BASE h=104 0xaa: follows only, no history below it")
	s.StartedFrom = archivewiring.StartedFromReplay
	require.Contains(t, operatorStatusSummary(s), "restore base h=104")
	require.NotContains(t, operatorStatusSummary(s), "CERTIFIED BASE")
}

// A node that started from a base marks the archive it is given at every start, before the archive's server exists and before any restore.
// (The order inside shardNodeRun is not visible to a test of its parts.)
func TestShardNodeRunMarksAFollowOnlyNodesArchiveFirst(t *testing.T) {
	raw, err := os.ReadFile("shard_node_run.go")
	require.NoError(t, err)
	src, last := string(raw), 0
	for _, step := range []string{"withdrawShardReplayed(flags.SigningAuthoritySocket)", "restoreStart(flags)", "requestCertifiedBase(ctx, flags.ExecutionJournal, flags.SigningAuthoritySocket,",
		"certifiedBase, err := followCertifiedBase(", "if !certifiedBase {\n\t\t\tqualify = func(ctx context.Context) {\n\t\t\t\tpublishShardReplayed(ctx, flags.SigningAuthoritySocket,", "archiveLocal, e = archive.OpenWithCoverage(flags.ArchiveStore, evmarchive.Coverage())", "if certifiedBase {\n\t\t\t\tif e = archiveLocal.MarkPartialHistory()",
		"archivewiring.NewServer(archiveLocal", "archiveServer.SetServes(serves)", "archiveServer.Register(", "restorer.Base = &archivewiring.CertifiedBase{",
		"runProfile2ArchiveRestore(ctx,", "Serves: serves}", "node.Run(gctx)", "qualify(gctx)"} {
		require.Equal(t, 1, strings.Count(src, step), step)
		at := strings.Index(src, step)
		require.Greater(t, at, last, step)
		last = at
	}
}
