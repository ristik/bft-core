package cmd

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"

	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/core/signingauthority"
	"github.com/unicitynetwork/bft-core/core/signingauthority/service"
	"github.com/unicitynetwork/bft-core/evm/pos/state/evmstatetest"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	vrstate "github.com/unicitynetwork/bft-core/evm/registry/state"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

var paceRegistryCode = vrschema.Keccak([]byte("registry code"))

// paceState is the state of a block whose registry holds record, and the block's reference.
func paceState(t *testing.T, number uint64, record vrschema.Parameters) (*evmstatetest.World, shardnode.BlockRef) {
	t.Helper()
	storage := map[[32]byte][32]byte{vrschema.VRSlot(vrschema.SlotNetwork): vrschema.Keccak([]byte("net"))}
	if record.Version != 0 {
		words, err := record.Words()
		require.NoError(t, err)
		for i, slot := range vrschema.ParametersSlots() {
			storage[slot] = words[i]
		}
	}
	world := evmstatetest.NewWorld(t, evmstatetest.Contract{Addr: vrschema.ValidatorRegistry, CodeHash: paceRegistryCode, Storage: storage})
	root, hash := world.Root(), vrschema.Keccak([]byte(fmt.Sprint("block ", number)))
	return world, shardnode.BlockRef{Number: number, Hash: hash[:], StateRoot: root[:]}
}

func readPace(t *testing.T, world *evmstatetest.World, parent shardnode.BlockRef, code [32]byte) (certification.Pace, bool, error) {
	t.Helper()
	client, _ := evmstatetest.ProofRPC(t, world, common.BytesToHash(parent.Hash), func(int32) bool { return true })
	return vrPaceSource(client, vrschema.ValidatorRegistry, code)(t.Context(), parent)
}

func TestPaceSourceProvesTheRecord(t *testing.T) {
	record := vrschema.Parameters{RootRound: 800, EarlyEnd: 500, BlockInterval: 10_000, T2: 18_000, Version: vrschema.ParametersVersion}
	world, parent := paceState(t, 7, record)
	pace, ok, err := readPace(t, world, parent, paceRegistryCode)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, []uint64{800, 500, 10_000, 18_000}, pace.Millis())

	_, _, err = readPace(t, world, parent, vrschema.Keccak([]byte("another contract")))
	require.ErrorContains(t, err, "code hash")
	other := parent
	other.StateRoot = make([]byte, 32)
	_, _, err = readPace(t, world, other, paceRegistryCode)
	require.Error(t, err, "the proof must open the certified state root")

	world, parent = paceState(t, 7, vrschema.Parameters{})
	_, ok, err = readPace(t, world, parent, paceRegistryCode)
	require.NoError(t, err)
	require.False(t, ok, "a registry without a record")
}

// A block imports up to 32 records of the roots and applies 16. The new values apply to the child of the block that applied the Boundary, whatever
// its place in the batch. A result that was returned changes nothing. The block after the acknowledgement still has the old values, and a repeat
// certificate for it reads the same.
func TestPaceSwitchesAfterTheAppliedBoundary(t *testing.T) {
	const applied = 16
	before := vrschema.Parameters{RootRound: 800, EarlyEnd: 500, BlockInterval: 10_000, T2: 18_000, Version: vrschema.ParametersVersion}
	after := vrschema.Parameters{RootRound: 800, EarlyEnd: 500, BlockInterval: 4_000, T2: 16_000, Version: vrschema.ParametersVersion}
	module := [20]byte{1}
	for _, tc := range []struct{ place, switches int }{{16, 1}, {17, 2}, {32, 2}, {33, 3}} {
		for _, kind := range []uint8{recordcodec.RecAck, recordcodec.RecRecoveryAck} {
			t.Run(fmt.Sprintf("record %d, acknowledgement kind %d", tc.place, kind), func(t *testing.T) {
				vr := vrschema.NewVRModel(module)
				id, err := vr.Queue(rootregistry.KindSetParameters, 160)
				require.NoError(t, err)
				vr.Progress, vr.UCTime = vrschema.DelayRounds, vrschema.DelaySeconds
				require.NoError(t, vr.Execute(id, module, vrschema.StepOK))
				result := vrschema.Keccak([]byte("result"))
				require.NoError(t, vr.ReserveParameters(result, 0, vrschema.MinEpochGap))

				// the roots' log: records that change nothing here, the acknowledgement, its Boundary, and more records
				log := make([]vrschema.LogRecord, tc.place+20)
				for i := range log {
					log[i].Kind = recordcodec.RecPoPMissed
				}
				recovered := kind == recordcodec.RecRecoveryAck
				log[tc.place-2] = vrschema.LogRecord{Kind: kind, ResultID: result, Recovered: recovered}
				log[tc.place-1] = vrschema.LogRecord{Kind: recordcodec.RecBoundary, ResultID: result, Recovered: recovered}

				record := before
				for block := 1; block <= 4; block++ {
					n := min(len(log), rootrecords.MaxImport)
					vr.Import(log[:n]...)
					log = log[n:]
					vr.Apply(applied)
					if vr.Changes[id].State == vrschema.ChActive && record.ChangeID == 0 {
						record = after
						record.ChangeID, record.FirstBlock = id, uint64(block+1) // #nosec G115 -- small
					}
					world, parent := paceState(t, uint64(block), record) // #nosec G115 -- small
					want := before
					if !recovered && block >= tc.switches {
						want = after
					}
					for range 2 { // a certificate and its repeat
						pace, ok, err := readPace(t, world, parent, paceRegistryCode)
						require.NoError(t, err)
						require.True(t, ok)
						require.Equal(t, []uint64{want.RootRound, want.EarlyEnd, want.BlockInterval, want.T2}, pace.Millis(), "child of block %d", block)
					}
				}
				state := uint8(vrschema.ChActive)
				if recovered {
					state = vrschema.ChScheduled
				}
				require.Equal(t, state, vr.Changes[id].State)
				require.Equal(t, uint8(vrschema.HealthHealthy), vr.Health)
			})
		}
	}
}

// The authority does not answer. Without --signing-authority-timeout, both clients of the node wait until the deadline that the round sets from the
// record, also when T2 has grown beyond the shard configuration. The configured T2 bounds a request without a deadline, and the flag bounds all.
func TestSigningClientsTakeTheDeadlineOfTheRound(t *testing.T) {
	const configured, recorded = 200 * time.Millisecond, 900 * time.Millisecond
	home := t.TempDir()
	keyConf, err := (&keyConfFlags{KeyConfFile: filepath.Join(home, keyConfFileName)}).loadKeyConf(&baseFlags{}, true)
	require.NoError(t, err)
	nodeID, err := keyConf.NodeID()
	require.NoError(t, err)
	authority, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	verifier, err := authority.Verifier()
	require.NoError(t, err)
	key, err := verifier.MarshalPublicKey()
	require.NoError(t, err)
	credential, err := service.NewCredential()
	require.NoError(t, err)
	flags := shardNodeSigningFlags{SigningAuthoritySocket: filepath.Join(authoritySocketDir(t), "client.sock"), SigningAuthorityCredential: filepath.Join(home, "client.cred")}
	require.NoError(t, writeCredentialFile(flags.SigningAuthorityCredential, credential, false))
	listener, err := service.ListenUnix(flags.SigningAuthoritySocket) // the kernel accepts connections, nobody reads them
	require.NoError(t, err)
	defer listener.Close()

	uc := &types.UnicityCertificate{Version: 1, InputRecord: &types.InputRecord{Version: 1}, UnicitySeal: &types.UnicitySeal{Version: 1}}
	tr := &certification.TechnicalRecord{Round: 1, Leader: nodeID.String()}
	request := &certification.BlockCertificationRequest{NodeID: nodeID.String(), InputRecord: &types.InputRecord{Version: 1, RoundNumber: 1}}
	for _, named := range []bool{true, false} {
		conf := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 7, PartitionTypeID: 1, TypeIDLen: 8, UnitIDLen: 256, T2Timeout: configured,
			Validators: []*types.NodeInfo{{NodeID: "another", SigKey: key, Stake: 1}}}
		if named {
			conf.Validators[0].NodeID = nodeID.String()
		}
		for _, tc := range []struct{ flag, deadline, want time.Duration }{
			{deadline: recorded, want: recorded}, {want: configured}, {deadline: configured / 2, want: configured / 2},
			{flag: configured, deadline: recorded, want: configured},
		} {
			f := flags
			f.SigningAuthorityTimeout = tc.flag
			signing, err := buildCertificationSigning(&f, keyConf, conf, !named)
			require.NoError(t, err)
			if !named {
				require.NoError(t, signing.deferred.BindKey(verifier))
			}
			ctx, cancel := t.Context(), context.CancelFunc(func() {})
			if tc.deadline > 0 {
				ctx, cancel = context.WithTimeout(ctx, tc.deadline)
			}
			started := time.Now()
			_, err = signing.authority.Sign(ctx, uc, tr, request)
			took := time.Since(started)
			cancel()
			signing.close()
			require.ErrorIs(t, err, signingauthority.ErrUnavailable)
			require.GreaterOrEqual(t, took, tc.want, "named %t, %+v", named, tc)
			if tc.want < recorded {
				require.Less(t, took, recorded, "named %t, %+v", named, tc)
			}
		}
	}
}

// On a network with a registry, an interval that T2 cannot cover is ignored and does not stop the start. Elsewhere the start is refused.
func TestIntervalFlagDoesNotStopANodeWithARegistry(t *testing.T) {
	conf := func(registry bool) *types.PartitionDescriptionRecord {
		c := &types.PartitionDescriptionRecord{T2Timeout: 18 * time.Second, PartitionParams: map[string]string{
			certification.RootRoundLengthParam: "800ms", certification.MinCertifiedBlockIntervalParam: "10s"}}
		if registry {
			c.PartitionParams[vrstate.ParamValidatorRegistry] = fmt.Sprintf("0x%x", vrschema.ValidatorRegistry)
			c.PartitionParams[vrstate.ParamValidatorRegistryCodeHash] = "0x" + strings.Repeat("11", 32)
		}
		return c
	}
	for _, tc := range []struct {
		executor string
		registry bool
		interval time.Duration
		ignored  bool
	}{
		{"engine-api", true, 13 * time.Second, true}, {"engine-api", true, -time.Second, true}, {"engine-api", true, 10 * time.Second, false},
		{"engine-api", true, 0, false}, {"engine-api", false, 13 * time.Second, false}, {"other", true, 13 * time.Second, false},
	} {
		ignored, err := ignoredIntervalFlag(tc.executor, conf(tc.registry), tc.interval)
		require.NoError(t, err)
		require.Equal(t, tc.ignored, ignored != nil, "%+v", tc)
	}
	half := conf(true)
	delete(half.PartitionParams, vrstate.ParamValidatorRegistry)
	_, err := ignoredIntervalFlag("engine-api", half, time.Second)
	require.ErrorIs(t, err, vrstate.ErrPins)
}
