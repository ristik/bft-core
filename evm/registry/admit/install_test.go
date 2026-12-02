package vradmit

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	epochrules "github.com/unicitynetwork/bft-core/core/epoch/rules"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

// Install paths of the live partition changes (VT-06d AddPartition, VT-06e UpdatePartition): the committed changes of a candidate v6, and
// what they install at the activation round against the installed configurations.

const ixNetwork = 5

func ixKey(t *testing.T, seed byte) (abcrypto.Signer, []byte) {
	t.Helper()
	s, err := abcrypto.NewInMemorySecp256K1SignerFromKey(bytes.Repeat([]byte{seed}, 32))
	require.NoError(t, err)
	v, err := s.Verifier()
	require.NoError(t, err)
	pub, err := v.MarshalPublicKey()
	require.NoError(t, err)
	return s, pub
}

func ixPDR(t *testing.T, partition types.PartitionID, typeID types.PartitionTypeID, epoch uint64, seeds ...byte) *types.PartitionDescriptionRecord {
	t.Helper()
	p := &types.PartitionDescriptionRecord{Version: 1, NetworkID: ixNetwork, PartitionID: partition, PartitionTypeID: typeID, TypeIDLen: 8, UnitIDLen: 256,
		T2Timeout: 2500 * time.Millisecond, Epoch: epoch, PartitionParams: map[string]string{"proof_type": "aggregator_rsmt_v1"}}
	for _, s := range seeds {
		_, pub := ixKey(t, s)
		p.Validators = append(p.Validators, &types.NodeInfo{NodeID: "n" + hex.EncodeToString([]byte{s}), SigKey: pub, Stake: 1})
	}
	return p
}

func ixRaw(t *testing.T, p *types.PartitionDescriptionRecord) []byte {
	t.Helper()
	b, err := types.Cbor.Marshal(p)
	require.NoError(t, err)
	return b
}

// ixAdd is an AddPartition payload with VR-context PoPs for change id.
func ixAdd(t *testing.T, id uint64, p *types.PartitionDescriptionRecord, seeds ...byte) []byte {
	t.Helper()
	raw := ixRaw(t, p)
	var pops []assignment.PoP
	for i, v := range p.Validators {
		s, _ := ixKey(t, seeds[i])
		msg, err := rootregistry.ChangePoPMessage(ixNetwork, vrschema.ValidatorRegistry, id, uint32(p.PartitionID), p.ShardID.Bytes(), raw, v.NodeID)
		require.NoError(t, err)
		sig, err := s.SignBytes(msg)
		require.NoError(t, err)
		pops = append(pops, assignment.PoP{NodeID: v.NodeID, Key: v.SigKey, Signature: sig})
	}
	pb, err := types.Cbor.Marshal(pops)
	require.NoError(t, err)
	b, err := rootregistry.EncodeChange(rootregistry.KindAddPartition, raw, pb)
	require.NoError(t, err)
	return b
}

func ixUpdate(t *testing.T, cur, succ *types.PartitionDescriptionRecord) []byte {
	t.Helper()
	h, err := epochtrust.PDRHash(cur)
	require.NoError(t, err)
	b, err := rootregistry.EncodeChange(rootregistry.KindUpdatePartition, uint64(cur.PartitionID), cur.ShardID.Bytes(), h, ixRaw(t, succ))
	require.NoError(t, err)
	return b
}

func ixInstalled(ps ...*types.PartitionDescriptionRecord) map[types.PartitionShardID]*types.PartitionDescriptionRecord {
	out := map[types.PartitionShardID]*types.PartitionDescriptionRecord{}
	for _, p := range ps {
		out[types.PartitionShardID{PartitionID: p.PartitionID, ShardID: p.ShardID.Key()}] = p
	}
	return out
}

func ixFold(installed map[types.PartitionShardID]*types.PartitionDescriptionRecord) rootregistry.FoldInput {
	return rootregistry.FoldContext{Network: ixNetwork, SuccessorRootEpoch: 2, Installed: installed, EVMPartition: 8, ControlPartition: 0xFFFFFFFF}.Input()
}

func allSupported(string) bool { return true }

var ixReserved = []types.PartitionID{0xFFFFFFFF, 0xFFFFFFFE, 8}

// The committed changes of a candidate v6 are its Accepted kind 6, 7 and 8 entries, with the candidate change kind each derives (2 for an
// AddPartition, 3 for an UpdatePartition), the target shard and the expected hash; they install at the activation round.
func TestCommittedPartitionChangesInstallAtTheActivationRound(t *testing.T) {
	agg := ixPDR(t, 9, 9, 0, 1)
	succ := ixPDR(t, 9, 9, 1, 1)
	succ.T2Timeout = 4 * time.Second
	succ.PartitionParams["note"] = "v2"
	added := ixPDR(t, 10, 10, 0, 2, 3)
	limits, err := rootregistry.EncodeChange(rootregistry.KindCommitteeLimits, uint64(1), uint64(4), uint64(7))
	require.NoError(t, err)
	rc := []rootregistry.RegistryChange{{ID: 3, Kind: uint64(rootregistry.KindCommitteeLimits), Payload: limits}, {ID: 4, Kind: uint64(rootregistry.KindAddPartition), Payload: ixAdd(t, 4, added, 2, 3)},
		{ID: 6, Kind: uint64(rootregistry.KindUpdatePartition), Payload: ixUpdate(t, agg, succ)}}
	installed := ixInstalled(agg, ixPDR(t, 8, epochtrust.EVMPartitionTypeID, 3, 7))
	verdicts, err := vrschema.FoldVerdicts(ixFold(installed), rc)
	require.NoError(t, err)
	require.Equal(t, []uint8{0, 0, 0}, verdicts)
	for i := range rc {
		rc[i].Verdict = uint64(verdicts[i])
	}
	changes, err := rootregistry.CommittedChanges(rootregistry.CandidateV6{RegistryChanges: rc})
	require.NoError(t, err)
	require.Len(t, changes, 2)
	require.Equal(t, uint64(assignment.ChangeAddPartition), changes[0].Derived)
	require.Equal(t, uint64(assignment.ChangeUpdatePartition), changes[1].Derived)
	h, err := epochtrust.PDRHash(agg)
	require.NoError(t, err)
	require.Equal(t, h, changes[1].Expected)

	confs, err := rootregistry.Install(changes, installed, ixReserved, 200, allSupported)
	require.NoError(t, err)
	require.Len(t, confs, 2)
	require.EqualValues(t, 10, confs[0].PartitionID)
	require.EqualValues(t, 0, confs[0].Epoch)
	require.EqualValues(t, 200, confs[0].EpochStart, "the addition starts at the committed activation round")
	require.EqualValues(t, 9, confs[1].PartitionID)
	require.EqualValues(t, 1, confs[1].Epoch)
	require.EqualValues(t, 200, confs[1].EpochStart)
	require.Equal(t, 4*time.Second, confs[1].T2Timeout, "the changed parameters are what the successor installs")
	require.Equal(t, "v2", confs[1].PartitionParams["note"])
	require.Zero(t, changes[0].Successor.EpochStart, "the committed configuration itself is never mutated")

	// a rejected change installs nothing
	rc[2].Verdict = uint64(rootregistry.VerdictConflict)
	changes, err = rootregistry.CommittedChanges(rootregistry.CandidateV6{RegistryChanges: rc})
	require.NoError(t, err)
	require.Len(t, changes, 1)
	require.Equal(t, rootregistry.KindAddPartition, changes[0].Kind)
}

// The install is checked against the installed configurations; a committed change that does not fit them is corrupt history and refused.
func TestInstallRefusals(t *testing.T) {
	agg := ixPDR(t, 9, 9, 0, 1)
	succ := ixPDR(t, 9, 9, 1, 1)
	succ.T2Timeout = 4 * time.Second
	h, err := epochtrust.PDRHash(agg)
	require.NoError(t, err)
	update := rootregistry.Change{ID: 6, Kind: rootregistry.KindUpdatePartition, Expected: h, Successor: succ, Shard: rootregistry.ShardKey{Partition: 9, Shard: string(agg.ShardID.Bytes())}}
	add := func(p *types.PartitionDescriptionRecord) rootregistry.Change {
		return rootregistry.Change{ID: 4, Kind: rootregistry.KindAddPartition, Successor: p, Shard: rootregistry.ShardKey{Partition: uint32(p.PartitionID), Shard: string(p.ShardID.Bytes())}}
	}
	installed := ixInstalled(agg)
	cases := []struct {
		name    string
		changes []rootregistry.Change
		inst    map[types.PartitionShardID]*types.PartitionDescriptionRecord
		want    error
	}{
		{"an old-hash mismatch", []rootregistry.Change{func() rootregistry.Change { c := update; c.Expected = vrword.Word{1}; return c }()}, installed, rootregistry.ErrInstall},
		{"an update of a shard that is not installed", []rootregistry.Change{update}, ixInstalled(), rootregistry.ErrInstall},
		{"an update that skips an epoch", []rootregistry.Change{func() rootregistry.Change {
			c := update
			c.Successor = ixPDR(t, 9, 9, 2, 1)
			return c
		}()}, installed, rootregistry.ErrInstall},
		{"an update of the EVM partition", []rootregistry.Change{func() rootregistry.Change {
			evm := ixPDR(t, 9, epochtrust.EVMPartitionTypeID, 0, 1)
			eh, _ := epochtrust.PDRHash(evm)
			c := update
			c.Expected = eh
			return c
		}()}, ixInstalled(ixPDR(t, 9, epochtrust.EVMPartitionTypeID, 0, 1)), rootregistry.ErrInstall},
		{"an addition of an installed partition", []rootregistry.Change{add(ixPDR(t, 9, 9, 0, 2))}, installed, rootregistry.ErrInstall},
		{"an addition of a reserved partition", []rootregistry.Change{add(ixPDR(t, 0xFFFFFFFE, 9, 0, 2))}, installed, rootregistry.ErrInstall},
		{"an addition of the EVM partition id", []rootregistry.Change{add(ixPDR(t, 8, 9, 0, 2))}, installed, rootregistry.ErrInstall},
		{"an EVM-typed addition", []rootregistry.Change{add(ixPDR(t, 11, epochtrust.EVMPartitionTypeID, 0, 2))}, installed, rootregistry.ErrInstall},
		{"an addition past epoch 0", []rootregistry.Change{add(ixPDR(t, 11, 9, 1, 2))}, installed, rootregistry.ErrInstall},
		{"an addition of a split shard (FD-30)", []rootregistry.Change{func() rootregistry.Change {
			p := ixPDR(t, 11, 9, 0, 2)
			p.ShardID, _ = types.ShardID{}.Split()
			return add(p)
		}()}, installed, rootregistry.ErrInstall},
		{"a configuration that already has an activation round", []rootregistry.Change{func() rootregistry.Change {
			c := add(ixPDR(t, 11, 9, 0, 2))
			c.Successor.EpochStart = 7
			return c
		}()}, installed, rootregistry.ErrInstall},
		{"a proof type the build cannot verify", []rootregistry.Change{func() rootregistry.Change {
			p := ixPDR(t, 11, 9, 0, 2)
			p.PartitionParams = map[string]string{"proof_type": "sp1", "vkey_path": "/k", "chain_id": "1"}
			return add(p)
		}()}, installed, rootregistry.ErrProofSupportMissing},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := rootregistry.Install(tc.changes, tc.inst, ixReserved, 200, func(pt string) bool { return pt != "sp1" })
			require.ErrorIs(t, err, tc.want)
		})
	}
	_, err = rootregistry.Install([]rootregistry.Change{update}, installed, ixReserved, 0, allSupported)
	require.ErrorIs(t, err, rootregistry.ErrInstall, "no activation round")
	confs, err := rootregistry.Install(nil, installed, ixReserved, 200, allSupported)
	require.NoError(t, err)
	require.Empty(t, confs)
}

// FD-29: a change of a partition added earlier in the same list is Invalid in the fold, so only the addition is committed as Accepted;
// a committed list that claims otherwise is corrupt history and the install refuses it.
func TestAChangeOfAPartitionAddedInTheSameListIsInvalid(t *testing.T) {
	added := ixPDR(t, 10, 10, 0, 2)
	succ := ixPDR(t, 10, 10, 1, 2)
	succ.T2Timeout = 9 * time.Second
	rc := []rootregistry.RegistryChange{{ID: 4, Kind: uint64(rootregistry.KindAddPartition), Payload: ixAdd(t, 4, added, 2)},
		{ID: 5, Kind: uint64(rootregistry.KindUpdatePartition), Payload: ixUpdate(t, added, succ)}}
	installed := ixInstalled(ixPDR(t, 8, epochtrust.EVMPartitionTypeID, 3, 7))
	verdicts, err := vrschema.FoldVerdicts(ixFold(installed), rc)
	require.NoError(t, err)
	require.Equal(t, []uint8{rootregistry.VerdictAccepted, rootregistry.VerdictInvalid}, verdicts)
	changes, err := rootregistry.AcceptedChanges(rc, verdicts)
	require.NoError(t, err)
	confs, err := rootregistry.Install(changes, installed, ixReserved, 200, allSupported)
	require.NoError(t, err)
	require.Len(t, confs, 1)
	require.EqualValues(t, 0, confs[0].Epoch, "the addition installs its epoch-0 configuration")

	forged, err := rootregistry.AcceptedChanges(rc, []uint8{rootregistry.VerdictAccepted, rootregistry.VerdictAccepted})
	require.NoError(t, err)
	_, err = rootregistry.Install(forged, installed, ixReserved, 200, allSupported)
	require.ErrorIs(t, err, rootregistry.ErrInstall, "never composed onto the addition")

	_, err = rootregistry.AcceptedChanges(rc, verdicts[:1])
	require.ErrorIs(t, err, rootregistry.ErrInstall, "one verdict per change")
}

// Vector conformance of the install path: for every frozen fold.verdicts vector that carries a kind 6, 7 or 8 change, the reference fold
// reproduces the vector's verdicts over its FoldInput, and every Accepted root-side change installs over the vector's installed
// configurations: what every root accepts, every root can install.
func TestFoldVectorsAcceptedPartitionChangesInstall(t *testing.T) {
	type change struct {
		ID      uint64 `json:"id"`
		Kind    uint64 `json:"kind"`
		Payload string `json:"payload"`
	}
	type input struct {
		Network            uint64   `json:"network"`
		SuccessorRootEpoch uint64   `json:"successorRootEpoch"`
		Reserved           []uint32 `json:"reserved"`
		Ceiling            uint32   `json:"ceiling"`
		Installed          []struct {
			PDR string `json:"pdr"`
		} `json:"installed"`
		Schedule []struct {
			RuleID          string `json:"ruleId"`
			RootEpoch       uint64 `json:"rootEpoch"`
			NotBeforeUcTime uint64 `json:"notBeforeUcTime"`
			State           uint8  `json:"state"`
		} `json:"schedule"`
		Changes []change `json:"changes"`
	}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
		require.NoError(t, err)
		return b
	}
	ran, installedAny := 0, 0
	for _, v := range vectors(t, "statemachine.json", "fold.verdicts") {
		var in input
		require.NoError(t, json.Unmarshal(v.Input, &in))
		partition := false
		for _, c := range in.Changes {
			k := uint8(c.Kind)
			partition = partition || k == rootregistry.KindReplaceAggregator || k == rootregistry.KindAddPartition || k == rootregistry.KindUpdatePartition
		}
		if !partition {
			continue
		}
		var ex struct {
			Verdicts []uint8 `json:"verdicts"`
		}
		require.NoError(t, json.Unmarshal(v.Expect, &ex), v.Name)
		fi := rootregistry.FoldInput{Network: in.Network, SuccessorRootEpoch: in.SuccessorRootEpoch, Installed: map[rootregistry.ShardKey]*types.PartitionDescriptionRecord{},
			ReservedPartitions: in.Reserved, PartitionCeiling: in.Ceiling}
		installed := map[types.PartitionShardID]*types.PartitionDescriptionRecord{}
		var reserved []types.PartitionID
		for _, r := range in.Reserved {
			reserved = append(reserved, types.PartitionID(r))
		}
		for _, i := range in.Installed {
			var p types.PartitionDescriptionRecord
			require.NoError(t, types.Cbor.Unmarshal(unhex(i.PDR), &p), v.Name)
			fi.Installed[rootregistry.ShardKey{Partition: uint32(p.PartitionID), Shard: string(p.ShardID.Bytes())}] = &p
			installed[types.PartitionShardID{PartitionID: p.PartitionID, ShardID: p.ShardID.Key()}] = &p
		}
		for _, s := range in.Schedule {
			fi.Schedule = append(fi.Schedule, epochrules.Activation{RuleID: vrword.Word(unhex(s.RuleID)), RootEpoch: s.RootEpoch, NotBeforeUcTime: s.NotBeforeUcTime, State: s.State})
		}
		var rc []rootregistry.RegistryChange
		for _, c := range in.Changes {
			rc = append(rc, rootregistry.RegistryChange{ID: c.ID, Kind: c.Kind, Payload: unhex(c.Payload)})
		}
		got, err := vrschema.FoldVerdicts(fi, rc)
		require.NoError(t, err, v.Name)
		require.Equal(t, ex.Verdicts, got, v.Name)
		changes, err := rootregistry.AcceptedChanges(rc, got)
		require.NoError(t, err, v.Name)
		confs, err := rootregistry.Install(changes, installed, reserved, 1_000, allSupported)
		require.NoError(t, err, v.Name)
		for _, c := range confs {
			require.EqualValues(t, 1_000, c.EpochStart, v.Name)
		}
		ran++
		if len(confs) > 0 {
			installedAny++
		}
	}
	t.Logf("%d fold vectors with partition changes conform; %d install at least one configuration", ran, installedAny)
	require.Positive(t, installedAny)
}
