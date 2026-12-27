// Package identityfix builds deterministic #85 identity records and recovery authorizations for tests that need an assignment
// candidate: one record per coupled root/EVM pair, with a payee and exposure digest derived from the root node id.
package identityfix

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"sort"

	"github.com/unicitynetwork/bft-core/core/continuity/evmorder"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-go-base/types"
)

func sum(tag, id string) [32]byte { return sha256.Sum256([]byte(tag + "/" + id)) }

// Seats supplies deterministic staking identities for independent EVM test
// assignments whose tests do not model a coupled root committee.
func Seats(conf *types.PartitionDescriptionRecord) []assignment.Identity {
	if conf.PartitionTypeID != epochtrust.EVMPartitionTypeID {
		return nil
	}
	var root []epochtrust.RootMember
	var bindings []epochtrust.Binding
	for _, v := range conf.Validators {
		root = append(root, epochtrust.RootMember{NodeID: v.NodeID, Key: v.SigKey, Weight: v.Stake})
		bindings = append(bindings, epochtrust.Binding{RootNodeID: v.NodeID, EVMNodeID: v.NodeID})
	}
	return Identities(root, conf, bindings)
}

// OrderLeader derives the TR leader when a fixture manufactures a later shard round.
func OrderLeader(conf *types.PartitionDescriptionRecord, ids []assignment.Identity, start, round uint64) string {
	seats := make([]evmorder.Seat, len(ids))
	for i, id := range ids {
		seats[i] = evmorder.Seat{ID: binary.BigEndian.Uint64(id.StakingID[24:]), NodeID: id.EVMNodeID}
	}
	order, err := evmorder.New(conf.PartitionID, conf.ShardID, conf.Epoch, seats)
	if err != nil {
		panic(err)
	}
	seat, err := order.AtRound(start, round)
	if err != nil {
		panic(err)
	}
	return seat.NodeID
}

// Identities returns the identity records of the coupled set, sorted by staking id. Records are found by node id, not by position.
func Identities(root []epochtrust.RootMember, succ *types.PartitionDescriptionRecord, bindings []epochtrust.Binding) []assignment.Identity {
	return IdentitiesWithPayee(root, succ, bindings, "")
}

// IdentitiesWithPayee is Identities with the payee derived from payeeTag+root node id, so a test can change payees alone.
func IdentitiesWithPayee(root []epochtrust.RootMember, succ *types.PartitionDescriptionRecord, bindings []epochtrust.Binding, payeeTag string) []assignment.Identity {
	byRoot := map[string]epochtrust.RootMember{}
	for _, m := range root {
		byRoot[m.NodeID] = m
	}
	byEVM := map[string]*types.NodeInfo{}
	for _, v := range succ.Validators {
		byEVM[v.NodeID] = v
	}
	out := make([]assignment.Identity, 0, len(bindings))
	for _, b := range bindings {
		m, v := byRoot[b.RootNodeID], byEVM[b.EVMNodeID]
		sid, payee, exp := sum("staking", b.RootNodeID), sum("payee"+payeeTag, b.RootNodeID), sum("exposure", b.RootNodeID)
		// The protocol uses a uint64 staking identity represented in a 32-byte word.
		clear(sid[:24])
		out = append(out, assignment.Identity{StakingID: sid[:], Generation: 1, RootNodeID: m.NodeID, RootKey: bytes.Clone(m.Key),
			EVMNodeID: v.NodeID, EVMKey: bytes.Clone(v.SigKey), Weight: m.Weight, RawWeight: m.Weight, OperatorPayee: payee[:20], ExposureDigest: exp[:]})
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i].StakingID, out[j].StakingID) < 0 })
	return out
}

// Authorization is the recovery authorization whose K is k, based on the given acknowledged root body and assignment hash.
func Authorization(network uint64, baseBody []byte, baseAssignment [32]byte, k []assignment.Identity) *assignment.Authorization {
	exposure, err := assignment.ExposureCommit(k)
	if err != nil {
		panic(err)
	}
	contracts, result, snapshot, policies := sum("contracts", ""), sum("result", ""), sum("snapshot", ""), sum("policies", "")
	return &assignment.Authorization{Network: network, Chain: 1, Contracts: contracts[:], ResultID: result[:], SnapshotDigest: snapshot[:],
		BaseRootBodyID: bytes.Clone(baseBody), BaseAssignmentHash: baseAssignment[:], K: k, ExposureDigest: exposure[:], Policies: policies[:]}
}

// Primary is the primary lifecycle of ids carrying authorization a.
func Primary(ids []assignment.Identity, a *assignment.Authorization) assignment.Lifecycle {
	return assignment.Lifecycle{Kind: assignment.KindPrimary, Identities: ids, Authorization: a}
}

// Shaped gives a hand-built candidate the minimum shape Encode requires (primary kind, an authorization, one proof) for tests that
// only exercise decoding or transport of the assignment bytes; its contents are not verified.
func Shaped(c assignment.Candidate) assignment.Candidate {
	c.Kind = assignment.KindPrimary
	if len(c.PoPs) == 0 {
		c.PoPs = []assignment.PoP{{NodeID: "x", Key: []byte{1}, Signature: []byte{1}}}
	}
	if c.Authorization == nil {
		c.Authorization = &assignment.Authorization{}
	}
	return c
}

// Provenance is a provenance entry over a shaped candidate preimage of the given kind (its contents are not verified), for tests of
// the orchestration index. salt distinguishes entries; the record id is 32 bytes of recordByte.
func Provenance(recordByte byte, rootEpoch uint64, kind uint64, salt byte) (assignment.Provenance, error) {
	c := Shaped(assignment.Candidate{Version: assignment.CandidateVersion, Attempt: uint64(salt), Predecessor: bytes.Repeat([]byte{salt}, 32)})
	if kind == assignment.KindRecovery {
		c.Kind, c.PoPs, c.ReplacedAssignment = assignment.KindRecovery, nil, bytes.Repeat([]byte{salt}, 32)
	}
	raw, err := c.Encode()
	if err != nil {
		return assignment.Provenance{}, err
	}
	digest := sha256.Sum256(raw)
	return assignment.Provenance{RecordID: bytes.Repeat([]byte{recordByte}, 32), CandidateDigest: digest[:], RootEpoch: rootEpoch, Kind: kind, Preimage: raw}, nil
}

// ProvenanceFor is the provenance entry of a committed candidate (shaped or real), of the kind it carries.
func ProvenanceFor(c assignment.Candidate, recordByte byte, rootEpoch uint64) (assignment.Provenance, error) {
	raw, err := c.Encode()
	if err != nil {
		return assignment.Provenance{}, err
	}
	digest := sha256.Sum256(raw)
	return assignment.Provenance{RecordID: bytes.Repeat([]byte{recordByte}, 32), CandidateDigest: digest[:], RootEpoch: rootEpoch, Kind: c.Kind, Preimage: raw}, nil
}
