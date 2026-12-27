package cmd

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"sort"

	"github.com/spf13/cobra"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-go-base/types"
)

var (
	// ErrGenesisIdentities is returned when the provisioned genesis identity records are not the one coupled set of this deployment's
	// genesis: no coupled EVM shard to record them for, or records that differ from the trust base or the shard configuration.
	ErrGenesisIdentities = errors.New("genesis identity records do not describe this deployment's genesis committee")
	// ErrGenesisIdentitiesConflict is returned when the orchestration already holds a different genesis committee: the baseline is recorded
	// once.
	ErrGenesisIdentitiesConflict = errors.New("genesis identity records conflict with the recorded baseline")
)

// coupledGenesisShard is the one genesis shard configuration that requires coupled committee changes.
func coupledGenesisShard(shardConfs []*types.PartitionDescriptionRecord) (*types.PartitionDescriptionRecord, error) {
	var coupled *types.PartitionDescriptionRecord
	for _, conf := range shardConfs {
		if !epochtrust.CouplingRequired(conf) {
			continue
		}
		if coupled != nil {
			return nil, fmt.Errorf("%w: more than one genesis shard requires coupled changes", ErrGenesisIdentities)
		}
		coupled = conf
	}
	if coupled == nil {
		return nil, fmt.Errorf("%w: no genesis shard configuration has %s=true", ErrGenesisIdentities, epochtrust.CouplingParam)
	}
	return coupled, nil
}

// genesisCommittee is the root committee of the genesis trust base in the order evmassign validates it against.
func genesisCommittee(tb *types.RootTrustBaseV1) []epochtrust.RootMember {
	out := make([]epochtrust.RootMember, 0, len(tb.RootNodes))
	for _, n := range tb.RootNodes {
		out = append(out, epochtrust.RootMember{NodeID: n.NodeID, Key: append([]byte(nil), n.SigKey...), Weight: n.Stake})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

func bindingsOf(ids []assignment.Identity) []epochtrust.Binding {
	out := make([]epochtrust.Binding, 0, len(ids))
	for _, i := range ids {
		out = append(out, epochtrust.Binding{RootNodeID: i.RootNodeID, EVMNodeID: i.EVMNodeID})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RootNodeID < out[j].RootNodeID })
	return out
}

// checkGenesisIdentities verifies the genesis records against the pinned
// trust base and shard configuration, including the immutable genesis
// principal commitment for a governed network.
func checkGenesisIdentities(ids []assignment.Identity, tb *types.RootTrustBaseV1, conf *types.PartitionDescriptionRecord) error {
	root, bindings := genesisCommittee(tb), bindingsOf(ids)
	if err := epochtrust.ValidateCoupling(root, conf, bindings); err != nil {
		return errors.Join(ErrGenesisIdentities, err)
	}
	profile, err := assignment.QualityProfile(conf)
	if err != nil {
		return errors.Join(ErrGenesisIdentities, err)
	}
	if profile != 0 {
		if err := assignment.ValidateIdentityProjection(ids, root, conf, bindings); err != nil {
			return errors.Join(ErrGenesisIdentities, err)
		}
		if err := assignment.ValidateQualityGenesisWeights(conf, ids); err != nil {
			return errors.Join(ErrGenesisIdentities, err)
		}
		return nil
	}
	if err := assignment.ValidateIdentities(ids, root, conf, bindings); err != nil {
		return errors.Join(ErrGenesisIdentities, err)
	}
	return nil
}

// seedGenesisIdentities records the operator-provisioned genesis committee in the orchestration, once. The same records again are a
// no-op (a restart); different records are a conflict, never an overwrite.
func seedGenesisIdentities(orchestration *partitions.Orchestration, tb *types.RootTrustBaseV1, shardConfs []*types.PartitionDescriptionRecord, path string) error {
	if path != "" {
		if err := recordCoupledIdentities(orchestration, tb, shardConfs, path); err != nil {
			return err
		}
	}
	// Include configurations registered over HTTP before this restart, even
	// when the operator supplied no files. A genesis can start after round one.
	shards, err := orchestration.ShardConfigs(math.MaxUint64)
	if err != nil {
		return err
	}
	for _, conf := range shards {
		if conf.PartitionTypeID != epochtrust.EVMPartitionTypeID {
			continue
		}
		if conf.Epoch != 0 {
			conf, err = orchestration.ShardConfigByEpoch(conf.PartitionID, conf.ShardID, 0)
			if err != nil {
				return err
			}
			if conf == nil {
				return ErrGenesisIdentities
			}
		}
		var ids []assignment.Identity
		if epochtrust.CouplingRequired(conf) && len(conf.Validators) > 1 {
			ids, _, err = orchestration.AcknowledgedIdentities(conf.PartitionID, conf.ShardID, 0)
			if err != nil {
				return fmt.Errorf("EVM partition %d needs genesis staking IDs from --genesis-identities or --pos-genesis-identities: %w", conf.PartitionID, err)
			}
		}
		if err := storage.ValidateEVMStakingIDs(conf, ids); err != nil {
			return err
		}
	}
	return nil
}

func recordCoupledIdentities(orchestration *partitions.Orchestration, tb *types.RootTrustBaseV1, shardConfs []*types.PartitionDescriptionRecord, path string) error {
	conf, err := coupledGenesisShard(shardConfs)
	if err != nil {
		return err
	}
	ids, _, err := readIdentities(path)
	if err != nil {
		return fmt.Errorf("%w: cannot read EVM genesis staking IDs: %w", ErrGenesisIdentities, err)
	}
	if err := checkGenesisIdentities(ids, tb, conf); err != nil {
		return err
	}
	if err := storage.ValidateEVMStakingIDs(conf, ids); err != nil {
		return fmt.Errorf("%w: %w", ErrGenesisIdentities, err)
	}
	if err := orchestration.SetGenesisIdentities(conf.PartitionID, conf.ShardID, ids); err != nil {
		if errors.Is(err, partitions.ErrDerivedConflict) {
			return errors.Join(ErrGenesisIdentitiesConflict, err)
		}
		return err
	}
	return nil
}

// ---- the operator-assigned DEV values ------------------------------------------------------------------------------------------------------

const (
	poaStakingDomain  = "UNICITY_POA_STAKING_ID"
	poaPayeeDomain    = "UNICITY_POA_OPERATOR_PAYEE"
	poaExposureDomain = "UNICITY_POA_EXPOSURE"
)

func poaDigest(domain string, parts ...[]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(domain))
	for _, p := range parts {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(p)))
		h.Write(n[:])
		h.Write(p)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// poaIdentity is the identity record of one coupled entity under PoA. The staking id, the operator payee and the exposure digest are all
// derived from the entity's root node id, as the test fixtures derive them (internal/testutils/identityfix), so none of them moves when
// a later handoff changes the entity's weight: the weight lives in the record, the identity and its payee do not.
func poaIdentity(root epochtrust.RootMember, evm *types.NodeInfo) assignment.Identity {
	staking := poaDigest(poaStakingDomain, []byte(root.NodeID))
	clear(staking[:24])
	payee := poaDigest(poaPayeeDomain, []byte(root.NodeID))
	exposure := poaDigest(poaExposureDomain, staking[:])
	return assignment.Identity{StakingID: staking[:assignment.StakingIDLen], Generation: 1, RootNodeID: root.NodeID, RootKey: root.Key,
		EVMNodeID: evm.NodeID, EVMKey: append([]byte(nil), evm.SigKey...), Weight: root.Weight, RawWeight: root.Weight, OperatorPayee: payee[:assignment.PayeeLen],
		ExposureDigest: exposure[:]}
}

// poaGenesisIdentities builds the genesis records from the trust base, the coupled shard configuration and the root-to-EVM bindings.
func poaGenesisIdentities(tb *types.RootTrustBaseV1, conf *types.PartitionDescriptionRecord, bindings []epochtrust.Binding) ([]assignment.Identity, error) {
	roots := map[string]epochtrust.RootMember{}
	for _, m := range genesisCommittee(tb) {
		roots[m.NodeID] = m
	}
	evms := map[string]*types.NodeInfo{}
	for _, v := range conf.Validators {
		evms[v.NodeID] = v
	}
	ids := make([]assignment.Identity, 0, len(bindings))
	for _, b := range bindings {
		r, okR := roots[b.RootNodeID]
		v, okE := evms[b.EVMNodeID]
		if !okR || !okE {
			return nil, fmt.Errorf("%w: binding %q -> %q names a node that is not in the genesis", ErrGenesisIdentities, b.RootNodeID, b.EVMNodeID)
		}
		ids = append(ids, poaIdentity(r, v))
	}
	sort.Slice(ids, func(i, j int) bool { return bytes.Compare(ids[i].StakingID, ids[j].StakingID) < 0 })
	if err := checkGenesisIdentities(ids, tb, conf); err != nil {
		return nil, err
	}
	if err := storage.ValidateEVMStakingIDs(conf, ids); err != nil {
		return nil, err
	}
	return ids, nil
}

// newGenesisIdentitiesCmd is `ubft genesis-identities generate`.
func newGenesisIdentitiesCmd() *cobra.Command {
	root := &cobra.Command{Use: "genesis-identities", Short: "Genesis committee identity records for a proof-of-authority deployment"}
	var trustBaseFile, shardConfFile, bindingsFile, out string
	generate := &cobra.Command{Use: "generate", Short: "Derive the genesis identity records (operator-assigned DEV values) of the coupled genesis committee",
		Long: "Writes the identity records that `root-node run --genesis-identities` records as the incumbent baseline, so the first coupled handoff\n" +
			"can name the genesis committee as K. The staking id, operator payee and exposure digest of each entity are derived from its root node id:\n" +
			"operator-assigned values for a PoA deployment, reproducible from the genesis alone. A later weight change edits the record's weight only.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			tb, err := readTrustBase(trustBaseFile)
			if err != nil {
				return err
			}
			conf, err := readShardConf(shardConfFile)
			if err != nil {
				return err
			}
			bindings, err := readBindings(bindingsFile)
			if err != nil {
				return err
			}
			ids, err := poaGenesisIdentities(tb, conf, bindings)
			if err != nil {
				return err
			}
			return writeJSONFile(out, ids)
		}}
	generate.Flags().StringVar(&trustBaseFile, "trust-base", "", "the genesis root trust base")
	generate.Flags().StringVar(&shardConfFile, "shard-conf", "", "the coupled EVM shard's genesis (full) shard configuration")
	generate.Flags().StringVar(&bindingsFile, "bindings", "", "JSON array of {rootNodeId, evmNodeId}: one per entity")
	generate.Flags().StringVar(&out, "out", "", "file to write")
	for _, f := range []string{"trust-base", "shard-conf", "bindings", "out"} {
		_ = generate.MarkFlagRequired(f)
	}
	root.AddCommand(generate)
	return root
}

func readTrustBase(path string) (*types.RootTrustBaseV1, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- operator supplied local file
	if err != nil {
		return nil, err
	}
	var tb types.RootTrustBaseV1
	if err := json.Unmarshal(raw, &tb); err != nil {
		return nil, fmt.Errorf("decoding trust base %q: %w", path, err)
	}
	return &tb, nil
}

func readShardConf(path string) (*types.PartitionDescriptionRecord, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- operator supplied local file
	if err != nil {
		return nil, err
	}
	var conf types.PartitionDescriptionRecord
	if err := json.Unmarshal(raw, &conf); err != nil {
		return nil, fmt.Errorf("decoding shard configuration %q: %w", path, err)
	}
	return &conf, nil
}

// ---- the recovery authorization of the first coupled handoff ------------------------------------------------------------------------------

const (
	poaContractsDomain = "UNICITY_POA_CONTRACTS"
	poaResultDomain    = "UNICITY_POA_ELECTION_RESULT"
	poaSnapshotDomain  = "UNICITY_POA_SNAPSHOT"
	poaPoliciesDomain  = "UNICITY_POA_POLICIES"
)

// poaAuthorization is the recovery Authorization the operator publishes with a primary candidate over the given incumbent committee K: K
// itself, the root body and the acknowledged assignment hash it is based on (read from the context the root reports), and operator-assigned digests for
// the election inputs a proof-of-stake deployment would read from its contracts.
func poaAuthorization(c consensus.EVMAssignmentContext, chain uint64, incumbent []assignment.Identity) (*assignment.Authorization, error) {
	if c.Acknowledged == nil || len(c.Predecessor) != assignment.DigestLen {
		return nil, fmt.Errorf("%w: the context is incomplete", ErrGenesisIdentities)
	}
	k := append([]assignment.Identity(nil), incumbent...)
	sort.Slice(k, func(i, j int) bool { return bytes.Compare(k[i].StakingID, k[j].StakingID) < 0 })
	kd, err := assignment.IdentitiesDigest(k)
	if err != nil {
		return nil, err
	}
	// K is the committee of the last ACKNOWLEDGED assignment, and the base is that assignment: while a later one is activated and waiting for its
	// acknowledgement (a supersession's case) the installed configuration is the pending one, which the verifier does not take as the base.
	base, err := assignment.AssignmentHash(c.Acknowledged, kd)
	if err != nil {
		return nil, err
	}
	exposure, err := assignment.ExposureCommit(k)
	if err != nil {
		return nil, err
	}
	var net, ch, att [8]byte
	binary.BigEndian.PutUint64(net[:], c.Network)
	binary.BigEndian.PutUint64(ch[:], chain)
	binary.BigEndian.PutUint64(att[:], c.Attempt)
	contracts := poaDigest(poaContractsDomain, net[:], ch[:])
	result := poaDigest(poaResultDomain, net[:], c.Predecessor, att[:])
	snapshot := poaDigest(poaSnapshotDomain, net[:], c.Predecessor, att[:], kd[:])
	policies := poaDigest(poaPoliciesDomain, net[:], ch[:])
	a := &assignment.Authorization{Network: c.Network, Chain: chain, Contracts: contracts[:], ResultID: result[:], SnapshotDigest: snapshot[:],
		BaseRootBodyID: append([]byte(nil), c.Predecessor...), BaseAssignmentHash: base[:], K: k, ExposureDigest: exposure[:], Policies: policies[:]}
	if _, err := a.Digest(); err != nil {
		return nil, err
	}
	return a, nil
}

// newEVMAuthorizationCmd is `root handoff evm-authorization`.
func newEVMAuthorizationCmd() *cobra.Command {
	var contextFile, incumbentFile, out string
	var chain uint64
	cmd := &cobra.Command{Use: "evm-authorization", Short: "Derive the recovery authorization of a primary EVM assignment from the incumbent committee (proof of authority)",
		Long: "K is the identity records of the last acknowledged committee: the genesis file before any rotation, the previous assignment's identities\n" +
			"afterwards. The root body and assignment hash it is based on come from the context `handoff evm-context` printed, so the authorization is\n" +
			"for exactly that attempt. Under proof of authority the election inputs it commits to are operator-assigned DEV digests.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, _, err := readContextFile(contextFile)
			if err != nil {
				return err
			}
			incumbent, _, err := readIdentities(incumbentFile)
			if err != nil {
				return err
			}
			a, err := poaAuthorization(c, chain, incumbent)
			if err != nil {
				return err
			}
			return writeJSONFile(out, a)
		}}
	cmd.Flags().StringVar(&contextFile, "context", "", "the context printed by `handoff evm-context`")
	cmd.Flags().StringVar(&incumbentFile, "incumbent", "", "identity records of the last acknowledged committee")
	cmd.Flags().Uint64Var(&chain, "chain", 0, "the EVM chain id")
	cmd.Flags().StringVar(&out, "out", "", "file to write")
	for _, f := range []string{"context", "incumbent", "chain", "out"} {
		_ = cmd.MarkFlagRequired(f)
	}
	return cmd
}
