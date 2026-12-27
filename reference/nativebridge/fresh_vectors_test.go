package nb2ref

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/reference/internal/corpus"
	"github.com/unicitynetwork/bft-core/reference/sealregistry"
	"github.com/unicitynetwork/bft-go-base/types"
)

var freshUpdate = flag.Bool("update", false, "rewrite the bridge files of testvectors/nb2-fresh-history-v1")

const freshDir = "../../testvectors/nb2-fresh-history-v1"

// TestFreshHistoryBridgeFiles: the committed files are exactly what the generator writes. The generator doesn't call the verifier.
func TestFreshHistoryBridgeFiles(t *testing.T) {
	files := map[string][]byte{}
	for name, v := range map[string]any{
		"lineage.json": buildFreshLineages(t), "recovery.json": buildFreshRecovery(t), "wallet.json": buildFreshWallet(t),
	} {
		data, err := json.MarshalIndent(v, "", " ")
		require.NoError(t, err)
		files[name] = append(data, '\n')
	}
	freshTranscripts(t, files)
	corpus.Compare(t, freshDir, files, *freshUpdate)
}

// freshTranscripts writes the cases of the v1.1 transcripts once more with version 0x0102.
func freshTranscripts(t *testing.T, files map[string][]byte) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("NB2_FLAT_VECTOR_OUT", dir)
	withFresh(t, func() {
		for name, f := range map[string]func(*testing.T){
			"signed": TestFlatSignedTranscripts, "held": TestFlatHeldAndSiblingWitnesses, "capped": TestFlatCappedRootReceipt,
			"shared": TestFlatSharedClaimsAndAuthorityVariants, "large": TestFlatLargeCombinedWitnesses, "order": TestFlatPacketRefusalOrderAndRetry,
			"settlement": TestFlatGapAndSettlementMatrix, "bounds": TestFlatSettlementBoundsAndSealRollback, "resources": TestFlatResourceBoundaryFixtures,
			"semantics": TestFlatLineageSemanticRefusals, "child": TestFlatChildRequiresItsVerifiedParent,
		} {
			require.True(t, t.Run(name, f))
		}
	})
	require.NoError(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		require.NoError(t, err)
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		name := filepath.ToSlash(filepath.Join("transcripts", rel))
		// Another Go release may compress differently; the content counts.
		if old, err := os.ReadFile(filepath.Join(freshDir, filepath.FromSlash(name))); err == nil && strings.HasSuffix(name, ".gz") && bytes.Equal(gunzip(t, old), gunzip(t, data)) {
			data = old
		}
		files[name] = data
		return nil
	}))
}

func gunzip(t *testing.T, data []byte) []byte {
	t.Helper()
	r, err := gzip.NewReader(bytes.NewReader(data))
	require.NoError(t, err)
	out, err := io.ReadAll(r)
	require.NoError(t, err)
	return out
}

func withFresh(t *testing.T, f func()) {
	t.Helper()
	flatFresh = true
	defer func() { flatFresh = false }()
	f()
}

func TestFreshHistoryTranscripts(t *testing.T) {
	withFresh(t, func() {
		root := filepath.Join(freshDir, "transcripts")
		names := func(dir string) (out []string) {
			for _, sub := range []string{"", "cold", "refusals"} {
				entries, err := os.ReadDir(filepath.Join(dir, sub))
				require.NoError(t, err)
				for _, e := range entries {
					if e.Name() != "MANIFEST" {
						out = append(out, filepath.Join(sub, e.Name()))
					}
				}
			}
			return out
		}
		require.Equal(t, names(filepath.Join(flatVectorDir, "transcripts")), names(root), "the same cases as v1.1")
		t.Run("runs", func(t *testing.T) { replayFlatTranscripts(t, root) })
		t.Run("calls", func(t *testing.T) { replayFlatCold(t, root) })
	})
}

func loadFresh(t *testing.T, name string, out any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(freshDir, name))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, out))
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

// freshReasons are the reference's errors behind the reasons of the files.
var freshReasons = map[string][]error{
	"stale epoch":      {b1ref.ErrEpochNotFresh},
	"future epoch":     {b1ref.ErrEpochNotUsable},
	"evidence version": {ErrEvidenceShape},
	"not in history":   {ErrBlockHistory},
	"header":           {ErrDepositHeader},
	"receipt path":     {ErrReceiptPath},
	"receipt status":   {ErrReceiptStatus},
	"emitter":          {ErrLogEmitter},
	"size":             {ErrInputTooLarge, ErrRootAllocation},
	"shape":            {ErrShape},
	"version":          {ErrVersion},
	"state proof":      {ErrStateProof},
	"runtime code":     {ErrStateCode},
}

func requireReason(t *testing.T, err error, reason string) {
	t.Helper()
	require.Error(t, err)
	want, ok := freshReasons[reason]
	require.True(t, ok, "unknown reason %q", reason)
	for _, e := range want {
		if errors.Is(err, e) {
			return
		}
	}
	require.Failf(t, "another reason", "want %q, got %v", reason, err)
}

var freshRefusals = map[string]error{"BadPacket": ErrFlatPacket, "BadPredecessor": ErrFlatPredecessor, "BadPage": ErrFlatPage, "BadStep": ErrFlatStep}

func (s *freshState) registry(t *testing.T, history string, tip uint64) FlatAuthority {
	t.Helper()
	words := b1ref.Words{}
	for _, r := range s.Registries {
		if r.Tip == tip {
			for _, w := range r.Words {
				words[[32]byte(unhex(t, w.Slot))] = [32]byte(unhex(t, w.Value))
			}
		}
	}
	require.NotEmpty(t, words)
	for _, h := range s.Histories {
		if h.ID != history {
			continue
		}
		for _, r := range h.Records {
			if r.Epoch > tip {
				continue
			}
			for _, w := range r.Words {
				words[[32]byte(unhex(t, w.Slot))] = [32]byte(unhex(t, w.Value))
			}
		}
	}
	return FlatAuthority{Registry: words, Pins: b1ref.Pins{GenesisCommitment: [32]byte(unhex(t, s.GenesisCommitment)), ProfileHash: [32]byte(unhex(t, s.ProfileHash))}}
}

func (s *freshState) deployment(t *testing.T, context string) ([]byte, FlatDeployment) {
	t.Helper()
	for _, c := range s.Contexts {
		if c.ID == context {
			return unhex(t, c.Gamma), FlatDeployment{Salt: [32]byte(unhex(t, c.GenerationSalt)), Pins: [32]byte(unhex(t, c.Pins)),
				Runtime: [32]byte(unhex(t, c.RecoveryRuntime)), Recovery: [20]byte(unhex(t, c.Recovery))}
		}
	}
	t.Fatalf("no context %q", context)
	return nil, FlatDeployment{}
}

func (s *freshState) verifier(t *testing.T, context, history string, tip uint64) *FlatVerifier {
	t.Helper()
	gamma, deployment := s.deployment(t, context)
	v, err := NewFreshVerifier(gamma, deployment, s.registry(t, history, tip))
	require.NoError(t, err)
	return v
}

func checkFreshRun(t *testing.T, v *FlatVerifier, c *freshCall) {
	t.Helper()
	got, err := v.RunFlat(unhex(t, c.Calldata))
	if c.Refusal != "" {
		require.ErrorIs(t, err, freshRefusals[c.Refusal])
		for name, e := range freshRefusals {
			require.Equal(t, name == c.Refusal, errors.Is(err, e), "%v", err)
		}
		if c.Reason != "" {
			requireReason(t, err, c.Reason)
		}
		return
	}
	require.NoError(t, err)
	log := got.Event.Log(v.deployment.Recovery)
	require.Equal(t, c.Topics, hex.EncodeToString(topicsWire(log)))
	require.Equal(t, c.Data, hex.EncodeToString(log.Data))
	require.Equal(t, c.NewState != "", got.State != nil)
	if got.State != nil {
		require.Equal(t, c.NewState, hex.EncodeToString(got.State.Bytes()))
	}
}

func TestFreshHistoryLineages(t *testing.T) {
	var file freshLineageFile
	loadFresh(t, "lineage.json", &file)
	for _, c := range file.Cases {
		t.Run(c.ID, func(t *testing.T) {
			v := file.verifier(t, c.Context, c.History, c.Tip)
			got, err := v.VerifyFlatReturn(unhex(t, c.Evidence))
			if c.Refusal != "" {
				requireReason(t, err, c.Reason)
			} else {
				require.NoError(t, err)
				require.Equal(t, c.Verdict, hex.EncodeToString(got.ABI()))
			}
			checkFreshRun(t, v, c.Run)
			gamma, deployment := file.deployment(t, c.Context)
			old, err := NewFlatVerifier(gamma, deployment, v.authority)
			require.NoError(t, err)
			_, err = old.RunFlat(unhex(t, c.Run.Calldata))
			require.ErrorIs(t, err, ErrFlatPacket, "protocol 10 refuses the packet version")
			if binary.BigEndian.Uint16(unhex(t, c.Evidence)[4:]) == FreshWireVersion {
				_, err = old.VerifyFlatReturn(unhex(t, c.Evidence))
				require.ErrorIs(t, err, ErrEvidenceShape)
			}
		})
	}
}

func TestFreshHistoryRecovery(t *testing.T) {
	var file freshRecoveryFile
	loadFresh(t, "recovery.json", &file)
	for _, s := range file.Sessions {
		t.Run(s.ID, func(t *testing.T) {
			for _, step := range s.Steps {
				checkFreshRun(t, file.verifier(t, s.Context, s.History, step.Tip), &step.freshCall)
			}
			if s.Verdict != "" {
				last := s.Steps[len(s.Steps)-1]
				require.Equal(t, s.Verdict, last.Data[64:])
				got, err := file.verifier(t, s.Context, s.History, last.Tip).VerifyFlatReturn(unhex(t, s.Evidence))
				require.NoError(t, err)
				require.Equal(t, s.Verdict, hex.EncodeToString(got.ABI()))
			}
		})
	}
	for _, c := range file.Runs {
		t.Run(c.ID, func(t *testing.T) { checkFreshRun(t, file.verifier(t, c.Context, c.History, c.Tip), &c.freshCall) })
	}
	for _, c := range file.Advances {
		t.Run(c.ID, func(t *testing.T) {
			v := file.verifier(t, c.Context, c.History, c.Tip)
			got, err := v.AdvanceFlatGaps(unhex(t, c.Calldata))
			if c.Refusal != "" {
				require.ErrorIs(t, err, freshRefusals[c.Refusal])
				requireReason(t, err, c.Reason)
				return
			}
			require.NoError(t, err)
			log := got.Log(v.deployment.Recovery)
			require.Equal(t, c.Topics, hex.EncodeToString(topicsWire(log)))
			require.Equal(t, c.Data, hex.EncodeToString(log.Data))
		})
	}
	for _, c := range file.Settlements {
		t.Run(c.ID, func(t *testing.T) {
			v := file.verifier(t, c.Context, c.History, c.Tip)
			vault, recipient := restoreCustody(t, v, c.Before)
			_, err := vault.RedeemRecovered(unhex(t, c.Calldata), RecipientAccepts)
			want := c.After
			if c.Refusal != "" {
				require.ErrorIs(t, err, freshRefusals[c.Refusal])
				requireReason(t, err, c.Reason)
				want = c.Before
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, want, custodyJSON(flatCustodyState(vault, recipient)))
			if c.Paid == nil {
				require.Empty(t, vault.Logs())
				return
			}
			require.Len(t, vault.Logs(), 1)
			paid := vault.Logs()[0]
			require.Equal(t, "Paid", paid.Name)
			require.Equal(t, *c.Paid, freshPaid{hex.EncodeToString(paid.Eta[:]), hex.EncodeToString(paid.Recipient[:]), paid.Amount.String()})
		})
	}
}

// restoreCustody is a vault in the published state.
func restoreCustody(t *testing.T, v *FlatVerifier, s *freshCustody) (*FlatVault, [20]byte) {
	t.Helper()
	c := v.cfg
	vault, err := NewFlatVault(v, Environment{Address: c.Vault, ChainID: c.ChainID, VerifierCodeHash: c.VerifierCodeHash})
	require.NoError(t, err)
	number := func(x string) *big.Int {
		n, ok := new(big.Int).SetString(x, 10)
		require.True(t, ok)
		return n
	}
	ids := func(list []string) (out [][32]byte) {
		for _, x := range list {
			out = append(out, [32]byte(unhex(t, x)))
		}
		return out
	}
	vault.model.SetState(s.Deposits, s.Segment, s.Population, number(s.Liability), [32]byte(unhex(t, s.Head)), [32]byte(unhex(t, s.PreviousHead)), ids(s.Current), ids(s.Previous))
	recipient := Recipient20("flat-vector")
	vault.credit(c.Vault, number(s.VaultBalance))
	vault.credit(recipient, number(s.RecipientBalance))
	return vault, recipient
}

func (p *freshStateProof) proof(t *testing.T) *StateProof {
	t.Helper()
	nodes := func(list []string) (out [][]byte) {
		for _, n := range list {
			out = append(out, unhex(t, n))
		}
		return out
	}
	out := &StateProof{UC: unhex(t, p.Certificate), Header: unhex(t, p.Header), Account: nodes(p.Account)}
	for _, s := range p.Storage {
		out.Storage = append(out.Storage, SlotProof{[32]byte(unhex(t, s.Slot)), nodes(s.Proof)})
	}
	return out
}

func TestFreshHistoryWallet(t *testing.T) {
	var file freshWalletFile
	loadFresh(t, "wallet.json", &file)
	proofs := map[string]*freshStateProof{}
	wallet := func(t *testing.T, tip uint64) *FreshWallet {
		gamma, deployment := file.deployment(t, "native")
		a := file.registry(t, "", tip)
		w, err := NewFreshWallet(gamma, deployment, a.Registry.(b1ref.Words), a.Pins, [32]byte(unhex(t, file.RegistryRuntime)))
		require.NoError(t, err)
		return w
	}
	for _, p := range file.StateProofs {
		proofs[p.ID] = p
		t.Run(p.ID, func(t *testing.T) {
			w := wallet(t, p.Tip)
			err := w.ProveRecord(p.Epoch, p.proof(t))
			if p.Reason != "" {
				requireReason(t, err, p.Reason)
				require.Empty(t, w.records)
				return
			}
			require.NoError(t, err)
			root, count, err := b1ref.HistoryOf(w.authority.Registry, p.Epoch)
			require.NoError(t, err)
			require.Equal(t, p.Root, hex.EncodeToString(root[:]))
			require.Equal(t, p.Count, count)
		})
	}
	for _, c := range file.Receives {
		t.Run(c.ID, func(t *testing.T) {
			w := wallet(t, c.Tip)
			if c.StateProof != "" {
				p := proofs[c.StateProof]
				require.NoError(t, w.ProveRecord(p.Epoch, p.proof(t)))
			}
			if c.AdvanceTo != 0 {
				require.NoError(t, w.Advance(file.registry(t, "", c.AdvanceTo).Registry.(b1ref.Words)))
			}
			h, err := w.VerifyFlatHeld(unhex(t, c.Evidence))
			if c.Reason != "" {
				requireReason(t, err, c.Reason)
				return
			}
			require.NoError(t, err)
			require.Equal(t, c.Holding, hex.EncodeToString(cat(h.Owner[:], h.State[:], h.TokenID[:], h.Amount[:])))
		})
	}
	for _, c := range file.Returns {
		t.Run(c.ID, func(t *testing.T) {
			for _, o := range c.Outcomes {
				got, err := file.verifier(t, "native", c.History, o.Tip).VerifyFlatReturn(unhex(t, c.Evidence))
				if o.Reason != "" {
					requireReason(t, err, o.Reason)
				} else {
					require.NoError(t, err)
					require.Equal(t, c.Verdict, hex.EncodeToString(got.ABI()))
				}
				plan := PlanReturn(o.Tip, c.SealEpochs)
				require.Equal(t, o.Wait, plan.Wait)
				require.Equal(t, o.Replace, append([]int{}, plan.Replace...))
				require.Equal(t, o.Stale, append([]int{}, StaleSeals(o.Tip, c.SealEpochs)...))
			}
		})
	}
	for _, c := range file.Replacements {
		t.Run(c.ID, func(t *testing.T) {
			v := file.verifier(t, "native", c.History, c.Tip)
			before, after := unhex(t, c.Before), unhex(t, c.After)
			_, err := v.VerifyFlatReturn(before)
			requireReason(t, err, "stale epoch")
			got, err := v.VerifyFlatReturn(after)
			require.NoError(t, err)
			require.Equal(t, c.Verdict, hex.EncodeToString(got.ABI()))
			requests, oneSeal := PlanRequests(len(c.Shards), c.Owner)
			require.Equal(t, c.Requests, requests)
			require.Equal(t, c.Seals == 1 && len(c.Shards) <= 8, oneSeal)

			// The new proofs in the old evidence give the new evidence.
			var fresh []*InclusionProof
			_, err = ReplaceProofs(after, nil, func(_ int, p *InclusionProof) *InclusionProof { q := *p; fresh = append(fresh, &q); return nil })
			require.NoError(t, err)
			rebuilt, err := ReplaceProofs(before, nil, func(i int, _ *InclusionProof) *InclusionProof { return fresh[i] })
			require.NoError(t, err)
			require.Equal(t, after, rebuilt)
			seals := map[string]bool{}
			for _, p := range fresh {
				uc, err := decodeUC(p.UC)
				require.NoError(t, err)
				raw, err := types.Cbor.Marshal(uc.UnicitySeal)
				require.NoError(t, err)
				seals[string(raw)] = true
			}
			require.Len(t, seals, c.Seals)
		})
	}
}
