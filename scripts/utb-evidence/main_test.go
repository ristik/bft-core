package main

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/trustbase/query"
	"github.com/unicitynetwork/bft-core/core/trustbase/store"
	testcertificates "github.com/unicitynetwork/bft-core/internal/testutils/certificates"
	"github.com/unicitynetwork/bft-core/internal/testutils/utbchain"
	"github.com/unicitynetwork/bft-core/reference/nativebridge"
)

// aggregator serves a store's history the way the patched aggregator does: GET ?from=E[&snapshotEnd=E&snapshotEntryId=0x..], the PR6 response.
func aggregator(t *testing.T, store *utbstore.Store, maxEntries uint32) *httptest.Server {
	srv, err := gettrustbase.NewServer(store, gettrustbase.Config{})
	require.NoError(t, err)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		from, err := strconv.ParseUint(r.URL.Query().Get("from"), 10, 64)
		if err != nil {
			http.Error(w, "from", http.StatusBadRequest)
			return
		}
		req := &gettrustbase.Request{Version: gettrustbase.Version, Network: 5, FromEpoch: from, MaxEntries: maxEntries, MaxBytes: 1 << 20}
		if s := r.URL.Query().Get("snapshotEnd"); s != "" {
			end, _ := strconv.ParseUint(s, 10, 64)
			id, _ := hex.DecodeString(r.URL.Query().Get("snapshotEntryId")[2:])
			req.SnapshotEnd, req.SnapshotEntryID = &end, id
		}
		body, err := srv.Respond(req).Encode()
		require.NoError(t, err)
		_, _ = w.Write(body)
	}))
}

func TestFetchVerifyExtractAndTheReferenceClient(t *testing.T) {
	dir := t.TempDir()
	chain := utbchain.New(t, 4)
	store := chain.Store(t, 1)
	srv := aggregator(t, store, 2) // two entries a page: the cursor is followed
	defer srv.Close()
	pin, _ := chain.Genesis.EntryID()
	pinS := "0x" + hex.EncodeToString(pin[:])
	genesisRaw, _ := chain.Genesis.MarshalCBOR()
	genesisFile := filepath.Join(dir, "genesis.cbor")
	require.NoError(t, os.WriteFile(genesisFile, genesisRaw, 0o644))

	// the client holds the genesis only; the aggregator is at epoch 1
	clientStore := filepath.Join(dir, "client.db")
	require.NoError(t, cmdClient([]string{"--url", srv.URL, "--store", clientStore, "--genesis", genesisFile, "--pin", pinS}))

	// the aggregator learns epoch 2 (the ordinary handoff), the client syncs the one entry
	_, err := store.Append(chain.Entries[0])
	require.NoError(t, err)
	require.NoError(t, cmdClient([]string{"--url", srv.URL, "--store", clientStore, "--genesis", genesisFile, "--pin", pinS}))

	// it misses epochs 3 and 4 (the client is offline), then fetches the two-entry gap in one request and reloads from its own store
	for _, e := range chain.Entries[1:] {
		_, err := store.Append(e)
		require.NoError(t, err)
	}
	require.NoError(t, cmdClient([]string{"--url", srv.URL, "--store", clientStore, "--genesis", genesisFile, "--pin", pinS}))
	require.NoError(t, cmdClient([]string{"--url", srv.URL, "--store", clientStore, "--genesis", genesisFile, "--pin", pinS}), "an up-to-date client appends nothing")

	// the complete history, verified from the pin, one record at a time
	bundleFile := filepath.Join(dir, "final.cbor")
	require.NoError(t, cmdFetch([]string{"--url", srv.URL, "--out", bundleFile}))
	require.NoError(t, cmdVerify([]string{"--bundle", bundleFile, "--pin", pinS}))
	wrong := "0x" + hex.EncodeToString(make([]byte, 32))
	require.Error(t, cmdVerify([]string{"--bundle", bundleFile, "--pin", wrong}), "another pin")

	out := filepath.Join(dir, "e3.cbor")
	require.NoError(t, cmdExtract([]string{"--bundle", bundleFile, "--epoch", "3", "--out", out}))
	got, _ := os.ReadFile(out)
	require.Equal(t, chain.Entries[1], got)
	require.Error(t, cmdExtract([]string{"--bundle", bundleFile, "--epoch", "9", "--out", out}))
}

func TestFetchRefusesATamperedHistory(t *testing.T) {
	dir := t.TempDir()
	chain := utbchain.New(t, 3)
	pin, _ := chain.Genesis.EntryID()
	raw := [][]byte{}
	g, _ := chain.Genesis.MarshalCBOR()
	bad := bytes.Clone(chain.Entries[0])
	bad[len(bad)-9] ^= 1 // inside a signature
	raw = append(raw, g, bad)
	bundle, err := types.EncodeTrustBaseBundle(raw)
	if err != nil {
		t.Skip("the codec already refuses this tamper:", err)
	}
	f := filepath.Join(dir, "b.cbor")
	require.NoError(t, os.WriteFile(f, bundle, 0o644))
	require.Error(t, cmdVerify([]string{"--bundle", f, "--pin", "0x" + hex.EncodeToString(pin[:])}))
}

func TestUCRespCheckRequiresTheExactAttachment(t *testing.T) {
	dir := t.TempDir()
	chain := utbchain.New(t, 3)
	base := &certification.CertificationResponse{Partition: 1,
		UC: types.UnicityCertificate{Version: 1, UnicityTreeCertificate: &types.UnicityTreeCertificate{Version: 1, Partition: 1}}}
	require.NoError(t, base.SetTechnicalRecord(certification.TechnicalRecord{Round: 5, Epoch: 2, Leader: "1", StatHash: []byte{1}, FeeHash: []byte{2}}))
	msg, err := types.Cbor.Marshal(certification.NewCertificationResponseV3(base, chain.Entries[:1]))
	require.NoError(t, err)
	file, entry, other := filepath.Join(dir, "m.cbor"), filepath.Join(dir, "e2.cbor"), filepath.Join(dir, "e3.cbor")
	require.NoError(t, os.WriteFile(file, msg, 0o644))
	require.NoError(t, os.WriteFile(entry, chain.Entries[0], 0o644))
	require.NoError(t, os.WriteFile(other, chain.Entries[1], 0o644))
	require.NoError(t, cmdUCResp([]string{"--file", file, "--entry", entry}))
	require.Error(t, cmdUCResp([]string{"--file", file, "--entry", other}), "another entry")
	legacy, _ := types.Cbor.Marshal(base)
	require.NoError(t, os.WriteFile(file, legacy, 0o644))
	require.Error(t, cmdUCResp([]string{"--file", file, "--entry", entry}), "a legacy response is not a version 2 response")
	require.NoError(t, os.WriteFile(file, []byte("x\n"), 0o644))
	require.Error(t, cmdUCResp([]string{"--file", file, "--entry", entry}), "a placeholder")
}

// A saved token holds the certificates the aggregator returned when its transitions were certified. Each verifies under the committee of ITS OWN epoch, strictly, and
// inside that epoch's activation interval.
func TestUCVerifyChecksEachCertificateUnderItsOwnEpoch(t *testing.T) {
	dir := t.TempDir()
	chain := utbchain.New(t, 3) // epoch e starts at round 100*e (the genesis at 1)
	store := chain.Store(t, 3)
	g, _ := chain.Genesis.MarshalCBOR()
	raw := [][]byte{g}
	raw = append(raw, chain.Entries...)
	bundle, err := types.EncodeTrustBaseBundle(raw)
	require.NoError(t, err)
	bundleFile := filepath.Join(dir, "b.cbor")
	require.NoError(t, os.WriteFile(bundleFile, bundle, 0o644))
	_ = store

	pdr := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 9, PartitionTypeID: 9, T2Timeout: 2500000000}
	conf, err := json.Marshal(pdr)
	require.NoError(t, err)
	confFile := filepath.Join(dir, "conf.json")
	require.NoError(t, os.WriteFile(confFile, conf, 0o644))

	uc := func(epoch, round uint64, signers int) []byte {
		cert := testcertificates.CreateUnicityCertificate(t, chain.Members[0].Signer, &types.InputRecord{Version: 1, RoundNumber: 7, Hash: bytes.Repeat([]byte{1}, 32),
			BlockHash: bytes.Repeat([]byte{2}, 32), SummaryValue: []byte{0}, Timestamp: 1, Epoch: 0}, pdr, round, bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32))
		cert.UnicitySeal.Epoch = epoch
		cert.UnicitySeal.Signatures = nil
		for _, m := range chain.Members[:signers] {
			require.NoError(t, cert.UnicitySeal.Sign(m.ID, m.Signer))
		}
		enc, err := types.Cbor.Marshal(cert)
		require.NoError(t, err)
		return enc
	}
	token := func(ucs ...[]byte) string {
		var arr []any
		for _, u := range ucs {
			arr = append(arr, cbor.RawMessage(u))
		}
		enc, err := cbor.Marshal([]any{uint64(2), arr})
		require.NoError(t, err)
		f := filepath.Join(dir, fmt.Sprintf("token-%d.cbor", len(enc)))
		require.NoError(t, os.WriteFile(f, enc, 0o644))
		return f
	}
	run := func(tok string) error {
		return cmdUCVerify([]string{"--token", tok, "--bundle", bundleFile, "--shard-conf", confFile})
	}
	require.NoError(t, run(token(uc(1, 50, 3), uc(2, 250, 3))), "the pre-handoff certificate under the genesis committee, the post-handoff one under epoch 2's")
	require.Error(t, run(token(uc(1, 250, 3))), "a retired committee signing after its successor started")
	require.Error(t, run(token(uc(2, 150, 3))), "a round before the epoch started")
	require.Error(t, run(token(uc(1, 50, 2))), "below the threshold")
	require.Error(t, run(token(uc(5, 50, 3))), "an epoch the history does not hold")
	empty, _ := cbor.Marshal([]any{uint64(2), []any{}})
	ef := filepath.Join(dir, "empty.cbor")
	require.NoError(t, os.WriteFile(ef, empty, 0o644))
	require.Error(t, run(ef), "a token with no certificate proves nothing")
}

// Several shards of one aggregator partition (the two-shard lane): a token holds certificates of both, each verifies under its own shard's configuration, and a
// certificate of a configuration which was not given is refused, whichever order the configurations are listed in. Real two-shard certificates from the native
// bridge v2 reference's aggregator fixture (nb2ref, one shard tree per certificate).
func TestUCVerifyTwoShardsOfOnePartition(t *testing.T) {
	dir := t.TempDir()
	auth, err := nb2ref.NewCommittee("root-1", 1)
	require.NoError(t, err)
	tb, err := auth.Genesis(nb2ref.DevNetwork, 1, 1)
	require.NoError(t, err)
	gen, err := types.Cbor.Marshal(tb)
	require.NoError(t, err)
	bundle, err := types.EncodeTrustBaseBundle([][]byte{gen})
	require.NoError(t, err)
	bundleFile := filepath.Join(dir, "b.cbor")
	require.NoError(t, os.WriteFile(bundleFile, bundle, 0o644))

	left, right := types.ShardID{}.Split()
	pdrL := nb2ref.FixturePDR(nb2ref.DevNetwork, nb2ref.DevAggPartition, left, 0, "agg-0")
	pdrR := nb2ref.FixturePDR(nb2ref.DevNetwork, nb2ref.DevAggPartition, right, 0, "agg-1")
	pdrOther := nb2ref.FixturePDR(nb2ref.DevNetwork, nb2ref.DevAggPartition, right, 0, "agg-other") // not the one certified under
	conf := func(name string, pdr *types.PartitionDescriptionRecord) (string, *types.PartitionDescriptionRecord) {
		enc, err := json.Marshal(pdr)
		require.NoError(t, err)
		f := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(f, enc, 0o644))
		// certify under the configuration as the file holds it (the JSON form fills the fixture's unset fields)
		var back types.PartitionDescriptionRecord
		require.NoError(t, json.Unmarshal(enc, &back))
		return f, &back
	}
	confL, pdrL := conf("l.json", pdrL)
	confR, pdrR := conf("r.json", pdrR)
	confOther, _ := conf("o.json", pdrOther)

	agg := &nb2ref.Aggregator{Network: nb2ref.DevNetwork, PDRs: []*types.PartitionDescriptionRecord{pdrL, pdrR}, Committee: auth,
		Seal: nb2ref.SealOpts{Network: nb2ref.DevNetwork, Epoch: 1, RootRound: 5}}
	var sl, sr [32]byte
	sl[0], sr[0] = 0x00, 0x80 // the top bit picks the shard
	sl[1], sr[1] = 1, 1
	cert, err := agg.Certify([]nb2ref.Leaf{{SID: sl, Value: sl}, {SID: sr, Value: sr}}, nb2ref.CertOpts{IRTime: 1_000})
	require.NoError(t, err)
	require.Len(t, cert, 2)
	token := func(name string, ucs ...[]byte) string {
		var arr []any
		for _, u := range ucs {
			arr = append(arr, cbor.RawMessage(u))
		}
		enc, err := cbor.Marshal([]any{uint64(2), arr})
		require.NoError(t, err)
		f := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(f, enc, 0o644))
		return f
	}
	run := func(tok string, confs ...string) error {
		return cmdUCVerify([]string{"--token", tok, "--bundle", bundleFile, "--shard-conf", strings.Join(confs, ",")})
	}
	both := token("both.cbor", cert[0].UC, cert[1].UC)
	require.NoError(t, run(both, confL, confR), "a token holding a certificate of each shard verifies against both configurations")
	require.NoError(t, run(both, confR, confL), "in either order")
	require.ErrorContains(t, run(both, confL), "invalid shard configuration hash", "the right shard's certificate does not verify under the left shard's configuration alone")
	require.ErrorContains(t, run(both, confL, confOther), "invalid shard configuration hash", "nor under a configuration it was not made under")
	require.NoError(t, run(token("left.cbor", cert[0].UC), confL, confR))
}

// The printed signed-weight is what the seal rule counted: a member's slot holding junk, and a stranger, are not signed weight.
func TestSignedWeightCountsVerifiedSignaturesOnly(t *testing.T) {
	signers := map[string]abcrypto.Signer{}
	var nodes []*types.NodeInfo
	for _, id := range []string{"a", "b", "c", "d"} {
		s, err := abcrypto.NewInMemorySecp256K1Signer()
		require.NoError(t, err)
		v, err := s.Verifier()
		require.NoError(t, err)
		pub, err := v.MarshalPublicKey()
		require.NoError(t, err)
		signers[id] = s
		nodes = append(nodes, &types.NodeInfo{NodeID: id, SigKey: pub, Stake: 1})
	}
	e := &types.RootTrustBaseV2{Version: 2, NetworkID: 5, Epoch: 1, EpochStart: 1, RootNodes: nodes, QuorumThreshold: 3, PreviousEntryID: make([]byte, 32)}
	require.NoError(t, e.VerifyGenesis())
	seal := &types.UnicitySeal{Version: 1, NetworkID: 5, RootChainRoundNumber: 3, Epoch: 1, Timestamp: types.GenesisTime + 1, Hash: []byte{1}}
	for _, id := range []string{"a", "b", "c", "d"} {
		require.NoError(t, seal.Sign(id, signers[id]))
	}
	require.EqualValues(t, 4, signedWeight(e, seal))
	seal.Signatures["d"] = []byte{1, 2, 3} // junk in a member's slot: present in the map, not signed weight
	require.EqualValues(t, 3, signedWeight(e, seal))
	seal.Signatures["stranger"] = seal.Signatures["a"]
	require.EqualValues(t, 3, signedWeight(e, seal), "an unknown ID adds nothing")
}

// The native PDR's JSON form is lossy for an empty PartitionParams: `omitempty` drops the empty map, which decodes as nil, and the
// CBOR (so the shard configuration hash) of nil differs from that of an empty map. A certificate is therefore made under the
// configuration as the JSON file holds it (TestUCVerifyTwoShardsOfOnePartition); nb2ref.FixturePDR is not at fault.
func TestPDRJSONDropsAnEmptyPartitionParams(t *testing.T) {
	left, _ := types.ShardID{}.Split()
	pdr := nb2ref.FixturePDR(nb2ref.DevNetwork, nb2ref.DevAggPartition, left, 0, "agg-0")
	require.NotNil(t, pdr.PartitionParams)
	require.Empty(t, pdr.PartitionParams)
	enc, err := json.Marshal(pdr)
	require.NoError(t, err)
	var back types.PartitionDescriptionRecord
	require.NoError(t, json.Unmarshal(enc, &back))
	require.Nil(t, back.PartitionParams)
	h1, err := pdr.Hash(crypto.SHA256)
	require.NoError(t, err)
	h2, err := back.Hash(crypto.SHA256)
	require.NoError(t, err)
	require.NotEqual(t, h1, h2, "the round trip changes the configuration hash")
	back.PartitionParams = map[string]string{}
	h3, err := back.Hash(crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, h1, h3, "and only through PartitionParams")
}

func TestPairedUTBVerifierPreflight(t *testing.T) {
	root, err := filepath.Abs("../..")
	require.NoError(t, err)
	fixture := t.TempDir()
	checkout := filepath.Join(fixture, "checkout")
	require.NoError(t, os.MkdirAll(filepath.Join(checkout, "build"), 0o755))
	for _, name := range []string{"scripts", "helper.sh", "deploy"} {
		require.NoError(t, os.Symlink(filepath.Join(root, name), filepath.Join(checkout, name)))
	}
	bin := filepath.Join(fixture, "bin")
	contracts := filepath.Join(fixture, "contracts")
	require.NoError(t, os.MkdirAll(bin, 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(contracts, "script"), 0o755))
	executable := []byte("#!/bin/sh\nexit 0\n")
	for _, f := range []string{filepath.Join(bin, "cast"), filepath.Join(bin, "forge"), filepath.Join(contracts, "script", "vr-genesis.sh")} {
		require.NoError(t, os.WriteFile(f, executable, 0o755))
	}
	measured := filepath.Join(fixture, "fresh.json")
	require.NoError(t, os.WriteFile(measured, []byte("{}\n"), 0o644))
	verifier := filepath.Join(fixture, "verifier executable")
	require.NoError(t, os.WriteFile(verifier, executable, 0o755))
	nonexec := filepath.Join(fixture, "non-executable")
	require.NoError(t, os.WriteFile(nonexec, executable, 0o644))
	missing := filepath.Join(fixture, "missing")
	link := filepath.Join(fixture, "verifier-link")
	require.NoError(t, os.Symlink(verifier, link))

	// Every invocation that gets past the verifier check stops at the missing
	// ureth binary, before any build, cleanup, slot use or devnet startup.
	env := []string{
		"PATH=" + strings.Join([]string{bin, filepath.Join(checkout, "scripts"), os.Getenv("PATH")}, string(os.PathListSeparator)),
		"HOME=" + fixture,
		"VR_LANE=1", "Q3_B1=1", "M2_PROFILE2=1", "VR_STEPS=scripts/steps.sh",
		"VR_CONTRACTS=" + contracts, "VR_FRESH_MEASUREMENT=" + measured,
		"URETH_BIN=" + missing, "AGG_BIN=" + verifier,
	}
	const missingDefault = "UTB_VERIFIER must be the verifier executable (expected an executable file): build/utb-evidence"
	for _, tc := range []struct {
		name, primary, alias, diagnostic string
		enabled, deprecated, hasDefault  bool
		extra                            []string
	}{
		{"legacy directory", "", fixture, "UTB_EVIDENCE must be the verifier executable (got a directory)", true, false, false, nil},
		{"preferred directory", fixture, verifier, "UTB_VERIFIER must be the verifier executable (got a directory)", true, false, false, nil},
		{"missing file", missing, "", "UTB_VERIFIER must be the verifier executable (expected an executable file)", true, false, false, nil},
		{"non-executable file", nonexec, "", "UTB_VERIFIER must be the verifier executable (expected an executable file)", true, false, false, nil},
		{"legacy executable", "", verifier, "", true, true, false, nil},
		{"preferred symlink overrides legacy directory", link, fixture, "", true, false, false, nil},
		{"UTB disabled", fixture, "", "", false, false, false, nil},
		{"aggregator boundary requires default", "", "", missingDefault, true, false, false, []string{"VR_AGG=1"}},
		{"aggregator boundary accepts default executable", "", "", "", true, false, true, []string{"VR_AGG=1"}},
		{"aggregator boundary found on PATH", "", "", missingDefault, true, false, false, []string{"VR_AGG=1", "VR_STEPS=steps.sh"}},
		{"PoS boundary requires default", "", "", missingDefault, true, false, false, []string{"VR_POS=1"}},
		{"PoS boundary with prep-only flag", "", "", missingDefault, true, false, false, []string{"VR_POS=1", "VR_AGG=0", "ANYAGE_PREP_ONLY=1"}},
		{"aggregator genesis prep requires default", "", "", missingDefault, true, false, false, []string{"VR_AGG=1", "ANYAGE_PREP_ONLY=1"}},
		{"bring-up without boundary steps", "", "", missingDefault, true, false, false, []string{"VR_STEPS="}},
		{"seed-only steps", "", "", missingDefault, true, false, false, []string{"VR_JOINER=1", "VR_SEED=1"}},
		{"joiner-only steps", "", "", missingDefault, true, false, false, []string{"VR_JOINER=1", "VR_JOINER_ONLY=1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("bash", "scripts/reth-paired-devnet.sh")
			cmd.Dir = checkout
			if tc.hasDefault {
				path := filepath.Join(checkout, "build", "utb-evidence")
				require.NoError(t, os.WriteFile(path, executable, 0o755))
				t.Cleanup(func() { require.NoError(t, os.Remove(path)) })
			}
			cmd.Env = append(append([]string{}, env...), "UTB_VERIFIER="+tc.primary, "UTB_EVIDENCE="+tc.alias)
			if !tc.enabled {
				cmd.Env = append(cmd.Env, "VR_UTB=0")
			}
			cmd.Env = append(cmd.Env, tc.extra...)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			require.ErrorAs(t, err, &exit, "%s", out)
			if tc.diagnostic != "" {
				require.Contains(t, string(out), tc.diagnostic)
				require.NotContains(t, string(out), "ureth-pin:")
				require.Equal(t, 2, exit.ExitCode())
			} else {
				require.Contains(t, string(out), "ureth-pin: no unicity-reth binary")
				require.Equal(t, 1, exit.ExitCode())
			}
			require.Equal(t, tc.deprecated, strings.Contains(string(out), "UTB_EVIDENCE is deprecated"), "%s", out)
		})
	}
}
