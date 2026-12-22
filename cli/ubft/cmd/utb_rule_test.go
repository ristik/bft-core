package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/util"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/handoff"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
)

// The manifest names the tuple, the pin selects the rule on every node, and a fresh UTB deployment cannot omit the pin.
func TestTheProtocolPinSelectsTheEndorsementRule(t *testing.T) {
	dir := t.TempDir()
	tbPath := writeGenesisTrustBase(t, dir)
	tb, err := util.ReadJsonFile(tbPath, &types.RootTrustBaseV1{})
	require.NoError(t, err)
	pinOf := func(name string, args ...string) string {
		out := filepath.Join(dir, name)
		cmd := trustBaseUTBManifestCmd()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetArgs(append([]string{"--trust-base", tbPath, "--out-dir", out}, args...))
		require.NoError(t, cmd.Execute())
		manifest := filepath.Join(out, "utb-manifest.json")
		require.NoError(t, checkUTBManifest(manifest), name)
		raw, err := os.ReadFile(manifest)
		require.NoError(t, err)
		var m utbManifest
		require.NoError(t, json.Unmarshal(raw, &m))
		return m.Derived.ProtocolConfigID
	}
	defaultPin, final, derived := pinOf("default"), pinOf("final", "--final-handoff-endorsement"), pinOf("derived", "--successor-derivation")
	require.Equal(t, defaultPin, final)
	require.NotEqual(t, final, derived)
	require.Equal(t, derived, pinOf("both", "--successor-derivation", "--final-handoff-endorsement"), "revision 4 contains the final-handoff rule")
	plainTuple, err := q3format.ConfigOf(tb, q3format.Q3Config)
	require.NoError(t, err)
	utbTuple, err := q3format.ConfigOf(tb, q3format.Q3ConfigUTB)
	require.NoError(t, err)
	finalTuple, err := q3format.ConfigOf(tb, q3format.Q3ConfigUTBFinal)
	require.NoError(t, err)
	derivedTuple, err := q3format.ConfigOf(tb, q3format.Q3ConfigCheckpointConsent)
	require.NoError(t, err)
	oldDerived, err := q3format.ConfigOf(tb, q3format.Q3ConfigDerived)
	require.NoError(t, err)
	oldDerivedID := oldDerived.Identity()
	// The intermediate revision 4 (standing consent without checkpoint commitments) had the "-v1" selector; binaries of that state accept its pin,
	// so the amended tuple has another identity and this binary knows no "-v1" tuple (#1566).
	consentOnly := derivedTuple
	consentOnly.QuorumProfile = q3format.QuorumProfileConsentOnly
	consentOnlyID := consentOnly.Identity()
	require.NotEqual(t, consentOnlyID, derivedTuple.Identity())
	require.False(t, consentOnly.StandingConsent())
	require.Error(t, consentOnly.Validate())
	require.False(t, oldDerived.StandingConsent())
	require.True(t, derivedTuple.StandingConsent())
	var none q3format.ProtocolConfig

	for _, tc := range []struct {
		name, pin string
		utb, v3   bool
		want      q3format.ProtocolConfig
	}{
		{"no pin", "", true, true, none},
		{"no pin, no profile", "", false, false, plainTuple},
		{"fresh codec 3", fmt.Sprintf("0x%x", utbTuple.Identity()), true, true, none},
		{"stale codec 4", func() string {
			old := finalTuple
			old.LeaderPolicy = q3format.LeaderPolicyReputationV1
			return fmt.Sprintf("0x%x", old.Identity())
		}(), true, true, none},
		{"the final-handoff tuple", final, true, true, finalTuple},
		{"the combined tuple of revision 4", derived, true, true, derivedTuple},
		{"the old revision-4 D3 pin", "0x" + string(bytesHex(oldDerivedID[:])), true, true, none},
		{"the intermediate revision-4 consent-only pin", "0x" + string(bytesHex(consentOnlyID[:])), true, true, none},
		{"the final-handoff tuple without the V3 rules", final, true, false, none},
		{"the tuple of revision 4 without the V3 rules", derived, true, false, none},
		{"a pin without the profile", final, false, true, none},
		{"a malformed pin", "0x12", true, true, none},
		{"another deployment's tuple", "0x" + string(bytesHex(make([]byte, 32))), true, true, none},
	} {
		got, err := pinnedProtocol(tb, tc.utb, tc.v3, tc.pin)
		require.Equal(t, tc.want != none, err == nil, "%s: %v", tc.name, err)
		require.Equal(t, tc.want, got, tc.name)
	}

	for _, protocol := range []q3format.ProtocolConfig{utbTuple, finalTuple, derivedTuple} {
		rule := protocol.UTBFinal()
		rt, err := newRootQ3Runtime(memorydb.New(), tb, protocol)
		require.NoError(t, err)
		cfg, err := rt.Signing(1)
		require.NoError(t, err)
		require.Equal(t, rule, cfg.UTBFinal)
		cfg, err = freshnessSigning(rt, true, tb)(1)
		require.NoError(t, err)
		require.Equal(t, rule, cfg.UTBFinal)
	}
	require.NotNil(t, rootNodeRunCmd(&baseFlags{}).Flags().Lookup("utb-protocol-config-id"))
	require.NotNil(t, shardNodeRunCmd(&baseFlags{}).Flags().Lookup("utb-protocol-config-id"))
	require.NotNil(t, seedRestorePinCmd().Flags().Lookup("utb-protocol-config-id"))

	flags := &signingAuthorityRunFlags{LineageGenesis: tbPath, LineageUTB: true, LineageConfigID: final}
	opts, err := flags.lineageOptions(slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	require.Len(t, opts, 1)
	flags.LineageUTB = false
	_, err = flags.lineageOptions(slog.New(slog.DiscardHandler))
	require.Error(t, err)
}

// A voter of an epoch that endorses final handoffs, started with --install-handoff-epoch, asks its peers once and then goes on in that epoch: waiting would
// keep back a vote that the endorsement needs, or the certificate that makes the handoff final.
func TestAStartThatAwaitsTheEndorsementDoesNotWaitForItsPeers(t *testing.T) {
	own := func(err error) func(context.Context, uint64) (q3active.Bundle, error) {
		return func(context.Context, uint64) (q3active.Bundle, error) {
			return q3active.Bundle{Candidate: []byte{1}}, err
		}
	}
	long := installRetry{first: time.Second, max: time.Second, wait: time.Hour}
	var asked installRetry
	peers := func(err error) func(context.Context, installRetry) (q3active.Bundle, error) {
		return func(_ context.Context, r installRetry) (q3active.Bundle, error) {
			asked = r
			return q3active.Bundle{Candidate: []byte{2}}, err
		}
	}
	log, none := slog.New(slog.DiscardHandler), errors.New("not served")
	ctx := context.Background()

	b, wait, err := q3InstallBundle(ctx, log, 2, own(nil), long, true, true, peers(none))
	require.NoError(t, err)
	require.False(t, wait)
	require.Equal(t, []byte{1}, b.Candidate, "this root's own package")

	b, wait, err = q3InstallBundle(ctx, log, 2, own(handoff.ErrNotEndorsed), long, true, true, peers(nil))
	require.NoError(t, err)
	require.False(t, wait)
	require.Equal(t, []byte{2}, b.Candidate, "a peer's")
	require.Zero(t, asked.wait)

	_, wait, err = q3InstallBundle(ctx, log, 2, own(handoff.ErrNotEndorsed), long, true, true, peers(none))
	require.NoError(t, err)
	require.True(t, wait, "the start goes on in the old epoch")

	_, wait, err = q3InstallBundle(ctx, log, 2, own(handoff.ErrNotEndorsed), long, true, false, peers(none))
	require.ErrorIs(t, err, handoff.ErrNotEndorsed, "without the in-process switch nothing would install it later")
	require.False(t, wait)

	_, wait, err = q3InstallBundle(ctx, log, 2, own(handoff.ErrNotEndorsed), long, false, true, peers(none))
	require.ErrorIs(t, err, errNoQ3Bundle)
	require.False(t, wait, "a root that does not vote in the old epoch helps nobody by starting in it")
	require.Equal(t, time.Hour, asked.wait, "it asks for as long as it was told to")

	// it has voted, and no certificate that commits the handoff has reached it: the old epoch may need its vote again
	_, wait, err = q3InstallBundle(ctx, log, 2, own(consensus.ErrQ3EvidenceAbsent), long, true, true, peers(none))
	require.NoError(t, err)
	require.True(t, wait)
	require.Zero(t, asked.wait)
	// a refusal that says this root holds something wrong is terminal: no peer is asked, whatever the role and the switch (#1611)
	for name, tc := range map[string]struct {
		own error
	}{
		"damaged evidence": {consensus.ErrNoQ3Evidence},
		"a retained certificate that does not verify": {consensus.ErrQ3CertificateInvalid},
		"a journal that cannot be read":               {none},
	} {
		asked.wait = 0
		_, wait, err = q3InstallBundle(ctx, log, 2, own(tc.own), long, true, true, peers(none))
		require.NotErrorIs(t, err, errNoQ3Bundle, name)
		require.ErrorIs(t, err, tc.own, name)
		require.False(t, wait, name)
		require.Zero(t, asked.wait, "%s: a terminal refusal asks no peer", name)
	}
	// absence is a state, not a verdict: both of these are fetched for, whatever the role and the switch
	for name, tc := range map[string]struct {
		own             error
		voter, inSwitch bool
	}{
		"a joiner":                      {consensus.ErrQ3EvidenceAbsent, false, true},
		"without the in-process switch": {consensus.ErrQ3EvidenceAbsent, true, false},
	} {
		asked.wait = 0
		_, wait, err = q3InstallBundle(ctx, log, 2, own(tc.own), long, tc.voter, tc.inSwitch, peers(none))
		require.ErrorIs(t, err, errNoQ3Bundle, name)
		require.False(t, wait, name)
		require.Equal(t, time.Hour, asked.wait, "%s: it asks for as long as it was told to", name)
	}

	// peers that do not answer cost the start a bounded time, and the end of the process is no reason to go on
	synctest.Test(t, func(t *testing.T) {
		silent := func(ctx context.Context, _ installRetry) (q3active.Bundle, error) {
			<-ctx.Done()
			return q3active.Bundle{}, ctx.Err()
		}
		_, wait, err := q3InstallBundle(t.Context(), log, 2, own(consensus.ErrQ3EvidenceAbsent), long, true, true, silent)
		require.NoError(t, err)
		require.True(t, wait)
		stopped, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		_, wait, err = q3InstallBundle(stopped, log, 2, own(consensus.ErrQ3EvidenceAbsent), long, true, true, silent)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.False(t, wait)
	})
}

// A peer's activation is installed whatever this root's role is and whether or not it switches in process: an installation is authenticated against this
// root's own history before anything is staged, so taking it early is right for a joiner and for a root that runs in the old epoch (#1611).
func TestAPeersActivationIsInstalledWhateverTheRole(t *testing.T) {
	own := func(err error) func(context.Context, uint64) (q3active.Bundle, error) {
		return func(context.Context, uint64) (q3active.Bundle, error) { return q3active.Bundle{}, err }
	}
	served := func(context.Context, installRetry) (q3active.Bundle, error) {
		return q3active.Bundle{Candidate: []byte{7}}, nil
	}
	for name, tc := range map[string]struct{ voter, inSwitch bool }{
		"a joiner":                             {false, true},
		"a joiner without the switch":          {false, false},
		"an eligible voter without the switch": {true, false},
	} {
		b, wait, err := q3InstallBundle(context.Background(), slog.New(slog.DiscardHandler), 2, own(consensus.ErrQ3EvidenceAbsent), installRetry{}, tc.voter, tc.inSwitch, served)
		require.NoError(t, err, name)
		require.False(t, wait, name)
		require.Equal(t, []byte{7}, b.Candidate, name)
	}
}

// A terminal refusal never asks a peer, however many there are and whatever they would serve.
func TestATerminalRefusalIsNeverFetchedAround(t *testing.T) {
	for name, refusal := range map[string]error{
		"a retained certificate that does not verify": consensus.ErrQ3CertificateInvalid,
		"damaged evidence": fmt.Errorf("%w: the retained body is not the committed one", consensus.ErrNoQ3Evidence),
		"the journal":      errors.New("journal: input/output error"),
	} {
		calls := 0
		fromPeers := func(context.Context, installRetry) (q3active.Bundle, error) {
			calls++
			return q3active.Bundle{Candidate: []byte{7}}, nil
		}
		own := func(context.Context, uint64) (q3active.Bundle, error) { return q3active.Bundle{}, refusal }
		_, wait, err := q3InstallBundle(context.Background(), slog.New(slog.DiscardHandler), 2, own, installRetry{wait: time.Hour}, true, true, fromPeers)
		require.Error(t, err, name)
		require.ErrorIs(t, err, refusal, name)
		require.False(t, wait, name)
		require.Zero(t, calls, "%s: a healthy peer is not asked", name)
	}
}

// The classification is the whole decision of what a start does with its own refusal.
func TestQ3EvidenceClassification(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want q3EvidenceClass
	}{
		"this root's own evidence":                {nil, q3EvidenceHeld},
		"no committed handoff yet":                {fmt.Errorf("%w: no committed checkpoint into epoch 2", consensus.ErrQ3EvidenceAbsent), q3EvidenceAbsent},
		"the endorsement is still pending":        {fmt.Errorf("%w: epoch 2: %w", consensus.ErrQ3EvidenceAbsent, handoff.ErrNotEndorsed), q3EvidenceAbsent},
		"a certificate that does not verify":      {consensus.ErrQ3CertificateInvalid, q3EvidenceTerminal},
		"a certificate that is also absent":       {fmt.Errorf("%w: %w", consensus.ErrQ3EvidenceAbsent, consensus.ErrQ3CertificateInvalid), q3EvidenceTerminal},
		"a committed record that does not decode": {fmt.Errorf("%w: epoch 2", consensus.ErrQ3CommittedRecordInvalid), q3EvidenceTerminal},
		"a retained body that is not the one":     {fmt.Errorf("%w: the retained body is not the committed one", consensus.ErrNoQ3Evidence), q3EvidenceTerminal},
		"an unreadable journal":                   {errors.New("journal: input/output error"), q3EvidenceTerminal},
	} {
		require.Equal(t, tc.want, classifyQ3Evidence(tc.err), name)
	}
}

func TestUTBArchivedManifestPins(t *testing.T) {
	for _, tc := range []struct{ path, pin string }{
		{"../../../core/epoch/proof/testdata/utb-generation-trust-base.json", "0x59b774cd32b26a797af6afe109a4ad089d0b8313669dfd923eb32d4eb105088e"},
		{"testdata/certified-base-pin/trust-base.json", "0x702be29b9fe1d894d8c7e077fcdab5b7c60a785b851c5640ecdfa1ad14f69ee0"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			tb, err := util.ReadJsonFile(tc.path, &types.RootTrustBaseV1{})
			require.NoError(t, err)
			dir := t.TempDir()
			manifest, err := deriveUTBManifest(tc.path, dir, nil, true, q3format.Q3ConfigUTB)
			require.NoError(t, err)
			require.Equal(t, tc.pin, manifest.Derived.ProtocolConfigID)
			data, err := json.Marshal(manifest)
			require.NoError(t, err)
			file := filepath.Join(dir, "utb-manifest.json")
			require.NoError(t, os.WriteFile(file, data, 0600))
			require.NoError(t, checkUTBManifest(file))
			for _, pin := range []string{"", tc.pin} {
				cfg, err := pinnedProtocol(tb, true, true, pin)
				require.NoError(t, err)
				require.Equal(t, q3format.LeaderPolicyReputationV1, cfg.LeaderPolicy)
				require.Equal(t, tc.pin, fmt.Sprintf("0x%x", cfg.Identity()))
			}
			for _, tuple := range []func(uint64, [32]byte) q3format.ProtocolConfig{q3format.Q3ConfigUTBFinal, q3format.Q3ConfigCheckpointConsent} {
				fresh, err := q3format.ConfigOf(tb, tuple)
				require.NoError(t, err)
				_, err = pinnedProtocol(tb, true, true, fmt.Sprintf("0x%x", fresh.Identity()))
				require.Error(t, err)
			}
			_, err = runManifest(t, "--trust-base", tc.path, "--out-dir", t.TempDir())
			require.Error(t, err)
			tb.NetworkID++
			_, err = pinnedProtocol(tb, true, true, tc.pin)
			require.Error(t, err)
			_, err = pinnedProtocol(tb, true, true, "")
			require.Error(t, err)
		})
	}
}

func TestFreshUTBManifestRefusesCommittingVote(t *testing.T) {
	tb := writeGenesisTrustBase(t, t.TempDir())
	_, err := runManifest(t, "--trust-base", tb, "--out-dir", t.TempDir(), "--final-handoff-endorsement=false")
	require.Error(t, err)
	_, err = deriveUTBManifest(tb, t.TempDir(), nil, false, q3format.Q3ConfigUTB)
	require.Error(t, err)
}
