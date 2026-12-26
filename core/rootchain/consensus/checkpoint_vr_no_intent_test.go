package consensus

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
	backoff "github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// boundViewHead is a committed head whose VR state carries a bound view, as a HandoffView commit leaves it until the attempt changes.
type boundViewHead struct {
	control *handoffstate.ControlState
}

func (h boundViewHead) CommittedControl() (*handoffstate.ControlState, uint64) { return h.control, 0 }
func (h boundViewHead) CertifiedEVMHead([]byte) ([32]byte, [32]byte, bool) {
	return [32]byte{0x0a}, [32]byte{0x0b}, true
}
func (h boundViewHead) CommittedVRQuery() (storage.VRIntentQuery, bool, error) {
	return storage.VRIntentQuery{Control: h.control, Epoch: 8, Round: 3417,
		Root: func() (storage.VRRootFacts, error) { return storage.VRRootFacts{}, nil }}, true, nil
}
func (h boundViewHead) Duties(*storage.CustodyFacts, *storage.VRObservation) (storage.Duties, error) {
	return storage.Duties{}, nil
}

// noIntent derives no intent; absent is what its committed evidence shows.
type noIntent struct {
	absent bool
	asked  *int
}

func (noIntent) Intent(storage.VRIntentQuery) (storage.VRIntent, bool, error) {
	return storage.VRIntent{}, false, nil
}

func (n noIntent) IntentCached(q storage.VRIntentQuery) (storage.VRIntent, bool, error) {
	return n.Intent(q)
}
func (n noIntent) IntentAbsent(storage.VRIntentQuery) bool {
	*n.asked++
	return n.absent
}

// intentsOnly is a VR intent service without the committed absence check.
type intentsOnly struct{}

func (intentsOnly) Intent(storage.VRIntentQuery) (storage.VRIntent, bool, error) {
	return storage.VRIntent{}, false, nil
}

func (i intentsOnly) IntentCached(q storage.VRIntentQuery) (storage.VRIntent, bool, error) {
	return i.Intent(q)
}

// derivable derives an intent with a source. Like a standing-consent intent it carries no PoP request: the result is the source's.
type derivable struct{ asked *int }

func (derivable) Intent(storage.VRIntentQuery) (storage.VRIntent, bool, error) {
	return storage.VRIntent{AnchorRound: 3230, Result: [32]byte{0x0c}}, true, nil
}

func (d derivable) IntentCached(q storage.VRIntentQuery) (storage.VRIntent, bool, error) {
	return d.Intent(q)
}
func (d derivable) IntentAbsent(storage.VRIntentQuery) bool {
	*d.asked++
	return true
}

func boundViewState(t *testing.T, staged bool) *handoffstate.ControlState {
	t.Helper()
	s := rootregistry.RootState{Backoff: backoff.HandoffBackoff{Epoch: 8, N: 4, Intent: bytes.Repeat([]byte{0x0d}, 32), LastView: 1},
		OpenUCTime: 1797107000, Acknowledged: [32]byte{0xd3}}
	if staged {
		s.StagedBody, s.StagedResult = [32]byte{0x02}, [32]byte{0x03}
	}
	raw, err := s.Encode()
	require.NoError(t, err)
	return &handoffstate.ControlState{VR: raw}
}

// The live checkpoint gate's epoch-8 closure: a HandoffView bound an intent, the intent then stopped being derivable, and every root
// derived none. The replacement followed the head with every record consumed, yet its VR duty asked for the source of an intent no root
// derives, until the next epoch cleared the view's time. The committed proof that no intent is derivable completes the duty; an
// unavailable or source-dependent answer, and a staged primary, do not.
func TestCheckpointVRDutyFollowsABoundViewWhoseIntentIsNotDerivable(t *testing.T) {
	head := boundViewHead{control: boundViewState(t, false)}
	duty := func(intents storage.VRIntents) storage.DutyStatus {
		source, none := vrObservationAt(head, intents)
		return storage.VRDuty(head.control.VR, &storage.VRObservation{Source: source, NoIntent: none})
	}

	got := duty(intentsOnly{})
	require.Equal(t, storage.DutyMissing, got.State, "a service that cannot prove the absence leaves the duty to the source")

	asked := 0
	got = duty(noIntent{absent: true, asked: &asked})
	require.Equal(t, storage.DutyReconstructed, got.State, got.Detail)
	require.Contains(t, got.Detail, "not derivable over the committed state")
	require.Equal(t, 1, asked)

	got = duty(noIntent{absent: false, asked: &asked})
	require.Equal(t, storage.DutyMissing, got.State, "no intent without committed proof (unavailable or source-dependent) stays missing")
	require.Contains(t, got.Detail, "the open intent's first certified publication is not established")

	asked = 0
	got = duty(derivable{asked: &asked})
	require.Equal(t, storage.DutyReconstructed, got.State, got.Detail)
	require.NotContains(t, got.Detail, "not derivable")
	require.Zero(t, asked, "a derivable intent is judged by its source alone")

	staged := boundViewHead{control: boundViewState(t, true)}
	source, none := vrObservationAt(staged, noIntent{absent: true, asked: &asked})
	require.Nil(t, source)
	require.False(t, none, "a staged primary is never satisfied by an absent intent")
}
