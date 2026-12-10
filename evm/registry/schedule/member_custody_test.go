package vrschedule

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/evm/registry/handoff"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
)

// fakeCustody is a root key in signer custody: it records the order of the member's calls against the staging hook.
type fakeCustody struct {
	self     string
	signer   abcrypto.Signer
	admitted error
	calls    *[]string
}

func (c fakeCustody) PublicKey() []byte {
	v, _ := c.signer.Verifier()
	k, _ := v.MarshalPublicKey()
	return k
}

func (c fakeCustody) Admitted() error { return c.admitted }

func (c fakeCustody) Readiness(a vrhandoff.Assembly, attempt uint64, body q3format.BodyV3, trustBase []byte, cs []vrhandoff.SupportCommitment, _ bool) (vrhandoff.Readiness, error) {
	*c.calls = append(*c.calls, "readiness")
	if c.admitted != nil {
		return vrhandoff.Readiness{}, c.admitted
	}
	return vrhandoff.SignReadiness(vrhandoff.Intent{Attempt: attempt}, a, body, c.self, trustBase, cs, c.signer)
}

func (c fakeCustody) Commitment(network uint64, s vrhandoff.SupportCommitment) (vrhandoff.SupportCommitment, error) {
	msg, err := s.SignedBytes()
	if err != nil {
		return s, err
	}
	s.Sig, err = c.signer.SignBytes(msg)
	return s, err
}

// A successor whose root key is in custody stages the exact candidate before it asks the custody for a readiness, and re-offers a saved
// readiness only while the custody's readiness admission holds (review P2: stage the exact candidate before any receipt is issued or
// re-offered).
func TestACustodyMemberStagesBeforeItsReadinessAndReoffersOnlyWhenAdmitted(t *testing.T) {
	w := newWorld(t)
	s := w.swarm(t, nil)
	joiner := w.Members[5].Root
	x := w.Members[5]
	var calls []string
	custody := &fakeCustody{self: joiner, signer: x.RK.Signer, calls: &calls}
	svc := NewService(ServiceConfig{Self: joiner, Signer: x.RK.Signer, Send: func(msg Message) { s.record(joiner, msg) }})
	m, err := NewMember(svc, MemberConfig{Self: joiner, Custody: custody, EVMSigner: x.EK.Signer, Path: s.paths[joiner],
		Send: func(msg Message) { s.record(joiner, msg) }, Stage: func(Staged) error { calls = append(calls, "stage"); return nil }})
	require.NoError(t, err)
	s.svcs[joiner], s.members[joiner] = svc, m
	_, err = NewMember(svc, MemberConfig{Self: joiner, Custody: custody, RootSigner: x.RK.Signer, Path: s.paths[joiner]})
	require.ErrorIs(t, err, ErrMember, "exactly one of a root key and custody")

	s.update(0)
	s.run(t)
	require.NotEmpty(t, readFile(t, s.paths[joiner]).Intents[0].Views[0].Readiness, "the custody issued the readiness")
	require.GreaterOrEqual(t, len(calls), 2)
	require.Equal(t, []string{"stage", "readiness"}, calls[:2], "the exact candidate is staged before the readiness is issued")

	// a restarted member with a closed admission holds its saved readiness back
	custody.admitted = errors.New("gate closed")
	svc2 := NewService(ServiceConfig{Self: joiner, Signer: x.RK.Signer, Send: func(msg Message) { s.record(joiner, msg) }})
	m2, err := NewMember(svc2, MemberConfig{Self: joiner, Custody: custody, EVMSigner: x.EK.Signer, Path: s.paths[joiner],
		Send: func(msg Message) { s.record(joiner, msg) }, Stage: func(Staged) error { calls = append(calls, "stage"); return nil }})
	require.NoError(t, err)
	donor, _ := s.svcs[w.Members[1].Root].Stage(w.d, 0)
	svc2.Update(w.committed(0))
	for _, msg := range donor.Offers() {
		if msg.Readiness == nil {
			_, _, _ = svc2.Offer("peer", msg)
		}
	}
	s.bus = nil
	require.NoError(t, m2.Step())
	for _, b := range s.bus {
		require.Nil(t, b.m.Readiness, "no readiness is re-offered while the admission does not hold")
	}
	custody.admitted = nil
	require.NoError(t, m2.Step())
	var reoffered bool
	for _, b := range s.bus {
		reoffered = reoffered || b.m.Readiness != nil
	}
	require.True(t, reoffered, "re-offered once the admission holds")
}
