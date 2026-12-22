package cmd

import (
	"bytes"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/evm/registry/client"
	"github.com/unicitynetwork/bft-core/evm/registry/client/vrfake"
)

// removedNetwork is a validator that applied on a governed registry and was then removed for poor service; it can apply again from progress
// 1000 and UC time 2000, and the clock is before both.
func removedNetwork(t *testing.T) (*vrfake.Chain, string, uint64) {
	t.Helper()
	chain, home, _ := standingNetwork(t)
	chain.With(func(c *vrfake.Chain) { c.Pos.Quality = map[uint64]*vrfake.Quality{} })
	out, err := runValidator(t, home, "apply")
	require.NoError(t, err, out)
	id := readConfig(t, home).ID
	setClock(chain, 900, 1900)
	chain.RemoveForPoorService(id, 1000, 2000)
	return chain, home, id
}

func setClock(chain *vrfake.Chain, progress, ucTime uint64) {
	chain.With(func(c *vrfake.Chain) { c.Progress, c.UcTime = progress, ucTime })
}

func sentAfter(chain *vrfake.Chain, n int) [][]byte {
	var out [][]byte
	chain.With(func(c *vrfake.Chain) {
		for _, data := range c.Sent[n:] {
			out = append(out, selector(data))
		}
	})
	return out
}

func offerSelector() []byte { return vrclient.StandingABI.Methods["offerStandingBinding"].ID[:4] }
func admitSelector() []byte { return vrclient.PosElectionABI.Methods["admitDelegation"].ID[:4] }

// #1741: a validator removed for poor service comes back with the same identity, keys and stake once the waiting period has passed: the
// unchanged binding is offered again (RESUME) and the unchanged delegation admitted again. Until then nothing is sent.
func TestApplyReturnsAValidatorRemovedForPoorService(t *testing.T) {
	chain, home, id := removedNetwork(t)
	sent := chain.Sends()
	for _, clock := range [][2]uint64{{900, 1900}, {1000, 1999}, {999, 2000}} { // both thresholds must pass
		setClock(chain, clock[0], clock[1])
		out, err := runValidator(t, home, "apply")
		require.ErrorIs(t, err, errReturnWaits, out)
		require.ErrorContains(t, err, "root progress 1000 and certified time 2000 (1970-01-01T00:33:20Z)")
		require.Equal(t, sent, chain.Sends())
	}

	setClock(chain, 1000, 2000)
	out, err := runValidator(t, home, "apply", "--dry-run")
	require.NoError(t, err, out)
	require.Equal(t, sent, chain.Sends())
	require.Contains(t, out, "then: admit identity 5's delegation again")

	out, err = runValidator(t, home, "apply")
	require.NoError(t, err, out)
	require.Contains(t, out, "was removed for poor service (1 so far)")
	require.Contains(t, out, "identity 5 is an applicant again")
	require.Equal(t, [][]byte{offerSelector(), admitSelector()}, sentAfter(chain, sent), "no new identity, custody or bond")
	chain.With(func(c *vrfake.Chain) {
		st := c.StandingStates[id]
		require.EqualValues(t, 2, st.Version)
		require.Equal(t, st.Version, st.FirstEligible)
		require.True(t, c.Pos.Quality[id].Applied)
		require.Len(t, c.Identities, 5)
		require.EqualValues(t, 1, c.Pos.Positions[id].OpenLots)
	})

	// again: nothing left to do; and a second removal is returned from in the same way
	out, err = runValidator(t, home, "apply")
	require.NoError(t, err, out)
	require.Equal(t, sent+2, chain.Sends())
	chain.RemoveForPoorService(id, 1500, 2500)
	_, err = runValidator(t, home, "apply")
	require.ErrorIs(t, err, errReturnWaits)
	setClock(chain, 1500, 2500)
	out, err = runValidator(t, home, "apply")
	require.NoError(t, err, out)
	require.Equal(t, sent+4, chain.Sends())
}

// A return interrupted after either transaction, with or without its receipt seen, is finished by the next run.
func TestAnInterruptedReturnIsFinishedByTheNextRun(t *testing.T) {
	hide := func(c *vrfake.Chain, _ uint64) { c.HideReceipts = true }
	for name, tc := range map[string]struct {
		at   []byte
		stop func(c *vrfake.Chain, id uint64)
		left [][]byte
	}{
		"offer mined, receipt unseen":      {offerSelector(), hide, [][]byte{admitSelector()}},
		"offer mined, delegation not sent": {offerSelector(), func(c *vrfake.Chain, id uint64) { c.Pos.Quality[id].EligibleProgress = 5000 }, [][]byte{admitSelector()}},
		"delegation mined, receipt unseen": {admitSelector(), hide, nil},
	} {
		t.Run(name, func(t *testing.T) {
			chain, home, id := removedNetwork(t)
			setClock(chain, 1000, 2000)
			chain.With(func(c *vrfake.Chain) {
				c.AfterSend = func(c *vrfake.Chain, data []byte) {
					if bytes.Equal(selector(data), tc.at) {
						tc.stop(c, id)
					}
				}
			})
			out, err := runValidator(t, home, "apply", "--wait", "2s")
			require.Error(t, err, out)
			chain.With(func(c *vrfake.Chain) {
				c.AfterSend, c.HideReceipts, c.Pos.Quality[id].EligibleProgress = nil, false, 1000
			})
			sent := chain.Sends()
			out, err = runValidator(t, home, "apply")
			require.NoError(t, err, out)
			require.Equal(t, tc.left, sentAfter(chain, sent), out)
			chain.With(func(c *vrfake.Chain) { require.True(t, c.Pos.Quality[id].Applied, out) })
			out, err = runValidator(t, home, "apply")
			require.NoError(t, err, out)
			require.Equal(t, sent+len(tc.left), chain.Sends())
		})
	}
}

// A pause by the owner or a duty key is undone only with --resume-paused, also when the network then removed the silent validator, and
// whenever the endpoint cannot say whether there was one.
func TestApplyResumesAPauseOnlyWithTheFlag(t *testing.T) {
	for name, tc := range map[string]struct {
		end  func(chain *vrfake.Chain, id uint64)
		want string
		txs  int
	}{
		"paused": {func(chain *vrfake.Chain, id uint64) { chain.PauseStanding(id) }, "not by a removal for poor service", 1},
		"paused, then removed": {func(chain *vrfake.Chain, id uint64) {
			chain.PauseStanding(id)
			chain.RemoveForPoorService(id, 1000, 2000)
		}, "paused it on purpose", 2},
		"removed, logs unavailable": {func(chain *vrfake.Chain, id uint64) {
			chain.RemoveForPoorService(id, 1000, 2000)
			chain.With(func(c *vrfake.Chain) { c.NoLogs = true })
		}, "could not be read", 2},
	} {
		t.Run(name, func(t *testing.T) {
			chain, home, _ := standingNetwork(t)
			chain.With(func(c *vrfake.Chain) { c.Pos.Quality = map[uint64]*vrfake.Quality{} })
			out, err := runValidator(t, home, "apply")
			require.NoError(t, err, out)
			id := readConfig(t, home).ID
			setClock(chain, 1000, 2000)
			tc.end(chain, id)
			sent := chain.Sends()
			out, err = runValidator(t, home, "apply")
			require.ErrorContains(t, err, tc.want, out)
			require.ErrorContains(t, err, "add --resume-paused")
			require.Equal(t, sent, chain.Sends())
			out, err = runValidator(t, home, "apply", "--resume-paused")
			require.NoError(t, err, out)
			require.Len(t, sentAfter(chain, sent), tc.txs, out)
			chain.With(func(c *vrfake.Chain) {
				require.Equal(t, c.StandingStates[id].Version, c.StandingStates[id].FirstEligible)
			})
		})
	}
}

// Only the unchanged binding returns: another payee or key stays a key change, and an identity that is leaving stays away.
func TestAReturnNeedsTheSameKeysAndNoExit(t *testing.T) {
	chain, home, id := removedNetwork(t)
	setClock(chain, 1000, 2000)
	sent := chain.Sends()
	v, _ := loadHome(t, home)
	payee := v.cfg.Payee
	v.cfg.Payee = common.Address{0xdd}.Hex()
	require.NoError(t, v.save())
	out, err := runValidator(t, home, "apply", "--resume-paused")
	require.ErrorContains(t, err, "is for another binding than this configuration's", out)
	v.cfg.Payee = payee
	require.NoError(t, v.save())
	chain.With(func(c *vrfake.Chain) { c.Pos.Positions[id].RetirementRequested = true })
	out, err = runValidator(t, home, "apply", "--resume-paused")
	require.ErrorContains(t, err, "requested its exit", out)
	require.Equal(t, sent, chain.Sends())
}

func TestStandingPausedReadsTheLogInBoundedWindows(t *testing.T) {
	chain, home, id := removedNetwork(t)
	setClock(chain, 1000, 2000)
	chain.With(func(c *vrfake.Chain) { c.Logs = nil })
	out, err := runValidator(t, home, "apply")
	require.NoError(t, err, out) // version 1 without a log is a genesis seat's
	chain.RemoveForPoorService(id, 1000, 2000)
	chain.With(func(c *vrfake.Chain) { c.Logs = nil })
	_, err = runValidator(t, home, "apply")
	require.ErrorContains(t, err, "the endpoint has no log of identity 5's offer 2")
}

func TestReturnAdvice(t *testing.T) {
	removed := &vrclient.QualityOfferStatus{ID: 5, Removals: 1, EligibleProgress: "1000", EligibleTime: "2000"}
	ended := &vrclient.StandingState{Version: 1, FirstEligible: 2}
	live := &vrclient.StandingState{Version: 2, FirstEligible: 2}
	require.Contains(t, returnAdvice(removed, ended, false, 900, 2000), "it can apply again from root progress 1000 and certified time 2000")
	require.Contains(t, returnAdvice(removed, ended, false, 1000, 2000), "it can apply again now")
	require.Contains(t, returnAdvice(removed, live, false, 1000, 2000), "run `ubft validator apply`", "a return stopped after the offer")
	require.Contains(t, returnAdvice(nil, ended, false, 0, 0), "--resume-paused")
	require.Contains(t, returnAdvice(&vrclient.QualityOfferStatus{}, ended, true, 0, 0), "is paused")
	require.Empty(t, returnAdvice(&vrclient.QualityOfferStatus{Removals: 1, Applied: true, Eligible: true}, live, false, 1000, 2000))
	require.Empty(t, returnAdvice(&vrclient.QualityOfferStatus{Removals: 1, ExitPending: true}, ended, false, 1000, 2000))
	require.Empty(t, returnAdvice(nil, nil, false, 0, 0))
}

// status tells a removed validator from when and how it returns, and an identity that is leaving nothing.
func TestStatusTellsARemovedValidatorHowToReturn(t *testing.T) {
	chain, home, id := removedNetwork(t)
	v, _ := loadHome(t, home)
	ch, err := v.dial(t.Context())
	require.NoError(t, err)
	defer ch.close()
	offer, err := ch.qualityOffer(t.Context(), id)
	require.NoError(t, err)
	next := func() string {
		r := &validatorStatusReport{Progress: 900, UcTime: 1900, Quality: &vrclient.QualityOverview{IdentityOffer: offer}}
		r.readNextStep(t.Context(), ch.vr, ch.module, id)
		require.Empty(t, r.Unknown)
		return r.NextStep
	}
	require.Contains(t, next(), "it can apply again from root progress 1000 and certified time 2000")
	chain.With(func(c *vrfake.Chain) { c.Pos.Positions[id].RetirementRequested = true })
	require.Empty(t, next())
}

// On a checkpoint volume a removed validator's shard node only follows. --follower-until-elected lets it apply again, also after an
// interruption between the offer and the delegation; without it, and for any other identity, a follower stays refused.
func TestAFollowerAppliesOnlyToReturn(t *testing.T) {
	follower := healthServer(t, followOnly).URL
	chain, home, _ := standingNetwork(t)
	chain.With(func(c *vrfake.Chain) { c.Pos.Quality = map[uint64]*vrfake.Quality{} })
	out, err := runValidator(t, home, "apply", "--shard-rpc", follower, "--follower-until-elected")
	require.ErrorIs(t, err, ErrShardFollowOnly, out)
	require.Zero(t, chain.Sends())

	chain, home, id := removedNetwork(t)
	setClock(chain, 1000, 2000)
	sent := chain.Sends()
	out, err = runValidator(t, home, "apply", "--shard-rpc", follower)
	require.ErrorIs(t, err, ErrShardFollowOnly, out)
	require.Equal(t, sent, chain.Sends())
	chain.With(func(c *vrfake.Chain) {
		c.AfterSend = func(c *vrfake.Chain, _ []byte) { c.Pos.Quality[id].EligibleProgress = 5000 }
	})
	out, err = runValidator(t, home, "apply", "--shard-rpc", follower, "--follower-until-elected")
	require.ErrorIs(t, err, errReturnWaits, out)
	require.Equal(t, [][]byte{offerSelector()}, sentAfter(chain, sent))
	chain.With(func(c *vrfake.Chain) { c.AfterSend, c.Pos.Quality[id].EligibleProgress = nil, 1000 })
	out, err = runValidator(t, home, "apply", "--shard-rpc", follower, "--follower-until-elected")
	require.NoError(t, err, out)
	require.Equal(t, [][]byte{offerSelector(), admitSelector()}, sentAfter(chain, sent))
}
