package cmd

import (
	"bytes"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/stretchr/testify/require"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	archivewiring "github.com/unicitynetwork/bft-core/evm/archive/wiring"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
	"github.com/unicitynetwork/bft-core/evm/registry/client/vrfake"
)

// removedNetwork is a validator that applied on a governed registry and was then removed for poor service; it can apply again from progress
// 1000 and UC time 2000, and the clock is before both.
func removedNetwork(t *testing.T) (*vrfake.Chain, string, uint64) {
	t.Helper()
	chain, home := appliedNetwork(t)
	id := readConfig(t, home).ID
	setClock(chain, 900, 1900)
	chain.RemoveForPoorService(id, 1000, 2000)
	return chain, home, id
}

// appliedNetwork is the applicant (identity 5) of a governed registry.
func appliedNetwork(t *testing.T) (*vrfake.Chain, string) {
	t.Helper()
	chain, home, _ := standingNetwork(t)
	chain.With(func(c *vrfake.Chain) { c.Pos.Quality = map[uint64]*vrfake.Quality{} })
	out, err := runValidator(t, home, "apply")
	require.NoError(t, err, out)
	return chain, home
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
	require.Contains(t, out, "identity 5 is an eligible applicant")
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

// A transaction still pending when the run was interrupted is waited for, also when only the node knows it, and is not sent again.
func TestAResumedReturnWaitsForItsPendingTransaction(t *testing.T) {
	for name, lose := range map[string]bool{"in the journal": false, "only at the node": true} {
		t.Run(name, func(t *testing.T) {
			chain, home, _ := removedNetwork(t)
			setClock(chain, 1000, 2000)
			start := chain.Sends()
			chain.With(func(c *vrfake.Chain) {
				c.AfterSend = func(c *vrfake.Chain, _ []byte) { c.HoldPolls = 1000 } // the delegation stays pending
			})
			out, err := runValidator(t, home, "apply", "--wait", "1s")
			require.ErrorContains(t, err, "was not mined within 1s", out)
			if lose {
				require.NoError(t, os.RemoveAll(filepath.Join(home, "vr-transactions")))
			}
			_, err = runValidator(t, home, "apply", "--wait", "1s")
			require.ErrorContains(t, err, "`ubft validator tx resolve` handles a transaction that was dropped or replaced")
			chain.With(func(c *vrfake.Chain) { c.AfterSend, c.HoldPolls = nil, 3 })
			out, err = runValidator(t, home, "apply")
			require.NoError(t, err, out)
			require.Contains(t, out, "waiting for 1 transaction(s) of 0x")
			require.Contains(t, out, "is an eligible applicant")
			require.Equal(t, [][]byte{offerSelector(), admitSelector()}, sentAfter(chain, start), "nothing is sent twice")
		})
	}
}

// --wait also bounds the first receipt read of a journaled transaction when the node does not answer it; nothing is sent then.
func TestAResumedApplyEndsWhenTheReceiptReadStalls(t *testing.T) {
	chain, home, _ := standingNetwork(t)
	chain.With(func(c *vrfake.Chain) {
		c.Pos.Quality = map[uint64]*vrfake.Quality{}
		c.AfterSend = func(c *vrfake.Chain, data []byte) { c.HideReceipts = bytes.Equal(selector(data), admitSelector()) }
	})
	_, err := runValidator(t, home, "apply", "--wait", "1s")
	require.ErrorContains(t, err, "was not mined within 1s")
	chain.With(func(c *vrfake.Chain) { c.AfterSend, c.HideReceipts = nil, false })

	node, err := url.Parse(readConfig(t, home).RPC)
	require.NoError(t, err)
	forward := httputil.NewSingleHostReverseProxy(node)
	var stalled atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if bytes.Contains(body, []byte("eth_getTransactionReceipt")) {
			stalled.Add(1)
			<-r.Context().Done()
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		forward.ServeHTTP(w, r)
	}))
	defer proxy.Close()
	sent, start := chain.Sends(), time.Now()
	out, err := runValidator(t, home, "apply", "--wait", "200ms", "--rpc", proxy.URL)
	require.ErrorContains(t, err, "not mined within 200ms, or the node did not answer", out)
	require.Less(t, time.Since(start), 15*time.Second, "far below the test's own limit")
	require.EqualValues(t, 1, stalled.Load())
	require.Equal(t, sent, chain.Sends())

	out, err = runValidator(t, home, "apply")
	require.NoError(t, err, out)
	require.Equal(t, sent+1, chain.Sends(), "only the bond was missing")
}

// When the registry does not list the identity, apply fails and says what is missing. It admits the delegation at most once per run, and only
// when exit, consent and stake are in order.
func TestApplyFailsWhenTheRegistryDoesNotListTheIdentity(t *testing.T) {
	unlisted := func(c *vrfake.Chain) { c.Pos.Quality[5] = &vrfake.Quality{Unlisted: true} }
	for name, tc := range map[string]struct {
		change func(c *vrfake.Chain)
		want   string
		sent   [][]byte
	}{
		"by the registry": {unlisted, "the registry does not list it", [][]byte{admitSelector()}},
		"stake":           {func(c *vrfake.Chain) { unlisted(c); c.MinBond = big.NewInt(2e18) }, "below the minimum bond of 2000000000000000000", nil},
		"exit":            {func(c *vrfake.Chain) { unlisted(c); c.Pos.Positions[5].RetirementRequested = true }, "it requested its exit", nil},
	} {
		t.Run(name, func(t *testing.T) {
			chain, home := appliedNetwork(t)
			chain.With(tc.change)
			for range 2 {
				sent := chain.Sends()
				out, err := runValidator(t, home, "apply")
				require.ErrorIs(t, err, errNotListed, out)
				require.ErrorContains(t, err, tc.want)
				require.NotContains(t, out, "applied: ")
				require.NotContains(t, out, "nothing to do")
				require.Equal(t, tc.sent, sentAfter(chain, sent), out)
			}
		})
	}
	t.Run("after a removal", func(t *testing.T) {
		chain, home, id := removedNetwork(t)
		setClock(chain, 1000, 2000)
		chain.With(func(c *vrfake.Chain) { c.Pos.Quality[id].Unlisted = true })
		sent := chain.Sends()
		_, err := runValidator(t, home, "apply")
		require.ErrorIs(t, err, errNotListed)
		require.Equal(t, [][]byte{offerSelector(), admitSelector()}, sentAfter(chain, sent))
	})
}

// A lost place among the applicants needs the delegation again, whether or not the identity was ever removed.
func TestADisplacedApplicantAppliesAgain(t *testing.T) {
	for name, before := range map[string]func(t *testing.T, chain *vrfake.Chain, home string){
		"never removed": func(*testing.T, *vrfake.Chain, string) {},
		"paused and resumed": func(t *testing.T, chain *vrfake.Chain, home string) {
			chain.PauseStanding(5)
			out, err := runValidator(t, home, "apply", "--resume-paused")
			require.NoError(t, err, out)
		},
		"removed and returned": func(t *testing.T, chain *vrfake.Chain, home string) {
			chain.RemoveForPoorService(5, 1000, 2000)
			out, err := runValidator(t, home, "apply")
			require.NoError(t, err, out)
		},
	} {
		t.Run(name, func(t *testing.T) {
			chain, home := appliedNetwork(t)
			before(t, chain, home)
			chain.Displace(5)
			for _, want := range [][][]byte{{admitSelector()}, nil} {
				sent := chain.Sends()
				out, err := runValidator(t, home, "apply")
				require.NoError(t, err, out)
				require.Equal(t, want, sentAfter(chain, sent), out)
			}
		})
	}
}

// An admission that lands after the state was read is not taken for a fault of the registry, and is not repeated.
func TestAnAdmissionDuringApplyIsNotARegistryFault(t *testing.T) {
	chain, home := appliedNetwork(t)
	chain.Displace(5)
	offer := vrword.Keccak([]byte("qualityOffer(uint64)"))
	chain.With(func(c *vrfake.Chain) {
		c.AfterCall = func(c *vrfake.Chain, _ common.Address, data []byte, _ common.Hash) {
			if bytes.Equal(selector(data), offer[:4]) {
				c.AfterCall = nil
				c.MoveHeadLocked(func(c *vrfake.Chain) {
					c.Pos.Quality[5].Applied = true
					c.Pos.Delegations[[2]uint64{5, 1}].NextNonce++
				})
			}
		}
	})
	sent := chain.Sends()
	_, err := runValidator(t, home, "apply")
	require.ErrorContains(t, err, "DelegationNonceMismatch")
	require.NotErrorIs(t, err, errNotListed)
	out, err := runValidator(t, home, "apply")
	require.NoError(t, err, out)
	require.Contains(t, out, "nothing to do")
	require.Equal(t, sent, chain.Sends())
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

// Without the log of the first offer the history is incomplete: whether it was paused is unknown, unless the offer is shown to be a genesis
// seat's, which has no log.
func TestAMissingFirstOfferLogIsUnknown(t *testing.T) {
	chain, home, id := removedNetwork(t)
	setClock(chain, 1000, 2000)
	drop := func() { chain.With(func(c *vrfake.Chain) { c.Logs = nil }) }
	drop()
	sent := chain.Sends()
	out, err := runValidator(t, home, "apply")
	require.ErrorContains(t, err, "no log of identity 5's first offer", out)
	require.ErrorContains(t, err, "add --resume-paused")
	require.Equal(t, sent, chain.Sends())
	out, err = runValidator(t, home, "apply", "--resume-paused")
	require.NoError(t, err, out)
	chain.RemoveForPoorService(id, 1000, 2000)
	drop()
	_, err = runValidator(t, home, "apply")
	require.ErrorContains(t, err, "no log of identity 5's offers")

	chain, home, id = removedNetwork(t)
	setClock(chain, 1000, 2000)
	chain.StandMember(id)
	chain.RemoveForPoorService(id, 1000, 2000)
	drop()
	chain.With(func(c *vrfake.Chain) { c.PrunedGenesis = true })
	_, err = runValidator(t, home, "apply")
	require.ErrorContains(t, err, "whether it is a genesis seat's could not be read")
	chain.With(func(c *vrfake.Chain) { c.PrunedGenesis = false })
	out, err = runValidator(t, home, "apply")
	require.NoError(t, err, out)
	require.Contains(t, out, "is an eligible applicant")
}

// The search reads the log window by window, and also finds the pause of the offered binding when a newer offer was staged.
func TestStandingPausedSearchesBackInWindows(t *testing.T) {
	chain, home, id := removedNetwork(t)
	setClock(chain, 1000, 2000)
	v, _ := loadHome(t, home)
	ch, err := v.dial(t.Context())
	require.NoError(t, err)
	defer ch.close()
	paused := func() (bool, error) {
		st, err := ch.vr.StandingState(t.Context(), id)
		require.NoError(t, err)
		return ch.vr.StandingPaused(t.Context(), id, st)
	}
	chain.With(func(c *vrfake.Chain) { c.Head += 25_000 })
	got, err := paused()
	require.NoError(t, err)
	require.False(t, got)

	chain.With(func(c *vrfake.Chain) {
		// a newer offer is staged, then the current one is paused: the newer one stays live until the removal
		c.StandingOffers[id][2] = c.StandingOffers[id][1]
		*c.StandingStates[id] = vrclient.StandingState{Version: 2, Nonce: 2, Current: 1, Staged: 2, FirstEligible: 1}
		c.Logs = append(c.Logs, standingLog(c, "StandingBindingOffered", id, 2))
	})
	chain.PauseCurrentStanding(id)
	chain.RemoveForPoorService(id, 1000, 2000)
	chain.With(func(c *vrfake.Chain) { c.Head += 25_000 })
	got, err = paused()
	require.NoError(t, err)
	require.True(t, got)
	_, err = runValidator(t, home, "apply")
	require.ErrorContains(t, err, "paused it on purpose")
}

func standingLog(c *vrfake.Chain, event string, id, version uint64) map[string]any {
	word := func(v uint64) common.Hash { return common.BigToHash(new(big.Int).SetUint64(v)) }
	return map[string]any{"address": c.Registry, "topics": []common.Hash{vrclient.StandingABI.Events[event].ID, word(id), word(version)}, "data": hexutil.Bytes{},
		"blockNumber": hexutil.Uint64(c.Head)}
}

// What changes between the decision and the offer is not undone: a pause, an exit or proven evidence that lands meanwhile stops it.
func TestAReturnIsNotOfferedAfterTheStateChanged(t *testing.T) {
	for name, change := range map[string]func(c *vrfake.Chain, id uint64){
		"another offer, paused": func(c *vrfake.Chain, id uint64) {
			c.StandingOffers[id][2] = c.StandingOffers[id][1]
			*c.StandingStates[id] = vrclient.StandingState{Version: 2, Nonce: 4, Current: 1, FirstEligible: 3}
		},
		"exit requested": func(c *vrfake.Chain, id uint64) { c.Pos.Positions[id].RetirementRequested = true },
		"excluded":       func(c *vrfake.Chain, id uint64) { c.Pos.Positions[id].Excluded = true },
	} {
		for at, last := range map[string]struct {
			call []byte
			n    int
		}{
			"decision":    {vrclient.VRABI.Methods["recordCursor"].ID, 1},   // the last read of the decision
			"first check": {vrclient.EvidenceABI.Methods["excluded"].ID, 2}, // the last read before the statement is built, signed and simulated
		} {
			t.Run(name+" after the "+at, func(t *testing.T) {
				chain, home, id := removedNetwork(t)
				setClock(chain, 1000, 2000)
				sent := chain.Sends()
				chain.With(func(c *vrfake.Chain) {
					c.AfterCall = func(c *vrfake.Chain, _ common.Address, data []byte, _ common.Hash) {
						if bytes.Equal(selector(data), last.call) {
							if last.n--; last.n == 0 {
								change(c, id)
							}
						}
					}
				})
				out, err := runValidator(t, home, "apply")
				require.Error(t, err, out)
				require.Regexp(t, "changed on-chain after the return was decided|the nonce is not the expected one", err.Error()) // the registry refuses a stale nonce itself
				require.Equal(t, sent, chain.Sends(), out)
			})
		}
	}
}

// A removed validator that also lost its authority recovers with a new key under the same rule: nothing is sent during the waiting period,
// and then the new binding is offered (RESUME) and its delegation admitted.
func TestRecoverOfARemovedValidatorWaitsToo(t *testing.T) {
	f := standingRecoverFixture(t)
	f.chain.RemoveForPoorService(f.id, 1000, 2000)
	setClock(f.chain, 1000, 1999)
	out, err := f.recover(t)
	require.ErrorIs(t, err, errReturnWaits, out)
	require.Zero(t, f.chain.Sends())
	setClock(f.chain, 1000, 2000)
	out, err = f.recover(t)
	require.NoError(t, err, out)
	require.Equal(t, [][]byte{offerSelector(), admitSelector()}, sentAfter(f.chain, 0))
	f.chain.With(func(c *vrfake.Chain) {
		st := c.StandingStates[f.id]
		require.EqualValues(t, 2, st.Version)
		require.Equal(t, st.Version, st.FirstEligible)
		require.Equal(t, f.want.EvmKey, c.Identities[f.id].Staged.EvmKey)
		require.True(t, c.Pos.Quality[f.id].Applied)
	})
	out, err = f.recover(t)
	require.NoError(t, err, out)
	require.Equal(t, 2, f.chain.Sends())
}

// Proven double signing is final: apply says so before anything else, also for an identity removed for poor service before, and status
// names the exit path.
func TestAnExcludedIdentityIsNotOfferedAgain(t *testing.T) {
	chain, home, id := removedNetwork(t)
	chain.With(func(c *vrfake.Chain) { c.Pos.Positions[id].Excluded = true })
	sent := chain.Sends()
	for _, clock := range []uint64{500, 5000} {
		setClock(chain, clock, clock)
		for _, args := range [][]string{{"apply"}, {"apply", "--resume-paused"}} {
			out, err := runValidator(t, home, args...)
			require.ErrorContains(t, err, "excluded for proven double signing", out)
			require.ErrorContains(t, err, "ubft validator exit")
		}
	}
	require.Equal(t, sent, chain.Sends())
}

func TestReturnAdvice(t *testing.T) {
	removed := &vrclient.QualityOfferStatus{ID: 5, Removals: 1, EligibleProgress: "1000", EligibleTime: "2000"}
	ended := &vrclient.StandingState{Version: 1, FirstEligible: 2}
	live := &vrclient.StandingState{Version: 2, FirstEligible: 2}
	require.Contains(t, returnAdvice(removed, ended, false, false, true, 900, 2000), "it can apply again from root progress 1000 and certified time 2000")
	require.Contains(t, returnAdvice(removed, ended, false, false, true, 1000, 2000), "it can apply again now")
	require.Contains(t, returnAdvice(removed, live, false, false, true, 1000, 2000), "run `ubft validator apply`", "a return stopped after the offer")
	require.Contains(t, returnAdvice(nil, ended, false, false, true, 0, 0), "--resume-paused")
	require.Contains(t, returnAdvice(&vrclient.QualityOfferStatus{}, ended, true, false, true, 0, 0), "is paused")
	require.Empty(t, returnAdvice(&vrclient.QualityOfferStatus{Removals: 1, Applied: true, Eligible: true}, live, false, false, true, 1000, 2000))
	require.Empty(t, returnAdvice(&vrclient.QualityOfferStatus{Removals: 1, ExitPending: true}, ended, false, false, true, 1000, 2000))
	require.Empty(t, returnAdvice(nil, nil, false, false, true, 0, 0))
	require.Contains(t, returnAdvice(removed, ended, false, true, true, 1000, 2000), "excluded for proven double signing")
	displaced := &vrclient.QualityOfferStatus{ID: 5}
	require.Contains(t, returnAdvice(displaced, live, false, false, true, 900, 2000), "a larger stake took its place")
	require.Empty(t, returnAdvice(displaced, live, false, false, false, 900, 2000), "no stake yet")
	require.Empty(t, returnAdvice(displaced, live, true, false, true, 900, 2000), "a member")
	require.Empty(t, returnAdvice(displaced, &vrclient.StandingState{}, false, false, true, 900, 2000), "never offered")
	require.Empty(t, returnAdvice(&vrclient.QualityOfferStatus{ID: 5, ExitPending: true}, live, false, false, true, 900, 2000))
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
	chain.With(func(c *vrfake.Chain) { c.Pos.Positions[id].Excluded = true })
	require.Contains(t, next(), "it can never be elected again")
	chain.With(func(c *vrfake.Chain) { c.Pos.Positions[id].RetirementRequested = true })
	require.Empty(t, next())
}

// A larger stake takes an applicant's place without a removal: status sends it to apply, which needs nothing more.
func TestStatusTellsADisplacedApplicantToApplyAgain(t *testing.T) {
	chain, home := appliedNetwork(t)
	v, _ := loadHome(t, home)
	ch, err := v.dial(t.Context())
	require.NoError(t, err)
	defer ch.close()
	next := func() string {
		offer, err := ch.qualityOffer(t.Context(), 5)
		require.NoError(t, err)
		r := &validatorStatusReport{Progress: 900, UcTime: 1900, Quality: &vrclient.QualityOverview{IdentityOffer: offer}}
		r.readNextStep(t.Context(), ch.vr, ch.module, 5)
		require.Empty(t, r.Unknown)
		return r.NextStep
	}
	require.Empty(t, next(), "an eligible applicant")
	chain.Displace(5)
	require.Contains(t, next(), "a larger stake took its place")

	// all places are taken: the same stake again is refused, also when it equals the smallest one, and --bond does not raise it
	chain.With(func(c *vrfake.Chain) { c.Pos.SmallestBid = big.NewInt(1e18) })
	for _, args := range [][]string{{"apply"}, {"apply", "--bond", "2000000000000000000"}} {
		sent := chain.Sends()
		out, err := runValidator(t, home, args...)
		require.ErrorContains(t, err, "IndexFull", out)
		require.Equal(t, sent, chain.Sends())
	}
	require.Contains(t, next(), "No command raises an existing bond")

	for name, smallest := range map[string]*big.Int{"a smaller applicant": big.NewInt(1e18 - 1), "a free place": nil} {
		chain.Displace(5)
		chain.With(func(c *vrfake.Chain) { c.Pos.SmallestBid = smallest })
		out, err := runValidator(t, home, "apply")
		require.NoError(t, err, name+": "+out)
		require.Empty(t, next(), name)
	}
}

// On a checkpoint volume a removed validator's shard node only follows. --follower-until-elected lets it apply again, also after an
// interruption between the offer and the delegation; without it, and for any other identity, a follower stays refused.
func TestAFollowerAppliesOnlyToReturn(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(shardnode.Snapshot{FollowOnly: true, CertifiedBase: true})
	})
	mux.HandleFunc("GET /api/v1/operator/status", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(archivewiring.OperatorStatus{StartedFrom: archivewiring.StartedFromCertifiedBase,
			FollowOnly: true, CurrentRootEpoch: 3, UTBEpoch: 3, CertifiedTipVerified: true,
			CertifiedTip: &archivewiring.BlockPin{Height: 200, Hash: common.Hash{1}.Hex()}})
	})
	shard := httptest.NewServer(mux)
	t.Cleanup(shard.Close)
	follower := shard.URL
	checkpoint := func(home string) {
		v, _ := loadHome(t, home)
		v.cfg.LocalRPC = v.cfg.RPC
		require.NoError(t, v.save())
		require.NoError(t, os.WriteFile(filepath.Join(home, "checkpoint-start.json"), []byte("{}"), 0o600))
	}
	chain, home, _ := standingNetwork(t)
	checkpoint(home)
	chain.With(func(c *vrfake.Chain) { c.Pos.Quality = map[uint64]*vrfake.Quality{} })
	out, err := runValidator(t, home, "apply", "--shard-rpc", follower, "--follower-until-elected")
	require.ErrorIs(t, err, ErrShardFollowOnly, out)
	require.Zero(t, chain.Sends())

	chain, home, id := removedNetwork(t)
	checkpoint(home)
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

	// the return is complete: nothing more to do, and the flag admits no other transaction of a follower
	out, err = runValidator(t, home, "apply", "--shard-rpc", follower, "--follower-until-elected")
	require.NoError(t, err, out)
	require.Contains(t, out, "nothing to do")
	require.Equal(t, sent+2, chain.Sends())
	chain.With(func(c *vrfake.Chain) {
		c.Pos.Delegations[[2]uint64{id, 1}].Binding.OperatorPayee = common.Address{0xdd}
	})
	_, err = runValidator(t, home, "apply", "--shard-rpc", follower, "--follower-until-elected")
	require.ErrorIs(t, err, ErrShardFollowOnly, "another delegation")
	require.Equal(t, sent+2, chain.Sends())
}
