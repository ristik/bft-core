package configuredadmission

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/shardnode"
)

// A client that restarted alone stays unadmitted, and answers SYNCING to every import, until the node admits its head (bft-core#843). Every path
// that hands fetched blocks to it has to do that, not only the replay from the journal (bft-core#1491: the follower stood still when its
// execution client was restarted while the shard node ran on, until the shard node was restarted too).
func TestFetchedBlocksReadmitTheHeadOfARestartedClient(t *testing.T) {
	// the client holds 0..3 and is level with the journal; blocks 4 and 5 are certified meanwhile
	setup := func(t *testing.T) (*prefixNet, *ExecutionRecovery, *restartedExecutor) {
		p := newPrefixNet(t, 5, 3)
		r, e := p.restarted(3)
		r.Store, r.JournalLimits = p.served.Store, p.served.Limits
		return p, r, e
	}
	t.Run("from a peer", func(t *testing.T) {
		p, r, e := setup(t)
		r.Providers = []peer.ID{"provider"}
		r.fetch = func(ctx context.Context, _ peer.ID, req shardnode.JournalFetchRequest) ([]shardnode.JournalFetchEntry, error) {
			return p.served.FetchJournal(ctx, req)
		}
		require.NoError(t, r.fetchFromPeers(context.Background(), p.refs[3], p.refs[5].Hash, false, nil))
		require.Equal(t, []string{"verify 4", "admit", "verify 4", "verify 5"}, e.events, "the refused import is followed by the admission, then the same import")
		require.Equal(t, p.refs[5], e.head)
	})
	t.Run("from the archive", func(t *testing.T) {
		p, r, e := setup(t)
		require.NoError(t, r.fetchFromPeers(context.Background(), p.refs[3], p.refs[5].Hash, false, nil))
		require.Equal(t, []string{"verify 4", "admit", "verify 4", "verify 5"}, e.events)
		require.Equal(t, p.refs[5], e.head)
	})
	t.Run("combined import readmits the parent before fresh verification", func(t *testing.T) {
		p, r, e := setup(t)
		combined := &combinedRestartedExecutor{restartedExecutor: e}
		r.Executor = combined
		require.NoError(t, r.fetchFromPeers(t.Context(), p.refs[3], p.refs[5].Hash, false, nil))
		require.Equal(t, []string{"verify fetched 4", "admit", "verify 4", "verify fetched 5"}, e.events)
		require.Equal(t, []shardnode.BlockRef{p.refs[3]}, combined.admittedHeads)
		require.Equal(t, p.refs[5], e.head)
	})
	t.Run("combined import retains the admission failure during retries", func(t *testing.T) {
		p, r, e := setup(t)
		combined := &combinedRestartedExecutor{restartedExecutor: e}
		r.Executor = combined
		r.Limits.Retries = DefaultRecoveryLimits().Retries
		e.admitErr = errMismatchForRestart
		e.syncingErr = errors.New("connection reset during ordinary Verify")
		err := r.fetchFromPeers(t.Context(), p.refs[3], p.refs[5].Hash, false, nil)
		require.ErrorIs(t, err, ErrRecoveryUnavailable)
		require.ErrorContains(t, err, errMismatchForRestart.Error())
		require.ErrorContains(t, err, e.syncingErr.Error())
		require.Equal(t, []string{"verify fetched 4", "admit", "verify 4", "verify 4", "verify 4"}, e.events)
		require.Equal(t, []shardnode.BlockRef{p.refs[3]}, combined.admittedHeads)
		require.Empty(t, e.forkchoice)
	})
	t.Run("a client that was not restarted is not asked", func(t *testing.T) {
		p, r, e := setup(t)
		e.admitted = true
		require.NoError(t, r.fetchFromPeers(context.Background(), p.refs[3], p.refs[5].Hash, false, nil))
		require.Zero(t, e.admitCall)
		require.Equal(t, []string{"verify 4", "verify 5"}, e.events)
	})
	t.Run("a client that cannot be admitted is retried later, nothing moves, no import repeats", func(t *testing.T) {
		p, r, e := setup(t)
		e.admitErr = errMismatchForRestart
		err := r.fetchFromPeers(context.Background(), p.refs[3], p.refs[5].Hash, false, nil)
		require.ErrorIs(t, err, ErrRecoveryUnavailable)
		require.ErrorContains(t, err, errMismatchForRestart.Error(), "the cause stays in the message")
		require.False(t, r.Terminal(err))
		require.Equal(t, []string{"verify 4", "admit"}, e.events, "one admission, no second import on an unadmitted client")
		require.Empty(t, e.forkchoice)
		require.Equal(t, p.refs[3], e.head)
		// the next call admits and takes the blocks
		e.admitErr = nil
		require.NoError(t, r.fetchFromPeers(context.Background(), p.refs[3], p.refs[5].Hash, false, nil))
		require.Equal(t, p.refs[5], e.head)
	})
	t.Run("with the production retry count the cause of the failed admission stays", func(t *testing.T) {
		p, r, e := setup(t)
		r.Limits.Retries = DefaultRecoveryLimits().Retries
		require.Equal(t, 3, r.Limits.Retries, "the production setting")
		e.admitErr = errMismatchForRestart
		err := r.fetchFromPeers(context.Background(), p.refs[3], p.refs[5].Hash, false, nil)
		require.ErrorIs(t, err, ErrRecoveryUnavailable)
		require.ErrorContains(t, err, errMismatchForRestart.Error(), "not the plain SYNCING of the last retry")
		require.Equal(t, 1, e.admitCall, "one admission per import, not one per retry")
		require.Empty(t, e.forkchoice)
		e.admitErr = nil
		require.NoError(t, r.fetchFromPeers(context.Background(), p.refs[3], p.refs[5].Hash, false, nil))
		require.Equal(t, p.refs[5], e.head)
	})
	t.Run("a SYNCING that comes with an error is not an unadmitted client", func(t *testing.T) {
		p, r, e := setup(t)
		e.syncingErr = errors.New("a connection reset")
		_ = r.fetchFromPeers(context.Background(), p.refs[3], p.refs[5].Hash, false, nil)
		require.Zero(t, e.admitCall)
	})
	t.Run("an executor without a paired client is not asked", func(t *testing.T) {
		p, r, e := setup(t)
		e.pair = false
		require.NoError(t, r.fetchFromPeers(context.Background(), p.refs[3], p.refs[5].Hash, false, nil))
		require.Zero(t, e.admitCall)
	})
	t.Run("a long archive catch-up", func(t *testing.T) {
		p := newPrefixNet(t, 7, 6)
		r, e := p.restarted(1)
		r.Store, r.JournalLimits = p.served.Store, p.served.Limits
		r.ArchiveCatchUp = &fakeCatchUp{net: p}
		// the call that takes the first page may still report the gap (ErrRecoveryUnavailable naming the height); what matters is that the
		// client was admitted and took the page
		_ = r.catchUpPage(context.Background(), p.refs[1], p.refs[6].Hash, nil, false)
		require.GreaterOrEqual(t, e.admitCall, 1)
		require.Equal(t, p.refs[7], e.head)
	})
}

type combinedRestartedExecutor struct {
	*restartedExecutor
	admittedHeads []shardnode.BlockRef
}

func (e *combinedRestartedExecutor) VerifyFetched(ctx context.Context, b shardnode.Block, p shardnode.RoundParams) (shardnode.Status, error, error) {
	e.events = append(e.events, fmt.Sprintf("verify fetched %d", b.Number))
	if e.pair && !e.admitted {
		return shardnode.StatusSyncing, nil, nil
	}
	status, err := e.verifyImport(ctx, b, p)
	return status, err, nil
}

func (e *combinedRestartedExecutor) AdmitHead(ctx context.Context) error {
	e.admittedHeads = append(e.admittedHeads, e.head)
	return e.restartedExecutor.AdmitHead(ctx)
}

var errMismatchForRestart = errorString("the retained root input is not this node's derivation")

type errorString string

func (e errorString) Error() string { return string(e) }
