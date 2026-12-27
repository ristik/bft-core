package consensus

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-core/core/steptrace"
	testnetwork "github.com/unicitynetwork/bft-core/internal/testutils/network"
)

type slowTimeoutCertStore struct {
	storage.BoltDB
	wait *time.Duration
}

func (s slowTimeoutCertStore) WriteTC(tc *drctypes.TimeoutCert) error {
	time.Sleep(*s.wait)
	return s.BoltDB.WriteTC(tc)
}

// The work a timeout vote causes before the leader's build is that step's own phase, not the build's queued time.
func TestSlowTimeoutCertificateIsNotCountedAsQueued(t *testing.T) {
	var wait time.Duration
	mockNet := testnetwork.NewRootMockNetwork()
	cm, _, _ := initConsensusManagerOver(t, mockNet, func(db storage.BoltDB) PersistentStore { return slowTimeoutCertStore{BoltDB: db, wait: &wait} })
	t.Cleanup(cm.pacemaker.Stop)
	cm.pacemaker.Reset(context.Background(), cm.blockStore().GetHighQc().GetRound(), nil, nil)
	var buf bytes.Buffer
	cm.log = slog.New(slog.NewTextHandler(&buf, nil))

	cm.onLocalTimeout(context.Background())
	vote := testutils.MockAwaitMessage[*abdrc.TimeoutMsg](t, mockNet, network.ProtocolRootTimeout)
	wait = steptrace.Threshold + 50*time.Millisecond
	cm.waited = 5 * time.Millisecond
	require.NoError(t, cm.onTimeoutMsg(context.Background(), vote))

	var lines []string
	for _, l := range strings.Split(buf.String(), "\n") {
		if strings.Contains(l, `msg="`+steptrace.Message+`"`) {
			lines = append(lines, l)
		}
	}
	require.Len(t, lines, 1, "only the timeout vote's step was slow")
	require.Contains(t, lines[0], "step=timeoutVote")
	require.Contains(t, lines[0], "queuedMs=5 ")
	require.Regexp(t, `certificateMs=[2-9]\d\d `, lines[0])

	// a vote of that round that waited behind it changes nothing, so its wait is not logged
	buf.Reset()
	cm.waited = time.Second
	require.ErrorIs(t, cm.onTimeoutMsg(context.Background(), vote), errStaleTimeoutVote)
	require.NotContains(t, buf.String(), steptrace.Message)
}
