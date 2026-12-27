package shardnode_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/core/shardnode/executortest"
	"github.com/unicitynetwork/bft-core/core/steptrace"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

type slowSeal struct {
	*executortest.Fake
	wait time.Duration
}

func (s *slowSeal) Seal(ctx context.Context, id shardnode.BuildID) (shardnode.Block, error) {
	time.Sleep(s.wait)
	return s.Fake.Seal(ctx, id)
}

// A round that waits for the execution client to seal the block is logged once, with the wait in that phase; a quick one is not.
func TestSlowRoundNamesThePhase(t *testing.T) {
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	exec := &slowSeal{Fake: executortest.New()}
	sub := &recordingSubmitter{}
	var buf bytes.Buffer
	r := shardnode.NewRound("node-1", types.PartitionID(8), types.ShardID{}, exec, shardnode.NewLoopbackDisseminator(), signer, sub,
		slog.New(slog.NewTextHandler(&buf, nil)))
	slow := func() (lines []string) {
		for _, l := range strings.Split(buf.String(), "\n") {
			if strings.Contains(l, `msg="`+steptrace.Message+`"`) {
				lines = append(lines, l)
			}
		}
		return lines
	}

	require.NoError(t, r.HandleCertificate(context.Background(), genesisUC(1000), tr(1, 0, "node-1")))
	require.Empty(t, slow(), "a quick round is not logged")

	exec.wait = steptrace.Threshold + 50*time.Millisecond
	require.NoError(t, r.HandleCertificate(context.Background(), certifyFrom(sub.last(t), 2, 1000), tr(2, 0, "node-1")))
	got := slow()
	require.Len(t, got, 1)
	require.Contains(t, got[0], "step=certificate")
	require.Regexp(t, `sealBlockMs=[2-9]\d\d `, got[0])
	require.Contains(t, got[0], "restMs=")
}
