package shardnode

import (
	"context"
	"crypto"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	testcertificates "github.com/unicitynetwork/bft-core/internal/testutils/certificates"
	testtrustbase "github.com/unicitynetwork/bft-core/internal/testutils/trustbase"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

type timedCertificationVote struct {
	at  time.Time
	req *certification.BlockCertificationRequest
}

type timedCertificationSubmitter chan timedCertificationVote

func (s timedCertificationSubmitter) Submit(_ context.Context, req *certification.BlockCertificationRequest) error {
	s <- timedCertificationVote{at: time.Now(), req: req}
	return nil
}

// Use a root that signs a UC as soon as both valid shard votes arrive. This keeps the root's
// own consensus cadence out of the measured interval while exercising authenticated UC delivery,
// leader and follower signing, and certified block application.
func TestShardCertifiedBlockInterval(t *testing.T) {
	for _, delay := range []time.Duration{0, time.Second} {
		t.Run(delay.String(), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			rootSigner, err := abcrypto.NewInMemorySecp256K1Signer()
			require.NoError(t, err)
			tb := testtrustbase.NewTrustBase(t, rootSigner).(*types.RootTrustBaseV1)
			conf := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: authPartitionID, T2Timeout: 5 * time.Second}
			if delay > 0 {
				conf.PartitionParams = map[string]string{MinCertifiedBlockIntervalParam: delay.String()}
			}
			confHash, err := conf.Hash(crypto.SHA256)
			require.NoError(t, err)
			interval, err := MinCertifiedBlockInterval(conf)
			require.NoError(t, err)
			wait, err := certificationWait(interval, conf.T2Timeout)
			require.NoError(t, err)

			type shard struct {
				client   *BFTClient
				exec     *seqExecutor
				votes    timedCertificationSubmitter
				verifier abcrypto.Verifier
			}
			const leader = "leader"
			disseminator := NewLoopbackDisseminator()
			shards := make([]shard, 0, 2)
			for _, id := range []string{leader, "follower"} {
				signer, err := abcrypto.NewInMemorySecp256K1Signer()
				require.NoError(t, err)
				verifier, err := signer.Verifier()
				require.NoError(t, err)
				exec, votes := newSeqExecutor(), make(timedCertificationSubmitter, 1)
				round := NewRound(id, conf.PartitionID, conf.ShardID, exec, disseminator, signer, votes, nil)
				client := &BFTClient{partitionID: conf.PartitionID, shardConfHash: confHash,
					nodeID: id, trustBaseStore: stubTrustBaseStore{tb: tb}, driver: round}
				if wait > 0 {
					round.certificationInterval = &certificationInterval{wait: wait}
					client.observeCertification = round.observeCertification
				}
				shards = append(shards, shard{client: client, exec: exec, votes: votes, verifier: verifier})
			}

			zero := make([]byte, 32)
			ir := &types.InputRecord{Version: 1, SummaryValue: []byte{}, Timestamp: 1}
			var lastCertifiedAt time.Time
			for rootRound := uint64(1); rootRound <= 3; rootRound++ {
				tr := certification.TechnicalRecord{Round: rootRound, Leader: leader, StatHash: zero, FeeHash: zero}
				trHash, err := tr.Hash()
				require.NoError(t, err)
				uc := testcertificates.CreateUnicityCertificate(t, rootSigner, ir, conf, rootRound, zero, trHash)
				certifiedAt := time.Now()
				if rootRound == 3 {
					gap := certifiedAt.Sub(lastCertifiedAt)
					t.Logf("consecutive certified execution block gap: %s", gap)
					if wait > 0 {
						require.GreaterOrEqual(t, gap, time.Second)
					} else {
						require.Less(t, gap, time.Second)
					}
				}
				lastCertifiedAt = certifiedAt

				shards[0].exec.addEntries([]byte("next execution block"))
				errs := make(chan error, len(shards))
				for _, s := range shards {
					go func() {
						cr := &certification.CertificationResponse{Partition: conf.PartitionID, Technical: tr, UC: *uc}
						batch, _ := s.client.coalesceBufferedCertificationResponses(ctx, cr, nil)
						errs <- s.client.handleCertificationResponse(ctx, batch[0].(*certification.CertificationResponse))
					}()
				}
				for range shards {
					require.NoError(t, <-errs)
				}
				require.Len(t, shards[0].votes, 1, "leader signed")
				require.Len(t, shards[1].votes, 1, "follower signed")
				leaderVote := <-shards[0].votes
				followerVote := <-shards[1].votes
				require.NoError(t, leaderVote.req.IsValid(shards[0].verifier))
				require.NoError(t, followerVote.req.IsValid(shards[1].verifier))
				require.Equal(t, leaderVote.req.InputRecord, followerVote.req.InputRecord)
				if wait > 0 {
					require.GreaterOrEqual(t, leaderVote.at.Sub(certifiedAt), time.Second)
					require.GreaterOrEqual(t, followerVote.at.Sub(certifiedAt), time.Second)
				}
				ir = leaderVote.req.InputRecord
				require.NotEmpty(t, ir.BlockHash)
			}
			for _, s := range shards {
				head, err := s.exec.Head(ctx)
				require.NoError(t, err)
				require.EqualValues(t, 2, head.Number, "both execution blocks were certified and applied")
			}
		})
	}
}
