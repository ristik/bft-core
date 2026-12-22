package rootchain

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"sync"

	"github.com/libp2p/go-libp2p/core/peer"
	"go.opentelemetry.io/otel/metric"

	"github.com/unicitynetwork/bft-core/core/logger"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/observability"
	"github.com/unicitynetwork/bft-go-base/types"
)

const responsesPerSubscription = 2

type Subscriptions struct {
	mu     sync.RWMutex
	subs   map[partitionShard]map[peer.ID]int
	shards map[partitionShard]types.ShardID // the shard identifier of each subscribed key, for Retain
	sender func(ctx context.Context, cr *certification.CertificationResponse, receivers ...peer.ID) error

	// sending tracks the goroutines spawned by Send. Without it those goroutines
	// outlive their caller unobserved: the node has no way to drain them at
	// shutdown, and a test has no way to know the send it triggered has finished
	// logging - which is how CI run 34102642015 attempt 1 died, with the testing
	// package panicking on "Log in goroutine after Test_Subscriptions/send,_not_
	// subscribed has completed".
	sending sync.WaitGroup

	// offers, when set, makes every response a version 3 response with the entries chosen for its recipient; offerSender sends such a message (it
	// travels on the combined protocol only: a peer that cannot receive it is not sent the response without the entries)
	offers        EntryOffers
	offerSender   func(ctx context.Context, msg any, receivers ...peer.ID) error
	qualityScope  func(types.PartitionID, types.ShardID) bool
	qualityLookup func(network.QualityPairKey) ([]byte, error)

	log *slog.Logger

	bcRespSent metric.Int64Counter // number of Block Certification Responses sent
}

func NewSubscriptions(sender func(ctx context.Context, cr *certification.CertificationResponse, receivers ...peer.ID) error, obs Observability) (*Subscriptions, error) {
	r := &Subscriptions{
		subs:   map[partitionShard]map[peer.ID]int{},
		shards: map[partitionShard]types.ShardID{},
		sender: sender,
		log:    obs.Logger(),
	}

	meter := obs.Meter("rootchain.node")

	var err error
	r.bcRespSent, err = meter.Int64Counter("block.cert.rsp", metric.WithDescription("Number of Block Certification Responses sent (ie how many subscribers the node had)"))
	if err != nil {
		return nil, fmt.Errorf("creating Block Certification Responses counter: %w", err)
	}

	return r, nil
}

func (s *Subscriptions) Subscribe(partition types.PartitionID, shard types.ShardID, nodeId string) error {
	peerID, err := peer.Decode(nodeId)
	if err != nil {
		return fmt.Errorf("invalid receiver id: %w", err)
	}
	id := partitionShard{partition: partition, shard: shard.Key()}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, found := s.subs[id]; !found {
		s.subs[id] = make(map[peer.ID]int)
	}
	s.shards[id] = shard
	s.subs[id][peerID] = responsesPerSubscription
	return nil
}

func (s *Subscriptions) Send(ctx context.Context, cr *certification.CertificationResponse) {
	s.mu.Lock()
	defer s.mu.Unlock()

	subs := s.subs[partitionShard{cr.Partition, cr.Shard.Key()}]
	recipients := make([]peer.ID, 0, len(subs))
	for peerID, cnt := range subs {
		if cnt == 0 {
			delete(subs, peerID)
			continue
		}

		subs[peerID]--
		recipients = append(recipients, peerID)
	}

	s.sending.Add(1)
	go func() {
		defer s.sending.Done()
		s.log.DebugContext(ctx, fmt.Sprintf("sending CertificationResponse, %d receivers, R_next: %d, IR Hash: %X, Block Hash: %X",
			len(recipients), cr.Technical.Round, cr.UC.InputRecord.Hash, cr.UC.InputRecord.BlockHash), logger.Shard(cr.Partition, cr.Shard))
		if len(recipients) > 0 {
			governed := s.qualityScope != nil && s.qualityScope(cr.Partition, cr.Shard)
			prepared, err := prepareResponseQuality(cr, governed, s.qualityLookup)
			if err != nil {
				s.log.WarnContext(ctx, "refusing certification result without its committed quality preimage", logger.Error(err), logger.Shard(cr.Partition, cr.Shard))
				return
			}
			cr := prepared
			if (s.offers != nil || governed) && s.offerSender != nil {
				// the entries differ per recipient (what it was already offered), so each gets its own message
				for _, r := range recipients {
					msg, sent := withOffers(s.offers, r, cr, governed)
					if err := s.offerSender(ctx, msg, r); err != nil {
						s.log.WarnContext(ctx, "sending certification result", logger.Error(err), logger.Shard(cr.Partition, cr.Shard))
					} else if sent != nil {
						sent()
					}
				}
			} else if err := s.sender(ctx, cr, recipients...); err != nil {
				s.log.WarnContext(ctx, "sending certification result", logger.Error(err), logger.Shard(cr.Partition, cr.Shard))
			}
			s.bcRespSent.Add(ctx, int64(len(recipients)), observability.Shard(cr.Partition, cr.Shard))
		}
	}()
}

// Retain keeps only the subscriptions keep accepts. The node revalidates every subscription when the root epoch changes in process
// (#1086): a subscription made under the previous epoch's shard assignment is kept only while its node is still a validator of the shard.
func (s *Subscriptions) Retain(keep func(partition types.PartitionID, shard types.ShardID, id peer.ID) bool) (dropped int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, subs := range s.subs {
		shard, ok := s.shards[key]
		if !ok {
			continue
		}
		for id := range subs {
			if !keep(key.partition, shard, id) {
				delete(subs, id)
				dropped++
			}
		}
	}
	return dropped
}

/*
Wait blocks until every goroutine spawned by Send so far has finished. It does not
stop new Sends - the caller is responsible for having closed the path that triggers
them (cancelling the context the node runs under) before waiting.
*/
func (s *Subscriptions) Wait() { s.sending.Wait() }

// withOffers is the message to send to one recipient: the response itself, or the version 3 response with the entries chosen for it, and the function that
// records the offer once the send succeeded. The attachments are chosen from the UC's own signer epoch, so a repeated old UC is never described as signed
// by a newer committee.
// prepareResponseQuality resolves the exact immutable preimage under the
// returned UC/TR scope, including a last-good response from a retired epoch.
// A missing or conflicting committed value refuses publication.
func prepareResponseQuality(cr *certification.CertificationResponse, governed bool, lookup func(network.QualityPairKey) ([]byte, error)) (*certification.CertificationResponse, error) {
	if !governed {
		if len(cr.QualityPair) != 0 {
			return nil, certification.ErrResponseV4
		}
		return cr, nil
	}
	if lookup == nil || cr.UC.UnicitySeal == nil || len(cr.UC.TRHash) != 32 {
		return nil, certification.ErrResponseV4
	}
	key := network.QualityPairKey{Network: cr.UC.UnicitySeal.NetworkID, Partition: cr.Partition, Shard: cr.Shard, TRHash: [32]byte(cr.UC.TRHash)}
	raw, err := lookup(key)
	if err != nil {
		return nil, err
	}
	if len(cr.QualityPair) != 0 && !bytes.Equal(raw, cr.QualityPair) {
		return nil, certification.ErrResponseV4
	}
	if _, err := certification.CheckQualityPair(&cr.UC, &cr.Technical, raw); err != nil {
		return nil, err
	}
	prepared := *cr
	prepared.QualityPair = bytes.Clone(raw)
	return &prepared, nil
}

func withOffers(offers EntryOffers, recipient peer.ID, cr *certification.CertificationResponse, governed bool) (any, func()) {
	if offers == nil {
		if governed {
			return certification.NewCertificationResponseV4(cr, nil), nil
		}
		return cr, nil
	}
	var epoch uint64
	if cr.UC.UnicitySeal != nil {
		epoch = cr.UC.UnicitySeal.Epoch
	}
	entries, sent := offers.Offer(recipient, epoch)
	if governed {
		msg := certification.NewCertificationResponseV4(cr, entries)
		if t, ok := offers.(interface {
			TapQuality(peer.ID, *certification.CertificationResponseV4)
		}); ok {
			t.TapQuality(recipient, msg)
		}
		return msg, sent
	}
	msg := certification.NewCertificationResponseV3(cr, entries)
	if t, ok := offers.(tapper); ok {
		t.Tap(recipient, msg)
	}
	return msg, sent
}
