package configuredprogress

import (
	"context"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	"github.com/unicitynetwork/bft-go-base/types"
	bolt "go.etcd.io/bbolt"
)

// pageTx is the one open transaction of a catch-up page; existing journal
// functions take it as an inner part instead of opening one per block.
type pageTx struct {
	tx    *bolt.Tx
	b     *bolt.Bucket
	jx    *journalTx
	state *durableImage
}

func (s *Store) stateFor(ctx context.Context, c Context, page *pageTx) (State, error) {
	if page != nil {
		return State{i: page.state}, nil
	}
	st, _, err := s.Load(ctx, c)
	return st, err
}

func (p *pageTx) observe(pair *verifiedPair, nextControl []byte) error {
	cw, first, err := advanceObservationControl(p.state, pair)
	if err != nil {
		return err
	}
	p.state.control, p.state.controlRaw, p.state.observed = cw, nextControl, pair
	if first {
		p.state.first = pair
	}
	return nil
}

// FetchedJournalEntry is one certified block fetched by a catch-up page.
type FetchedJournalEntry struct {
	Candidate JournalCandidate
	ResultUC  *types.UnicityCertificate
	ResultTR  *certification.TechnicalRecord
}

// FetchedEntryBytes is the journal byte budget one page entry needs, including
// both keys and encoded records (#1867).
func FetchedEntryBytes(v JournalCandidate, resultUC *types.UnicityCertificate, resultTR *certification.TechnicalRecord) (int64, error) {
	if resultUC == nil || resultTR == nil || v.AuthorizingUC == nil || v.AuthorizingTR == nil {
		return 0, ErrUntrusted
	}
	if !validJournalCandidate(v) {
		return 0, ErrBounds
	}
	u, t, err := pairBytes(v.AuthorizingUC, v.AuthorizingTR)
	if err != nil {
		return 0, err
	}
	ru, rt, err := pairBytes(resultUC, resultTR)
	if err != nil {
		return 0, err
	}
	var dd [32]byte
	w := makeCandidateWire(dd, v, u, t, len(v.AuthorizingTR.QualityPair) != 0)
	w.Status, w.ResultingUC, w.ResultingTR, w.ResultingQuality = 1, ru, rt, len(resultTR.QualityPair) != 0
	raw, err := encodeCandidate(w)
	if err != nil {
		return 0, err
	}
	oraw, err := encodeObservation(makeObservationWire(dd, resultUC, ru, rt, len(resultTR.QualityPair) != 0))
	if err != nil {
		return 0, err
	}
	return int64(len(journalCandidateKey(v.Hash)) + len(raw) + len(journalEpochObservationKey(resultUC.GetRootEpoch(), resultUC.GetRootRoundNumber(), resultUC.GetRoundNumber())) + len(oraw)), nil
}

// CommitFetchedPage applies PutHistoricalCertifiedJournalCandidate and the
// observation admission for every entry in one Bolt transaction. Either the
// whole page is durable or none of it is.
func (s *Store) CommitFetchedPage(ctx context.Context, c Context, limits JournalLimits, entries []FetchedJournalEntry, advance bool) error {
	if !s.journal {
		return fmt.Errorf("%w: journal not enabled", ErrSettings)
	}
	if err := limits.check(); err != nil {
		return err
	}
	if len(entries) == 0 {
		return nil
	}
	state, err := s.stateFor(ctx, c, nil)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		if !imageMatches(b, state.i) {
			return ErrStale
		}
		if err := readJournalMeta(b, state.i.descriptorDigest, limits); err != nil {
			return err
		}
		jx, err := s.journalTx(tx, b)
		if err != nil {
			return err
		}
		page := &pageTx{tx: tx, b: b, jx: jx, state: state.i}
		for _, e := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := s.putJournalCandidate(ctx, c, limits, e.Candidate, true, e.ResultUC, e.ResultTR, page); err != nil {
				return err
			}
			if !advance {
				if err := s.backfillJournalObservation(ctx, c, limits, e.ResultUC, e.ResultTR, page); err != nil {
					return err
				}
				continue
			}
			o, err := rootinput.AuthenticateHistoricalObservationV2(ctx, c.Observation, e.ResultUC, e.ResultTR)
			if err != nil {
				return err
			}
			prepared, _, err := s.prepareObservation(ctx, c, o, page)
			if err != nil {
				return err
			}
			if _, _, err := s.commitObservation(prepared, page); err != nil {
				return err
			}
		}
		return nil
	})
}
