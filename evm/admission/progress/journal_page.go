package configuredprogress

import (
	"context"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	"github.com/unicitynetwork/bft-go-base/types"
	bolt "go.etcd.io/bbolt"
)

// pageTx is the one Bolt transaction of a catch-up page. The existing journal
// functions reuse it through the context, so the page applies the same rules.
type pageTx struct {
	tx    *bolt.Tx
	b     *bolt.Bucket
	jx    *journalTx
	state *durableImage
}

type pageCtxKey struct{}

func pageFrom(ctx context.Context) *pageTx {
	p, _ := ctx.Value(pageCtxKey{}).(*pageTx)
	return p
}

func (s *Store) loadState(ctx context.Context, c Context) (State, error) {
	if p := pageFrom(ctx); p != nil {
		return State{i: p.state}, nil
	}
	st, _, err := s.Load(ctx, c)
	return st, err
}

func (s *Store) updatePage(page *pageTx, fn func(*bolt.Tx) error) error {
	if page != nil {
		return fn(page.tx)
	}
	return s.db.Update(fn)
}

func (s *Store) updateTx(ctx context.Context, fn func(*bolt.Tx) error) error {
	return s.updatePage(pageFrom(ctx), fn)
}

func (s *Store) journalTxFor(page *pageTx, tx *bolt.Tx, b *bolt.Bucket) (*journalTx, error) {
	if page != nil {
		return page.jx, nil
	}
	return s.journalTx(tx, b)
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
	state, err := s.loadState(ctx, c)
	if err != nil {
		return err
	}
	return s.updatePage(pageFrom(ctx), func(tx *bolt.Tx) error {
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
		pctx := context.WithValue(ctx, pageCtxKey{}, page)
		for _, e := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := s.PutHistoricalCertifiedJournalCandidate(pctx, c, limits, e.Candidate, e.ResultUC, e.ResultTR); err != nil {
				return err
			}
			if !advance {
				if err := s.BackfillJournalObservation(pctx, c, limits, e.ResultUC, e.ResultTR); err != nil {
					return err
				}
				continue
			}
			o, err := rootinput.AuthenticateHistoricalObservationV2(pctx, c.Observation, e.ResultUC, e.ResultTR)
			if err != nil {
				return err
			}
			prepared, _, err := s.PrepareObservation(pctx, c, o)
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
