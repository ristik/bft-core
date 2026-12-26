package configuredprogress

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
)

func fetchedPageEntries(t *testing.T, f *fixture, bootstrap rootinput.VerifiedObservationV2) []FetchedJournalEntry {
	t.Helper()
	first := f.first(1, 2, 5)
	second := f.ordinary(2, 3, 6)
	parent, b2 := f.c.Blocks[1], f.c.Blocks[2]
	return []FetchedJournalEntry{
		{Candidate: candidateB1(f, bootstrap), ResultUC: first.Certificate(), ResultTR: first.TechnicalRecord()},
		{Candidate: JournalCandidate{Round: b2.Round, Number: b2.Number, ParentNumber: parent.Number,
			Hash: b2.Hash.Bytes(), StateRoot: b2.StateRoot.Bytes(), ParentHash: parent.Hash.Bytes(), ParentState: parent.StateRoot.Bytes(),
			Raw: []byte{0x82, 0x42, 0x00, 0xff}, BlockSize: 4, StateSize: 11,
			AuthorizingUC: first.Certificate(), AuthorizingTR: first.TechnicalRecord()},
			ResultUC: second.Certificate(), ResultTR: second.TechnicalRecord()},
	}
}

// A catch-up page is either wholly durable or wholly absent. A failure while the
// second entry is being written rolls the first entry's candidate and
// observation back too, and a reopened store re-fetches the page.
func TestCommitFetchedPageIsAtomicAcrossACrash(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, 3)
	limits := JournalLimits{Candidates: 8, Observations: 12, Bytes: 16 << 20}
	s, path := openJournal(t, f, limits)
	s.jc.inline = true
	s.jc.wg.Wait()
	bootstrap := f.bootstrap(1, 4)
	admitJournal(t, s, f, bootstrap)
	entries := fetchedPageEntries(t, f, bootstrap)
	puts := 0
	s.checkpoint = func(point string) error {
		if point == "before-candidate-put" {
			puts++
			if puts == 2 {
				return errors.New("injected crash in the middle of the page")
			}
		}
		return nil
	}
	require.ErrorContains(t, s.CommitFetchedPage(ctx, f.ctx, limits, entries, false), "injected crash in the middle of the page")
	image, err := s.LoadJournal(ctx, f.ctx, limits)
	require.NoError(t, err)
	require.Empty(t, image.Candidates, "the first entry's candidate is not durable")
	require.Len(t, image.Observations, 1, "only the bootstrap observation remains")
	require.NoError(t, s.Close())

	s, err = OpenConfiguredV2(path, Settings{Retain: 3})
	require.NoError(t, err)
	defer s.Close()
	require.NoError(t, s.EnableJournal(ctx, f.ctx, limits))
	image, err = s.LoadJournal(ctx, f.ctx, limits)
	require.NoError(t, err)
	require.Empty(t, image.Candidates, "after restart the whole page is still absent and re-fetchable")
	require.Len(t, image.Observations, 1)
	require.NoError(t, s.CommitFetchedPage(ctx, f.ctx, limits, entries, false))
	image, err = s.LoadJournal(ctx, f.ctx, limits)
	require.NoError(t, err)
	require.Len(t, image.Candidates, 2)
	require.True(t, image.Candidates[0].Certified)
	require.True(t, image.Candidates[1].Certified)
	require.Len(t, image.Observations, 3)
}
