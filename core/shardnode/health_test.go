package shardnode

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestHealthReportsTheCertifiedRecordOutcomeWithoutChangingVoting(t *testing.T) {
	h := NewHealth()
	require.Empty(t, h.Snapshot().CertifiedRecord, "a node without a record store reports no record status")

	h.updateCertifiedRecord("executor-ahead", "executor at 3, record at 2")
	s := h.Snapshot()
	require.Equal(t, "executor-ahead", s.CertifiedRecord)
	require.Equal(t, "executor at 3, record at 2", s.CertifiedRecordDetail)
	require.True(t, s.Voting, "the record status is not a voting decision")

	var unset *Health
	unset.updateCertifiedRecord("durable-ready", "")
}

func TestQualityPairHealthReportsRetriesAndKeepsLatestRound(t *testing.T) {
	h := NewHealth()
	require.Nil(t, h.Snapshot().QualityPair)
	h.EnableQualityPairHealth()
	require.Equal(t, "pending", h.Snapshot().QualityPair.Status)
	h.RecordQualityPairLookup(20, 2*time.Millisecond, errors.New("unavailable"))
	require.Equal(t, "retry", h.Snapshot().QualityPair.Status)
	h.RecordQualityPairLookup(20, time.Millisecond, nil)
	h.RecordQualityPairLookup(19, 3*time.Millisecond, errors.New("historical lookup failed"))
	s := h.Snapshot()
	require.Equal(t, &QualityPairHealth{RootRound: 20, Status: "available", Lookups: 3, Failures: 2, LastLookupMS: 1}, s.QualityPair)
	require.True(t, s.Voting)
	s.QualityPair.Status = "changed"
	require.Equal(t, "available", h.Snapshot().QualityPair.Status)
}
