package vrclient

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
)

// The selectors of the PoS prototype's contracts as the compiled artifacts report them (forge inspect methodIdentifiers on unicity-pos-contracts
// 3c95339 and later: ElectionPolicy, StakeCustody and the PoS-capable ValidatorRegistryPos). The CLI's ABIs must produce exactly these; a lane run
// must never be spent on an ABI error.
func TestThePoSABIsMatchTheCompiledSelectors(t *testing.T) {
	cases := []struct {
		a      abi.ABI
		method string
		want   string
	}{
		{PosElectionABI, "admitDelegation", "d99a0d2f"},
		{PosElectionABI, "delegation", "28fef7fd"},
		{PosElectionABI, "delegationDigest", "2640c08f"},
		{PosPublishABI, "finalizeCandidate", "ce48313e"},
		{PosPublishABI, "frozenMembers", "046b9998"},
		{PosPublishABI, "openResult", "5552dcb8"},
		{PosPublishABI, "parkedUntil", "cb22f153"}, // #1303
		{PosPublishABI, "popDigest", "d9d6b15a"},
		{PosPublishABI, "submitAssignmentPoPs", "ac7931b4"},
		{PosPublishABI, "publish", "8b2e6dcf"},
		{PosPublishABI, "publication", "f1d81f14"},
		{PosPublishABI, "result", "39a926c4"},
		{CustodyABI, "bond", "6b0432ef"},
		{CustodyABI, "topUp", "1a34a042"},
		{CustodyABI, "assignmentPrincipal", "9e2de9f8"},
		{CustodyABI, "policySource", "b5e5f633"},
		{CustodyABI, "bondUnit", "39f320cc"},
		{CustodyABI, "claim", "ddd5e1b2"},
		{CustodyABI, "credit", "d5d44d80"},
		{CustodyABI, "election", "4b1d3ede"},
		{CustodyABI, "generationLots", "57ac7373"},
		{CustodyABI, "mature", "6041bcfb"},
		{CustodyABI, "network", "6739afca"},
		{CustodyABI, "positions", "60f3ce04"},
		{CustodyABI, "register", "703a60cd"},
		{CustodyABI, "registerNonce", "c8e07834"},
		{CustodyABI, "requestRetirement", "b9fbfe66"},
		// the final contracts (unicity-pos-contracts e2b995b): forge's method identifiers of StakeCustody and SealRegistry
		{CustodyTermsABI, "anchorTerm", "baed1b42"},
		{CustodyTermsABI, "assignments", "82c2901c"},
		{CustodyTermsABI, "lotUnanchoredTerms", "304ab606"},
		{CustodyTermsABI, "roots", "393fe1cd"},
		{CustodyTermsABI, "termAnchors", "895915f0"},
		{CustodyTermsABI, "assignmentExposures", "b40fe7d4"},
		{CustodyTermsABI, "exposureLots", "c03e0a67"},
		{CustodyTermsABI, "assignmentSeatCount", "1543ae1d"},
		{CustodyTermsABI, "assignmentSeat", "d6b00661"},
		{SealRecordsABI, "recordAt", "b2cee303"},
		{SealRecordsABI, "recordCount", "900407bc"},
	}
	for _, c := range cases {
		m, ok := c.a.Methods[c.method]
		require.True(t, ok, c.method)
		require.Equal(t, c.want, hex.EncodeToString(m.ID), c.method)
	}
}

// The election's publication view decodes into PublicationRecord field by field.
func TestPublicationViewDecodes(t *testing.T) {
	out := PosPublishABI.Methods["publication"].Outputs
	type tup struct {
		PrimaryHash, KCommit, Incumbent, IncumbentExposureDigest, IncumbentKeyDigest, PolicyDigest, ContractsDigest, SnapshotDigest, AssignmentID, PopSetDigest [32]byte
		Published                                                                                                                                               bool
		PopCount                                                                                                                                                uint32
		Attempt                                                                                                                                                 uint64
		Lost                                                                                                                                                    bool
	}
	raw, err := out.Pack(tup{PrimaryHash: [32]byte{1}, Published: true, PopCount: 4, Attempt: 2})
	require.NoError(t, err)
	vals, err := out.Unpack(raw)
	require.NoError(t, err)
	p := *abi.ConvertType(vals[0], new(PublicationRecord)).(*PublicationRecord)
	require.True(t, p.Published)
	require.Equal(t, uint32(4), p.PopCount)
	require.Equal(t, [32]byte{1}, p.PrimaryHash)
}

// The election's result view decodes into ResultRecord field by field.
func TestResultViewDecodes(t *testing.T) {
	out := PosPublishABI.Methods["result"].Outputs
	type tup struct {
		State          uint8
		Reason         uint8
		Attempt        uint64
		Progress       uint64
		UcTime         uint64
		PolicyID       uint32
		Origin         [32]byte
		Predecessor    [32]byte
		AssignmentID   [32]byte
		SnapshotDigest [32]byte
	}
	raw, err := out.Pack(tup{State: 1, Attempt: 3, AssignmentID: [32]byte{7}, SnapshotDigest: [32]byte{8}})
	require.NoError(t, err)
	r, err := decodeResultRecord(raw)
	require.NoError(t, err)
	require.Equal(t, uint64(3), r.Attempt)
	require.Equal(t, [32]byte{7}, r.AssignmentID)
	require.Equal(t, [32]byte{8}, r.SnapshotDigest)
}

func TestCustodyClaimedAmountChecksReceiptScope(t *testing.T) {
	custody, creditor, recipient := common.Address{1}, common.Address{2}, common.Address{3}
	event := CustodyABI.Events["CreditClaimed"]
	data := make([]byte, 32)
	data[31] = 100
	withdrawal := Log{Address: custody, Topics: []common.Hash{
		event.ID, common.BytesToHash(creditor[:]), common.BytesToHash(recipient[:]),
	}, Data: data}
	other := withdrawal
	other.Address = common.Address{4}

	amount, ok := CustodyClaimedAmount(&Receipt{Logs: []Log{other, withdrawal}}, custody, creditor, recipient)
	require.True(t, ok)
	require.EqualValues(t, 100, amount.Uint64())

	badData := withdrawal
	badData.Data = data[1:]
	zero := withdrawal
	zero.Data = make([]byte, 32)
	for _, logs := range [][]Log{nil, {other}, {badData}, {zero}, {withdrawal, withdrawal}} {
		_, ok := CustodyClaimedAmount(&Receipt{Logs: logs}, custody, creditor, recipient)
		require.False(t, ok)
	}
	_, ok = CustodyClaimedAmount(&Receipt{Logs: []Log{withdrawal}}, custody, creditor, creditor)
	require.False(t, ok)
}

// #1316: a refused claim or finalization names the custody or election error (selectors from `cast sig`), not a bare "execution reverted".
func TestThePoSErrorsDecode(t *testing.T) {
	word := func(s string) []byte { b, err := hex.DecodeString(s); require.NoError(t, err); return b }
	for sel, want := range map[string]string{
		"90219d2a": "TimeGateNotMet: the certified UC time has not reached the retirement time floor yet",
		"cb95d57d": "RecordsPending: custody has root records to apply",
		"9ac89bcd": "AlreadyPublished: another party published the candidate first",
	} {
		r := DecodeRevert(word(sel))
		require.NotNil(t, r, sel)
		require.Contains(t, r.Error(), want)
	}
	r := DecodeRevert(append(word("a5339376"), common.LeftPadBytes([]byte{5}, 32)...))
	require.NotNil(t, r)
	require.Contains(t, r.Error(), "NotCovered(5): a frozen member is no longer eligible")
}
