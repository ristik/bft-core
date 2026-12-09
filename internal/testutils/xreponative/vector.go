// Package xreponative is the file format of the cross-repository native-closure vector: the root's records around one validator-registry
// native repair output, as bft-core commits them (xrepo/testdata/go-native-closure.json) and unicity-pos-contracts replays them
// (test/p85/XRepoNativeClosure.t.sol). The producer is the xrepo suite, which drives the production install and registry projection; the
// storage suite reads the same file back through the production acknowledgement projection (AckVRForTest) and xrepo verifies the
// committed file's claims.
package xreponative

import (
	"bytes"
	"encoding/hex"
	"encoding/json"

	"github.com/unicitynetwork/bft-core/core/rootrecords"
)

// IdentityJSON is one frozen identity record with the lot list it is folded over.
type IdentityJSON struct {
	ID             uint64   `json:"id"`
	Generation     uint64   `json:"generation"`
	RootNodeID     string   `json:"rootNodeId"`
	RootKey        string   `json:"rootKey"`
	EVMNodeID      string   `json:"evmNodeId"`
	EVMKey         string   `json:"evmKey"`
	OperatorPayee  string   `json:"operatorPayee"`
	Weight         uint64   `json:"weight"`
	RawWeight      uint64   `json:"rawWeight"`
	LotIDs         []uint64 `json:"lotIds"`
	ExposureDigest string   `json:"exposureDigest"`
}

// HandoffJSON is one assignment of the history: the ids the root names it by, its EVM epoch and its frozen identity records.
type HandoffJSON struct {
	Name         string         `json:"name"`
	ResultID     string         `json:"resultId"`
	AssignmentID string         `json:"assignmentId"`
	RootEpoch    uint64         `json:"rootEpoch"`
	EVMEpoch     uint64         `json:"evmEpoch"`
	Attempt      uint64         `json:"attempt,omitempty"`
	Origin       string         `json:"origin,omitempty"`
	Identities   []IdentityJSON `json:"identities"`
}

// ClosureDataJSON is the exact ClosureData payload of the native assignment's record (192 bytes on the wire).
type ClosureDataJSON struct {
	AssignmentID   string `json:"assignmentId"`
	HRound         uint64 `json:"hRound"`
	HRecordID      string `json:"hRecordId"`
	TerminalRoot   string `json:"terminalRoot"`
	ExposureDigest string `json:"exposureDigest"`
	KeyDigest      string `json:"keyDigest"`
}

// RecordJSON is one root record as committed.
type RecordJSON struct {
	Index       uint64 `json:"index"`
	RecordID    string `json:"recordId"`
	Predecessor string `json:"predecessor"`
	Kind        uint8  `json:"kind"`
	KindName    string `json:"kindName"`
	Progress    uint64 `json:"progress"`
	UCTime      uint64 `json:"ucTime"`
	Data        string `json:"data"`
}

// Vector is the whole file.
type Vector struct {
	Format     string `json:"format"`
	Note       string `json:"note"`
	Deployment struct {
		NetworkWord string `json:"networkWord"`
		ChainID     uint64 `json:"chainId"`
		Registry    string `json:"registry"`
	} `json:"deployment"`
	GenesisAssignmentID string          `json:"genesisAssignmentId"`
	Primary             HandoffJSON     `json:"primary"`
	Native              HandoffJSON     `json:"native"`
	Closure             ClosureDataJSON `json:"closure"`
	Next                struct {
		ResultID string `json:"resultId"`
		Attempt  uint64 `json:"attempt"`
	} `json:"next"`
	Records []RecordJSON `json:"records"`
}

var kindNames = map[rootrecords.Kind]string{
	rootrecords.KindSessionClosed: "SessionClosed", rootrecords.KindAck: "Ack", rootrecords.KindRecoveryAck: "RecoveryAck",
	rootrecords.KindClosure: "Closure", rootrecords.KindRetirement: "Retirement", rootrecords.KindBoundary: "Boundary",
	rootrecords.KindOutputRejected: "OutputRejected", rootrecords.KindHolderRetirement: "HolderRetirement", rootrecords.KindPoPMissed: "PoPMissed",
}

// RecordOf renders one record as the file carries it.
func RecordOf(r rootrecords.Record) RecordJSON {
	return RecordJSON{Index: r.Index, RecordID: Hex(r.ID[:]), Predecessor: Hex(r.Predecessor[:]), Kind: uint8(r.Kind), KindName: kindNames[r.Kind],
		Progress: r.Progress, UCTime: r.UCTime, Data: Hex(r.Data)}
}

// Hex renders bytes as the file's 0x string.
func Hex(b []byte) string { return "0x" + hex.EncodeToString(b) }

// Encode renders v with the file's canonical formatting (one-space indent, no HTML escaping), so a regeneration is byte-identical.
func Encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
