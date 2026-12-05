package cmd

import (
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/core/vm/runtime"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/holiman/uint256"
	"github.com/stretchr/testify/require"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	registryclient "github.com/unicitynetwork/bft-core/evm/registry/client"
	vrschema "github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-core/internal/testutils/epochclock"
)

func TestFourWeekExitNeedsImportedRetirementAndEightCertifiedDaysBeforeClaim(t *testing.T) {
	in, deployment, alloc := posElectionFixture(t)
	custody := common.HexToAddress(deployment.Custody)
	evidence := common.HexToAddress(deployment.Evidence)
	election := common.HexToAddress(deployment.Election)
	owner := common.HexToAddress(in.Identities[0].Owner)
	roots := common.Address(vrschema.SealRegistry)

	// Execute the committed StakeCustody runtime against the existing genesis
	// storage layout. Simulate the external roots and evidence views by serving
	// uint256 words from storage keyed by the call's four-byte selector.
	file, err := os.Open(filepath.Join("testdata", "vr-genesis-pos16", "custody-runtimes.json.gz"))
	require.NoError(t, err)
	defer file.Close()
	gz, err := gzip.NewReader(file)
	require.NoError(t, err)
	defer gz.Close()
	var code struct{ Custody string }
	require.NoError(t, json.NewDecoder(gz).Decode(&code))
	db, err := state.New(gethtypes.EmptyRootHash, state.NewDatabaseForTesting())
	require.NoError(t, err)
	db.SetCode(custody, common.FromHex(code.Custody))
	for key, value := range alloc[custody].Storage {
		db.SetState(custody, common.HexToHash(key), common.HexToHash(value))
	}
	balance, ok := new(big.Int).SetString(alloc[custody].Balance, 0)
	require.True(t, ok)
	db.SetBalance(custody, uint256.MustFromBig(balance), tracing.BalanceChangeUnspecified)
	selectorReader := common.FromHex("0x60003560e01c5460005260206000f3")
	db.SetCode(roots, selectorReader)
	db.SetCode(evidence, selectorReader)
	db.SetCode(election, []byte{byte(vm.STOP)}) // syncLiveIndex after the last lot matures

	const startTime = uint64(1_800_000_000)
	const retireTime = startTime + epochclock.Rounds
	const timeFloor = 8 * epochclock.RoundsPerDay
	const roundHold = uint64(2_000)
	cfg := &runtime.Config{Origin: owner, BlockNumber: new(big.Int).SetUint64(epochclock.Blocks),
		Time: retireTime, State: db, Random: &common.Hash{}, GasLimit: 10_000_000}
	call := func(method string, args ...any) ([]byte, error) {
		t.Helper()
		data, err := registryclient.CustodyABI.Pack(method, args...)
		require.NoError(t, err)
		result, _, err := runtime.Call(custody, data, cfg)
		return result, err
	}
	credit := func() *big.Int {
		t.Helper()
		out, err := call("credit", owner)
		require.NoError(t, err)
		values, err := registryclient.CustodyABI.Unpack("credit", out)
		require.NoError(t, err)
		return values[0].(*big.Int)
	}
	lotIDs := []*big.Int{big.NewInt(1)}
	refuse := func(reason string) {
		t.Helper()
		out, err := call("mature", lotIDs)
		require.ErrorIs(t, err, vm.ErrExecutionReverted)
		revert := registryclient.DecodeRevert(out)
		require.NotNil(t, revert, "expected %s, got 0x%x", reason, out)
		require.Equal(t, reason, revert.Name)
		require.Zero(t, credit().Sign())
	}
	setWord := func(address common.Address, key, value vrword.Word) {
		db.SetState(address, common.Hash(key), common.Hash(value))
	}
	setView := func(address common.Address, signature string, value uint64) {
		key := binary.BigEndian.Uint32(ethcrypto.Keccak256([]byte(signature))[:4])
		setWord(address, vrword.U64(uint64(key)), vrword.U64(value))
	}
	setClock := func(progress, certifiedTime uint64) {
		setView(roots, "progress()", progress)
		setView(roots, "ucTime()", certifiedTime)
	}
	id := vrword.U64(1)
	lot := vrschema.MapSlot(id, vrword.U64(27))
	retirement := vrschema.MapSlot(id, vrschema.MapSlot(id, vrword.U64(28)))
	setLotTerms := func(refs uint64) {
		setWord(custody, vrschema.SlotAdd(lot, 2), packed(
			[3]uint64{0, 1, vrCustodyCatEncumbered}, [3]uint64{1, 2, vrCustodyLifetimeCapBps},
			[3]uint64{3, 4, refs}, [3]uint64{7, 8, roundHold}, [3]uint64{15, 8, timeFloor}))
	}

	setClock(epochclock.Rounds, retireTime)
	_, err = call("requestRetirement", uint64(1))
	require.NoError(t, err)
	setView(roots, "recordCount()", 1)
	refuse("RecordsPending")
	setView(roots, "recordCount()", 0)
	refuse("LotStillReferenced")

	// Model the record application results separately from the passage of time:
	// closure releases the reference, anchoring clears the pending term, and
	// importing the retirement fixes its progress and certified time.
	setLotTerms(0)
	term := vrschema.SlotAdd(lot, 3)
	setWord(custody, term, packed([3]uint64{16, 4, 1}))
	refuse("TermAnchorPending")
	setWord(custody, term, vrword.Word{})
	refuse("RetirementNotImported")
	setWord(custody, retirement, packed([3]uint64{0, 1, 1},
		[3]uint64{1, 8, epochclock.Rounds}, [3]uint64{9, 8, retireTime}))
	setView(evidence, "pendingHolds(uint256)", 1)
	refuse("EvidenceHoldPending")
	setView(evidence, "pendingHolds(uint256)", 0)
	setClock(epochclock.Rounds+roundHold, retireTime+timeFloor)
	refuse("RoundGateNotMet")

	// Independently exercise the stored evidence cutoff and the certified-time
	// gate. Advancing wall time and EVM height cannot accelerate either gate.
	const evidenceUntil = epochclock.Rounds + roundHold + 10
	setWord(custody, term, vrword.U64(evidenceUntil))
	cfg.Time = retireTime + epochclock.Rounds
	cfg.BlockNumber.SetUint64(2 * epochclock.Blocks)
	setClock(evidenceUntil, retireTime+timeFloor)
	refuse("EvidenceGateNotMet")
	setClock(evidenceUntil+1, retireTime+timeFloor-1)
	refuse("TimeGateNotMet")
	setClock(evidenceUntil+1, retireTime+timeFloor)
	_, err = call("mature", lotIDs)
	require.NoError(t, err)
	amount := credit()
	require.Positive(t, amount.Sign())
	before := db.GetBalance(owner).ToBig()
	_, err = call("claim", amount, owner)
	require.NoError(t, err)
	require.Equal(t, new(big.Int).Add(before, amount), db.GetBalance(owner).ToBig())
	require.Zero(t, credit().Sign())
}
