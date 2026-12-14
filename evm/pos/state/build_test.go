package evmstate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// worldSource serves proofs from the in-memory test world, counting calls and optionally corrupting what it returns.
type worldSource struct {
	t       testing.TB
	w       *world
	calls   int
	failOn  [20]byte
	lieSlot bool
}

func (s *worldSource) Proof(_ context.Context, addr [20]byte, slots [][32]byte) ([][]byte, []SlotProof, error) {
	s.calls++
	if addr == s.failOn {
		return nil, nil, errors.New("node unavailable")
	}
	out := make([]SlotProof, len(slots))
	for i, sl := range slots {
		v := s.w.contents[addr][sl]
		if s.lieSlot {
			v[31] ^= 1
		}
		out[i] = SlotProof{Value: v, Proofs: s.w.slotProof(s.t, addr, sl)}
	}
	return s.w.accountProof(s.t, addr), out, nil
}

func TestBuiltPrimaryWitnessEqualsTheReadersAndVerifies(t *testing.T) {
	p := newPrimaryWorld(t, "published")
	resultID := hexWord(t, p.fx.ResultID)
	want, root := p.witness(t, resultID)
	w := buildWorld(t,
		contract{addr: p.pins.Election, codeHash: p.pins.ElectionCode, storage: p.election},
		contract{addr: p.pins.Custody, codeHash: p.pins.CustodyCode, storage: p.custody})

	got, err := BuildPrimaryWitness(context.Background(), &worldSource{t: t, w: w}, p.pins, resultID)
	require.NoError(t, err)
	require.Equal(t, want, got, "exactly the slots the verifier reads, in the canonical order")
	f, err := Authority{Pins: p.pins}.VerifyPrimary(got, w.root, resultID)
	require.NoError(t, err)
	require.True(t, f.Published)
	require.Equal(t, root, w.root)
}

func TestBuildPrimaryWitnessFailuresAreNotWitnesses(t *testing.T) {
	p := newPrimaryWorld(t, "published")
	resultID := hexWord(t, p.fx.ResultID)
	w := buildWorld(t,
		contract{addr: p.pins.Election, codeHash: p.pins.ElectionCode, storage: p.election},
		contract{addr: p.pins.Custody, codeHash: p.pins.CustodyCode, storage: p.custody})

	_, err := BuildPrimaryWitness(context.Background(), &worldSource{t: t, w: w, failOn: p.pins.Custody}, p.pins, resultID)
	require.ErrorIs(t, err, ErrBuild, "an unavailable account is unavailable, not an empty witness")

	// A source that lies about a value yields a witness the verifier refuses: nothing the source says is trusted.
	got, err := BuildPrimaryWitness(context.Background(), &worldSource{t: t, w: w, lieSlot: true}, p.pins, resultID)
	if err == nil {
		_, err = Authority{Pins: p.pins}.VerifyPrimary(got, w.root, resultID)
	}
	require.Error(t, err)
}

func retirableScenario(t *testing.T) (scenario, setup, *world) {
	fx := loadFixture(t, "state-slots.json")
	for _, sc := range fx.Scenarios {
		if sc.Kind == "retirement" && sc.Name == "retirable" {
			var f retirementFx
			require.NoError(t, json.Unmarshal(sc.Facts, &f))
			s, _ := retirementSetup(t, sc, f.RecordCursor, f.RecordCursor, 0)
			return sc, s, s.world(t)
		}
	}
	t.Fatal("no retirable scenario")
	return scenario{}, setup{}, nil
}

// The built witness is the readers' witness and verifies against the certified root: the facts it proves are the ones the builder reports.
func TestBuiltRetirementWitnessEqualsTheReadersAndVerifies(t *testing.T) {
	sc, s, w := retirableScenario(t)
	_, want, _, wantFacts := retirementWitness(t, s, sc)

	src := &worldSource{t: t, w: w}
	got, facts, err := BuildRetirementWitness(context.Background(), src, s.pins, sc.ID, sc.Generation)
	require.NoError(t, err)
	require.Equal(t, want, got, "exactly the slots the verifier reads, in the canonical order")
	require.Equal(t, wantFacts, facts)
	proven, err := Authority{Pins: s.pins}.VerifyRetirement(got, w.root, sc.ID, sc.Generation)
	require.NoError(t, err)
	require.Equal(t, facts, proven)
	require.True(t, proven.Requested && proven.NotImported && proven.NoLiveExposures && proven.NoLotReferences && proven.RecordsCaughtUp)
	// the fixed slots are fetched in one call per account, the lots one by one: far fewer calls than slots
	require.LessOrEqual(t, src.calls, 2+int(maxLots), "batched")
	require.Less(t, src.calls, 8)
}

// A built witness is judged against the state it was built from only.
func TestBuiltRetirementWitnessIsRefusedAgainstAnythingElse(t *testing.T) {
	sc, s, w := retirableScenario(t)
	raw, _, err := BuildRetirementWitness(context.Background(), &worldSource{t: t, w: w}, s.pins, sc.ID, sc.Generation)
	require.NoError(t, err)
	a := Authority{Pins: s.pins}

	other := w.root
	other[0] ^= 1
	_, err = a.VerifyRetirement(raw, other, sc.ID, sc.Generation)
	require.ErrorIs(t, err, ErrProof, "another state root")

	_, err = a.VerifyRetirement(raw, w.root, sc.ID, sc.Generation+1)
	require.Error(t, err, "another generation reads other slots: the witness lacks them")
	_, err = a.VerifyRetirement(raw, w.root, sc.ID+1, sc.Generation)
	require.Error(t, err, "another identity")

	for name, pins := range map[string]Pins{
		"custody code":  func() Pins { p := s.pins; p.CustodyCode[0] ^= 1; return p }(),
		"registry code": func() Pins { p := s.pins; p.RegistryCode[0] ^= 1; return p }(),
		"network word":  func() Pins { p := s.pins; p.NetworkWord[0] ^= 1; return p }(),
		"custody addr":  func() Pins { p := s.pins; p.Custody[0] ^= 1; return p }(),
	} {
		_, err = Authority{Pins: pins}.VerifyRetirement(raw, w.root, sc.ID, sc.Generation)
		require.Error(t, err, name)
	}

	// a missing slot, an extra slot
	decoded, err := decodeWitness(raw)
	require.NoError(t, err)
	missing, extra := decoded, decoded
	missing.Accounts = cloneAccounts(decoded.Accounts)
	extra.Accounts = cloneAccounts(decoded.Accounts)
	missing.Accounts[0].Slots = missing.Accounts[0].Slots[1:]
	_, err = a.VerifyRetirement(encode(t, missing.Accounts), w.root, sc.ID, sc.Generation)
	require.Error(t, err, "a missing slot")
	extra.Accounts[0].Slots = append(extra.Accounts[0].Slots, slotProof{Slot: bytes.Repeat([]byte{0xee}, 32), Value: make([]byte, 32)})
	_, err = a.VerifyRetirement(encode(t, extra.Accounts), w.root, sc.ID, sc.Generation)
	require.Error(t, err, "an extra slot")
}

func cloneAccounts(in []accountProof) []accountProof {
	out := make([]accountProof, len(in))
	for i, a := range in {
		out[i] = a
		out[i].Slots = append([]slotProof(nil), a.Slots...)
	}
	return out
}

// An absent or lying source is not a witness, and a lot list beyond custody's bound is refused while building.
func TestBuildRetirementWitnessFailuresAreNotWitnesses(t *testing.T) {
	sc, s, w := retirableScenario(t)
	_, _, err := BuildRetirementWitness(context.Background(), &worldSource{t: t, w: w, failOn: s.pins.Custody}, s.pins, sc.ID, sc.Generation)
	require.ErrorIs(t, err, ErrBuild)
	_, _, err = BuildRetirementWitness(context.Background(), &worldSource{t: t, w: w, failOn: s.pins.Registry}, s.pins, sc.ID, sc.Generation)
	require.ErrorIs(t, err, ErrBuild)

	// a lying source builds bytes, but they do not verify against the certified root
	raw, _, err := BuildRetirementWitness(context.Background(), &worldSource{t: t, w: w, lieSlot: true}, s.pins, sc.ID, sc.Generation)
	if err == nil {
		_, err = Authority{Pins: s.pins}.VerifyRetirement(raw, w.root, sc.ID, sc.Generation)
	}
	require.Error(t, err)

	// lot bounds
	lots := nested(custodyGenerationLots, sc.ID, sc.Generation)
	huge := custodyOf(t, sc)
	huge[lots] = bigWord(maxLots + 1)
	hs := setup{pins: s.pins, custody: huge, registry: s.registry}
	_, _, err = BuildRetirementWitness(context.Background(), &worldSource{t: t, w: hs.world(t)}, s.pins, sc.ID, sc.Generation)
	require.ErrorIs(t, err, ErrWitness)
}

// blockClient answers eth_getBlockByHash and nothing else.
type blockClient struct {
	answer string
	err    error
}

func (c *blockClient) CallContext(_ context.Context, result any, method string, _ ...any) error {
	if method != "eth_getBlockByHash" {
		return errors.New(method + ": method not found")
	}
	if c.err != nil {
		return c.err
	}
	raw, ok := result.(*json.RawMessage)
	if !ok {
		return errors.New("unexpected result type")
	}
	*raw = json.RawMessage(c.answer)
	return nil
}

// The visibility question the reject builder asks before it reads proofs: a client that has not imported the certified block answers
// false (and the builder retries), a client that has it answers true, and a failing client reports why.
func TestRPCBlockVisibilityTellsABlockTheClientCanServe(t *testing.T) {
	block := [32]byte{0x29, 0xc8}
	present := &blockClient{answer: `{"hash":"0x29c8"}`}
	ok, err := RPCBlockVisibility(present)(context.Background(), block)
	require.NoError(t, err)
	require.True(t, ok)

	absent := &blockClient{answer: `null`}
	ok, err = RPCBlockVisibility(absent)(context.Background(), block)
	require.NoError(t, err)
	require.False(t, ok, "a null answer is a block the client cannot serve yet")

	broken := &blockClient{err: errors.New("dial tcp: connection refused")}
	ok, err = RPCBlockVisibility(broken)(context.Background(), block)
	require.Error(t, err, "an unreachable client is reported, so the caller can tell it from not-yet")
	require.False(t, ok)
}

// opaqueClient is an execution client that answers only the calls a test scripts: every other method is an error, as a client that does
// not know the block does.
type opaqueClient struct {
	answers map[string]string
	errs    map[string]error
	calls   []string
}

func (c *opaqueClient) CallContext(_ context.Context, result any, method string, _ ...any) error {
	c.calls = append(c.calls, method)
	if err, ok := c.errs[method]; ok {
		return err
	}
	answer, ok := c.answers[method]
	if !ok {
		return errors.New(method + ": method not found")
	}
	switch out := result.(type) {
	case *json.RawMessage:
		*out = json.RawMessage(answer)
	case *string:
		*out = strings.Trim(answer, `"`)
	default:
		return errors.New(method + ": unsupported result")
	}
	return nil
}

func TestMissingProofBlockRetriesStayInsideTheReadBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := &opaqueClient{errs: map[string]error{"eth_getProof": &rpcError{code: -32001, message: "block not found"}}}
		ctx, cancel := context.WithTimeout(t.Context(), 3*proofVisibilityPoll+time.Nanosecond)
		defer cancel()
		account, slots, err := (RPCProofSource{Client: client, BlockHash: [32]byte{1}, RetryMissingBlock: true}).Proof(ctx, [20]byte{2}, [][32]byte{{3}})
		require.ErrorIs(t, err, ErrProofBlockUnavailable)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Empty(t, account)
		require.Empty(t, slots)
		require.Equal(t, []string{"eth_getProof", "eth_getProof", "eth_getProof", "eth_getProof"}, client.calls)
	})
}

// A proof read that fails must say whether the client is behind the certified block ("not yet": the block exists a few seconds later and
// the retry is the right answer) or will never serve it ("never": something else is wrong). Without it both look like "block not found".
// ristik/bft-core#1606.
func TestAFailedProofReadReportsTheHeadAndWhetherTheBlockIsThere(t *testing.T) {
	block := [32]byte{0x29, 0xc8}
	behind := &opaqueClient{
		answers: map[string]string{"eth_blockNumber": `"0x159"`},
		errs:    map[string]error{"eth_getProof": errors.New("-32001 block not found"), "eth_getBlockByHash": errors.New("-32001 block not found")},
	}
	_, _, err := RPCProofSource{Client: behind, BlockHash: block}.Proof(context.Background(), [20]byte{0xff, 0x03}, [][32]byte{{0x0c}})
	require.ErrorIs(t, err, ErrBuild)
	require.Contains(t, err.Error(), "block not found", "the client's own error is kept")
	require.Contains(t, err.Error(), "head 0x159", "how far behind the client is")
	require.Contains(t, err.Error(), "block absent", "and that it cannot serve it")
	require.Equal(t, []string{"eth_getProof", "eth_blockNumber", "eth_getBlockByHash"}, behind.calls, "diagnosis comes after the read, and only for it")

	// a client that has the block and still answers no proofs is a different failure, and the diagnosis says so
	lying := &opaqueClient{
		answers: map[string]string{"eth_blockNumber": `"0x160"`, "eth_getBlockByHash": `{"hash":"0x29c8"}`},
	}
	_, _, err = RPCProofSource{Client: lying, BlockHash: block}.Proof(context.Background(), [20]byte{0xff, 0x03}, [][32]byte{{0x0c}})
	require.ErrorIs(t, err, ErrBuild)
	require.Contains(t, err.Error(), "block present")

	// the head itself unavailable is reported, not hidden
	unreachable := &opaqueClient{
		errs: map[string]error{"eth_getProof": errors.New("dial tcp: connection refused"), "eth_blockNumber": errors.New("dial tcp: connection refused")},
	}
	_, _, err = RPCProofSource{Client: unreachable, BlockHash: block}.Proof(context.Background(), [20]byte{0xff, 0x03}, [][32]byte{{0x0c}})
	require.Contains(t, err.Error(), "head unavailable: dial tcp: connection refused")
}

// Only the client's own "I do not have it" establishes absence: a transport error or a deadline leaves the block unknown, and the diagnosis
// stays inside the caller's remaining budget instead of spending a second one (ristik/bft-core#1612).
func TestTheProofDiagnosisStaysInsideTheCallersBudget(t *testing.T) {
	block := [32]byte{0x29, 0xc8}
	transport := &opaqueClient{
		answers: map[string]string{"eth_blockNumber": `"0x159"`},
		errs:    map[string]error{"eth_getProof": errors.New("block not found"), "eth_getBlockByHash": errors.New("dial tcp: connection refused")},
	}
	_, _, err := RPCProofSource{Client: transport, BlockHash: block}.Proof(context.Background(), [20]byte{0xff, 0x03}, [][32]byte{{0x0c}})
	require.Contains(t, err.Error(), "block unknown: dial tcp: connection refused", "not the client saying it has no such block")

	// an authoritative -32001 is absence
	authoritative := &opaqueClient{
		answers: map[string]string{"eth_blockNumber": `"0x159"`},
		errs:    map[string]error{"eth_getProof": errors.New("-32001 block not found"), "eth_getBlockByHash": &rpcError{code: -32001, message: "block not found"}},
	}
	_, _, err = RPCProofSource{Client: authoritative, BlockHash: block}.Proof(context.Background(), [20]byte{0xff, 0x03}, [][32]byte{{0x0c}})
	require.Contains(t, err.Error(), "block absent: -32001 block not found")

	// nothing is asked once the read has spent its own budget: the caller is not kept waiting for a second opinion
	spent, cancel := context.WithCancel(context.Background())
	cancel()
	asked := &opaqueClient{}
	_, _, err = RPCProofSource{Client: asked, BlockHash: block}.Proof(spent, [20]byte{0xff, 0x03}, [][32]byte{{0x0c}})
	require.Contains(t, err.Error(), "no diagnosis: the read's budget is spent")
	require.Equal(t, []string{"eth_getProof"}, asked.calls, "no diagnostic call outlives the caller")

	// a client that blocks until its context ends cannot hold the caller past its deadline
	hang := &hangingClient{}
	start := time.Now()
	ctx, stop := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer stop()
	_, _, err = RPCProofSource{Client: hang, BlockHash: block}.Proof(ctx, [20]byte{0xff, 0x03}, [][32]byte{{0x0c}})
	require.ErrorIs(t, err, ErrBuild)
	require.Less(t, time.Since(start), 2*time.Second, "the read's own budget ends the call")
	require.Contains(t, err.Error(), "no diagnosis: the read's budget is spent", "a client that never answered has not said it lacks the block")
}

// rpcError is a JSON-RPC error with a code, as an execution client returns it.
type rpcError struct {
	code    int
	message string
}

func (e *rpcError) Error() string  { return fmt.Sprintf("%d %s", e.code, e.message) }
func (e *rpcError) ErrorCode() int { return e.code }

// hangingClient blocks every call until its context ends.
type hangingClient struct{}

func (hangingClient) CallContext(ctx context.Context, _ any, _ string, _ ...any) error {
	<-ctx.Done()
	return ctx.Err()
}
