package consensus

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"reflect"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-core/internal/testutils/messagecases"
	testnetwork "github.com/unicitynetwork/bft-core/internal/testutils/network"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	testpeer "github.com/unicitynetwork/bft-core/internal/testutils/peer"
)

// A manager whose network does not check the structure of what it delivers drops a malformed message itself, before anything reads it,
// and goes on: after every such message it still answers a state request.
func TestMalformedMessagesAreDroppedByTheLoop(t *testing.T) {
	mockNet := testnetwork.NewRootMockNetwork()
	cm, rootNode, _ := initConsensusManager(t, mockNet)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- cm.Run(ctx) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(10 * time.Second):
			t.Error("the manager did not stop")
		}
	}()

	answers := 0
	requireAnswer := func(after string) {
		t.Helper()
		answers++
		mockNet.Receive(&abdrc.StateRequestMsg{NodeId: rootNode.PeerConf.ID.String()})
		require.Eventually(t, func() bool { return len(mockNet.SentMessages(network.ProtocolRootStateResp)) == answers }, 10*time.Second, 5*time.Millisecond,
			"no answer to a state request after %s", after)
	}
	requireAnswer("the start")
	for _, c := range messagecases.RootConsensus() {
		for _, m := range c.Malformed {
			received, err := messagecases.OverTheWire(m.Msg)
			require.NoError(t, err)
			mockNet.Receive(received)
			requireAnswer(fmt.Sprintf("a %s %s", c.Name, m.Why))
		}
	}
	// a nil message of each type, which no decoder produces, is dropped the same way
	for _, m := range []any{(*abdrc.ProposalMsg)(nil), (*abdrc.VoteMsg)(nil), (*abdrc.TimeoutMsg)(nil), (*abdrc.IrChangeReqMsg)(nil), (*abdrc.StateMsg)(nil),
		(*abdrc.StateRequestMsg)(nil), (*abdrc.CommitCertRequestMsg)(nil), (*abdrc.CommitCertMsg)(nil), (*abdrc.LinkReportMsg)(nil), (*abdrc.PassOnVoteMsg)(nil), (*abdrc.HandoffApprovalMsg)(nil), (*abdrc.HandoffAbortApprovalMsg)(nil), (*abdrc.PosControlSubmissionMsg)(nil)} {
		mockNet.Receive(m)
		requireAnswer(fmt.Sprintf("a nil %T", m))
	}
	select {
	case err := <-done:
		t.Fatalf("the manager stopped: %v", err)
	default:
	}
}

// The same over the production path: a root on a libp2p network is sent malformed messages by another root of its committee, and answers
// the request that follows.
func TestMalformedMessagesOverTheNetworkLeaveTheRootRunning(t *testing.T) {
	obs := testobservability.Default(t)
	rootNode, otherNode := testutils.NewTestNode(t), testutils.NewTestNode(t)
	rootPeer, otherPeer := testpeer.CreatePeer(t, rootNode.PeerConf), testpeer.CreatePeer(t, otherNode.PeerConf)
	rootNet, err := network.NewLibP2RootConsensusNetwork(rootPeer, 100, 5*time.Second, obs)
	require.NoError(t, err)
	otherNet, err := network.NewLibP2RootConsensusNetwork(otherPeer, 100, 5*time.Second, obs)
	require.NoError(t, err)
	otherPeer.Network().Peerstore().AddAddrs(rootPeer.ID(), rootPeer.MultiAddresses(), peerstore.PermanentAddrTTL)

	cm, _ := initConsensusManagerFor(t, rootNode, []*testutils.TestNode{otherNode}, rootNet, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- cm.Run(ctx) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(10 * time.Second):
			t.Error("the manager did not stop")
		}
	}()

	requireAnswer := func(after string) {
		t.Helper()
		require.NoError(t, otherNet.Send(ctx, &abdrc.CommitCertRequestMsg{NodeId: otherPeer.ID().String()}, rootPeer.ID()))
		deadline := time.After(30 * time.Second)
		for {
			select {
			case m := <-otherNet.ReceivedChannel():
				if _, answered := m.(*abdrc.CommitCertMsg); answered { // the root's timeout votes arrive too
					return
				}
			case err := <-done:
				t.Fatalf("the manager stopped after %s: %v", after, err)
			case <-deadline:
				t.Fatalf("no answer to a request after %s", after)
			}
		}
	}
	requireAnswer("the start")
	for _, c := range messagecases.RootConsensus() {
		for _, m := range c.Malformed {
			var err error
			require.Eventually(t, func() bool { // of some types one at a time is sent: this one waits for the one before
				err = otherNet.Send(ctx, m.Msg, rootPeer.ID())
				return !errors.Is(err, network.ErrSendLimit)
			}, 30*time.Second, time.Millisecond)
			require.NoError(t, err, "a %s %s", c.Name, m.Why)
		}
		requireAnswer("the malformed messages of type " + c.Name)
	}
}

// ---- real messages, changed ----

type wireMessage struct {
	name string
	typ  reflect.Type
	data []byte
}

// capturedMessages runs three roots of four and returns what they sent the fourth, which was never told: a proposal on a QC, a proposal
// after a timeout, a vote, and timeout votes with and without the previous round's certificate. The fourth root's manager is returned
// started but not running, so that its handlers can be called with the messages one by one.
func capturedMessages(t *testing.T) (*ConsensusManager, []wireMessage) {
	t.Helper()
	cms, rootNet := createConsensusManagers(t, 4, nil)
	held := cms[3]
	wanted := []string{"proposal", "proposal after a timeout", "vote", "timeout vote", "timeout vote with the last round's certificate"}
	var mu sync.Mutex
	got := map[string]wireMessage{}
	rootNet.SetFirewall(func(_, to peer.ID, msg any) bool {
		if to != held.id {
			return false
		}
		var name string
		switch m := msg.(type) {
		case *abdrc.ProposalMsg:
			name = wanted[0]
			if m.LastRoundTc != nil {
				name = wanted[1]
			}
		case *abdrc.VoteMsg:
			name = wanted[2]
		case *abdrc.TimeoutMsg:
			name = wanted[3]
			if m.LastTC != nil {
				name = wanted[4]
			}
		default:
			return true
		}
		mu.Lock()
		defer mu.Unlock()
		if _, have := got[name]; !have {
			if raw, err := types.Cbor.Marshal(msg); err == nil {
				got[name] = wireMessage{name: name, typ: reflect.TypeOf(msg).Elem(), data: raw}
			}
		}
		return true
	})

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for _, cm := range cms[:3] {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = cm.Run(ctx)
		}()
		go func() { // nobody else takes the certificates
			for {
				select {
				case <-ctx.Done():
					return
				case <-cm.certResultCh:
				}
			}
		}()
	}
	complete := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(got) == len(wanted)
	}
	ok := untilTrue(complete, 2*time.Minute, 20*time.Millisecond)
	cancel()
	wg.Wait()
	rootNet.SetFirewall(func(peer.ID, peer.ID, any) bool { return true }) // what the fourth root sends from here on goes nowhere
	mu.Lock()
	defer mu.Unlock()
	require.True(t, ok, "captured only %d of %d kinds of message", len(got), len(wanted))
	out := make([]wireMessage, 0, len(wanted))
	for _, name := range wanted {
		out = append(out, got[name])
	}
	require.NoError(t, held.startContext(context.Background()))
	t.Cleanup(held.pacemaker.Stop)
	// nothing runs the fourth root's loops: the certificates a handled message makes it issue are taken here
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-held.ucSink:
			}
		}
	}()
	return held, out
}

func untilTrue(cond func() bool, wait, tick time.Duration) bool {
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(tick)
	}
	return cond()
}

var wireShapes = map[string][]byte{
	"null": {0xf6}, "an empty array": {0x80}, "an empty map": {0xa0}, "[null]": {0x81, 0xf6}, "empty bytes": {0x40}, "zero": {0x00},
	"the largest number": {0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
}

// messageHandling is what a root does with the bytes of one received message: decode, check the structure, handle.
type messageHandling struct {
	cm               *ConsensusManager
	decoded, handled int
	panics           map[string]int
}

// handle reports the panic of the handler, if any, with the first frame in this repository's code.
func (h *messageHandling) handle(typ reflect.Type, data []byte) (site string) {
	msg := reflect.New(typ).Interface()
	if types.Cbor.Unmarshal(data, msg) != nil {
		return ""
	}
	h.decoded++
	defer func() {
		if p := recover(); p != nil {
			site = fmt.Sprintf("%v at %s", p, firstOwnFrame(debug.Stack()))
			h.panics[site]++
		}
	}()
	if network.CheckStructure(msg) != nil {
		return ""
	}
	h.handled++
	_ = h.cm.handleRootNetMsg(context.Background(), msg)
	return ""
}

func firstOwnFrame(stack []byte) string {
	seenPanic := false
	for _, l := range strings.Split(string(stack), "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "panic(") {
			seenPanic = true
			continue
		}
		if !seenPanic || !strings.Contains(l, ".go:") || strings.Contains(l, "/runtime/") || strings.Contains(l, "message_structure_test.go") {
			continue
		}
		if i := strings.Index(l, " +0x"); i > 0 {
			l = l[:i]
		}
		if i := strings.LastIndex(l, "/core/"); i >= 0 {
			l = l[i+1:]
		}
		return l
	}
	return "?"
}

// Real proposals, votes and timeout votes with every single item replaced by null and by other shapes, and then with random changes,
// through the decoder, the structure check and the handlers of a root they were sent to: nothing panics. The unchanged messages are
// handled last, so that the changed ones meet the root in the state the messages were made for.
func TestChangedMessagesNeverPanicTheHandlers(t *testing.T) {
	held, msgs := capturedMessages(t)
	h := &messageHandling{cm: held, panics: map[string]int{}}

	total := 0
	for _, m := range msgs {
		items := wireItems(m.data)
		require.NotEmpty(t, items, m.name)
		for idx, it := range items {
			for shape, repl := range wireShapes {
				mut := slices.Concat(m.data[:it[0]], repl, m.data[it[1]:])
				if bytes.Equal(mut, m.data) {
					continue
				}
				total++
				if site := h.handle(m.typ, mut); site != "" && h.panics[site] == 1 {
					t.Errorf("%s: item %d replaced by %s panics: %s", m.name, idx, shape, site)
				}
			}
		}
	}
	t.Logf("%d messages with one item replaced: %d decoded, %d passed the structure check and were handled", total, h.decoded, h.handled)
	require.Greater(t, total, 1000)
	require.Greater(t, h.handled, 100, "the handlers were exercised")

	mutants := 20000
	if v, err := strconv.Atoi(os.Getenv("UBFT_TEST_MESSAGE_MUTANTS")); err == nil && v > 0 {
		mutants = v
	}
	// the messages are signed with keys made for this run, so a run cannot be repeated from a seed: a failure prints the changed bytes
	// and the place of the panic instead
	rng := rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 0x6d657373616765)) // #nosec G115 a seed
	before := h.decoded
	for range mutants {
		m := msgs[rng.IntN(len(msgs))]
		mut := randomChange(rng, m.data, msgs)
		if site := h.handle(m.typ, mut); site != "" && h.panics[site] == 1 {
			t.Errorf("%s changed to %x panics: %s", m.name, mut, site)
		}
	}
	t.Logf("%d messages with random changes (UBFT_TEST_MESSAGE_MUTANTS sets the number): %d decoded, %d handled in all", mutants, h.decoded-before, h.handled)

	for _, m := range msgs {
		require.Empty(t, h.handle(m.typ, m.data), "the unchanged %s", m.name)
	}
	require.Empty(t, h.panics)
}

// randomChange is data after one to three changes: a flipped bit, an overwritten, removed or inserted run of bytes, a cut, or one item
// replaced by a shape or by an item of another message.
func randomChange(rng *rand.Rand, data []byte, corpus []wireMessage) []byte {
	out := bytes.Clone(data)
	for range 1 + rng.IntN(3) {
		if len(out) == 0 {
			return out
		}
		at := rng.IntN(len(out))
		switch rng.IntN(7) {
		case 0:
			out[at] ^= 1 << rng.IntN(8)
		case 1:
			out[at] = byte(rng.IntN(256))
		case 2:
			end := min(len(out), at+1+rng.IntN(8))
			out = slices.Concat(out[:at], out[end:])
		case 3:
			ins := make([]byte, 1+rng.IntN(8))
			for i := range ins {
				ins[i] = byte(rng.IntN(256))
			}
			out = slices.Concat(out[:at], ins, out[at:])
		case 4:
			out = out[:at]
		default:
			items := wireItems(out)
			if len(items) == 0 {
				continue
			}
			it := items[rng.IntN(len(items))]
			var repl []byte
			if rng.IntN(2) == 0 {
				shapes := [][]byte{{0xf6}, {0x80}, {0xa0}, {0x81, 0xf6}, {0x40}, {0x00}, {0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, {0x20}, {0x60}}
				repl = shapes[rng.IntN(len(shapes))]
			} else {
				other := corpus[rng.IntN(len(corpus))].data
				if oi := wireItems(other); len(oi) > 0 {
					o := oi[rng.IntN(len(oi))]
					repl = other[o[0]:o[1]]
				}
			}
			out = slices.Concat(out[:it[0]], repl, out[it[1]:])
		}
	}
	return out
}

// wireItems are the byte ranges of every CBOR item of b (definite lengths, what the encoder writes); nil when b is not well-formed.
func wireItems(b []byte) (out [][2]int) {
	defer func() {
		if recover() != nil {
			out = nil
		}
	}()
	var walk func(i int) int
	walk = func(i int) int {
		start := i
		major, info := b[i]>>5, b[i]&31
		i++
		var n uint64
		switch {
		case info < 24:
			n = uint64(info)
		case info <= 27:
			size := 1 << (info - 24)
			for _, c := range b[i : i+size] {
				n = n<<8 | uint64(c)
			}
			i += size
		default:
			panic("unsupported")
		}
		if major >= 2 && major <= 5 && n > uint64(len(b)) { // a length or a count: never more than the bytes there are
			panic("too long")
		}
		switch major {
		case 2, 3:
			i += int(n) // #nosec G115 bounded by the length above
			if i > len(b) {
				panic("too long")
			}
		case 4:
			for range n {
				i = walk(i)
			}
		case 5:
			for range 2 * n {
				i = walk(i)
			}
		case 6:
			i = walk(i)
		}
		out = append(out, [2]int{start, i})
		return i
	}
	if len(b) == 0 || walk(0) != len(b) {
		return nil
	}
	return out
}
