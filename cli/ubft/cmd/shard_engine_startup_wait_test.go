package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/evm/engineapi"
)

func startupCapabilityCheck(t *testing.T, url string) func(context.Context) error {
	t.Helper()
	secret, err := engineapi.ParseSecret(strings.Repeat("12", 32))
	require.NoError(t, err)
	adapter := engineapi.NewAdapter(engineapi.Config{EngineURL: url, EthURL: url, Secret: secret}, nil)
	adapter.RequireSealCapabilities()
	return adapter.CheckCapabilities
}

func closedEngineAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	address := listener.Addr().String()
	require.NoError(t, listener.Close())
	return address
}

func TestWaitEngineCapabilitiesDelayedListener(t *testing.T) {
	address := closedEngineAddress(t)
	check := startupCapabilityCheck(t, "http://"+address)
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	var calls int
	err := waitEngineCapabilities(t.Context(), "http://"+address, func(ctx context.Context) error {
		calls++
		err := check(ctx)
		if calls == 1 {
			// Start the real listener only after the actual HTTP client
			// observed the connection refusal. Echo the requested capabilities.
			require.ErrorIs(t, err, syscall.ECONNREFUSED)
			listener, listenErr := net.Listen("tcp4", address)
			require.NoError(t, listenErr)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					Method string     `json:"method"`
					Params [][]string `json:"params"`
				}
				if json.NewDecoder(r.Body).Decode(&req) != nil || req.Method != "engine_exchangeCapabilities" || len(req.Params) != 1 {
					http.Error(w, "unexpected request", http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": req.Params[0]})
			}))
			require.NoError(t, server.Listener.Close())
			server.Listener = listener
			server.Start()
			t.Cleanup(server.Close)
		}
		return err
	}, log, time.Second, time.Millisecond)
	require.NoError(t, err)
	require.Equal(t, 2, calls)
	require.Equal(t, 1, strings.Count(logs.String(), "Waiting for Engine API"))
	require.Contains(t, logs.String(), "address="+address)
	require.Equal(t, 1, strings.Count(logs.String(), "passed the capability check"))
}

func TestWaitEngineCapabilitiesNeverReachable(t *testing.T) {
	engineURL := "http://" + closedEngineAddress(t)
	check := startupCapabilityCheck(t, engineURL)
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	var calls int
	start := time.Now()
	err := waitEngineCapabilities(t.Context(), engineURL, func(ctx context.Context) error {
		calls++
		return check(ctx)
	}, log, 100*time.Millisecond, 5*time.Millisecond)
	require.Error(t, err)
	require.Contains(t, err.Error(), "Engine API still unreachable")
	require.ErrorIs(t, err, syscall.ECONNREFUSED)
	require.Greater(t, calls, 1)
	require.Less(t, time.Since(start), 5*time.Second)
	require.Equal(t, 1, strings.Count(logs.String(), "Waiting for Engine API"))
	require.NotContains(t, logs.String(), "passed the capability check")
}

func TestWaitEngineCapabilitiesStopsOnCancellation(t *testing.T) {
	engineURL := "http://" + closedEngineAddress(t)
	lookup := &net.DNSError{Err: "no such host", Name: "ureth2", IsNotFound: true}
	for _, tc := range []struct {
		name  string
		check func(context.Context) error
		want  error
	}{
		{"connection refusal", startupCapabilityCheck(t, engineURL), syscall.ECONNREFUSED},
		{"missing DNS name", func(context.Context) error { return lookup }, lookup},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			firstRefusal := make(chan error, 1)
			done := make(chan error, 1)
			go func() {
				calls := 0
				done <- waitEngineCapabilities(ctx, engineURL, func(ctx context.Context) error {
					calls++
					err := tc.check(ctx)
					if calls == 1 {
						firstRefusal <- err
					}
					return err
				}, slog.New(slog.DiscardHandler), 5*time.Second, 3*time.Second)
			}()
			select {
			case err := <-firstRefusal:
				require.ErrorIs(t, err, tc.want)
			case <-time.After(time.Second):
				t.Fatal("the initial capability attempt did not finish")
			}
			cancel()
			select {
			case err := <-done:
				require.ErrorIs(t, err, context.Canceled)
			case <-time.After(time.Second):
				t.Fatal("cancellation did not interrupt the startup wait")
			}
		})
	}
}

func TestWaitEngineCapabilitiesDNS(t *testing.T) {
	for _, tc := range []struct {
		name string
		dns  *net.DNSError
	}{
		{"SERVFAIL", &net.DNSError{Err: "server misbehaving", IsTemporary: true}},
		{"permanent DNS failure", &net.DNSError{Err: "server misbehaving"}},
		{"unknown hostname", &net.DNSError{Err: "no such host", IsNotFound: true}},
		{"DNS timeout", &net.DNSError{Err: "i/o timeout", IsTemporary: true, IsTimeout: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The HTTP Engine client wraps the Go resolver error at each layer.
			tc.dns.Name, tc.dns.Server = "ureth2", "127.0.0.11:53"
			lookup := fmt.Errorf("engineapi: checking capabilities: %w", &url.Error{
				Op: "Post", URL: "http://ureth2:8551", Err: &net.OpError{Op: "dial", Net: "tcp", Err: tc.dns},
			})
			calls := 0
			err := waitEngineCapabilities(t.Context(), "http://ureth2:8551", func(context.Context) error {
				calls++
				if calls == 1 {
					return lookup
				}
				return nil
			}, slog.New(slog.DiscardHandler), time.Second, time.Millisecond)
			require.NoError(t, err)
			require.Equal(t, 2, calls)
		})
	}
}

func TestWaitEngineCapabilitiesUnknownHostnameIsBounded(t *testing.T) {
	lookup := &net.DNSError{Err: "no such host", Name: "ureth2", IsNotFound: true}
	var calls int
	start := time.Now()
	err := waitEngineCapabilities(t.Context(), "http://ureth2:8551", func(context.Context) error {
		calls++
		return lookup
	}, slog.New(slog.DiscardHandler), 50*time.Millisecond, time.Millisecond)
	require.ErrorIs(t, err, lookup)
	require.ErrorContains(t, err, "Engine API still unreachable")
	require.GreaterOrEqual(t, time.Since(start), 50*time.Millisecond)
	require.Less(t, time.Since(start), time.Second)
	require.Greater(t, calls, 1)
}

func TestWaitEngineCapabilitiesKeepsLastLookupErrorAtDeadline(t *testing.T) {
	lookup := &net.DNSError{Err: "no such host", Name: "ureth2", IsNotFound: true}
	var calls int
	err := waitEngineCapabilities(t.Context(), "http://ureth2:8551", func(ctx context.Context) error {
		calls++
		if calls == 1 {
			return lookup
		}
		<-ctx.Done()
		return &url.Error{Op: "Post", URL: "http://ureth2:8551", Err: ctx.Err()}
	}, slog.New(slog.DiscardHandler), 50*time.Millisecond, time.Millisecond)
	require.ErrorIs(t, err, lookup)
	require.ErrorContains(t, err, "Engine API still unreachable")
	require.Equal(t, 2, calls)
}

func TestWaitEngineCapabilitiesDialTimeout(t *testing.T) {
	for _, err := range []error{
		&net.OpError{Op: "dial", Net: "tcp", Err: context.DeadlineExceeded},
		// http.Client.Timeout may replace the underlying dial error.
		&url.Error{Op: "Post", URL: "http://ureth2:8551", Err: context.DeadlineExceeded},
	} {
		calls := 0
		got := waitEngineCapabilities(t.Context(), "http://ureth2:8551", func(context.Context) error {
			calls++
			if calls == 1 {
				return err
			}
			return nil
		}, slog.New(slog.DiscardHandler), time.Second, time.Millisecond)
		require.NoError(t, got)
		require.Equal(t, 2, calls)
	}
}

func TestWaitEngineCapabilitiesConnectedTimeoutFailsImmediately(t *testing.T) {
	received := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case received <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	t.Cleanup(server.Close)
	check := startupCapabilityCheck(t, server.URL)
	calls := 0
	err := waitEngineCapabilities(t.Context(), server.URL, func(ctx context.Context) error {
		calls++
		ctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
		defer cancel()
		return check(ctx)
	}, slog.New(slog.DiscardHandler), 2*time.Second, time.Millisecond)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Equal(t, 1, calls, "a timeout after reaching the server must fail immediately")
	select {
	case <-received:
	default:
		t.Fatal("the request did not reach the server")
	}
}

func TestWaitEngineCapabilitiesRefusesIncompatibleResponse(t *testing.T) {
	for _, tc := range []struct {
		name, diagnostic string
		handler          http.HandlerFunc
	}{
		{
			name: "authentication error", diagnostic: "HTTP 401",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
			},
		},
		{
			name: "missing capability", diagnostic: "missing required capabilities",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":["engine_forkchoiceUpdatedV3"]}`)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(tc.handler)
			t.Cleanup(server.Close)
			check := startupCapabilityCheck(t, server.URL)
			var logs bytes.Buffer
			log := slog.New(slog.NewTextHandler(&logs, nil))
			var calls int
			err := waitEngineCapabilities(t.Context(), server.URL, func(ctx context.Context) error {
				calls++
				return check(ctx)
			}, log, time.Second, time.Millisecond)
			require.ErrorContains(t, err, tc.diagnostic)
			require.Equal(t, 1, calls, "a reachable but incompatible Engine must fail on its first answer")
			require.Empty(t, logs.String())
		})
	}
}
