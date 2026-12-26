package poswitness

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
)

func TestFetchSharesTimeAmongPeers(t *testing.T) {
	h, data := witness(1)
	n := &network{self: "asker", servers: map[peer.ID]*Server{"holder": NewServer(memSource{h: data}, allowAll)}}
	op := openerFunc(func(ctx context.Context, id peer.ID, protocol string) (Stream, error) {
		if id == "holder" {
			return n.CreateStream(ctx, id, protocol)
		}
		c, s := pipePair()
		go func() {
			defer s.Close()
			if _, err := io.CopyN(io.Discard, s, 32); err != nil {
				return
			}
			if id == "partial" || id == "invalid" {
				var header [4]byte
				binary.BigEndian.PutUint32(header[:], uint32(len(data)))
				_, _ = s.Write(header[:])
				if id == "invalid" {
					_, _ = s.Write(make([]byte, len(data)))
					return
				}
				for i := range data {
					if _, err := s.Write(data[i : i+1]); err != nil {
						return
					}
					time.Sleep(25 * time.Millisecond)
				}
			}
			_, _ = io.Copy(io.Discard, s)
		}()
		return c, nil
	})
	for _, ids := range [][]peer.ID{{"first", "holder"}, {"partial", "first", "second", "holder"}, {"invalid", "holder"}} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		got, err := Fetch(ctx, op, ids, h, MaxWitnessBytes)
		cancel()
		require.NoError(t, err)
		require.Equal(t, data, got)
	}
}

func TestFetchWithSixteenPeers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		silent int
		calls  int
	}{
		{"all available", 0, 1},
		{"five delayed", 5, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, data := witness(2)
			peers := make([]peer.ID, 16)
			n := &network{self: "asker", servers: make(map[peer.ID]*Server)}
			for i := range peers {
				peers[i] = peer.ID(fmt.Sprintf("peer-%d", i))
				if i >= tc.silent {
					n.servers[peers[i]] = NewServer(memSource{h: data}, allowAll)
				}
			}
			var asked []peer.ID
			op := openerFunc(func(ctx context.Context, id peer.ID, protocol string) (Stream, error) {
				asked = append(asked, id)
				if n.servers[id] == nil {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				// One round trip to open the stream and one to get the reply.
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(2 * 250 * time.Millisecond):
					return n.CreateStream(ctx, id, protocol)
				}
			})
			fetcher := NewFetcher(op)
			for call := 1; call <= tc.calls; call++ {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				got, err := fetcher.Fetch(ctx, h, peers, MaxWitnessBytes)
				cancel()
				if call < tc.calls {
					require.ErrorIs(t, err, ErrUnavailable)
					continue
				}
				require.NoError(t, err)
				require.Equal(t, data, got)
			}
			require.Equal(t, peers[:tc.silent+1], asked)
		})
	}
}
