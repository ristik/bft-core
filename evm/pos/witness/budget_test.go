package poswitness

import (
	"context"
	"encoding/binary"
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
			if id == "partial" {
				var header [4]byte
				binary.BigEndian.PutUint32(header[:], uint32(len(data)))
				_, _ = s.Write(header[:])
				_, _ = s.Write(data[:1])
			}
			_, _ = io.Copy(io.Discard, s)
		}()
		return c, nil
	})
	for _, ids := range [][]peer.ID{{"first", "holder"}, {"partial", "first", "second", "holder"}} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		got, err := Fetch(ctx, op, ids, h, MaxWitnessBytes)
		cancel()
		require.NoError(t, err)
		require.Equal(t, data, got)
	}
}
