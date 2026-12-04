package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// shardReplayed is a full shard node's own note that its journal began at genesis or with a replay from genesis, so that it can vote. The paired
// root reads it while the shard node does not answer: a validator's next seat must not depend on its shard process running at the cutoff of a
// handoff (vrShardDuty).
//
// The note lies next to the endpoint of the validator's signing authority. Every shard node of this validator signs through that one authority,
// whichever home, journal or archive it has, and a certified base cannot be requested without it. So there is one note for a validator. It
// speaks of the journal that was started last: each start with a full journal writes it anew, and a certified base withdraws it, durably, before
// its request is written and at every start.
type shardReplayed struct {
	Format    string            `json:"format"`
	Node      string            `json:"node"` // the EVM validator's node ID
	Network   types.NetworkID   `json:"network"`
	Partition types.PartitionID `json:"partition"`
	Shard     string            `json:"shard"`
	ShardConf hex.Bytes         `json:"shardConf"` // the hash of the genesis shard configuration, which both nodes are given
	Journal   string            `json:"journal"`   // the execution journal it speaks of, as the shard node names it
}

const (
	shardReplayedFormat = "unicity.shard-replayed.v1"
	shardReplayedFile   = "shard-replayed.json"
	maxShardReplayed    = 16 << 10
)

// shardReplayedOf is the note for a shard, from its genesis configuration and that one's hash.
func shardReplayedOf(conf *types.PartitionDescriptionRecord, confHash []byte, node, journal string) shardReplayed {
	return shardReplayed{Format: shardReplayedFormat, Node: node, Network: conf.NetworkID, Partition: conf.PartitionID, Shard: conf.ShardID.String(),
		ShardConf: confHash, Journal: journal}
}

// shardReplayedPaths are where the note can lie for the authority a shard node signs through: the directory of its sockets, or the one inside it
// that holds only the possession-proof endpoint and is all of the authority that a root in a container sees.
func shardReplayedPaths(authoritySocket string) (main, popOnly string) {
	dir := filepath.Dir(authoritySocket)
	return filepath.Join(dir, shardReplayedFile), filepath.Join(dir, "pop", shardReplayedFile)
}

// noteShardReplayed makes the note durable, beside the possession-proof endpoint.
func noteShardReplayed(authoritySocket string, note shardReplayed) error {
	path, popOnly := shardReplayedPaths(authoritySocket)
	if fi, err := os.Stat(filepath.Dir(popOnly)); err == nil && fi.IsDir() {
		path = popOnly
	}
	raw, err := json.MarshalIndent(note, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+shardReplayedFile+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(raw)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// publishShardReplayed is called at every start, once the journal has said how it began and before the node acts. A full node that cannot write the
// note goes on: then only its own answer speaks for it, and the log says so.
func publishShardReplayed(authoritySocket string, followOnly bool, note shardReplayed, log *slog.Logger) error {
	if authoritySocket == "" {
		return nil // the local key has no place that the root and every home of this validator share
	}
	if followOnly {
		return withdrawShardReplayed(authoritySocket)
	}
	if err := noteShardReplayed(authoritySocket, note); err != nil {
		log.Warn("the root node cannot be told that this shard node can vote: while this process does not answer, the root gives no handoff proof and no readiness", "error", err)
	}
	return nil
}

// withdrawShardReplayed removes the note, durably, wherever it lies. A note that cannot be removed is an error: it would speak for a journal that
// cannot vote.
func withdrawShardReplayed(authoritySocket string) error {
	if authoritySocket == "" {
		return nil
	}
	main, popOnly := shardReplayedPaths(authoritySocket)
	for _, path := range []string{main, popOnly} {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("withdrawing the note that this validator's shard node can vote: %w", err)
		}
		// also when it was gone already: an earlier run may have removed it and not got to the sync
		if err := syncDir(filepath.Dir(path)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("withdrawing the note that this validator's shard node can vote: %w", err)
		}
	}
	return nil
}

// checkShardReplayed is nil if the note in path is of this shard's validator want.Node and of the chain the root runs.
func checkShardReplayed(path string, want shardReplayed) error {
	raw, err := readBounded(path, maxShardReplayed)
	if err != nil {
		return fmt.Errorf("no note of a full shard node: %w", err)
	}
	var note shardReplayed
	if err := json.Unmarshal(raw, &note); err != nil {
		return fmt.Errorf("the note %s: %w", path, err)
	}
	if note.Format != shardReplayedFormat || want.Node == "" || note.Node != want.Node || note.Network != want.Network || note.Partition != want.Partition ||
		note.Shard != want.Shard || len(want.ShardConf) == 0 || !bytes.Equal(note.ShardConf, want.ShardConf) {
		return fmt.Errorf("the note %s is of another validator or chain: EVM node %s, not %s", path, note.Node, want.Node)
	}
	return nil
}
