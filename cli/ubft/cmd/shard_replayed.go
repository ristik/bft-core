package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// shardReplayed is a full shard node's own note that its journal began at genesis or with a replay from genesis, so that it can vote. The paired
// root reads it while the shard node does not answer: a validator's next seat must not depend on its shard process running at the cutoff of a
// handoff (vrShardDuty).
//
// The note lies next to the endpoint of the validator's signing authority. Every shard node of this validator signs through that one authority,
// whichever home, journal or archive it has, and a certified base cannot be requested without it. So there is one note for a validator. Every
// start withdraws it, durably, before it opens a journal, and only a full node writes it again, once its start and a requested replay have
// succeeded (publishShardReplayed). A start that fails or is interrupted leaves none.
//
// Limit: nothing ties the note to the authority's active session. The authority knows sessions and signing rounds but no journal, and the root's
// credential there only asks for possession proofs. So an authority directory that is restored from a backup or copied can bring an old note
// back, until the shard node's next start. A wrong note cannot make a node from a base sign (followCertifiedBase does not read it). It can only
// let a seat count that stays silent.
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

// shardReplayedPaths are where the note can lie for the authority a shard node signs through: the directory of its sockets, or a directory that
// holds only the possession-proof endpoint and is all of the authority that a root in a container sees. That one is "pop" inside the socket's
// directory, or, when the shard node's endpoint lies in the authority's "client" directory (the shard container mounts only that one of the
// authority's directories, so that the operator socket and credential stay out of it), "pop" beside it.
func shardReplayedPaths(authoritySocket string) (main string, popOnly []string) {
	dir := filepath.Dir(authoritySocket)
	popOnly = []string{filepath.Join(dir, "pop", shardReplayedFile)}
	if filepath.Base(dir) == "client" {
		popOnly = append(popOnly, filepath.Join(filepath.Dir(dir), "pop", shardReplayedFile))
	}
	return filepath.Join(dir, shardReplayedFile), popOnly
}

// noteShardReplayed makes the note durable, beside the possession-proof endpoint, unless ctx has ended.
func noteShardReplayed(ctx context.Context, authoritySocket string, note shardReplayed) error {
	path, pops := shardReplayedPaths(authoritySocket)
	for _, popOnly := range pops {
		if fi, err := os.Stat(filepath.Dir(popOnly)); err == nil && fi.IsDir() {
			path = popOnly
			break
		}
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
	if err := ctx.Err(); err != nil {
		return err // the last moment before the note counts
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// publishShardReplayed writes a full node's note once its start has succeeded: ready says that the journal and the execution client agree and
// nothing certified is waiting, and complete that the journal holds no unfinished restore. It returns then, or when ctx ends: once
// the node was told to stop it writes no note, also when that coincides with the start succeeding. A node that cannot
// write the note goes on: only its own answer speaks for it, and the log says so.
func publishShardReplayed(ctx context.Context, authoritySocket string, note shardReplayed, ready func() bool, complete func() error, every time.Duration, log *slog.Logger) {
	if authoritySocket == "" {
		return // the local key has no place that the root and every home of this validator share
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for !ready() {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
	if ctx.Err() != nil {
		return // both were due, and select may have taken the tick
	}
	if err := complete(); err != nil {
		log.Error("the execution journal is not complete, so the root node is not told that this shard node can vote", "error", err)
		return
	}
	if err := noteShardReplayed(ctx, authoritySocket, note); err != nil && ctx.Err() == nil {
		log.Warn("the root node cannot be told that this shard node can vote: while this process does not answer, the root gives no handoff proof and no readiness", "error", err)
	}
}

// withdrawShardReplayed removes the note, durably, wherever it lies. A note that cannot be removed is an error: it would speak for a journal that
// cannot vote.
func withdrawShardReplayed(authoritySocket string) error {
	if authoritySocket == "" {
		return nil
	}
	main, popOnly := shardReplayedPaths(authoritySocket)
	for _, path := range append([]string{main}, popOnly...) {
		removed := os.Remove(path)
		if removed != nil && !errors.Is(removed, fs.ErrNotExist) {
			return fmt.Errorf("withdrawing the note that this validator's shard node can vote: %w", removed)
		}
		// also when it was gone already: an earlier run may have removed it and not got to the sync
		err := syncDir(filepath.Dir(path))
		if removed != nil && errors.Is(err, fs.ErrPermission) {
			continue // no note, in a directory this user may only pass through to reach the socket: none of its runs wrote or removed one
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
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
