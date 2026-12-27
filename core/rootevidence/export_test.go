package rootevidence

import (
	"context"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
)

func (o *Observer) ProcessForTest(ctx context.Context, vote *abdrc.VoteMsg) { o.process(ctx, vote) }
func (o *Observer) FlushForTest(ctx context.Context)                        { o.flush(ctx) }
func (o *Observer) PendingForTest() int                                     { return len(o.pending) }
func (j *Journal) SetReserveForTest(bytes uint64)                           { j.rolling.reserve = bytes }
