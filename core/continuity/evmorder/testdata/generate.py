#!/usr/bin/env python3
"""Independent reference for the shared evm-order/v1 vectors; no Go code is called."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

LABEL = b'unicity/evm-order/v1'


def order(partition, shard, epoch, ids, cycles):
    previous = None
    out = []
    prefix = LABEL + struct.pack('>II', partition, len(shard)) + shard + struct.pack('>Q', epoch)
    for cycle in range(cycles):
        seq = sorted(ids, key=lambda i: (hashlib.sha256(prefix + struct.pack('>Q', cycle) + bytes.fromhex(i)).digest(), i))
        if len(seq) > 1 and seq[0] == previous:
            seq[0], seq[1] = seq[1], seq[0]
        previous = seq[-1]
        out.extend(seq)
    return out


def vectors():
    data = {'domain': LABEL.decode(), 'encoding': 'raw label || partition u32 BE || shard byte length u32 BE || canonical shard bytes || assignment epoch u64 BE || cycle u64 BE || staking ID 32 bytes', 'cases': [], 'transitions': []}
    for n in range(1, 17):
        # Include IDs outside a uint64 and unordered inputs to catch truncation and order mistakes.
        ids = [f'{(i << 192) + (n*2+i):064x}' for i in range(1, n+1)][::-1]
        shard = bytes.fromhex('80' if n % 2 else 'b380')
        p, e, start = 8, 0x0102030405060708, 1+n
        expected = order(p, shard, e, ids, 4)
        data['cases'].append({'seats': ids, 'partition':p, 'shard':shard.hex(), 'epoch':str(e), 'start':str(start), 'leaders':expected})
    ids = [f'{i:064x}' for i in (1, 7, 42, 900)]
    p, shard, e, start = 8, bytes.fromhex('80'), 3, 73
    expected = order(p, shard, e, ids, 3)
    after = order(p, shard, e+1, ids[1:] + [f'{1234:064x}'], 2)
    data['transitions'].append({'case':'genesis','partition':p,'shard':shard.hex(),'epoch':'1','start':'1','round':'1','ids':ids,'leader':order(p, shard, 1, ids, 1)[0]})
    for label, slot in [('new-assignment',0),('block',1),('timeout',2),('impossible',3),('reissue',3),('cancelled-attempt',3),('root-only',3),('key-change',3)]:
        data['transitions'].append({'case':label,'partition':p,'shard':shard.hex(),'epoch':str(e),'start':str(start),'round':str(start+slot),'ids':ids,'leader':expected[slot]})
    data['transitions'].append({'case':'handoff','partition':p,'shard':shard.hex(),'epoch':str(e+1),'start':str(start+4),'round':str(start+4),'ids':ids[1:]+[f'{1234:064x}'],'leader':after[0]})
    return json.dumps(data, indent=2)+'\n'


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args()
    path=Path(__file__).with_name('vectors.json')
    raw=vectors()
    if args.check:
        if path.read_text()!=raw:
            raise SystemExit('vectors differ')
    else:
        path.write_text(raw)
