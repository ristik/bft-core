"""Outages on one disposable governed generation, with the signing authorities left live."""
import time

from vr_exactk import decode_record, word_hex, words


def replay(records, before):
    if records[:len(before)] != before:
        raise ValueError('the certified record prefix changed')
    seen = set()
    tip = 0
    for index, raw in enumerate(records):
        row = decode_record(raw)
        ident, predecessor = words(raw)[2:4]
        if row['index'] != index or predecessor != tip or not ident or ident in seen:
            raise ValueError(f'broken record chain at {index}')
        seen.add(ident)
        tip = ident
    return word_hex(tip)


def check_books(state, tip):
    count = state['count']
    if any(state[key] != count for key in ('target', 'registry', 'custody', 'pool')):
        raise ValueError(f'record cursors diverged: {state}')
    if state['custodyTip'] != tip or state['poolTip'] != tip:
        raise ValueError('the applied record tips differ from the replay')
    if state['balance'] != sum(state[k] for k in ('free', 'encumbered', 'draining', 'credits')):
        raise ValueError(f'custody balance differs from liabilities: {state}')
    if state['funding'] != state['accounted'] or state['accounted'] != state['available'] + state['rewards']:
        raise ValueError(f'reward pool does not balance: {state}')


def check_blocks(blocks, before, height):
    for i, hashes in enumerate(blocks, 1):
        if len(hashes) != height or hashes[:len(before)] != before or hashes != blocks[0]:
            raise ValueError(f'validator {i} has missing or changed certified block bytes through {height}')


def restart(r, services, roots=None):
    if not services:
        raise ValueError('empty service list')
    r.compose('stop', *services)
    try:
        if roots:
            stopped = roots()
            time.sleep(300)
            during = roots()
            r.say(f'  root and EVM rounds with all shards stopped: {stopped} -> {during}')
            if len(stopped) != r.n or len(during) != r.n or any(
                    end <= start or not shard <= last <= shard + 1
                    for (start, shard), (end, last) in zip(stopped, during)):
                raise ValueError('roots stalled or the stopped EVM shard advanced beyond its in-flight round')
    finally:
        started = time.monotonic()
        r.compose('start', *services)
    return started
