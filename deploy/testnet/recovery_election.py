"""Wait for a certified election that froze the lost validator key to clear."""
import re
import time


WAIT_SECONDS = 3 * 60 * 60
AWAIT_DELEGATION = 'awaiting finalized delegation'


class ScopeConsumed(ValueError):
    """An installed shard configuration consumed the authority's fixed scope."""


def names_node(conf, info):
    return any(v.get('nodeId') == info['nodeId'] and str(v.get('sigKey', '')).lower() == info['sigKey'].lower()
               for v in conf.get('validators') or [])


def require_scope_member(conf, info):
    if not names_node(conf, info):
        raise ScopeConsumed(f'shard epoch {conf.get("epoch")} does not name the fresh EVM node {info["nodeId"]} with the fresh key: '
                            'another election activated first. A fresh authority for the current scope is required.')


def _bytes(value, size=None):
    if not isinstance(value, str) or not re.fullmatch(r'0x(?:[0-9a-fA-F]{2})+', value):
        raise ValueError('invalid recovery election RPC result')
    data = bytes.fromhex(value[2:])
    if size is not None and len(data) != size:
        raise ValueError('unexpected recovery election RPC result length')
    return data


def _word(data, offset):
    word = data[offset:offset + 32]
    if len(word) != 32:
        raise ValueError('truncated recovery election RPC result')
    return int.from_bytes(word, 'big')


def blocking_result(rpc, calldata, election, identity, fresh_key=None, *, custody=None):
    """Read the open result, frozen member and delegation at a single finalized block.

    A result naming the fresh confirmed delegation can proceed. Without a fresh key
    (before creating its authority), any result that names the identity must clear.
    With custody supplied, also require the fresh delegation to be finalized.
    """
    block = rpc('eth_getBlockByNumber', ['finalized', False])
    block_hash = block.get('hash') if isinstance(block, dict) else None
    if not any(_bytes(block_hash, 32)):
        raise ValueError('recovery election read needs a finalized block')
    at = {'blockHash': block_hash, 'requireCanonical': True}

    def call(address, signature, *args):
        return _bytes(rpc('eth_call', [{'to': address, 'data': calldata(signature, *args)}, at]))

    def binding(generation):
        delegation = call(election, 'delegation(uint64,uint64)', str(identity), str(generation))
        # (dynamic binding tuple, binding hash, nonce). The EVM key is the
        # fourth field in the binding tuple and has its own dynamic offset.
        start = _word(delegation, 0)
        key = start + _word(delegation, start + 96)
        key_size = _word(delegation, key)
        evm_key = delegation[key + 32:key + 32 + key_size]
        if start != 96 or len(evm_key) != key_size:
            raise ValueError('invalid election delegation')
        return evm_key, delegation[32:64]

    raw = call(election, 'openResult()')
    if len(raw) != 32:
        raise ValueError('expected a bytes32 open election result')
    if any(raw):
        result = '0x' + raw.hex()
        members = call(election, 'frozenMembers(bytes32)', result)
        # ABI return is one dynamic array of static (id, generation, weight, raw, bindingHash) tuples.
        if _word(members, 0) != 32 or len(members) != 64 + 160 * _word(members, 32):
            raise ValueError('invalid frozen election members')
        for offset in range(64, len(members), 160):
            if _word(members, offset) != int(identity):
                continue
            if fresh_key is None:
                return result
            frozen_hash = members[offset + 128:offset + 160]
            if binding(_word(members, offset + 32)) != (_bytes(fresh_key), frozen_hash):
                return result
            break
    if custody is not None:
        position = call(custody, 'positions(uint64)', str(identity))
        evm_key, _ = binding(_word(position, 128))  # generation is the fifth word
        if evm_key != _bytes(fresh_key):
            return AWAIT_DELEGATION
    return None


def wait_clear(read_blocking, wait, say, limit=WAIT_SECONDS):
    last = None

    def cleared():
        nonlocal last
        result = read_blocking()
        if result is None:
            return True
        if result != last:
            if result == AWAIT_DELEGATION:
                say('Recovery is waiting for the fresh delegation to be finalized.')
            else:
                say(f'Recovery is waiting for election {result} with the old key to clear. '
                    'A result blocked by the lost key must expire and be rejected.')
            last = result
        return False

    wait('a finalized election state that permits recovery', cleared, limit)


def recover_when_clear(read_blocking, run, wait, say):
    deadline = time.monotonic() + WAIT_SECONDS
    while (remaining := deadline - time.monotonic()) > 0:
        wait_clear(read_blocking, wait, say, remaining)
        done = run()
        if not done.returncode or 'froze identity' not in done.stderr or 'staged binding' not in done.stderr:
            return done
        # The result opened between the preflight and the CLI's certified read.
        time.sleep(2)
    raise RuntimeError('timed out retrying validator recovery after a frozen election')
