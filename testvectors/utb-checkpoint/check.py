#!/usr/bin/env python3
"""Second implementation of the UTB checkpoint profile: checks vectors.json with the standard library alone.

Written from docs/design/utb-checkpoint.md. It shares no code with the Go package: its own strict CBOR reader and writer, Keccak-256, secp256k1
verification, RLP reader and Merkle paths. Run it without arguments; it prints what it checked or fails on the first difference.
"""
import hashlib
import json
import pathlib

DOMAIN = "UNICITY_UTB_CHECKPOINT"
NAMES = ["networkId", "previousEntryId", "oldEpoch", "nextEpoch", "orderedRound", "activationRound", "recordId", "handoffRoot", "partitionId", "shardId",
         "shardConfHash", "shardRound", "blockHash", "stateRoot", "timestamp"]
BYTE_FIELDS = {"previousEntryId", "recordId", "handoffRoot", "shardId", "shardConfHash", "blockHash", "stateRoot"}
ZERO = bytes(32)


class Refused(Exception):
    """args[0] is the reason the vectors name."""


def sha(b):
    return hashlib.sha256(b).digest()


# --- deterministic CBOR ------------------------------------------------------------------------------------------------------------------------------

class Tag:
    def __init__(self, number, value):
        self.number, self.value = number, value


def head(major, n):
    for code, width in ((None, 0), (24, 1), (25, 2), (26, 4), (27, 8)):
        if code is None:
            if n < 24:
                return bytes([major << 5 | n])
        elif n < 1 << (8 * width):
            return bytes([major << 5 | code]) + n.to_bytes(width, "big")
    raise ValueError(n)


def enc(v):
    if v is None:
        return b"\xf6"
    if isinstance(v, int):
        return head(0, v)
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        return head(3, len(v.encode())) + v.encode()
    if isinstance(v, list):
        return head(4, len(v)) + b"".join(map(enc, v))
    if isinstance(v, dict):  # keys in the bytewise order of their encodings
        return head(5, len(v)) + b"".join(k + enc(x) for k, x in sorted((enc(k), x) for k, x in v.items()))
    if isinstance(v, Tag):
        return head(6, v.number) + enc(v.value)
    raise TypeError(type(v))


def dec(b):
    """The one value b encodes. Anything that is not deterministic is refused: the value is encoded again and must give b."""
    def item(i):
        major, n = b[i] >> 5, b[i] & 31
        i += 1
        if major == 7:
            if n == 22:
                return None, i
            raise ValueError("simple value or float")
        if 24 <= n <= 27:
            width = 1 << (n - 24)
            if i + width > len(b):
                raise ValueError("truncated")
            n, i = int.from_bytes(b[i:i + width], "big"), i + width
        elif n > 27:
            raise ValueError("indefinite length")
        if major == 0:
            return n, i
        if major in (2, 3):
            if i + n > len(b):
                raise ValueError("truncated")
            s = b[i:i + n]
            return (s if major == 2 else s.decode("utf-8")), i + n
        if major == 4:
            out = []
            for _ in range(n):
                v, i = item(i)
                out.append(v)
            return out, i
        if major == 5:
            out = {}
            for _ in range(n):
                k, i = item(i)
                if k in out:
                    raise ValueError("duplicate key")
                out[k], i = item(i)
            return out, i
        if major == 6:
            v, i = item(i)
            return Tag(n, v), i
        raise ValueError("negative integer")
    try:
        value, end = item(0)
        if end != len(b) or enc(value) != b:
            raise ValueError("not the deterministic encoding")
        return value
    except (ValueError, IndexError, TypeError) as e:
        raise Refused("encoding") from e


# --- the profile -------------------------------------------------------------------------------------------------------------------------------------

GENESIS_STATE_HASH_PREIMAGE = enc(["UNICITY_UTB_STATE_HASH_PROFILE", 1, DOMAIN, 1])


def decode_descriptor(raw):
    a = dec(raw)
    if not isinstance(a, list) or len(a) < 2 or not isinstance(a[0], str):
        raise Refused("encoding")
    if a[0] != DOMAIN:
        raise Refused("domain")
    if not isinstance(a[1], int):
        raise Refused("encoding")
    if a[1] != 1:
        raise Refused("version")
    if len(a) != 2 + len(NAMES):
        raise Refused("encoding")
    d = dict(zip(NAMES, a[2:]))
    for name, v in d.items():
        if not isinstance(v, bytes if name in BYTE_FIELDS else int):
            raise Refused("encoding")
    for name in BYTE_FIELDS:
        if (not 1 <= len(d[name]) <= 33) if name == "shardId" else len(d[name]) != 32:
            raise Refused("length")
    ok = (1 <= d["networkId"] <= 0xffff and d["previousEntryId"] != ZERO and d["oldEpoch"] >= 1 and d["nextEpoch"] == d["oldEpoch"] + 1
          and d["orderedRound"] >= 1 and d["activationRound"] >= d["orderedRound"] + 3 and 1 <= d["partitionId"] <= 0xfffffffd
          and d["shardId"][-1] != 0 and d["shardRound"] >= 1 and d["timestamp"] >= 1)
    if not ok:
        raise Refused("value")
    return d


def decode_entry(raw):
    t = dec(raw)
    assert isinstance(t, Tag) and t.number == 39000 and len(t.value) == 10 and t.value[0] == 2
    names = ["version", "network", "epoch", "epochStart", "members", "threshold", "stateHash", "changeRecordHash", "previousEntryId", "signatures"]
    e = dict(zip(names, t.value))
    assert e["threshold"] == sum(m[2] for m in e["members"]) * 2 // 3 + 1
    e["unsigned"] = enc(Tag(39000, t.value[:9] + [None]))
    e["id"] = sha(e["unsigned"])
    return e


def profile_of_genesis(e):
    if e["previousEntryId"] != ZERO or e["signatures"] is not None:
        raise Refused("profile")
    if e["stateHash"] is None:
        return "intent-summary"
    if e["stateHash"] == sha(GENESIS_STATE_HASH_PREIMAGE):
        return "checkpoint"
    raise Refused("profile")


def open_descriptor(profile, e, raw):
    if profile != "checkpoint":
        raise Refused("profile")
    if e["previousEntryId"] == ZERO:
        raise Refused("entry")
    d = decode_descriptor(raw)
    if e["stateHash"] != sha(raw):
        raise Refused("entry")
    if (d["networkId"], d["nextEpoch"], d["activationRound"], d["previousEntryId"]) != (e["network"], e["epoch"], e["epochStart"], e["previousEntryId"]):
        raise Refused("entry")
    return d


def check_intent_summary(profile, e, predecessor_body, attempt):
    if profile != "intent-summary":
        raise Refused("profile")
    if e["stateHash"] != sha(enc(["UNICITY_HANDOFF_PREFREEZE_STATE", 1, e["network"], predecessor_body, attempt, 0, ZERO, ZERO])):
        raise Refused("entry")


# --- secp256k1 ---------------------------------------------------------------------------------------------------------------------------------------

P = 2**256 - 2**32 - 977
N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
G = (0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798, 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8)


def add(p, q):
    if p is None or q is None:
        return p or q
    if p[0] == q[0]:
        if (p[1] + q[1]) % P == 0:
            return None
        s = 3 * p[0] * p[0] * pow(2 * p[1], -1, P)
    else:
        s = (q[1] - p[1]) * pow(q[0] - p[0], -1, P)
    x = (s * s - p[0] - q[0]) % P
    return x, (s * (p[0] - x) - p[1]) % P


def mul(k, p):
    out = None
    while k:
        if k & 1:
            out = add(out, p)
        p, k = add(p, p), k >> 1
    return out


def lift(x, odd):
    y = pow(x**3 + 7, (P + 1) // 4, P)
    assert y * y % P == (x**3 + 7) % P
    return x, (y if y & 1 == odd else P - y)


def signed_by(key, message, sig):
    """65 bytes R || S || V over SHA-256 of the message, low S, and V recovers the key."""
    r, s, v = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big"), sig[64]
    if len(sig) != 65 or not 0 < r < N or not 0 < s <= N // 2 or v > 1:
        return False
    z, back = int.from_bytes(sha(message), "big"), pow(r, -1, N)
    got = add(mul(s * back % N, lift(r, v)), mul(-z * back % N, G))
    return got == lift(int.from_bytes(key[1:], "big"), key[0] - 2)


def quorum(prev, message, signatures):
    weight = 0
    members = {m[0]: m for m in prev["members"]}
    for node, sig in signatures.items():
        assert signed_by(members[node][1], message, sig), node
        weight += members[node][2]
    return weight >= prev["threshold"]


# --- Keccak-256 and RLP ------------------------------------------------------------------------------------------------------------------------------

def keccak(data):
    rot = lambda v, n: ((v << n | v >> (64 - n)) & (2**64 - 1)) if n else v
    constants, lfsr = [], 1
    for _ in range(24):
        c = 0
        for j in range(7):
            if lfsr & 1:
                c |= 1 << ((1 << j) - 1)
            lfsr = (lfsr << 1) ^ (0x171 if lfsr & 0x80 else 0)
        constants.append(c)
    rate = 136
    data = bytearray(data) + b"\x01"
    data += bytes(-len(data) % rate)
    data[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for block in range(0, len(data), rate):
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(data[block + 8 * i:block + 8 * i + 8], "little")
        for constant in constants:
            c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
            a = [[a[x][y] ^ c[x - 1] ^ rot(c[(x + 1) % 5], 1) for y in range(5)] for x in range(5)]
            b = [[0] * 5 for _ in range(5)]
            x, y, b[0][0] = 1, 0, a[0][0]
            for t in range(24):
                b[y][(2 * x + 3 * y) % 5] = rot(a[x][y], (t + 1) * (t + 2) // 2 % 64)
                x, y = y, (2 * x + 3 * y) % 5
            a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            a[0][0] ^= constant
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


def rlp_list(raw):
    def item(b):
        f = b[0]
        if f < 0x80:
            return b[:1], b[1:]
        base = 0xc0 if f >= 0xc0 else 0x80
        n, b = f - base, b[1:]
        if n > 55:
            w = n - 55
            n, b = int.from_bytes(b[:w], "big"), b[w:]
        assert n <= len(b)
        return b[:n], b[n:]
    assert raw[0] >= 0xc0
    payload, rest = item(raw)
    assert not rest
    out = []
    while payload:
        assert payload[0] < 0xc0
        v, payload = item(payload)
        out.append(v)
    return out


# --- the Unicity tree --------------------------------------------------------------------------------------------------------------------------------

def node(*values):
    return sha(b"".join(map(enc, values)))


def partition_root(certificate, partition, shard_root):
    t = dec(certificate)
    assert t.number == 39004 and t.value[:2] == [1, partition]
    key = partition.to_bytes(4, "big")
    h = node(b"\x01", key, node(shard_root))
    for k, sibling in t.value[2]:
        step = k.to_bytes(4, "big")
        h = node(b"\x00", step, sibling, h) if key > step else node(b"\x00", step, h, sibling)
    return h


def shard_root(certificate, shard_id, input_record, tr_hash, conf_hash):
    t = dec(certificate)
    assert t.number == 39003 and t.value[:2] == [1, shard_id]
    bits = bin(int.from_bytes(shard_id, "big"))[2:].zfill(8 * len(shard_id)).rstrip("0")[:-1]
    assert len(bits) == len(t.value[2])
    h = sha(input_record + enc(tr_hash) + enc(conf_hash))
    for bit, sibling in zip(reversed(bits), t.value[2]):
        h = node(sibling, h) if bit == "1" else node(h, sibling)
    return h


def check_evidence(c, genesis):
    raw = {k: bytes.fromhex(v) for k, v in c.items() if k not in ("name", "blockNumber", "blockTimestamp")}
    e = decode_entry(raw["entry"])
    d = open_descriptor(profile_of_genesis(genesis), e, raw["descriptor"])

    # H, the control state that holds it, and the root that commits both
    record, control = dec(raw["record"]), dec(raw["control"])
    assert sha(raw["record"]) == d["recordId"]
    assert record[:4] == ["UNICITY_ORDERED_HANDOFF_RECORD", 1, d["networkId"], d["oldEpoch"]]
    assert (record[6], record[7], record[8][2]) == ("commit", d["orderedRound"], d["activationRound"])
    assert control[:4] == ["UNICITY_ROOT_HANDOFF_STATE", 1, d["networkId"], d["oldEpoch"]]
    assert (control[6], control[7], control[8], control[10]) == ("committed", d["orderedRound"], raw["record"], d["blockHash"])
    assert partition_root(raw["controlPath"], 0xffffffff, sha(raw["control"])) == d["handoffRoot"]

    # the frozen EVM shard's leaf under the same root
    conf, ir = dec(raw["shardConf"]), dec(raw["inputRecord"])
    assert conf.number == 39008 and conf.value[1:5] == [d["networkId"], d["partitionId"], d["shardId"], 8]
    assert sha(raw["shardConf"]) == d["shardConfHash"]
    assert ir.number == 39002 and (ir.value[1], ir.value[4], ir.value[6], ir.value[7]) == (d["shardRound"], d["stateRoot"], d["timestamp"], d["blockHash"])
    leaf = shard_root(raw["shardTreeCertificate"], d["shardId"], raw["inputRecord"], raw["trHash"], d["shardConfHash"])
    assert partition_root(raw["unicityTreeCertificate"], d["partitionId"], leaf) == d["handoffRoot"]

    # the header of block N
    header = rlp_list(raw["header"])
    assert keccak(raw["header"]) == d["blockHash"] and header[3] == d["stateRoot"]
    assert (int.from_bytes(header[8], "big"), int.from_bytes(header[11], "big")) == (int(c["blockNumber"]), int(c["blockTimestamp"]))

    # the outgoing quorum's certificate of one round: a vote of the round after the sealed one, the seal, and the endorsement of this entry
    proof = dec(raw["commitProof"])
    version, (vote, seal, votes), (endorsed, endorsements) = proof[4]
    assert version == 3 and vote.number == 39007 and seal.number == 39005
    _, voted, vote_epoch, _, parent, _ = vote.value
    _, seal_network, sealed, seal_epoch, _, previous_hash, seal_root, none = seal.value
    assert (seal_network, seal_epoch, vote_epoch, seal_root, none) == (d["networkId"], d["oldEpoch"], d["oldEpoch"], d["handoffRoot"], None)
    assert parent == sealed and voted == sealed + 1 and sealed >= d["orderedRound"] and previous_hash == sha(enc(vote))
    assert endorsed == e["unsigned"] and votes.keys() == endorsements.keys()
    assert quorum(genesis, enc(seal), votes) and quorum(genesis, endorsed, endorsements)


# --- the vectors -------------------------------------------------------------------------------------------------------------------------------------

def expect(case, f):
    try:
        got, value = "", f()
    except Refused as r:
        got, value = r.args[0], None
    assert got == case.get("reason", ""), f'{case["name"]}: expected {case.get("reason") or "accepted"}, got {got or "accepted"}'
    return value


def main():
    v = json.loads(pathlib.Path(__file__).with_name("vectors.json").read_text())
    hx = bytes.fromhex
    assert keccak(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert hx(v["profile"]["preimage"]) == GENESIS_STATE_HASH_PREIMAGE and hx(v["profile"]["genesisStateHash"]) == sha(GENESIS_STATE_HASH_PREIMAGE)
    for c in v["genesis"]:
        e = decode_entry(hx(c["entry"]))
        assert e["id"] == hx(c["entryId"])
        assert expect(c, lambda: profile_of_genesis(e)) == c.get("profile")
    for c in v["descriptors"]:
        fields = [hx(c["fields"][n]) if n in BYTE_FIELDS else int(c["fields"][n]) for n in NAMES]
        raw = enc([DOMAIN, 1] + fields)
        assert raw == hx(c["cbor"]) and sha(raw) == hx(c["hash"]), c["name"]
        assert list(decode_descriptor(raw).values()) == fields, c["name"]
    for c in v["decodeRejections"]:
        expect(c, lambda: decode_descriptor(hx(c["cbor"])))
    for c in v["entries"]:
        prev, e = decode_entry(hx(c["predecessor"])), decode_entry(hx(c["unsigned"]))
        open_descriptor("checkpoint", e, hx(c["descriptor"]))
        assert e["id"] == hx(c["entryId"]) and e["previousEntryId"] == prev["id"], c["name"]
        assert (e["network"], e["epoch"]) == (prev["network"], prev["epoch"] + 1) and e["epochStart"] > prev["epochStart"], c["name"]
        for s in c["signed"]:
            signed = decode_entry(hx(s))
            assert signed["id"] == e["id"] and quorum(prev, e["unsigned"], signed["signatures"]), c["name"]
        assert len(set(c["signed"])) == 2
    for c in v["openRejections"]:
        expect(c, lambda: open_descriptor(c["profile"], decode_entry(hx(c["entry"])), hx(c["descriptor"])))
    for c in v["intentSummaries"]:
        expect(c, lambda: check_intent_summary(c["profile"], decode_entry(hx(c["entry"])), hx(c["predecessorBodyId"]), int(c["attempt"])))
    genesis = decode_entry(hx(v["genesis"][0]["entry"]))
    for c in v["evidence"]:
        check_evidence(c, genesis)
    print("utb-checkpoint vectors agree: " + ", ".join(f"{len(x)} {k}" for k, x in v.items() if isinstance(x, list) and k != "description"))


if __name__ == "__main__":
    main()
