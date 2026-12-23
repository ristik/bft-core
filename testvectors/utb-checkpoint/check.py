#!/usr/bin/env python3
"""Second implementation of the UTB checkpoint profile: checks vectors.json with the standard library alone.

It uses what docs/design/utb-checkpoint.md states or refers to, and the section numbers below are of that document. It shares no code with the Go
package: its own strict CBOR reader and writer, Keccak-256, secp256k1 verification, RLP reader and Merkle paths. Run it without arguments; it prints what
it checked or fails on the first difference.
"""
import functools
import hashlib
import json
import pathlib

DOMAIN = "UNICITY_UTB_CHECKPOINT"
NAMES = ["networkId", "previousEntryId", "oldEpoch", "nextEpoch", "orderedRound", "activationRound", "recordId", "handoffRoot", "partitionId", "shardId",
         "shardConfHash", "shardRound", "blockHash", "stateRoot", "timestamp"]
BYTE_FIELDS = {"previousEntryId", "recordId", "handoffRoot", "shardId", "shardConfHash", "blockHash", "stateRoot"}
ZERO = bytes(32)
MAX_DESCRIPTOR = 326
GENESIS_TIME = 1681971084


class Refused(Exception):
    """args[0] is the reason the vectors name."""


def need(ok, what, reason="evidence"):
    if not ok:
        raise Refused(reason, what)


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

CHECKPOINT_PROFILE = "D3-checkpoint-consent-v2"


def config_preimage(revision, network, root_genesis, codec, selector):  # section 4
    order = "root-reputation-v1" if (revision, codec) == (3, 3) else "root-reputation-v2"
    return enc(["UNICITY_Q3_PROTOCOL_CONFIG", [revision, network, root_genesis, 2, codec, selector, order, "mirrored-root-v1", "unit-v1"]])


def decode_descriptor(raw):  # section 1
    need(len(raw) <= MAX_DESCRIPTOR, "size", "encoding")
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
          and d["orderedRound"] >= 1 and d["activationRound"] >= d["orderedRound"] + 3 and 1 <= d["partitionId"] <= 0xfffffffc
          and d["shardId"][-1] != 0 and d["shardRound"] >= 1 and d["timestamp"] >= 1)
    if not ok:
        raise Refused("value")
    return d


def decode_entry(raw):  # 10.2, without the signatures' validity
    t = dec(raw)
    need(isinstance(t, Tag) and t.number == 39000 and isinstance(t.value, list) and len(t.value) == 10 and t.value[0] == 2, "entry")
    names = ["version", "network", "epoch", "epochStart", "members", "threshold", "stateHash", "changeRecordHash", "previousEntryId", "signatures"]
    e = dict(zip(names, t.value))
    need(1 <= e["network"] <= 0xffff and e["epoch"] >= 1 and 1 <= len(e["members"]) <= 256, "entry values")
    ids = [m[0].encode() for m in e["members"]]
    need(ids == sorted(set(ids)) and all(1 <= len(i) <= 128 for i in ids), "member ids")
    need(len({m[1] for m in e["members"]}) == len(ids) and all(len(m[1]) == 33 and m[1][0] in (2, 3) for m in e["members"]), "member keys")
    need(all(1 <= m[2] <= 2**40 for m in e["members"]), "member weights")
    need(e["threshold"] == sum(m[2] for m in e["members"]) * 2 // 3 + 1, "threshold")
    need(all(h is None or len(h) == 32 for h in (e["stateHash"], e["changeRecordHash"])) and len(e["previousEntryId"]) == 32, "entry hashes")
    e["unsigned"] = enc(Tag(39000, t.value[:9] + [None]))
    e["id"] = sha(e["unsigned"])
    return e


def check_successor(prev, e):  # 10.2
    need(e["previousEntryId"] == prev["id"] and (e["network"], e["epoch"]) == (prev["network"], prev["epoch"] + 1), "the link to the predecessor")
    need(e["epochStart"] > prev["epochStart"], "start round")
    quorum(prev, e["unsigned"], e["signatures"])


def genesis_entry(trust_base):  # section 4: the one entry that a genesis trust base gives
    t = dec(trust_base)
    need(isinstance(t, Tag) and t.number == 39000 and len(t.value) == 10 and t.value[0] == 1, "trust base", "profile")
    _, network, epoch, start, nodes, threshold, state_hash, change_hash, _, _ = t.value
    nodes = sorted(nodes, key=lambda n: n[0].encode())
    return network, enc(Tag(39000, [2, network, epoch, start, nodes, threshold, state_hash or None, change_hash or None, ZERO, None]))


def profile_of(c):  # section 4
    trust_base, entry, entry_pin, config_pin = (bytes.fromhex(c[k]) for k in ("trustBase", "genesisEntry", "genesisEntryId", "configId"))
    network, want = genesis_entry(trust_base)
    need(entry == want and sha(entry) == entry_pin and decode_entry(entry)["stateHash"] is None, "genesis entry", "profile")
    for revision, codec, selector, profile in (
        (3, 3, "D3", "intent-summary"), (3, 4, "D3", "intent-summary"),
        (4, 4, CHECKPOINT_PROFILE, "checkpoint"),
    ):
        if config_pin == sha(config_preimage(revision, network, sha(trust_base), codec, selector)):
            return profile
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


def check_intent_summary(profile, e, predecessor_body, attempt):  # 10.3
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
    """The point with this x and this parity of y, or None."""
    y = pow(x**3 + 7, (P + 1) // 4, P)
    if x >= P or y * y % P != (x**3 + 7) % P:
        return None
    return x, (y if y & 1 == odd else P - y)


@functools.lru_cache(maxsize=None)
def signed_by(key, message, sig):  # 10.1
    if not isinstance(sig, bytes) or len(sig) != 65:
        return False
    r, s, v = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big"), sig[64]
    if not 0 < r < N or not 0 < s <= N // 2 or v > 3:
        return False
    point = lift(r + N * (v >> 1), v & 1)
    if point is None:
        return False
    z, back = int.from_bytes(sha(message), "big"), pow(r, -1, N)
    got = add(mul(s * back % N, point), mul(-z * back % N, G))
    return got is not None and got == lift(int.from_bytes(key[1:], "big"), key[0] - 2)


def quorum(prev, message, signatures):  # 10.1
    members = {m[0]: m for m in prev["members"]}
    need(isinstance(signatures, dict), "signatures")
    for node_id, sig in signatures.items():
        need(node_id in members and signed_by(members[node_id][1], message, sig), "signature")
    need(sum(members[i][2] for i in signatures) >= prev["threshold"], "quorum")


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
        need(n <= len(b), "RLP")
        return b[:n], b[n:]
    need(raw[:1] >= b"\xc0", "RLP")
    payload, rest = item(raw)
    need(not rest, "RLP")
    out = []
    while payload:
        need(payload[0] < 0xc0, "RLP")
        v, payload = item(payload)
        out.append(v)
    return out


# --- the evidence, section 10 ------------------------------------------------------------------------------------------------------------------------

def node(*values):
    """H of 10.1"""
    return sha(b"".join(map(enc, values)))


def tagged(raw, number, length, version=1):
    t = dec(raw) if isinstance(raw, bytes) else raw
    need(isinstance(t, Tag) and t.number == number and len(t.value) >= length and t.value[0] == version, f"tag {number}")
    return t.value


def partition_root(path, partition, value):  # 10.6
    _, named, steps = tagged(path, 39004, 3)
    need(named == partition, "partition")
    key = partition.to_bytes(4, "big")
    h = node(b"\x01", key, node(value))
    for k, other in steps:
        need(partition != 0xffffffff or k != partition, "control key in a step")
        step = k.to_bytes(4, "big")
        h = node(b"\x00", step, other, h) if key > step else node(b"\x00", step, h, other)
    return h


def shard_root(path, shard_id, input_record, tr_hash, conf_hash):  # 10.7
    _, named, siblings = tagged(path, 39003, 3)
    need(named == shard_id, "shard")
    bits = "".join(f"{b:08b}" for b in shard_id).rstrip("0")[:-1]
    need(len(bits) == len(siblings), "length of the shard path")
    h = node(input_record, tr_hash, conf_hash)
    for bit, other in zip(reversed(bits), siblings):
        h = node(h, other) if bit == "0" else node(other, h)
    return h


def record_bytes(m):  # 10.4
    return enc(["UNICITY_ORDERED_HANDOFF_RECORD", 1, m["Network"], m["Epoch"], m["PredecessorBodyID"], m["Attempt"], m["Kind"], m["OrderedRound"],
                [m["FrozenID"], m["NextBodyID"], m["ActivationRound"], m["SuccessorTRHash"]]])


def control_bytes(m):  # 10.5 and 10.10
    tail = [m.get(k) or b"" for k in ("FrozenParent", "Pos", "UnackedParent", "VR", "PrimaryResult", "CandidateDigest")]
    counters = [m.get(k, 0) for k in ("CommitDeadlineRounds", "CommitExpiryRound", "ProtectedBlocks")]
    companion = m.get("FreezeCompanionHash") or b""
    if any(counters) or companion:
        tail.append([1] + counters)
    else:
        while tail and tail[-1] == b"":
            tail.pop()
    if companion:
        tail.append(companion)
    return enc(["UNICITY_ROOT_HANDOFF_STATE", 1, m["Network"], m["Epoch"], m["PredecessorBodyID"], m["Attempt"], m["Phase"], m["OrderedRound"],
                m["RecordBytes"], m["PreviousDigest"]] + tail)


def check_certificate(certificate, signing, prev, e, d, *, endorsement=False):  # 10.9
    need(isinstance(certificate, list) and len(certificate) == 3 and certificate[0] == 4, "envelope")
    inner, utb = certificate[1:]
    need((utb is not None) == endorsement, "endorsement belongs only in the later QC")
    if signing["scheme"] == 1:
        need(len(inner) == 3 and isinstance(inner[0], Tag), "scheme")
        vote, seal, votes = inner
        _, voted, vote_epoch, vote_time, parent, vote_root = tagged(vote, 39007, 6)
        vote_hash = sha(enc(vote))
    else:
        need(len(inner) == 2 and inner[0] == 2, "scheme")
        info, seal, votes, seals = inner[1]
        need(len(info) == 4 or len(info) == 5 and info[4] != 0, "vote information")
        vote_epoch, voted, parent, vote_root = info[:4]
        domain = "root-vote/" + signing["genesis"].hex()
        vote_hash = sha(enc([signing["network"], domain] + info))
    _, network, sealed, seal_epoch, seal_time, previous_hash, seal_root, _ = tagged(seal, 39005, 8)
    need(vote_epoch == d["oldEpoch"] and vote_root == d["handoffRoot"] and previous_hash == vote_hash, "vote statement")
    if endorsement:
        need(d["orderedRound"] < parent < voted, "the endorsement is after H")
    if not endorsement or sealed:
        need(d["orderedRound"] <= sealed == parent < 2**64 - 1 and voted == sealed + 1, "commit rounds")
        need(seal_epoch == d["oldEpoch"] and network == d["networkId"], "seal epoch or network")
        need(seal_root == d["handoffRoot"] and seal_time >= GENESIS_TIME, "seal statement")
    else:
        need(not seal_root, "non-committing endorsement")
        if signing["scheme"] == 2:
            need(network == seal_epoch == seal_time == 0 and not seals, "empty scheme 2 commit")
    seal_message = enc(Tag(39005, seal.value[:7] + [None]))
    if signing["scheme"] == 1:
        need(vote_time >= seal_time, "seal later than the vote")
        quorum(prev, seal_message, votes)
    else:
        quorum(prev, enc(["UNICITY_POS_VOTE", signing["network"], domain, vote_hash, seal_root if sealed else None, sealed]), votes)
        if sealed:
            need(isinstance(seals, dict) and seals.keys() == votes.keys(), "signers of the seal")
            quorum(prev, seal_message, seals)
    if endorsement:
        endorsed, endorsements = utb
        need(endorsed == e["unsigned"] and endorsements.keys() == votes.keys(), "endorsement")
        quorum(prev, endorsed, endorsements)


def check_evidence(c):
    raw = {k: bytes.fromhex(v) for k, v in c.items() if k not in ("name", "signing", "blockNumber", "blockTimestamp")}
    signing = {"scheme": int(c["signing"]["scheme"]), "network": int(c["signing"]["network"]), "genesis": bytes.fromhex(c["signing"].get("genesis", ""))}
    # the pin is the deployment's own: scheme 2 signs against it and the first handoff's predecessor must be it
    need(len(signing["genesis"]) == 32 and signing["genesis"] != ZERO, "the pinned root genesis", reason="profile")
    prev, e = decode_entry(raw["predecessor"]), decode_entry(raw["entry"])
    check_successor(prev, e)
    d = open_descriptor("checkpoint", e, raw["descriptor"])

    # H, the control state that holds it, and the root that commits both
    proof = dec(raw["commitProof"])
    need(len(proof) == 7 and proof[0] == 2 and proof[5] is None, "activation proof")
    r, m = proof[1], proof[2]
    need(len(m.get("FreezeCompanionHash") or b"") == 32, "revision 4 Freeze companion hash")
    record, control = record_bytes(r), control_bytes(m)
    assert (record, control, enc(proof[3])) == (raw["record"], raw["control"], raw["controlPath"]), "intermediate values"
    need(sha(record) == d["recordId"] and r["Kind"] == "commit", "record")
    need((r["Network"], r["Epoch"], r["OrderedRound"], r["ActivationRound"]) == (d["networkId"], d["oldEpoch"], d["orderedRound"], d["activationRound"]), "record")
    need(all(len(r[k]) == 32 and r[k] != ZERO for k in ("FrozenID", "NextBodyID", "SuccessorTRHash")) and len(r["PredecessorBodyID"]) == 32, "record hashes")
    need(all(m[k] == r[k] for k in ("Network", "Epoch", "Attempt", "OrderedRound", "PredecessorBodyID")), "control state of another record")
    need(m["Phase"] == "committed" and m["RecordBytes"] == record and len(m["PreviousDigest"]) == 32 and m["FrozenParent"] == d["blockHash"], "control state")
    need(partition_root(proof[3], 0xffffffff, sha(control)) == d["handoffRoot"], "control path")
    check_certificate(proof[4], signing, prev, e, d)
    check_certificate(proof[6], signing, prev, e, d, endorsement=True)
    need(int(signing["scheme"]) == (1 if int(r["Epoch"]) < 2 else 2), "the signing scheme of the outgoing epoch")
    check_body(raw["body"], r, e, d, raw["descriptor"], raw["configId"], signing)

    # the frozen EVM shard's leaf under the same root
    conf, ir = tagged(raw["shardConf"], 39008, 5), tagged(raw["inputRecord"], 39002, 10)
    need(sha(raw["shardConf"]) == d["shardConfHash"] and conf[1:5] == [d["networkId"], d["partitionId"], d["shardId"], 8], "configuration")
    need((ir[1], ir[4], ir[6], ir[7]) == (d["shardRound"], d["stateRoot"], d["timestamp"], d["blockHash"]) and ir[3] != ir[4] and ir[5] is not None, "input record")
    leaf = shard_root(raw["shardTreeCertificate"], d["shardId"], dec(raw["inputRecord"]), raw["trHash"], d["shardConfHash"])
    need(partition_root(raw["unicityTreeCertificate"], d["partitionId"], leaf) == d["handoffRoot"], "shard path")

    # 10.8, the header of block N
    need(keccak(raw["header"]) == d["blockHash"], "header")
    header = cancun_header(raw["header"])
    need(header[3] == d["stateRoot"], "header state root")
    return int.from_bytes(header[8], "big"), int.from_bytes(header[11], "big")


# --- the successor body, section 3 step 2 -----------------------------------------------------------------------------------------------------------

BODY_DOMAIN = "UNICITY_TRUSTBASE_V3"
CONFIG_DOMAIN = "UNICITY_Q3_PROTOCOL_CONFIG"
TO_V3_DOMAIN = "UNICITY_TRUSTBASE_TO_V3"


def body_predecessor(record, signing):
    """The predecessor hash a successor body must carry. Out of a V3 epoch it is the record's predecessor body id, the identity of a V3 body. In the
    genesis epoch the record's predecessor id must be the deployment's pinned root genesis (its hash including signatures) - not a value the handoff
    chooses - and the body carries that genesis's V1-to-V3 transition hash, so no V1 bytes are ever reinterpreted as V3."""
    identity = record["PredecessorBodyID"]
    if int(record["Epoch"]) >= 2:
        return identity
    need(identity == signing["genesis"], "the record's predecessor is the pinned root genesis")
    return sha(enc([TO_V3_DOMAIN, int(record["Network"]), int(record["Epoch"]), 1, identity]))


def check_body(raw, record, e, d, descriptor, config_id, signing):
    need(len(raw) > 0, "body")
    need(enc(dec(raw)) == raw, "body encoding")
    a = dec(raw)
    need(isinstance(a, list) and len(a) == 2 and a[0] == BODY_DOMAIN and isinstance(a[1], list) and len(a[1]) == 10, "body")
    version, network, epoch, earliest, members, threshold, _summary, change, predecessor, config = a[1]
    need(version == 3, "body version")
    need(sha(raw) == record["NextBodyID"], "body identity")
    need(predecessor == body_predecessor(record, signing), "body predecessor")
    need(1 <= earliest <= record["ActivationRound"], "body activation floor")
    need((network, epoch) == (d["networkId"], d["nextEpoch"]) == (e["network"], e["epoch"]), "body network and epoch")
    need(isinstance(members, list) and 0 < len(members) <= 256
         and all(isinstance(m, list) and len(m) == 4 and isinstance(m[0], str) and isinstance(m[1], str) for m in members), "body members")
    need(len({m[0] for m in members}) == len(members) == len({m[1] for m in members}), "body member ids are unique")
    need(threshold == sum(m[3] for m in members) * 2 // 3 + 1, "body threshold")
    # the body is the source of the endorsed entry's committee and change record, and the descriptor is its state commitment
    ordered = sorted(members, key=lambda m: m[1].encode())
    need([[m[1], m[2], m[3]] for m in ordered] == [[m[0], m[1], m[2]] for m in e["members"]] and threshold == e["threshold"], "body members")
    need((change or None) == e["changeRecordHash"] and sha(descriptor) == e["stateHash"], "body change record and state commitment")
    need(isinstance(config, list) and len(config) == 9 and config[0] == 4 and config[1] == network and config[5] == CHECKPOINT_PROFILE, "body tuple")
    need(sha(enc([CONFIG_DOMAIN, config])) == config_id, "body tuple identity")


def cancun_header(raw):  # 10.8
    fields = rlp_list(raw)
    need(len(fields) == 20, "Cancun header layout")
    fixed_width = {0: 32, 1: 32, 2: 20, 3: 32, 4: 32, 5: 32, 6: 256, 13: 32, 14: 8, 16: 32, 19: 32}
    need(all(len(fields[i]) == width for i, width in fixed_width.items()), "header fixed-width fields")
    need(len(fields[12]) <= 32, "header extra data")
    integers = {7: 32, 8: 8, 9: 8, 10: 8, 11: 8, 15: 32, 17: 8, 18: 8}
    need(all(len(fields[i]) <= width and fields[i][:1] != b"\x00" for i, width in integers.items()), "header integers")
    return fields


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
    for c in v["configs"]:
        revision, codec, selector = int(c["revision"]), int(c["voteCodec"]), c["quorumProfile"]
        raw = config_preimage(revision, int(c["networkId"]), hx(c["rootGenesisId"]), codec, selector)
        assert raw == hx(c["preimage"]) and sha(raw) == hx(c["configId"]), c["name"]
        older = selector == "D3" and (revision, codec) in ((2, 2), (3, 3), (3, 4))
        assert c["current"] == (older or (revision, codec) == (4, 4) and selector in ("D3", CHECKPOINT_PROFILE))
        assert c["amended"] == (older or (revision, codec, selector) == (4, 4, CHECKPOINT_PROFILE))
    for c in v["deployments"]:
        assert expect(c, lambda: profile_of(c)) == c.get("profile")
    for c in v["sizes"]:
        raw, old = hx(c["entry"]), hx(c["legacyEntry"])
        e, before = (tagged(x, 39000, 10, version=2) for x in (raw, old))
        assert len(raw) == len(old) == int(c["bytes"]) == int(c["withoutCheckpoint"]), c["name"]
        assert e[:6] == before[:6] and e[7] == before[7] and (e[9] or {}).keys() == (before[9] or {}).keys(), c["name"]
        if e[2] == 1:
            assert raw == old, "genesis bytes and pin"
        else:
            assert len(e[6]) == len(before[6]) == 32, c["name"]
    for c in v["transport"]:
        raw, old = hx(c["checkpoint"]), hx(c["legacy"])
        after, before = (tagged(x, 39015, 8) for x in (raw, old))
        assert len(raw) == len(old) == int(c["bytes"]), c["name"]
        assert after[:5] == before[:5] and after[7] == before[7] and len(after[6]) == len(before[6]), c["name"]
        if c["kind"] == "bundle":
            for bundle in (after, before):
                history = [decode_entry(enc(item)) for item in bundle[6]]
                assert history[-1]["id"] == bundle[5] and bundle[7] is None
                for prev, entry in zip(history, history[1:]):
                    check_successor(prev, entry)
        else:
            assert after[3] == 2 and after[7] == 3
    for c in v["ancestry"]:
        boundary, recent = hx(c["boundary"]), hx(c["recent"])
        assert keccak(boundary) == hx(c["boundaryId"]) and keccak(recent) == hx(c["recentId"])
        chain = [boundary, *(hx(h) for h in c["between"] or []), recent]
        headers = list(map(cancun_header, chain))
        linked = all(child[0] == keccak(parent_wire) and int.from_bytes(child[8], "big") == int.from_bytes(parent[8], "big") + 1
                     for parent_wire, parent, child in zip(chain, headers, headers[1:]))
        assert linked == c["linked"], c["name"]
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
        assert e["id"] == hx(c["entryId"]), c["name"]
        for s in c["signed"]:
            signed = decode_entry(hx(s))
            assert signed["id"] == e["id"], c["name"]
            check_successor(prev, signed)
        assert len(set(c["signed"])) == 2
    for c in v["openRejections"]:
        expect(c, lambda: open_descriptor(c["profile"], decode_entry(hx(c["entry"])), hx(c["descriptor"])))
    for c in v["intentSummaries"]:
        expect(c, lambda: check_intent_summary(c["profile"], decode_entry(hx(c["entry"])), hx(c["predecessorBodyId"]), int(c["attempt"])))
    evidence = {c["name"]: c for c in v["evidence"]}
    for c in v["evidence"]:
        assert expect(c, lambda: check_evidence(c)) == (int(c["blockNumber"]), int(c["blockTimestamp"])), c["name"]
    for c in v["evidenceRejections"]:
        expect(c, lambda: check_evidence({**evidence[c["of"]], **c["replace"]}))
    print("utb-checkpoint vectors agree: " + ", ".join(f"{len(x)} {k}" for k, x in v.items() if isinstance(x, list) and k != "description"))


if __name__ == "__main__":
    main()
