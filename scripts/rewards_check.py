#!/usr/bin/env python3
"""T8 lane check of the operator reward pool (unicity-pos-contracts RewardPool) against the chain, at one pinned block.

    rewards_check.py check --rpc URL --cast CAST --pool 0x.. --custody 0x.. --registry 0x.. --policy 0x.. --genesis-assignment 0x.. \
                           --initial-funding WEI [--extra-funding WEI] [--genesis-time SECONDS] [--block N]

Rewards count certified seconds. The tool derives the timeline from the registry's root records (who owns which seconds), compares it with the pool's segments,
recomputes every interval and credit from scratch (the grid, the owner's end, the rate changes, the committed weights, floor division, exhaustion, dust) and
compares the result with the pool's cursor, available funding, total credits and each payee's credit. The recomputation shares no code with the contract.
Exit 0 and one `REWARDS-CHECK ok ...` line on agreement, exit 1 on a mismatch. While the pool, custody or the registry has not taken in every record of the
source log, the last interval cannot be settled and the books cannot be compared: `REWARDS-CHECK incomplete ...` and exit 3.
"""
import argparse
import json
import subprocess
import sys
from functools import lru_cache
from typing import NamedTuple

GRID = 1000         # certified seconds; the grid points are the multiples
RATE_UNITS = 1000   # the rate is per 1,000 certified seconds
ACK, RECOVERY_ACK = 2, 3   # P85Types.RecordKind
NONE = "0x" + "0" * 64     # the owner of a stretch no assignment of this pool is acknowledged for


class Member(NamedTuple):
    weight: int
    payee: str
    identity: int = 0
    excluded_from: int = 0


def shares_at(members, budget, end):
    """Keep excluded weight in the denominator and distinguish its share from dust."""
    members = [Member(*m) for m in members]
    total = sum(m.weight for m in members)
    need(total > 0, "zero total weight")
    shares, unpaid = [], 0
    for m in members:
        share = budget * m.weight // total
        if m.excluded_from and end >= m.excluded_from:
            unpaid += share
            share = 0
        shares.append((m.payee, share))
    return shares, unpaid


def model(segments, now, snapshots, available, members_of):
    """segments: [(assignment, start, end|None)] in order, in certified seconds; members_of(assignment) -> [Member] or legacy [(weight, payee)].
    snapshots: [(effectiveTime, rate)] indexed by policy id (index 0 unused). Returns (credits, next_start, available, intervals). Intervals are half-open
    [a, b), b the earliest of the owner's end, the next grid point and the next rate change, closed only up to `now`. A stretch owned by NONE is skipped."""
    credits, intervals, policy = {}, 0, 1
    a = segments[0][1]
    seg = 0
    while True:
        while seg < len(segments) and segments[seg][2] is not None and (a >= segments[seg][2] or segments[seg][0] == NONE):
            a = segments[seg][2]
            seg += 1
        if seg >= len(segments) or segments[seg][0] == NONE:
            break
        owner, s_start, s_end = segments[seg]
        if a < s_start:
            raise ReplayError(f"timeline gap: the next interval starts at {a}, the owner at {s_start}")
        b = (a // GRID + 1) * GRID
        if s_end is not None and s_end < b:
            b = s_end
        while policy + 1 < len(snapshots) and snapshots[policy + 1][0] <= a:
            policy += 1
        if policy + 1 < len(snapshots) and snapshots[policy + 1][0] < b:
            b = snapshots[policy + 1][0]
        if b > now:
            break
        nominal = snapshots[policy][1] * (b - a) // RATE_UNITS
        budget = min(nominal, available)
        available -= budget
        if budget:
            shares, _ = shares_at(members_of(owner), budget, b)
            for payee, share in shares:
                credits[payee] = credits.get(payee, 0) + share
            available += budget - sum(share for _, share in shares)
        a = b
        intervals += 1
    return credits, a, available, intervals


def timeline(records, session, genesis_assignment, start):
    """The owners of the certified seconds, from the root records: [(assignment, start, end|None)]. records: [(kind, ucTime, first word, second word)];
    session(result) -> (assignment, incumbent), or None for a result this pool's custody does not hold. An acknowledgement ends the owner at its own
    ucTime. A recovery starts the restored committee there and leaves the failed one an empty stretch."""
    out = [(genesis_assignment, start, None)]

    def end(at, owner=None):
        last, begun, _ = out[-1]
        need(at >= begun, f"a record at {at} precedes the owner's start at {begun}")
        need(owner is None or last in (owner, NONE), f"the record at {at} ends {owner}, the owner is {last}")
        out[-1] = (last, begun, at)

    for kind, at, result, second in records:
        if kind not in (ACK, RECOVERY_ACK):
            continue
        known = session(result)
        if known is None:
            if out[-1][0] != NONE:
                end(at)
                out.append((NONE, at, None))
            continue
        assignment, incumbent = known
        end(at, incumbent)
        if kind == RECOVERY_ACK:
            out += [(assignment, at, at), (second, at, None)]
        else:
            out.append((assignment, at, None))
    return out


class ReplayError(AssertionError):
    pass


class IncompleteRecords(Exception):
    """Not every record of the source log has reached the pool: there is nothing wrong, and nothing to compare yet."""


def need(cond, message):
    """A check that survives `python -O` (an `assert` statement is stripped there and the tool would print ok having checked nothing)."""
    if not cond:
        raise ReplayError(message)


def replay(events, segments, members_of, snapshots, genesis_funding):
    """X4: the pool's life replayed event by event, so funding that arrives AFTER intervals closed is accounted for as it happened (the one-block recompute above
    assumes every wei was there from the start). events: ordered dicts {kind: fund|close|claim, ...}; close has segment, start, end, rate, budget, distributed;
    snapshots: [(effectiveTime, rate)] indexed by policy id (index 0 unused: ids start at 1). Every close is checked against what the model derives from the segments
    and the funding available at that moment: an interval closed while the pool was empty stays at budget 0 (no backfill when funds arrive later). Returns the
    final state and counters; raises ReplayError at the first disagreement."""
    available, total, credits = genesis_funding, 0, {}
    nxt, seg, cursor, count = segments[0][1], 0, 1, len(snapshots) - 1   # policy ids start at 1: the pool's rateCursor is 1 at construction
    stats = {"intervals": 0, "zeroBudget": 0, "paid": 0, "fundings": 0, "claims": 0, "exhaustedAt": None, "refilledAfterExhaustion": False, "dust": 0, "unpaid": 0}
    for ev in events:
        if ev["kind"] == "fund":
            available += ev["amount"]
            stats["fundings"] += 1
            if stats["exhaustedAt"] is not None:
                stats["refilledAfterExhaustion"] = True
        elif ev["kind"] == "claim":
            if credits.get(ev["payee"], 0) < ev["amount"]:
                raise ReplayError(f"{ev['payee']} claimed {ev['amount']} with credit {credits.get(ev['payee'], 0)}")
            credits[ev["payee"]] -= ev["amount"]
            total -= ev["amount"]
            stats["claims"] += 1
        elif ev["kind"] == "close":
            while seg < len(segments) and segments[seg][2] is not None and (nxt >= segments[seg][2] or segments[seg][0] == NONE):
                nxt = segments[seg][2]
                seg += 1
            if seg >= len(segments):
                raise ReplayError(f"an interval closed at {ev['start']} with no owner left")
            owner, s_start, s_end = segments[seg]
            if ev["segment"] != seg or ev["start"] != nxt:
                raise ReplayError(f"interval starts at {ev['start']} (segment {ev['segment']}), the model has {nxt} (segment {seg}): the timeline is not contiguous")
            while cursor < count and snapshots[cursor + 1][0] <= nxt:
                cursor += 1
            end = (nxt // GRID + 1) * GRID
            if s_end is not None and s_end < end:
                end = s_end
            if cursor < count and snapshots[cursor + 1][0] < end:
                end = snapshots[cursor + 1][0]
            rate = snapshots[cursor][1]
            if ev["end"] != end or ev["rate"] != rate:
                raise ReplayError(f"interval [{nxt}, {ev['end']}) at rate {ev['rate']}: the model has end {end} and rate {rate}")
            nominal = rate * (end - nxt) // RATE_UNITS
            budget = min(nominal, available)
            members = members_of(owner)
            shares, unpaid = shares_at(members, budget, end)
            distributed = sum(s for _, s in shares)
            if ev["budget"] != budget or ev["distributed"] != distributed:
                raise ReplayError(f"interval [{nxt}, {end}): budget {ev['budget']} distributed {ev['distributed']}, the model with {available} available has {budget} / {distributed}")
            available += -budget + (budget - distributed)
            for payee, s in shares:
                credits[payee] = credits.get(payee, 0) + s
            total += distributed
            stats["unpaid"] += unpaid
            stats["dust"] += budget - distributed - unpaid
            stats["intervals"] += 1
            if budget == 0:
                stats["zeroBudget"] += 1
                if stats["exhaustedAt"] is None and nominal > 0:
                    stats["exhaustedAt"] = end
            else:
                stats["paid"] += 1
            nxt = end
        else:
            raise ReplayError(f"unknown event {ev['kind']}")
    return {"available": available, "totalCredits": total, "credits": credits, "nextStart": nxt, "stats": stats}


def words(hexstr):
    h = hexstr.strip()
    need(h.startswith("0x"), h)
    h = h[2:]
    need(len(h) % 64 == 0, f"not whole words: {h[:80]}")
    return [int(h[i:i + 64], 16) for i in range(0, len(h), 64)]


class Chain:
    def __init__(self, rpc, cast, block):
        self.rpc, self.cast, self.block = rpc, cast, block

    def call(self, to, sig, *args):
        out = subprocess.run([self.cast, "call", "--rpc-url", self.rpc, "--block", str(self.block), to, sig, *map(str, args)],
                             text=True, capture_output=True)
        if out.returncode:
            # Old Evidence reverts without data for an unknown selector.
            if sig == "excludedFrom(uint64)" and out.stderr.strip().endswith(("execution reverted", "execution reverted, data: 0x")):
                return "0x"
            raise SystemExit(f"cast call {to} {sig} failed: {out.stderr.strip()}")
        return out.stdout.strip()

    def raw(self, to, sig, *args):
        # no return type in the signature: cast prints the ABI-encoded answer
        return words(self.call(to, sig, *args))


def addr_of(word):
    return "0x" + format(word, "064x")[24:]


def member_reader(c, custody, *, compact=False):
    """Read each identity's first exclusion once at the same block as the pool."""
    evidence = addr_of(c.raw(custody, "evidence()")[0])
    supported = None

    @lru_cache(maxsize=None)
    def threshold(identity):
        nonlocal supported
        if supported is False:
            return 0
        result = c.raw(evidence, "excludedFrom(uint64)", identity)
        if not result and supported is None:
            supported = False
            return 0
        need(len(result) == 1 and result[0] < 2**64, f"invalid excludedFrom for identity {identity}")
        supported = True
        return result[0]

    @lru_cache(maxsize=None)
    def members_of(assignment):
        if compact:
            count = c.raw(custody, "assignmentSeatCount(bytes32)", assignment)[0]
            need(count > 0, f"no seats for assignment {assignment}")
            seats = [c.raw(custody, "assignmentSeat(bytes32,uint256)", assignment, i) for i in range(count)]
            return [Member(seat[7], addr_of(seat[6]), seat[0], threshold(seat[0])) for seat in seats]
        ids = c.raw(custody, "assignmentExposures(bytes32)", assignment)
        members = []
        for k in range(ids[1]):
            e = c.raw(custody, "exposures(bytes32)", "0x" + format(ids[2 + k], "064x"))
            members.append(Member(e[3], addr_of(e[7]), e[1], threshold(e[1])))
        return members

    return members_of


def hexword(word):
    return "0x" + format(word, "064x")


def read_timeline(a, c):
    """The pool's segments, compared with the timeline derived from the records the pool has read."""
    segments = []
    for i in range(c.raw(a.pool, "segmentCount()")[0]):
        w = c.raw(a.pool, "segmentAt(uint256)", i)
        segments.append((hexword(w[0]), w[1], w[2] if w[3] else None))
    need(segments[0][0] == a.genesis_assignment.lower(), "segment 0 is not the genesis assignment")
    genesis_time = getattr(a, "genesis_time", None)
    need(genesis_time is None or segments[0][1] == genesis_time, f"rewards start at {segments[0][1]}, the genesis time is {genesis_time}")
    records = []
    for i in range(c.raw(a.pool, "recordCursor()")[0]):
        # one dynamic struct: its offset, then index, recordID, predecessor, kind, progress, ucTime, the data's offset, its length and its words
        w = c.raw(a.registry, "recordAt(uint64)", i)
        need(w[1] == i, f"record {i} carries index {w[1]}")
        if w[4] in (ACK, RECOVERY_ACK):
            records.append((w[4], w[6], hexword(w[9]), hexword(w[10])))

    def session(result):
        w = c.raw(a.custody, "session(bytes32)", result)
        return (hexword(w[1]), hexword(w[4])) if w[0] else None

    want = timeline(records, session, segments[0][0], segments[0][1])
    need(segments == want, f"the pool's segments {segments} differ from the records' {want}")
    return segments


def read_snapshots(a, c):
    """The rate history at the pinned block: [(effectiveTime, rate)] indexed by policy id, index 0 unused."""
    snaps = [(0, 0)]
    for i in range(1, c.raw(a.policy, "currentPolicyID()")[0] + 1):
        w = c.raw(a.policy, "snapshotAt(uint32)", i)
        # Both policy versions end with rewardRate, hash, effectiveProgress, effectiveTime.
        need(len(w) in (14, 15), "unexpected governance snapshot length")
        snaps.append((w[-1], w[-4]))
    return snaps


def need_all_records(a, c):
    """The pool settles the open interval only when it, custody and the registry hold every record of the source log."""
    counts = {"pool": c.raw(a.pool, "recordCursor()")[0], "custody": c.raw(a.custody, "recordCursor()")[0],
              "registry": c.raw(a.registry, "recordCount()")[0], "target": c.raw(a.registry, "recordTargetCount()")[0]}
    need(list(counts.values()) == sorted(counts.values()), f"a record count is ahead of its source: {counts}")
    if len(set(counts.values())) != 1:
        raise IncompleteRecords(json.dumps(dict(counts, block=c.block)))


def check(a):
    block = a.block
    if block is None:
        block = int(subprocess.run([a.cast, "block-number", "--rpc-url", a.rpc], text=True, capture_output=True, check=True).stdout.strip())
    c = Chain(a.rpc, a.cast, block)
    segments = read_timeline(a, c)
    need_all_records(a, c)
    members_of = member_reader(c, a.custody, compact=getattr(a, "compact", False))

    now = c.raw(a.registry, "ucTime()")[0]
    funded = a.initial_funding + a.extra_funding
    credits, next_start, available, intervals = model(segments, now, read_snapshots(a, c), funded, members_of)

    got_next, got_avail, got_total = c.raw(a.pool, "nextStart()")[0], c.raw(a.pool, "available()")[0], c.raw(a.pool, "totalCredits()")[0]
    need(got_next == next_start, f"nextStart {got_next}, recomputed {next_start}")
    need(got_avail == available, f"available {got_avail}, recomputed {available}")
    need(got_total == sum(credits.values()), f"totalCredits {got_total}, recomputed {sum(credits.values())}")
    for payee, want in sorted(credits.items()):
        have = c.raw(a.pool, "credits(address)", payee)[0]
        need(have == want, f"credit of {payee}: {have}, recomputed {want}")
    bal = int(subprocess.run([a.cast, "balance", "--rpc-url", a.rpc, "--block", str(block), a.pool], text=True, capture_output=True, check=True).stdout.strip())
    need(bal >= got_avail + got_total, f"the pool holds {bal}, it has allocated {got_avail + got_total}")
    print("REWARDS-CHECK ok " + json.dumps({"block": block, "segments": len(segments), "intervals": intervals, "nextStart": got_next, "ucTime": now,
          "available": got_avail, "totalCredits": got_total, "surplus": bal - got_avail - got_total, "payees": len(credits)}))


def topic(cast, sig):
    return subprocess.run([cast, "keccak", sig], text=True, capture_output=True, check=True).stdout.strip().lower()


def fetch_events(a, c, logs=None):
    """The pool's Funded / IntervalClosed / Claimed logs up to the pinned block, in (block, log index) order, decoded."""
    sigs = {topic(a.cast, "Funded(address,uint256)"): "fund", topic(a.cast, "IntervalClosed(uint256,uint64,uint64,uint128,uint256,uint256)"): "close",
            topic(a.cast, "Claimed(address,address,uint256)"): "claim"}
    if logs is None:
        out = subprocess.run([a.cast, "logs", "--rpc-url", a.rpc, "--address", a.pool, "--from-block", "0", "--to-block", str(c.block), "--json"],
                             text=True, capture_output=True)
        if out.returncode:
            raise SystemExit(f"cast logs failed: {out.stderr.strip()}")
        logs = json.loads(out.stdout or "[]")
    logs.sort(key=lambda l: (int(l["blockNumber"], 16), int(l["logIndex"], 16)))
    events = []
    for l in logs:
        kind = sigs.get(l["topics"][0].lower())
        if kind is None:
            continue
        w = words(l["data"])
        if kind == "fund":
            events.append({"kind": "fund", "amount": w[0], "block": int(l["blockNumber"], 16)})
        elif kind == "claim":
            events.append({"kind": "claim", "payee": addr_of(int(l["topics"][1], 16)), "amount": w[0], "block": int(l["blockNumber"], 16)})
        else:
            events.append({"kind": "close", "segment": int(l["topics"][1], 16), "start": w[0], "end": w[1], "rate": w[2], "budget": w[3], "distributed": w[4],
                           "block": int(l["blockNumber"], 16)})
    return events


def check_stops(events, segments, members_of, stops):
    """Require a real foregone share at the first close crossing each admission. stops: identity -> (assignment, certified time of the admission)."""
    checked = {}
    for identity, (assignment, at) in stops.items():
        first = next((e for e in events if e["kind"] == "close" and e["end"] > at), None)
        need(first is not None, f"no interval ended after proof at {at} for identity {identity}")
        owner = segments[first["segment"]][0]
        need(owner == assignment, f"identity {identity}: first interval after proof belongs to {owner}, expected {assignment}")
        members = members_of(owner)
        member = next((m for m in members if m.identity == identity), None)
        need(member is not None and member.excluded_from == at + 1,
             f"identity {identity}: missing exclusion at {at}")
        share = first["budget"] * member.weight // sum(m.weight for m in members)
        need(share > 0, f"identity {identity}: no positive share to withhold at {first['end']}")
        checked[identity] = dict(time=at, start=first["start"], end=first["end"], unpaid=share)
    return checked


def replay_check(a, chain=None, logs=None, *, compact=False, stops=None):
    block = a.block
    if block is None:
        block = int(subprocess.run([a.cast, "block-number", "--rpc-url", a.rpc], text=True, capture_output=True, check=True).stdout.strip())
    c = chain if chain is not None else Chain(a.rpc, a.cast, block)
    segments = read_timeline(a, c)
    members_of = member_reader(c, a.custody, compact=compact)

    snaps = read_snapshots(a, c)
    events = fetch_events(a, c) if logs is None else fetch_events(a, c, logs)
    state = replay(events, segments, members_of, snaps, a.initial_funding)
    got = {"available": c.raw(a.pool, "available()")[0], "totalCredits": c.raw(a.pool, "totalCredits()")[0], "nextStart": c.raw(a.pool, "nextStart()")[0]}
    for k in got:
        need(got[k] == state[k], f"{k}: the chain has {got[k]}, the replay {state[k]}")
    for payee, want in sorted(state["credits"].items()):
        have = c.raw(a.pool, "credits(address)", payee)[0]
        need(have == want, f"credit of {payee}: {have}, replayed {want}")
    if stops:
        state["stops"] = check_stops(events, segments, members_of, stops)
    s = state["stats"]
    if a.min_paid is not None:
        need(s["paid"] >= a.min_paid, f"{s['paid']} paid intervals, {a.min_paid} required")
    if a.require_exhaustion:
        need(s["exhaustedAt"] is not None and s["zeroBudget"] >= 1, "the pool never ran dry (no zero-budget interval with a positive nominal budget)")
    if a.require_refill:
        need(s["refilledAfterExhaustion"], "no funding arrived after the pool ran dry")
        last_zero = max((e["end"] for e in events if e["kind"] == "close" and e["budget"] == 0), default=0)
        need(any(e["kind"] == "close" and e["budget"] > 0 and e["start"] >= last_zero for e in events), "no interval was paid after the last empty one")
    print("REWARDS-REPLAY ok " + json.dumps(dict(s, block=block, events=len(events), segments=len(segments), nextStart=got["nextStart"], available=got["available"],
                                                 totalCredits=got["totalCredits"], payees=len(state["credits"]))))
    return state


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    for name in ("rpc", "cast", "pool", "custody", "registry", "policy", "genesis-assignment"):
        c.add_argument("--" + name, required=True)
    c.add_argument("--initial-funding", type=int, required=True)
    c.add_argument("--extra-funding", type=int, default=0)
    c.add_argument("--genesis-time", type=int, help="the genesis UC time, at which rewards start")
    c.add_argument("--block", type=int)
    c.add_argument("--compact", action="store_true", help="read governed custody assignment seats")
    r = sub.add_parser("replay")
    for name in ("rpc", "cast", "pool", "custody", "registry", "policy", "genesis-assignment"):
        r.add_argument("--" + name, required=True)
    r.add_argument("--initial-funding", type=int, required=True)
    r.add_argument("--genesis-time", type=int, help="the genesis UC time, at which rewards start")
    r.add_argument("--block", type=int)
    r.add_argument("--min-paid", type=int)
    r.add_argument("--require-exhaustion", action="store_true")
    r.add_argument("--require-refill", action="store_true")
    r.add_argument("--compact", action="store_true", help="read governed custody assignment seats")
    a = p.parse_args()
    try:
        replay_check(a, compact=a.compact) if a.cmd == "replay" else check(a)
    except IncompleteRecords as e:
        print(f"REWARDS-{a.cmd.upper()} incomplete {e}")
        sys.exit(3)
    except AssertionError as e:
        sys.exit(f"REWARDS-{a.cmd.upper()} FAILED: {e}")


if __name__ == "__main__":
    main()
