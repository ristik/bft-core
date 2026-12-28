#!/usr/bin/env python3
"""The recomputation of rewards_check.py against the numbers the contracts' own tests (test/p85/Rewards.t.sol) pin."""
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rewards_check as rc  # noqa: E402
from shadow.keccak import keccak256  # noqa: E402

UCT = 10**18
G = ["0xg%d" % i for i in range(4)]  # four genesis payees, weight 10 each
MEMBERS = {"G": [(10, p) for p in G], "J": [(10, p) for p in G[:3]], "K": [(10, p) for p in G]}


class Keccak(unittest.TestCase):
    def test_known_vectors(self):
        self.assertEqual(keccak256(b"").hex(), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        self.assertEqual(keccak256(b"abc").hex(), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")
        self.assertEqual(keccak256(b"a" * 200).hex(), "96ea54061def936c4be90b518992fdc6f12f535068a256229aca54267b4d084d")  # a message of two blocks (rate 136), value from cast keccak

    def test_a_multi_block_message_differs_from_sha3(self):
        import hashlib
        self.assertNotEqual(keccak256(b"abc"), hashlib.sha3_256(b"abc").digest())


GA, GJ, GK, PAYEE = "0x" + "aa" * 32, "0x" + "cc" * 32, "0x" + "bb" * 32, "0x" + "00" * 12 + "11" * 20
RES, FOREIGN = "0x" + "01" * 32, "0x" + "02" * 32


class Model(unittest.TestCase):
    def run_model(self, segments, now, rate=UCT, available=10_000 * UCT):
        return rc.model(segments, now, [(0, 0), (0, rate)], available, lambda a: MEMBERS[a])

    def test_a_single_owner_closes_whole_grid_intervals_only(self):
        credits, nxt, avail, n = self.run_model([("G", 0, None)], 4_321)
        self.assertEqual((nxt, n), (4_000, 4))
        self.assertEqual(credits[G[0]], UCT // 4 * 4)
        self.assertEqual(avail, 10_000 * UCT - 4 * UCT)

    def test_the_grid_is_the_multiples_of_1000_seconds_whatever_the_start(self):
        credits, nxt, _, n = self.run_model([("G", 1_250, None)], 3_999)
        self.assertEqual((nxt, n), (3_000, 2))
        self.assertEqual(sum(credits.values()), UCT * 3 // 4 + UCT)

    def test_a_handover_splits_the_interval(self):
        credits, nxt, _, n = self.run_model([("G", 0, 100), ("J", 100, None)], 1_500)
        self.assertEqual((nxt, n), (1_000, 2))
        self.assertEqual(credits[G[0]], UCT // 40 + 3 * UCT // 10)
        self.assertEqual(credits[G[3]], UCT // 40)

    def test_the_empty_stretch_of_a_failed_committee_earns_nothing(self):
        credits, nxt, _, n = self.run_model([("G", 0, 700), ("J", 700, 700), ("K", 700, None)], 2_000)
        self.assertEqual((nxt, n), (2_000, 3))
        self.assertEqual(credits, {p: UCT // 2 for p in G})

    def test_a_handover_in_the_second_of_a_grid_point(self):
        credits, nxt, _, n = self.run_model([("G", 0, 1_000), ("J", 1_000, None)], 2_000)
        self.assertEqual((nxt, n), (2_000, 2))
        self.assertEqual(credits[G[3]], UCT // 4)

    def test_a_stretch_without_an_owner_is_skipped(self):
        credits, nxt, _, n = self.run_model([("G", 0, 300), (rc.NONE, 300, 700), ("J", 700, None)], 1_500)
        self.assertEqual((nxt, n), (1_000, 2))
        self.assertEqual(credits[G[0]], 3 * UCT // 10 // 4 + 3 * UCT // 10 // 3)
        _, nxt, _, n = self.run_model([("G", 0, 300), (rc.NONE, 300, None)], 5_000)
        self.assertEqual((nxt, n), (300, 1))

    def test_dust_and_exhaustion_with_a_tiny_pool(self):
        credits, _, avail, _ = self.run_model([("G", 0, None)], 3_000, rate=7, available=20)
        self.assertEqual(sum(credits.values()), 4 + 4 + 4)
        self.assertEqual(avail, 20 - 12)
        credits, _, avail, _ = self.run_model([("G", 0, None)], 5_000, rate=7, available=10)
        self.assertEqual(avail, 10 - sum(credits.values()))

    def test_exclusion_follows_identity_across_a_return(self):
        members = [rc.Member(1, "a", 1, 1001), rc.Member(1, "b", 2)]
        segments = [("G", 0, 1000), ("J", 1000, 1000), ("K", 1000, None)]
        got = rc.model(segments, 2000, [(0, 0), (0, 2000)], 4000, lambda a: members)
        self.assertEqual(got, ({"a": 1000, "b": 2000}, 2000, 1000, 2))

    def test_a_gap_is_refused(self):
        with self.assertRaises(AssertionError):
            self.run_model([("G", 0, 500), ("J", 600, None)], 2_000)


class Timeline(unittest.TestCase):
    """Who owns which seconds, from the root records alone."""

    def go(self, *records):
        known = {"r1": ("J", "G"), "r2": ("L", "J"), "k1": ("J", "G"), "r3": ("L", "K")}
        return rc.timeline(records, known.get, "G", 50)

    def test_an_acknowledgement_moves_the_owner_at_its_own_time(self):
        self.assertEqual(self.go((4, 90, "x", "y"), (rc.ACK, 100, "r1", "hround"), (1, 120, "x", "y"), (rc.ACK, 300, "r2", "hround")),
                         [("G", 50, 100), ("J", 100, 300), ("L", 300, None)])

    def test_a_recovery_leaves_the_failed_committee_empty(self):
        self.assertEqual(self.go((rc.RECOVERY_ACK, 100, "k1", "K"), (rc.ACK, 100, "r3", "hround")),
                         [("G", 50, 100), ("J", 100, 100), ("K", 100, 100), ("L", 100, None)])

    def test_foreign_results_open_one_stretch_without_an_owner(self):
        self.assertEqual(self.go((rc.ACK, 100, "f1", "h"), (rc.RECOVERY_ACK, 200, "f2", "h"), (rc.ACK, 300, "r1", "h")),
                         [("G", 50, 100), (rc.NONE, 100, 300), ("J", 300, None)])

    def test_a_wrong_owner_and_a_time_before_the_start_are_refused(self):
        with self.assertRaises(rc.ReplayError):
            self.go((rc.ACK, 100, "r2", "h"))
        with self.assertRaises(rc.ReplayError):
            self.go((rc.ACK, 49, "r1", "h"))


class FakeChain:
    """The contracts' views at a pinned block, for check(): G to 2991, a recovery there, then K as the tail."""
    state = {}

    def __init__(self, rpc, cast, block):
        self.state, self.block = FakeChain.state, block

    def raw(self, to, sig, *args):
        st = self.state
        k = sig.split("(")[0]
        if k == "evidence":
            return [42]
        if k == "excludedFrom":
            return st.get("excludedFrom", [])
        if k == "recordCursor":
            return [st["custodyCursor" if to == "k" else k]]
        if k == "currentPolicyID":
            return [len(st["snapshots"]) - 1]
        if k == "snapshotAt":
            time, rate = st["snapshots"][args[0]]
            return [0] * 11 + [rate, 0, 2 * time + 77, time]
        if k == "segmentCount":
            return [len(st["segments"])]
        if k == "segmentAt":
            owner, start, end = st["segments"][args[0]]
            return [int(owner, 16), start, end or 0, int(end is not None)]
        if k == "recordAt":
            return st["records"][args[0]]
        if k == "session":
            return [2, int(GJ, 16), 0, 1, int(GA, 16)] if args[0] == RES else [0] * 5
        if k == "assignmentExposures":
            return [0, 1, 7]
        if k == "exposures":
            return [0, 0, 0, 1, 0, 0, 0, int(PAYEE, 16)]
        if k == "credits":
            return [st["credit"]]
        return [st[k]]


def record(index, kind, at, first=0, second=0):
    """SealRegistry.recordAt as eth_call answers it: the progress is far from the time on purpose."""
    return [32, index, 0, 0, kind, 2 * at + 77, at, 224, 64, first, second]


class CheckAgainstTheRecords(unittest.TestCase):
    """check(): the pool's segments against the records, and its books against the model."""
    SEGMENTS = [(GA, 500, 2_991), (GJ, 2_991, 2_991), (GK, 2_991, None)]
    SNAPS = [(0, 0), (0, UCT)]

    def args(self, **change):
        return SimpleNamespace(**{**dict(block=976, rpc="r", cast="c", pool="p", custody="k", registry="g", policy="y", genesis_assignment=GA,
                                         genesis_time=500, initial_funding=10_000 * UCT, extra_funding=0), **change})

    def right(self):
        credits, nxt, avail, _ = rc.model(self.SEGMENTS, 3_500, self.SNAPS, 10_000 * UCT, lambda a: [(1, PAYEE)])
        return {"segments": self.SEGMENTS, "records": [record(0, 4, 2_990), record(1, rc.RECOVERY_ACK, 2_991, int(RES, 16), int(GK, 16)), record(2, 6, 2_991)],
                "recordCursor": 3, "custodyCursor": 3, "recordCount": 3, "recordTargetCount": 3, "ucTime": 3_500, "snapshots": self.SNAPS, "nextStart": nxt, "available": avail,
                "totalCredits": sum(credits.values()), "credit": credits[PAYEE]}

    def run_check(self, args=None, **change):
        FakeChain.state = {**self.right(), **change}
        balance = SimpleNamespace(stdout=str(100_000 * UCT), returncode=0)
        with patch.object(rc, "Chain", FakeChain), patch.object(rc.subprocess, "run", return_value=balance):
            rc.check(args or self.args())

    def test_the_right_state_passes(self):
        self.assertEqual(self.right()["nextStart"], 3_000)
        self.run_check()

    def changed_rate(self, credit, available):
        """One owner and one payee from 5,000 to 6,000; the rate goes from 1,000 to 2,000 at 5,037."""
        self.run_check(self.args(genesis_time=5_000, initial_funding=10_000), segments=[(GA, 5_000, None)], records=[],
                       recordCursor=0, custodyCursor=0, recordCount=0, recordTargetCount=0, ucTime=6_000,
                       snapshots=[(0, 0), (0, 1_000), (5_037, 2_000)], nextStart=6_000, available=available, totalCredits=credit, credit=credit)

    def test_a_rate_change_splits_the_interval_at_its_effective_time(self):
        self.changed_rate(37 + 1_926, 10_000 - 1_963)
        for wrong in (2_000, 1_000):   # the new or the old rate for all of it
            with self.assertRaisesRegex(rc.ReplayError, "available"):
                self.changed_rate(wrong, 10_000 - wrong)

    def test_missing_records_are_reported_apart_from_a_mismatch(self):
        for behind in (dict(recordTargetCount=40), dict(recordCount=4, recordTargetCount=4), dict(custodyCursor=4, recordCount=4, recordTargetCount=4)):
            with self.subTest(behind), self.assertRaisesRegex(rc.IncompleteRecords, '"pool": 3'):
                self.run_check(nextStart=2_991, **behind)   # the open interval is rightly not settled yet
        with self.assertRaisesRegex(rc.ReplayError, "ahead of its source"):
            self.run_check(recordCount=2)
        with self.assertRaisesRegex(rc.ReplayError, "differ from the records"):   # what was read is still compared
            self.run_check(recordTargetCount=40, segments=[(GA, 500, 2_991), (GJ, 2_991, None)])

    def test_the_command_exits_3_on_missing_records_and_1_on_a_mismatch(self):
        argv = ["rewards_check.py", "check", "--rpc", "r", "--cast", "c", "--pool", "p", "--custody", "k", "--registry", "g", "--policy", "y",
                "--genesis-assignment", GA, "--genesis-time", "500", "--initial-funding", str(10_000 * UCT), "--block", "976"]
        for change, code in ((dict(recordTargetCount=40), 3), (dict(nextStart=4_000), 1)):
            FakeChain.state = {**self.right(), **change}
            with self.subTest(change), patch.object(rc, "Chain", FakeChain), patch.object(sys, "argv", argv), self.assertRaises(SystemExit) as stop:
                rc.main()
            self.assertEqual(stop.exception.code if code == 3 else 1, code)
            if code == 1:
                self.assertIn("REWARDS-CHECK FAILED", stop.exception.code)

    def test_a_boundary_that_is_not_the_records_time_fails(self):
        for at in (2_990, 2 * 2_991 + 77):
            with self.assertRaisesRegex(rc.ReplayError, "differ from the records"):
                self.run_check(segments=[(GA, 500, at), (GJ, at, at), (GK, at, None)])
        with self.assertRaisesRegex(rc.ReplayError, "differ from the records"):
            self.run_check(segments=[(GA, 500, 2_991), (GJ, 2_991, None)])
        with self.assertRaisesRegex(rc.ReplayError, "genesis time"):
            self.run_check(self.args(genesis_time=501))

    def test_a_wrong_next_start_still_fails(self):
        for wrong in (2_991, 3_015, 4_000):
            with self.assertRaisesRegex(rc.ReplayError, "nextStart"):
                self.run_check(nextStart=wrong)

    def test_an_over_credit_still_fails(self):
        right = self.right()
        with self.assertRaisesRegex(rc.ReplayError, "totalCredits"):
            self.run_check(totalCredits=right["totalCredits"] + 1)
        with self.assertRaisesRegex(rc.ReplayError, "credit of"):
            self.run_check(credit=right["credit"] + 1)

    def test_available_above_the_model_still_fails(self):
        with self.assertRaisesRegex(rc.ReplayError, "available"):
            self.run_check(available=self.right()["available"] + 1)


class Replay(unittest.TestCase):
    """X4 B3: the pool's life replayed event by event: exhaustion, zero-budget intervals, refill, no backfill, dust, claims."""
    SNAPS = [(0, 0), (0, UCT)]   # policy 1 in force from time 0 at 1 UCT per 1,000 certified seconds

    def close(self, seg, start, end, budget, distributed=None):
        return {"kind": "close", "segment": seg, "start": start, "end": end, "rate": UCT, "budget": budget, "distributed": budget if distributed is None else distributed}

    def go(self, events, funding=2 * UCT, segments=None):
        return rc.replay(events, segments or [("G", 0, None)], lambda a: MEMBERS[a], self.SNAPS, funding)

    def scenario(self):
        return [self.close(0, 0, 1000, UCT), self.close(0, 1000, 2000, UCT),          # the 2 UCT allocation pays two intervals
                self.close(0, 2000, 3000, 0),                                            # dry: a zero-budget interval, closed and finished
                {"kind": "fund", "amount": 3 * UCT // 2},                                # refill (1.5 UCT)
                self.close(0, 3000, 4000, UCT), self.close(0, 4000, 5000, UCT // 2)]     # paid after the refill; the closed empty interval is not backfilled

    def test_exhaustion_a_zero_budget_interval_and_a_refill_are_replayed_exactly(self):
        s = self.go(self.scenario())
        self.assertEqual((s["stats"]["intervals"], s["stats"]["paid"], s["stats"]["zeroBudget"], s["stats"]["exhaustedAt"], s["stats"]["refilledAfterExhaustion"]),
                        (5, 4, 1, 3000, True))
        self.assertEqual((s["available"], s["totalCredits"], s["nextStart"]), (0, 7 * UCT // 2, 5000))
        self.assertEqual(sum(s["credits"].values()), s["totalCredits"])

    def test_a_backfill_of_the_empty_interval_is_refused(self):
        ev = self.scenario()
        ev[4] = self.close(0, 3000, 4000, UCT)
        ev.insert(5, self.close(0, 2000, 3000, UCT))   # paying interval 3 after the refill, out of order
        with self.assertRaises(rc.ReplayError):
            self.go(ev)

    def test_every_field_of_a_close_is_checked(self):
        for field, value in (("start", 1), ("end", 1500), ("rate", 2 * UCT), ("budget", UCT - 1), ("distributed", UCT - 1), ("segment", 1)):
            ev = self.scenario()
            ev[0] = dict(ev[0], **{field: value})
            with self.subTest(field=field), self.assertRaises(rc.ReplayError):
                self.go(ev)

    def test_a_budget_from_funds_that_were_not_there_is_refused(self):
        ev = self.scenario()
        del ev[3]   # no refill event, yet the interval after it was paid in full
        with self.assertRaises(rc.ReplayError):
            self.go(ev)

    def test_dust_returns_to_available_in_the_same_call(self):
        members = {"X": [(1, "p1"), (1, "p2"), (1, "p3")]}
        s = rc.replay([dict(self.close(0, 0, 1000, 10, 9), rate=10)], [("X", 0, None)], lambda a: members[a], [(0, 0), (0, 10)], 10)
        # rate 10 per 1,000 seconds: nominal 10; budget min(10, 10) = 10 over three equal weights: 3 each, dust 1 back to available
        self.assertEqual((s["available"], s["totalCredits"], s["stats"]["dust"]), (1, 9, 1))

    def test_unpaid_shares_are_separate_from_dust(self):
        members = [rc.Member(1, p, i, 1 if i < 2 else 0) for i, p in enumerate("abc")]
        event = dict(self.close(0, 0, 1000, 10, 3), rate=10)
        state = rc.replay([event], [("G", 0, None)], lambda a: members, [(0, 0), (0, 10)], 10)
        self.assertEqual(state["credits"], {"a": 0, "b": 0, "c": 3})
        self.assertEqual((state["stats"]["unpaid"], state["stats"]["dust"], state["available"]), (6, 1, 7))

    def test_claims_cannot_exceed_credit_and_reduce_the_total(self):
        ev = self.scenario()[:2] + [{"kind": "claim", "payee": G[0], "amount": UCT // 8}]
        s = self.go(ev)
        self.assertEqual(s["totalCredits"], 2 * UCT - UCT // 8)
        with self.assertRaises(rc.ReplayError):
            self.go(self.scenario()[:2] + [{"kind": "claim", "payee": G[0], "amount": UCT}])

    def test_a_segment_boundary_splits_the_interval_and_the_new_owner_is_paid(self):
        segs = [("G", 0, 1500), ("K", 1500, None)]
        ev = [self.close(0, 0, 1000, UCT), self.close(0, 1000, 1500, UCT // 2), self.close(1, 1500, 2000, UCT // 2)]
        s = self.go(ev, funding=10 * UCT, segments=segs)
        self.assertEqual(s["nextStart"], 2000)
        with self.assertRaises(rc.ReplayError):   # the interval did not stop at the owner's end
            self.go([self.close(0, 0, 1000, UCT), self.close(0, 1000, 2000, UCT)], funding=10 * UCT, segments=segs)

    def test_a_rate_change_ends_the_interval_at_its_effective_time(self):
        snaps = [(0, 0), (0, UCT), (1500, 2 * UCT)]
        ev = [self.close(0, 0, 1000, UCT), dict(self.close(0, 1000, 1500, UCT // 2)), dict(self.close(0, 1500, 2000, UCT), rate=2 * UCT)]
        s = rc.replay(ev, [("G", 0, None)], lambda a: MEMBERS[a], snaps, 10 * UCT)
        self.assertEqual(s["nextStart"], 2000)


SHIM = r'''#!/usr/bin/env python3
import json, os, sys
W = json.load(open(os.environ["WORLD"]))
a = sys.argv[1:]
def word(n): return format(n, "064x")
def out(ws): print("0x" + "".join(word(w) for w in ws))
if a[0] == "keccak":
    sys.path.insert(0, os.environ["SHADOW"])
    from keccak import keccak256
    print("0x" + keccak256(a[1].encode()).hex())
elif a[0] == "block-number": print(W["block"])
elif a[0] == "balance": print(W["balance"])
elif a[0] == "logs": print(json.dumps(W["logs"]))
elif a[0] == "call":
    args = a[1:]
    i = 0
    while args[i].startswith("--"): i += 2   # the --rpc-url and --block option pairs
    to, sig, params = args[i], args[i + 1], args[i + 2:]
    if sig == "evidence()": out([42])
    elif sig.startswith("excludedFrom"):
        if W.get("rpc_failure"): sys.exit("connection refused")
        if "excluded" not in W: sys.exit("Error: execution reverted, data: 0x")
        out([W["excluded"].get(params[0], 0)])
    elif sig.startswith("segmentCount"): out([len(W["segments"])])
    elif sig.startswith("segmentAt"): s = W["segments"][int(params[0])]; out([int(s[0], 16), s[1], s[2] or 0, 1 if s[2] is not None else 0])
    elif sig.startswith("assignmentSeatCount"): out([len(W["members"])])
    elif sig.startswith("assignmentSeat"):
        m = W["members"][int(params[1])]
        out([int(params[1]) + 1] + [0] * 5 + [int(m[1], 16), m[0]] + [0] * 5)
    elif sig.startswith("assignmentExposures"): out([32, len(W["members"])] + [100 + k for k in range(len(W["members"]))])
    elif sig.startswith("exposures"): k = int(params[0], 16) - 100; m = W["members"][k]; out([0, k + 1, 0, m[0], 0, 0, 0, int(m[1], 16)])
    elif sig.startswith("currentPolicyID"): out([len(W["snapshots"]) - 1])
    elif sig.startswith("snapshotAt"): s = W["snapshots"][int(params[0])]; out([0] * 11 + [s[1], 0, 2 * s[0] + 5, s[0]])
    elif sig.startswith("recordCursor"): out([0])
    elif sig.startswith("available"): out([W["final"]["available"]])
    elif sig.startswith("totalCredits"): out([W["final"]["totalCredits"]])
    elif sig.startswith("nextStart"): out([W["final"]["nextStart"]])
    elif sig.startswith("credits"): out([W["final"]["credits"].get(params[0].lower(), 0)])
    else: sys.exit("shim: " + sig)
'''


class ReplayAgainstTheChain(unittest.TestCase):
    """The glue of `rewards_check.py replay`: logs fetched with cast, decoded, replayed and compared with the chain's own views (a shim stands in for cast)."""
    PAYEES = ["0x%040x" % (0xA0 + i) for i in range(4)]

    def test_the_rehearsal_selects_compact_seats_without_cli_flags(self):
        args = SimpleNamespace(block=1, pool="pool", custody="custody", registry="registry", policy="policy",
                               genesis_assignment=GA, initial_funding=100, min_paid=1,
                               require_exhaustion=False, require_refill=False)
        views = {
            "segmentCount()": [1], "segmentAt(uint256)": [int(GA, 16), 0, 0, 0],
            "evidence()": [42], "assignmentSeatCount(bytes32)": [2],
            "currentPolicyID()": [1], "snapshotAt(uint32)": [0] * 10 + [100, 0, 0, 0],
            "recordCursor()": [0], "available()": [50], "totalCredits()": [50], "nextStart()": [1000],
        }

        def raw(address, sig, *params):
            if sig == "assignmentSeat(bytes32,uint256)":
                i = params[1]
                return [i + 1] + [0] * 5 + [int(self.PAYEES[i], 16), 1]
            if sig == "excludedFrom(uint64)":
                return [1000 if params[0] == 1 else 0]
            if sig == "credits(address)":
                return [0 if params[0] == self.PAYEES[0] else 50]
            return views[sig]

        close = dict(kind="close", segment=0, start=0, end=1000, rate=100, budget=100, distributed=50)
        with patch.object(rc, "fetch_events", return_value=[close]):
            state = rc.replay_check(args, SimpleNamespace(raw=raw), [], compact=True, stops={1: (GA, 999)})
        self.assertEqual(state["credits"], {self.PAYEES[0]: 0, self.PAYEES[1]: 50})
        self.assertEqual(state["stops"][1]["unpaid"], 50)

    def world(self, tamper=None):
        sys.path.insert(0, str(Path(__file__).resolve().parent / "shadow"))
        from keccak import keccak256

        def topic(sig): return "0x" + keccak256(sig.encode()).hex()
        def w(*ns): return "0x" + "".join(format(n, "064x") for n in ns)
        sc = Replay()
        events = sc.scenario()
        members = [(10, p) for p in self.PAYEES]
        state = rc.replay(events, [("0x" + "ab" * 32, 0, None)], lambda a: members, [(0, 0), (0, UCT)], 2 * UCT)
        logs, idx = [], 0
        for n, e in enumerate(events):
            idx += 1
            base = {"blockNumber": hex(10 + n), "logIndex": hex(idx)}
            if e["kind"] == "fund":
                logs.append(dict(base, topics=[topic("Funded(address,uint256)"), w(0xF0)], data=w(e["amount"])))
            else:
                logs.append(dict(base, topics=[topic("IntervalClosed(uint256,uint64,uint64,uint128,uint256,uint256)"), w(e["segment"])],
                                 data=w(e["start"], e["end"], e["rate"], e["budget"], e["distributed"])))
        world = {"block": 99, "balance": state["available"] + state["totalCredits"], "snapshots": [[0, 0], [0, UCT]], "logs": logs,
                 "segments": [["0x" + "ab" * 32, 0, None]], "members": members, "final": {"available": state["available"], "totalCredits": state["totalCredits"],
                                                                                          "nextStart": state["nextStart"], "credits": {k.lower(): v for k, v in state["credits"].items()}}}
        if tamper:
            tamper(world)
        return world

    def run_cli(self, world, *flags, python_flags=()):
        import json
        import subprocess
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            shim = Path(d) / "cast"
            shim.write_text(SHIM.replace("#!/usr/bin/env python3", "#!" + sys.executable, 1))
            shim.chmod(0o755)
            wf = Path(d) / "world.json"
            wf.write_text(json.dumps(world))
            env = {"PATH": "/usr/bin:/bin", "WORLD": str(wf), "SHADOW": str(Path(__file__).resolve().parent / "shadow")}
            return subprocess.run([sys.executable, *python_flags, str(Path(__file__).resolve().parent / "rewards_check.py"), "replay", "--rpc", "x", "--cast", str(shim), "--pool", "0xp",
                                   "--custody", "0xc", "--registry", "0xr", "--policy", "0xq", "--genesis-assignment", "0x" + "ab" * 32,
                                   "--initial-funding", str(2 * UCT), *flags], capture_output=True, text=True, env=env)

    def test_the_chain_agrees_with_the_replay_of_its_logs(self):
        r = self.run_cli(self.world(), "--min-paid", "4", "--require-exhaustion", "--require-refill")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("REWARDS-REPLAY ok", r.stdout)
        self.assertIn('"zeroBudget": 1', r.stdout)

    def test_compact_custody_replays_the_same_events_from_assignment_seats(self):
        result = self.run_cli(self.world(), "--compact", "--require-exhaustion", "--require-refill")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("REWARDS-REPLAY ok", result.stdout)

    def test_both_layouts_read_the_identity_and_keep_earlier_credits(self):
        world = self.world()
        world["excluded"] = {"2": 4001}
        last = world["logs"][-1]
        share = UCT // 8
        last["data"] = last["data"][:-64] + format(3 * share, "064x")
        world["final"]["credits"][self.PAYEES[1]] -= share
        world["final"]["available"] += share
        world["final"]["totalCredits"] -= share
        for flags in ((), ("--compact",)):
            result = self.run_cli(world, *flags)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(f'"unpaid": {share}', result.stdout)
            self.assertIn('"dust": 0', result.stdout)

    def test_a_failed_rpc_is_not_an_old_contract(self):
        result = self.run_cli(dict(self.world(), rpc_failure=True))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("connection refused", result.stderr)

    def test_a_chain_state_that_differs_from_the_logs_is_refused(self):
        for name, tamper in (("available", lambda w: w["final"].update(available=w["final"]["available"] + 1)),
                             ("total credits", lambda w: w["final"].update(totalCredits=w["final"]["totalCredits"] - 1)),
                             ("next start", lambda w: w["final"].update(nextStart=1)),
                             ("a payee's credit", lambda w: w["final"]["credits"].update({self.PAYEES[0]: 1}))):
            with self.subTest(name):
                r = self.run_cli(self.world(tamper))
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("REWARDS-REPLAY FAILED", r.stderr)

    def test_the_checks_survive_python_optimize(self):
        """`python -O` strips assert statements: a tool built on them prints ok having checked nothing. The checks are explicit raises."""
        import ast
        tree = ast.parse((Path(__file__).resolve().parent / "rewards_check.py").read_text())
        self.assertEqual([n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)], [], "no assert statement may carry a check")
        for name, tamper in (("available", lambda w: w["final"].update(available=w["final"]["available"] + 1)),
                             ("a payee's credit", lambda w: w["final"]["credits"].update({self.PAYEES[0]: 1}))):
            with self.subTest(name):
                r = self.run_cli(self.world(tamper), python_flags=("-O",))
                self.assertNotEqual(r.returncode, 0, "python -O printed ok: " + r.stdout)
                self.assertIn("REWARDS-REPLAY FAILED", r.stderr)
        ok = self.run_cli(self.world(), "--require-exhaustion", "--require-refill", python_flags=("-O",))
        self.assertEqual(ok.returncode, 0, ok.stderr)
        for flags in (("--min-paid", "9"),):
            self.assertNotEqual(self.run_cli(self.world(), *flags, python_flags=("-O",)).returncode, 0)

    def test_the_required_facts_are_required(self):
        def no_dry(w):   # drop the zero-budget close and the refill: a pool that never ran dry
            w["logs"] = [l for i, l in enumerate(w["logs"]) if i != 3]   # no refill event
        r = self.run_cli(self.world(no_dry), "--require-refill")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("REWARDS-REPLAY FAILED", r.stderr)
        self.assertNotEqual(self.run_cli(self.world(), "--min-paid", "5").returncode, 0)


if __name__ == "__main__":
    unittest.main()
