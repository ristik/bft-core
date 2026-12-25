#!/usr/bin/env python3
"""Encode PR A's portion of the shared corpus using the pinned reference model.

The independent model owns the measurement arithmetic. This adapter encodes its
rows and service state in the agreed wire format; no Go expected output is used.
Run from a checkout containing the pinned revision, or pass --reference with its
exact file. --make-cases produces deterministic source traces; normal runs only
read cases.json. Later stages are null until their corresponding PRs land.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import random
import struct
import subprocess
import sys
import types
from fractions import Fraction
from dataclasses import replace

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
MODEL = "1b003bee6e4cebcae285c5eb6b03753ef87c50c9"
MODEL_HASH = "1904d9a2aeb0960f0f721473ea42af20e54d36bd6056d9e80a403ebad73fd026"
MODEL_PATH = "core/continuity/testdata/validator_quality_reference.py"
SCHEMA, PAPER = "validator-quality/1", "59cdba6"
ZERO32 = "0x" + "00" * 32
ZERO20 = "0x" + "00" * 20
ROW = struct.Struct(">HHHHHBBIBB")
HEADER = struct.Struct(">BQQQ32sBHQH")
EXPECTED = "stage error assignmentPreimage assignmentDigest service leaderDigest orders previous current previousHash currentHash pair statHash tr trHash response gate required evidence assessment result qualityDigest outputCommit candidate forward reverse companionJson restoredLeaderDigest".split()


def load_model(path):
    if path:
        raw = Path(path).read_bytes()
    else:
        raw = subprocess.check_output(["git", "-C", str(REPO), "show", f"{MODEL}:{MODEL_PATH}"])
    if hashlib.sha256(raw).hexdigest() != MODEL_HASH:
        raise ValueError("reference model digest differs from the reviewed revision")
    model = types.ModuleType("validator_quality_reference")
    sys.modules[model.__name__] = model
    exec(compile(raw, MODEL_PATH, "exec"), model.__dict__)
    return model


def canon(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode()


def no_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key {k}")
        out[k] = v
    return out


def h(b):
    return hashlib.sha256(b).digest()


def hx(b):
    return "0x" + b.hex()


def unhex(s):
    if s is None:
        return None
    if not s.startswith("0x") or s != s.lower():
        raise ValueError("noncanonical hex")
    return bytes.fromhex(s[2:])


def head(major, value):
    if value < 24:
        return bytes([major << 5 | value])
    for i, size in enumerate((1, 2, 4, 8)):
        if value < 1 << (size * 8):
            return bytes([major << 5 | (24 + i)]) + value.to_bytes(size, "big")
    raise ValueError("unsigned integer out of range")


def cbor(obj):
    if obj is None:
        return b"\xf6"
    if isinstance(obj, int) and not isinstance(obj, bool) and obj >= 0:
        return head(0, obj)
    if isinstance(obj, bytes):
        return head(2, len(obj)) + obj
    if isinstance(obj, str):
        raw = obj.encode()
        return head(3, len(raw)) + raw
    if isinstance(obj, (tuple, list)):
        return head(4, len(obj)) + b"".join(cbor(x) for x in obj)
    raise ValueError(f"unsupported CBOR item {obj!r}")


def assignment(seats, bindings):
    lookup = {int(b["id"]): b for b in bindings}
    def row(s):
        i = int(s["id"])
        b = lookup[i]
        return [i.to_bytes(32, "big"), b["rootNodeID"].encode(), unhex(b["rootKey"]),
                b["evmNodeID"].encode(), unhex(b["evmKey"]), int(s["weight"])]
    rows = [row(s) for s in seats]
    nodes = [r[i] for r in rows for i in (1, 3)]
    require(len(nodes) == len(set(nodes)), "context", "bounds")
    return cbor(rows)


def parameters(network):
    l, q = (8, 4) if network == "test" else (64, 32)
    return model.Parameters(window=l, collector_min=q, turn_min=q)


def counted(seats, evidence, roots, root_slot, p):
    """Return (healthy, counted). An empty second set leaves the decision to healthy."""
    m = model
    w, f = m.total(seats), m.fault(seats)
    classes = m.classify(seats, evidence, p)
    if 2 * m.weight(seats, classes.healthy) > w:
        return classes.healthy, frozenset()
    serving = {s.identity for s in seats
               if s.identity not in classes.poor | classes.unmeasured
               and evidence.samples == len(seats) * p.window
               and evidence.rows[s.identity].lower >= p.healthy
               and evidence.rows[s.identity].evm_successes >= p.healthy * evidence.rows[s.identity].evm_attempts}
    horizon = root_slot - 2 * len(seats) * p.window
    history = {i: [t for t in reversed(roots) if t.member == i and t.slot > horizon][:2 * p.window] for i in serving}
    ids = [s.identity for s in seats]
    for mask in range(1, 2 ** len(ids)):
        group = {i for k, i in enumerate(ids) if mask >> k & 1}
        if m.weight(seats, group) > f:
            continue
        names, inside, outside = set(), [], []
        for i in serving - group:
            newest, older = history[i][:p.window], history[i][p.window:]
            chosen = [t for t in newest if t.next_collector not in group]
            missing = max(0, p.turn_min - len(chosen))
            chosen += [t for t in older if t.next_collector not in group][:missing]
            if len(chosen) < p.turn_min or Fraction(sum(t.success for t in chosen), len(chosen)) < p.healthy:
                continue
            names.add(i)
            if i not in classes.healthy:
                inside += [t for t in newest if t.next_collector in group]
                outside += chosen
        if 2 * m.weight(seats, names) <= w:
            continue
        rate = lambda turns: Fraction(sum(not t.success for t in turns), len(turns)) if turns else Fraction(0)
        if rate(inside) >= 3 * rate(outside):
            return classes.healthy, frozenset(names)
    return classes.healthy, frozenset()


def row_fields(r):
    return (r.included, r.lower.numerator, r.lower.denominator, r.upper.numerator,
            r.upper.denominator, r.root_attempts, r.root_successes, r.collector_weight,
            r.evm_attempts, r.evm_successes)


class Trace:
    def __init__(self, case, seats, event):
        self.case = case
        self.seats = seats
        self.ids = [int(s["id"]) for s in seats]
        self.roster = tuple(model.Seat(int(s["id"]), weight=int(s["weight"])) for s in seats)
        self.preimage = assignment(seats, case["bindings"])
        self.p = parameters(case["network"])
        self.profile = 1 if case["network"] == "test" else 2
        self.epoch, self.shard = int(event["rootEpoch"]), int(event["shardEpoch"])
        self.parent = int(event["round"])
        self.parent_ordinary = False
        self.root_slot, self.evm_slot = 0, 0
        self.samples, self.roots, self.evms = [], [], []
        self.absent, self.failed = set(), dict.fromkeys(self.ids, 0)

    def inherit(self, old):
        """Members of an earlier epoch stay as they were; the bindings of a case never change."""
        for i in set(self.ids) & set(old.ids):
            self.failed[i] = old.failed[i]
            self.absent |= {i} & old.absent

    def observe(self, voters):
        """A vote ends an absence. Enough certificates without one, from more than F by weight, start it."""
        retained = self.samples[-len(self.ids)*self.p.window:]
        for i in self.ids:
            if i in voters:
                if i in self.absent:
                    self.absent.remove(i)
                    self.failed[i] = 0
                continue
            since = retained[max((k + 1 for k, s in enumerate(retained) if i in s.voters), default=0):]
            collectors = {s.collector for s in since}
            if len(since) >= max(8, len(self.ids)) and model.weight(self.roster, collectors) > model.fault(self.roster):
                self.absent.add(i)

    def ordinary(self, event):
        epoch, child = int(event["rootEpoch"]), int(event["round"])
        if epoch != self.epoch or child <= self.parent:
            raise ValueError("invalid ordinary event")
        leader, missed = int(event["leader"]), int(event["missedLeader"])
        collector = int(event["nextLeader"])
        if collector not in self.ids:
            raise ValueError("unknown next leader")
        distance = child - self.parent
        if distance == 1 and self.parent_ordinary:
            voters = tuple(map(int, event["voters"]))
            if len(voters) != len(set(voters)):
                raise ValueError("duplicate voter in input")
            self.samples.append(model.Sample(leader, frozenset(voters)))
            self.observe(voters)
        # The independent model scores only the last miss within the gap
        # limit. Slots use the ordinary-round distance, not absolute rounds.
        new_slot = self.root_slot + distance
        # The model leaves the collector of a success open, since no count uses it.
        self.roots.extend(replace(t, next_collector=collector) if t.success else t
                          for t in model.root_observations(self.root_slot, new_slot,
                                                           {new_slot: leader, new_slot - 1: missed}, len(self.ids)))
        self.root_slot, self.parent, self.parent_ordinary = new_slot, child, True
        if event["resolution"] in ("block", "timeout", "impossible"):
            self.evm_slot += 1
            member = int(event["evmLeader"])
            self.evms.append(model.Turn(self.evm_slot, member, event["resolution"] == "block"))
            self.failed[member] = 0 if event["resolution"] == "block" else min(4, self.failed[member] + 1)
            return True
        return False

    def evidence(self, issue_round):
        e = model.summarize(self.roster, self.samples, self.roots, self.evms,
                            self.root_slot, self.evm_slot, self.p)
        header = HEADER.pack(self.profile, self.epoch, self.shard, issue_round,
                             h(self.preimage), len(self.ids), e.samples, e.qualifying_weight, self.mask(e))
        return header + b"".join(ROW.pack(*row_fields(e.rows[i])) for i in self.ids)

    def mask(self, e):
        _, names = counted(self.roster, e, self.roots, self.root_slot, self.p)
        return sum(1 << i for i, identity in enumerate(self.ids) if identity in names)

    def record(self, counters, issue_round):
        return cbor([*counters, self.evidence(issue_round)])

    def service(self):
        n, l = len(self.ids), self.p.window
        def bitmap(voters):
            b = bytearray((n + 7) // 8)
            for i, identity in enumerate(self.ids):
                if identity in voters:
                    b[i // 8] |= 128 >> (i % 8)
            return bytes(b)
        def turns(history, counter, identity, limit):
            return [t for t in history if t.member == identity and max(0, counter - 2*n*l) < t.slot <= counter][-limit:]
        # Twice the counted root turns, four bytes each: age in slots, next collector, result.
        def roots(identity):
            return b"".join(struct.pack(">HBB", self.root_slot - t.slot, self.ids.index(t.next_collector), t.success)
                            for t in turns(self.roots, self.root_slot, identity, 2*l))
        def evms(identity):
            return [[t.slot, int(t.success)] for t in turns(self.evms, self.evm_slot, identity, l)]
        samples = [[self.ids.index(s.collector), bitmap(s.voters)] for s in self.samples[-n*l:]]
        return cbor([self.epoch, h(self.preimage), self.root_slot, self.evm_slot, samples,
                     [[roots(i), evms(i)] for i in self.ids], self.health(), 0])

    def health(self):
        """Absence and failed EVM turns in a row of each member, three bytes each.

        A trace names the EVM leaders itself, so nobody is passed over in it."""
        return b"".join(bytes([i in self.absent, self.failed[i], 0]) for i in self.ids)


class Failure(Exception):
    def __init__(self, stage, error):
        self.stage, self.error = stage, error


def require(value, stage, reason):
    if not value:
        raise Failure(stage, reason)


class Reader:
    def __init__(self, raw, stage="record"):
        self.stage = stage
        self.raw, self.i = raw, 0

    def take(self, n):
        require(self.i + n <= len(self.raw), self.stage, "length")
        b = self.raw[self.i:self.i+n]
        self.i += n
        return b

    def item(self, major):
        b = self.take(1)[0]
        require(b >> 5 == major, self.stage, "canonical")
        arg = b & 31
        if arg < 24:
            return arg
        require(arg < 28, self.stage, "canonical")
        val = int.from_bytes(self.take(1 << (arg-24)), "big")
        require(val >= (24, 256, 65536, 1 << 32)[arg-24], self.stage, "canonical")
        return val


def witness_stat_hash(raw):
    require(len(raw) <= 217, "trHash", "length")
    reader = Reader(raw, "trHash")
    require(reader.item(4) == 5, "trHash", "canonical")
    round_number = reader.item(0)
    reader.item(0)
    leader = reader.take(reader.item(3))
    require(len(leader) <= 128, "trHash", "length")
    stat = reader.take(reader.item(2))
    fee = reader.take(reader.item(2))
    require(len(stat) == len(fee) == 32, "trHash", "length")
    require(reader.i == len(raw), "trHash", "canonical")
    require(round_number and leader, "trHash", "bounds")
    try:
        leader.decode()
    except UnicodeDecodeError:
        raise Failure("trHash", "bounds") from None
    return stat


def decode_record(raw):
    require(152 <= len(raw) <= 425, "record", "length")
    reader = Reader(raw)
    require(reader.item(4) == 8, "record", "canonical")
    for _ in range(7):
        reader.item(0)
    s = reader.take(reader.item(2))
    require(reader.i == len(raw), "record", "canonical")
    require(142 <= len(s) <= 358, "record", "length")
    p, e, se, r, digest, n, m, w, mask = HEADER.unpack(s[:70])
    require(4 <= n <= 16 and len(s) == 70+18*n, "record", "length")
    require(p in (1, 2), "record", "bounds")
    l, q = (8, 4) if p == 1 else (64, 32)
    require(m <= n*l and (m >= q or w == 0), "record", "bounds")
    require(mask >> n == 0, "record", "bounds")
    rows = list(ROW.iter_unpack(s[70:]))
    for included, ln, ld, un, ud, rt, rs, cw, et, es in rows:
        require(0 < ld <= max(1,m) and 0 < ud <= max(1,m), "record", "bounds")
        lower, upper = Fraction(ln,ld), Fraction(un,ud)
        require((ln,ld)==(lower.numerator,lower.denominator) and (un,ud)==(upper.numerator,upper.denominator)
                and 0 <= lower <= upper <= 1 and included <= m and rs <= rt <= l and es <= et <= l
                and (cw == 0) == (rs == rt), "record", "bounds")
    return (p,e,se,r,digest,n,m,w,mask), rows


def context_check(actual, derived, seats):
    ah, rows = actual
    dh, _ = derived
    require(ah[:3] == dh[:3] and ah[4:6] == dh[4:6], "context", "mismatch")
    w = sum(int(s["weight"]) for s in seats)
    require(ah[7] <= w and all(x[7] <= w for x in rows), "context", "bounds")
    if 2*ah[7] <= w:
        require(all(x[1:5] == (0,1,1,1) for x in rows), "context", "bounds")
    require(sum(x[0]*int(s["weight"]) for x,s in zip(rows,seats)) >= ah[6]*(2*w//3+1), "context", "bounds")
    if ah[8]:
        mask_check(ah, rows, seats)


def classified(header, rows, seats):
    """The service classes of the pinned model, which don't depend on the mask."""
    roster = tuple(model.Seat(int(s["id"]), weight=int(s["weight"])) for s in seats)
    p = parameters("test" if header[0] == 1 else "main")
    table = {s.identity: model.Row(x[0], Fraction(x[1],x[2]), Fraction(x[3],x[4]), x[5], x[6], x[7], x[8], x[9])
             for s, x in zip(roster, rows)}
    return roster, p, table, model.classify(roster, model.Evidence(header[6], header[7], table), p)


def assess(header, rows, seats):
    """What the election makes of the evidence: the kind of change that it may elect, if any."""
    roster, _, _, classes = classified(header, rows, seats)
    mode = model.mode(roster, classes)
    if mode == model.Mode.HOLD and header[8]:
        room = model.fault(roster) - model.weight(roster, classes.silent)
        mode = model.Mode.REPAIR if room < min(s.weight for s in roster) else model.Mode.ROUTINE
    name = {model.Mode.HOLD: "Hold", model.Mode.REPAIR: "EmergencyRepair", model.Mode.ROUTINE: "Routine"}[mode]
    mask = lambda ids: str(sum(1 << i for i, s in enumerate(roster) if s.identity in ids))
    return dict(mode=name, healthy=mask(classes.healthy), poor=mask(classes.poor),
                silent=mask(classes.silent), unmeasured=mask(classes.unmeasured))


def mask_check(header, rows, seats):
    """A nonzero mask as far as the rows show it."""
    roster, p, table, classes = classified(header, rows, seats)
    names = {s.identity for i, s in enumerate(roster) if header[8] >> i & 1}
    require(model.mode(roster, classes) == model.Mode.HOLD, "context", "bounds")
    require(not names & (classes.poor | classes.unmeasured), "context", "bounds")
    require(header[6] == len(roster)*p.window
            and all(table[i].lower >= p.healthy and table[i].evm_successes >= p.healthy*table[i].evm_attempts for i in names),
            "context", "bounds")
    require(2*model.weight(roster, names) > model.total(roster), "context", "bounds")


def derive(case):
    events = case["history"]
    context = case["context"]
    old = case["old"]
    previous_seats = context["previousSeats"] or old
    t = Trace(case, previous_seats if any(x["kind"] == "reset" for x in events) else old, events[0])
    zero = [0]*7
    counters = zero
    previous = current = t.record(counters,0)
    prior_roster = t.seats
    # Delay summary derivation until the issued bytes are needed. Retain the
    # issuing slot and lengths of the append-only histories; the reference
    # model still evaluates the exact same prefix, independent of later turns.
    issued = None
    def materialize():
        if issued is None:
            return current
        snapshot, issued_round, issued_counters = issued
        return snapshot.record(issued_counters, issued_round)
    for event in events[1:]:
        kind = event["kind"]
        if kind == "ordinary":
            if t.ordinary(event):
                counters = list(map(int,context["counters"]))
                snap = copy.copy(t)
                snap.samples, snap.roots, snap.evms = t.samples[:], t.roots[:], t.evms[:]
                issued = (snap,t.parent,counters)
        elif kind == "reset":
            current = materialize()
            issued = None
            changed_shard = int(event["shardEpoch"]) != t.shard
            if changed_shard:
                previous, prior_roster, counters = current, t.seats, zero
            closing, t = t, Trace(case,old,event)
            t.inherit(closing)
            current = t.record(counters,0)
        elif kind not in ("suffix","anchor","repeat"):
            raise ValueError(f"unsupported trace event {kind}")
    return t, previous, materialize(), prior_roster


def narrowed_verdicts(case, trace):
    """Use the independent model for both structural directions and the forward limits."""
    policy = case["policy"]
    p = replace(trace.p, minimum=int(policy["minSeats"]), maximum=int(policy["maxSeats"]),
                bond_unit=int(policy["bondUnit"]), turn_min=int(policy["turnMin"]))
    def roster(seats):
        return tuple(model.Seat(int(s["id"]), int(s["principal"]), int(s["weight"])) for s in seats)
    old, trial, recovery = map(roster, (case["old"], case["trial"], case["return"]))
    evidence = model.summarize(old, trace.samples, trace.roots, trace.evms,
                               trace.root_slot, trace.evm_slot, p)
    classes = model.classify(old, evidence, p)
    mode = model.mode(old, classes)
    assert mode == model.Mode.ROUTINE and classes.healthy == {s.identity for s in old}
    forward_errors = tuple(e for e in model.limits(old, trial, classes, mode, p)
                           if not e.startswith("return-"))
    reverse_errors = model.structural(trial, recovery, mode, p)
    if case["return"] != case["old"]:
        reverse_errors += ("exactReturn",)
    def reason(errors):
        return {"routine-count":"routineCount", "routine-distance":"routineDistance",
                "repair-distance":"repairDistance", "uncertain-weight":"uncertainty"}.get(errors[0], errors[0]) if errors else ""
    o, n, u = model.shared(old, trial)
    prior = model.weight(old, classes.poor | classes.unmeasured)
    risk = sum(n[k].weight for k in n.keys() - u)
    budget = max(min(s.weight for s in trial), model.fault(trial) - min(s.weight for s in trial))
    def verdict(a, b, errors):
        oi, ni, ui = model.shared(a, b)
        distance = model.share_distance(a, b)
        return dict(accept=not errors, error=reason(errors), departures=str(len(oi)-len(ui)),
                    arrivals=str(len(ni)-len(ui)), distanceNum=str(distance.numerator),
                    distanceDen=str(distance.denominator), priorUncertain=str(prior),
                    uncertain=str(risk), budget=str(budget), serviceSwap=False)
    return verdict(old, trial, forward_errors), verdict(trial, recovery, reverse_errors)


def expected(case):
    out = dict.fromkeys(EXPECTED)
    try:
        t, derived_a, derived_b, prior_roster = derive(case)
        auth = case["authorization"]
        a = derived_a if auth["previous"] is None else unhex(auth["previous"])
        b = derived_b if auth["current"] is None else unhex(auth["current"])
        require(152 <= len(a) <= 425 and 152 <= len(b) <= 425,"frame","length")
        ar, br = decode_record(a), decode_record(b)
        pair = len(a).to_bytes(2,"big")+a+b
        stat = h(a+b)
        leader = next(x["evmNodeID"] for x in case["bindings"] if x["id"]==case["old"][0]["id"])
        tr = cbor([int(auth["authorizedRound"]),int(auth["authorizedEpoch"]),leader,stat,bytes(32)])
        # Decode the supplied witness before comparing it to the original commitment.
        if auth["tr"] is not None:
            supplied = unhex(auth["tr"])
            require(witness_stat_hash(supplied) == stat, "statHash", "mismatch")
            original = cbor([int(auth["authorizedRound"]),int(auth["authorizedEpoch"]),leader,h(derived_a+derived_b),bytes(32)])
            require(supplied == original, "trHash", "mismatch")
        expected_a,expected_b=decode_record(derived_a),decode_record(derived_b)
        context_check(br,expected_b,case["old"])
        context_check(ar,expected_a,prior_roster)
        for actual,reference in ((br,expected_b),(ar,expected_a)):
            require(actual[0][3]==reference[0][3] and actual[0][3]<=int(auth["sealRound"]),"context","stale")
            if actual[0][3]==0:
                require(actual[0][6:9]==(0,0,0) and all(row==(0,0,1,1,1,0,0,0,0,0) for row in actual[1]),"context","bounds")
        service=t.service()
        scheduler=unhex(case["context"]["scheduler"])
        leaf=h(b"\x82"+cbor("unicity/root-leader-state/v2")+b"\x87"+scheduler[1:]+service)
        p,e,se,r,digest,n,m,w,mask=br[0]
        fields="inclusions lowerNum lowerDen upperNum upperDen rootTurns rootSuccesses nextCollectorWeight evmTurns evmSuccesses".split()
        evidence=dict(origin=auth["origin"],trHash=hx(h(tr)),statHash=hx(stat),authorizedRound=auth["authorizedRound"],profile=str(p),rootEpoch=str(e),shardEpoch=str(se),observationRound=str(r),assignmentDigest=hx(digest),n=str(n),samples=str(m),collectorWeight=str(w),counted=str(mask),rows=[dict(zip(fields,map(str,row))) for row in br[1]])
        out.update(stage="accept",error="",assignmentPreimage=hx(t.preimage),assignmentDigest=hx(h(t.preimage)),service=hx(service),leaderDigest=hx(leaf),previous=hx(a),current=hx(b),previousHash=hx(h(a)),currentHash=hx(h(b)),pair=hx(pair),statHash=hx(stat),tr=hx(tr),trHash=hx(h(tr)),evidence=evidence,assessment=assess(*br,case["old"]),restoredLeaderDigest=hx(leaf))
        if case["group"] == "continuity":
            out["forward"], out["reverse"] = narrowed_verdicts(case, t)
            for direction in ("forward", "reverse"):
                if not out[direction]["accept"]:
                    out.update(stage=direction, error=out[direction]["error"])
                    break
    except Failure as err:
        out.update(stage=err.stage,error=err.error)
    return out


def fixtures(n, weights):
    # Distinct valid compressed points used purely as public fixture inputs.
    prime=(1<<256)-(1<<32)-977
    keys=[]; x=1
    while len(keys)<2*n:
        if pow((pow(x,3,prime)+7)%prime,(prime-1)//2,prime)==1:
            keys.append(b"\x02"+x.to_bytes(32,"big"))
        x+=1
    # Use the repository's independent Keccak for the ABI seat binding words.
    spec=importlib.util.spec_from_file_location("fixture_keccak",REPO/"scripts/shadow/keccak.py")
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    def node(key):
        data=b"\x00\x25\x08\x02\x12\x21"+key
        alphabet="123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
        v=int.from_bytes(data,"big");name=""
        while v:
            v,r=divmod(v,58);name=alphabet[r]+name
        return "1"+name
    seats=[]; bindings=[]
    for i,w in enumerate(weights):
        rk,ek=keys[2*i:2*i+2];rn,en=node(rk),node(ek);identity=str(i+1)
        seats.append(dict(id=identity,generation="1",weight=str(w),rawWeight=str(w),rootNodeWord=hx(mod.keccak256(rn.encode())),rootKeyHash=hx(mod.keccak256(rk)),evmNodeWord=hx(mod.keccak256(en.encode())),evmKeyHash=hx(mod.keccak256(ek)),payee=ZERO20,exposureDigest=ZERO32,principal=str(100*10**18*w)))
        bindings.append(dict(id=identity,rootNodeID=rn,rootKey=hx(rk),evmNodeID=en,evmKey=hx(ek)))
    return seats,bindings


def event(kind,round_,epoch=1,shard=1,leader=0,missed=0,voters=(),resolution="none",evm=0,following=0):
    return dict(kind=kind,rootEpoch=str(epoch),shardEpoch=str(shard),round=str(round_),leader=str(leader),missedLeader=str(missed),nextLeader=str(following),voters=list(map(str,voters)),evmLeader=str(evm),resolution=resolution)


def policy(network):
    l,q=(8,4) if network=="test" else (64,32)
    interval=dict(rounds="600" if network=="test" else "302400",ucSeconds="1200" if network=="test" else "604800")
    rate=lambda n,d:dict(num=str(n),den=str(d))
    return dict(policyId="1",moduleTag=ZERO32,economicDigest=ZERO32,profile="1" if network=="test" else "2",turns=str(l),collectorMin=str(q),turnMin=str(q),horizonFactor="2",gapFactor="4",gapOffset="4",regular=interval,emergencyMin=interval,minSeats="4",maxSeats="16",maxOffers="20",maxLots="1",bondUnit=str(100*10**18),minBond=str(100*10**18),maxVotes="65536",shareCap=rate(1,4),poorRate=rate(1,2),healthyRate=rate(7,8),turnover=rate(1,4),otherPoorMax="1",routineDistance=rate(1,2),repairDistance=rate(2,3),firstExclusion="2",maxExclusion="8",newcomerDeferral="1")


def source_case(id,network,seats,bindings,history,counters=None,previous=None):
    # Unless a trace names its next leaders, they are a fixed function of the round,
    # so they draw nothing from the random traces.
    ids=[s["id"] for s in previous or seats]
    for e in history:
        if e["kind"]=="reset": ids=[s["id"] for s in seats]
        if e["kind"]=="ordinary" and e["nextLeader"]=="0": e["nextLeader"]=ids[int(e["round"])%len(ids)]
    reset=next((x for x in reversed(history) if x["kind"] in ("genesis","reset")),None)
    start=int(reset["round"])+1;epoch=int(reset["rootEpoch"])
    last=next((x for x in reversed(history) if x["kind"] in ("ordinary","reset","genesis")),None)
    head=int(last["round"]);n=len(seats)
    records=[[start-1,None]]+([[head,None]] if head>start-1 else [])
    scheduler=cbor([bytes(32),epoch,start,4*n+4,n,records])
    ctx=dict.fromkeys("deploymentNetwork chainId registry authority assignmentId lastAcked resultId baseSnapshot baseChanges previousSeats trustBase shardConfig scheduler responseBase candidateBase counters".split())
    ctx.update(previousSeats=previous,scheduler=hx(scheduler),counters=list(map(str,counters or [0]*7)))
    auth=dict(networkId="5",partitionId="1",shardId="0x",sealRound=history[-1]["round"],rootEpoch=reset["rootEpoch"],authorizedEpoch=reset["shardEpoch"],authorizedRound="100",origin=ZERO32,uc=None,tr=None,previous=None,current=None,rootInput=None)
    return dict(id=id,group="window",network=network,policy=policy(network),old=seats,bindings=bindings,queue=None,history=history,orderCases=None,authorization=auth,context=ctx,gateState=None,trial=None,**{"return":None},wire=None)


def random_history(weights,length,seed,long=False):
    rng=random.Random(seed); ids=list(range(1,len(weights)+1));n=len(ids);total=sum(weights);round_=0
    history=[event("genesis",0)]
    for i in range(length):
        advance=1 if long and i<length-15 else rng.choice([1]*12+[2,3,4*n+5,4*n+6,2*n*64+1])
        round_+=advance
        voters=ids[:];rng.shuffle(voters);w=total
        while len(voters)>1 and w-weights[voters[-1]-1]>=2*total//3+1 and rng.randrange(3)!=0:
            w-=weights[voters.pop()-1]
        resolution=rng.choice(["none","none","block","timeout","impossible","cancelled","recertified"])
        if i==length-1: resolution="block"
        history.append(event("ordinary",round_,leader=rng.choice(ids),missed=rng.choice(ids) if advance>1 else 0,voters=voters,resolution=resolution,evm=rng.choice(ids) if resolution in ("block","timeout","impossible") else 0))
    return history


def dropping_history(weights, group, drop, noise, length, seed, dead=0):
    """Every cycle has a random order. A round fails if the next collector drops it, or by chance.
    The dead member neither votes nor leads nor collects, and its EVM turns time out."""
    rng=random.Random(seed); ids=list(range(1,len(weights)+1)); order=[]
    def leader(r):
        while len(order)<=r: order.extend(rng.sample(ids,len(ids)))
        return order[r]
    history=[event("genesis",0)]; last=0; r=1; evm=0
    while len(history)<=length:
        fails=rng.random()<drop if leader(r+1) in group and leader(r) not in group else rng.random()<noise
        if not fails and dead not in (leader(r),leader(r+1)):
            evm+=1; turn=ids[evm%len(ids)]
            history.append(event("ordinary",r,leader=leader(r),missed=leader(r-1) if r-last>1 else 0,
                                 voters=[i for i in ids if i!=dead],resolution="timeout" if turn==dead else "block",
                                 evm=turn,following=leader(r+1)))
            last=r
        r+=1
    return history


def make_cases():
    cases=[]
    for network in ("test","main"):
        for n in (4,5,7,10,13,16):
            weights=[1]*n if n==4 else [2+i%2 for i in range(n)]
            seats,bindings=fixtures(n,weights)
            cases.append(source_case(f"{network}-{n:02}-genesis",network,seats,bindings,[event("genesis",0)]))
            length=(1400 if n==16 else 400) if network=="main" else 180
            history=random_history(weights,length,4400+n+(0 if network=="test" else 100),long=network=="main" and n in (4,16))
            counters=[(1<<64)-1]*7 if n==16 else [12,23,34,45,56,67,78]
            cases.append(source_case(f"{network}-{n:02}-random",network,seats,bindings,history,counters))
    seats,b=fixtures(4,[1]*4)
    history=[event("genesis",0),event("ordinary",1,leader=1,resolution="block",evm=1)]
    # Full qualifying support, exact half of collector weight includes voter 1.
    for i in range(16):
        collector=1+i%4;voters=(1,2,3) if collector<=2 else (2,3,4)
        history.append(event("ordinary",i+2,leader=collector,voters=voters,resolution="block",evm=collector))
    cases.append(source_case("test-exact-half","test",seats,b,history))
    sparse=[event("genesis",0),event("ordinary",1,leader=1,resolution="block",evm=1)]
    for i in range(8):
        sparse.append(event("ordinary",i+2,leader=1+i%2,voters=(1,2,3),resolution="block",evm=1))
    cases.append(source_case("test-sparse-collectors-half","test",seats,b,sparse))
    base=history[:8]
    for tag, leader in (("a",1),("b",3)):
        fork=base+[event("ordinary",int(base[-1]["round"])+2,leader=leader,missed=2,resolution="impossible",evm=3)]
        cases.append(source_case("fork-"+tag,"test",seats,b,fork))
    for tag,delta in (("first",0),("second",1),("expiry",2)):
        trace=[event("genesis",0),event("ordinary",2,leader=2,missed=1,resolution="none"), event("ordinary",4,leader=2,missed=1,resolution="timeout",evm=2)]
        if delta: trace.append(event("ordinary",65,leader=3,voters=(1,2,3),resolution="cancelled"))
        if delta==2: trace.append(event("ordinary",70,leader=4,missed=3,resolution="block",evm=1))
        cases.append(source_case("test-repeated-miss-"+tag,"test",seats,b,trace))
    # Root-only vs shard-epoch rotation. The earlier roster for the shard
    # change differs in size; its exact last record is the new previous.
    for changed in (False,True):
        earlier,bindings=fixtures(5,[2,2,2,2,2]) if changed else (seats,b)
        current=seats
        if changed:
            # Keep shared binding preimages from the old roster (fixture keys
            # are assigned by ID, not by roster size).
            current=[dict(s,weight="1",rawWeight="1") for s in earlier[:4]]
        trace=[event("genesis",0),event("ordinary",1,leader=1,resolution="block",evm=1),event("suffix",40),event("anchor",50),event("reset",50,2,2 if changed else 1,resolution="recertified"),event("ordinary",51,2,2 if changed else 1,leader=2,resolution="none"),event("repeat",52,2,2 if changed else 1)]
        cases.append(source_case("reset-shard" if changed else "reset-root-only","test",current,bindings,trace,[1,2,3,4,5,6,7],earlier))
    # One group of collectors drops blocks. In one case another member is dead, in the last one rounds
    # fail everywhere. "want" is what may be elected in the end; the healthy members alone never suffice.
    for name,network,weights,group,drop,noise,length,seed,dead,want in (
        ("group-test-04","test",[1]*4,{1},1,0,90,3,0,"Routine"),
        ("group-test-05-dead","test",[1]*5,{1},1,0,120,3,5,"EmergencyRepair"),
        ("group-test-uneven","test",[3,2,2,2,1],{1},1,0,120,2,0,"Routine"),
        ("group-test-16","test",[1]*16,{2,5,9,11,14},.9,.01,300,1,0,"Routine"),
        ("group-main-05","main",[1]*5,{3},.9,.01,900,1,0,"Routine"),
        ("slowdown-test-16","test",[1]*16,set(),0,.25,300,1,0,"Hold")):
        seats16,bindings16=fixtures(len(weights),weights)
        case=source_case(name,network,seats16,bindings16,dropping_history(weights,group,drop,noise,length,seed,dead),[12,23,34,45,56,67,78])
        t,_,_,_=derive(case)
        evidence=model.summarize(t.roster,t.samples,t.roots,t.evms,t.root_slot,t.evm_slot,t.p)
        assert model.mode(t.roster,model.classify(t.roster,evidence,t.p))==model.Mode.HOLD, name
        assessed=expected(case)["assessment"]
        assert assessed["mode"]==want, (name,assessed)
        assert (assessed["silent"]!="0")==(dead!=0), (name,assessed)
        cases.append(case)
    # Canonical wire overrides are recorded in the source, not generated by
    # a consumer. Negative cases use the exact previous/current operands.
    good=next(x for x in cases if x["id"]=="test-04-genesis")
    duplicate=copy.deepcopy(good)
    duplicate["id"]="codec-cross-role-node"
    duplicate["group"]="codec"
    duplicate["bindings"][1]["evmNodeID"]=duplicate["bindings"][0]["rootNodeID"]
    duplicate["old"][1]["evmNodeWord"]=duplicate["old"][0]["rootNodeWord"]
    cases.append(duplicate)
    t,a,b0,_=derive(good)
    def negative(name,prev=None,current=None,tr=None,base=None):
        base = good if base is None else base
        _,pa,pb,_=derive(base)
        case=copy.deepcopy(base);case["id"]="codec-"+name;case["group"]="codec"
        case["authorization"].update(previous=hx(pa if prev is None else prev),current=hx(pb if current is None else current),tr=None if tr is None else hx(tr))
        cases.append(case)
    negative("bad-prefix",prev=b"")
    negative("noncanonical-integer",current=b0[:1]+b"\x18\x00"+b0[2:])
    negative("trailing",current=b0+b"\x00")
    off=len(b0)-142
    altered=bytearray(b0);altered[off+70+4:off+70+6]=b"\x00\x00";negative("zero-denominator",current=bytes(altered))
    altered=bytearray(b0);altered[off]=3;negative("unknown-profile",current=bytes(altered))
    altered=bytearray(b0);altered[off+25]^=1;negative("wrong-assignment",current=bytes(altered))
    altered=bytearray(b0);altered[off+8]^=1;negative("wrong-epoch",current=bytes(altered))
    original=cbor([100,1,good["bindings"][0]["evmNodeID"],h(a+b0),bytes(32)])
    negative("tr-trailing", tr=original + bytes(1))
    negative("tr-wrong-stat", tr=cbor([100,1,good["bindings"][0]["evmNodeID"],bytes(32),bytes(32)]))
    altered=bytearray(b0);altered[1]=1;negative("stat-hash",current=bytes(altered),tr=original)
    half=next(x for x in cases if x["id"]=="test-exact-half")
    _,ha,hb,_=derive(half);offset=len(hb)-142
    altered=bytearray(hb);altered[offset+70:offset+88],altered[offset+88:offset+106]=hb[offset+88:offset+106],hb[offset+70:offset+88]
    half_tr=cbor([100,1,half["bindings"][0]["evmNodeID"],h(ha+hb),bytes(32)])
    negative("permuted-rows",current=bytes(altered),tr=half_tr,base=half)
    altered=bytearray(hb);altered[offset+17:offset+25]=bytes(8)
    negative("stale-issuance",current=bytes(altered),base=half)
    altered=bytearray(hb);altered[offset+60:offset+68]=(65536).to_bytes(8,"big")
    negative("collector-weight",current=bytes(altered),base=half)
    reset=next(x for x in cases if x["id"]=="reset-shard")
    _,ra,rb,_=derive(reset);offset=len(ra)-(70+18*5)
    altered=bytearray(ra);altered[offset+25]^=1
    negative("wrong-previous-assignment",prev=bytes(altered),base=reset)
    group=next(x for x in cases if x["id"]=="group-test-04")
    _,_,gb,_=derive(group);offset=len(gb)-142
    mask=int.from_bytes(gb[offset+68:offset+70],"big")
    assert mask==14
    for name,value in (("mask-outside",mask|16),("mask-half",6),("mask-single",2)):
        altered=bytearray(gb);altered[offset+68:offset+70]=value.to_bytes(2,"big")
        negative(name,current=bytes(altered),base=group)
    # Row 0 loses its EVM service, so naming it is wrong.
    altered=bytearray(gb);altered[offset+68:offset+70]=(15).to_bytes(2,"big");altered[offset+70+17]=6
    negative("mask-unhealthy-evm",current=bytes(altered),base=group)
    # Row 1 is named. Four misses before two collectors of four are a poor root duty.
    altered=bytearray(gb);altered[offset+70+18+11]=4;altered[offset+70+18+12:offset+70+18+16]=(2).to_bytes(4,"big")
    negative("mask-poor-root",current=bytes(altered),base=group)
    # Everybody is healthy, so changes go on without a mask.
    seats_ok,bindings_ok=fixtures(4,[1]*4)
    healthy=source_case("healthy","test",seats_ok,bindings_ok,dropping_history([1]*4,set(),0,0,60,1))
    assert expected(healthy)["assessment"]==dict(mode="Routine",healthy="15",poor="0",silent="0",unmeasured="0")
    _,_,kb,_=derive(healthy);altered=bytearray(kb);offset=len(kb)-142;altered[offset+68:offset+70]=(14).to_bytes(2,"big")
    negative("mask-not-needed",current=bytes(altered),base=healthy)
    altered=bytearray(hb);offset=len(hb)-142;altered[offset+68:offset+70]=(15).to_bytes(2,"big")
    negative("mask-half-voting",current=bytes(altered),base=half)
    for name, old_n, new_n, minimum, maximum in (
        ("grow-into", 7, 8, 8, 16),
        ("grow-toward", 7, 8, 9, 16),
        ("unchanged-below", 7, 7, 8, 16),
        ("shrink-into", 8, 7, 4, 7),
        ("shrink-toward", 8, 7, 4, 6),
        ("grow-away", 7, 8, 4, 6),
    ):
        all_seats, bindings = fixtures(max(old_n, new_n), [1] * max(old_n, new_n))
        old, trial = all_seats[:old_n], all_seats[:new_n]
        voters = tuple(range(1, old_n + 1))
        history = [event("genesis", 0)]
        # Full healthy window with an extra round to supply the first QC.
        for r in range(1, old_n * 8 + 2):
            leader = 1 + (r - 1) % old_n
            history.append(event("ordinary", r, leader=leader, voters=voters,
                                 resolution="block", evm=leader))
        case = source_case("continuity-range-" + name, "test", old, bindings, history)
        case["group"] = "continuity"
        case["policy"].update(minSeats=str(minimum), maxSeats=str(maximum))
        case["trial"], case["return"] = trial, old
        cases.append(case)
    return sorted(cases,key=lambda x:x["id"])


def main():
    global model
    ap=argparse.ArgumentParser();ap.add_argument("--reference");ap.add_argument("--make-cases",action="store_true");ap.add_argument("--check",action="store_true");args=ap.parse_args()
    model=load_model(args.reference)
    if args.make_cases:
        if args.check: ap.error("choose --make-cases or --check")
        (HERE/"cases.json").write_bytes(canon(dict(schema=SCHEMA,paper=PAPER,cases=make_cases())))
    raw=(HERE/"cases.json").read_bytes();source=json.loads(raw,object_pairs_hook=no_duplicates)
    if raw!=canon(source) or source["schema"]!=SCHEMA or source["paper"]!=PAPER:
        raise ValueError("source is not the canonical current schema")
    cases=sorted(source["cases"],key=lambda x:x["id"])
    if len(set(x["id"] for x in cases))!=len(cases): raise ValueError("duplicate case id")
    vectors=canon(dict(schema=SCHEMA,paper=PAPER,cases=[dict(input=c,expect=expected(c)) for c in cases]))
    manifest=canon(dict(schema=SCHEMA,paper=PAPER,modelCommit=MODEL,sourceSha256=hx(h(raw)),vectorsSha256=hx(h(vectors)),count=str(len(cases))))
    for name,value in (("vectors.json",vectors),("manifest.json",manifest)):
        path=HERE/name
        if args.check:
            if path.read_bytes()!=value: raise ValueError(f"{name} drift")
        else: path.write_bytes(value)
    print(f"{len(cases)} cases, {MODEL}, {hx(h(vectors))}")


if __name__=="__main__":
    main()
