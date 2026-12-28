#!/usr/bin/env python3
"""Seeded differential vectors from the independently pinned regen13 model."""
import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
import random
import subprocess
import sys
import types

MODEL = "b46cfad88e12fa9bd29b07bcef674ff2a3c159ae"
SHA = "4f504cb1b73e97e970eeb88bc4caffd4c68bf46693d53819fa6455f6de920a80"
SHARED = "15fb75af17f59215acd8f78d987dfa3ab29195fd"
HERE = Path(__file__).resolve().parent
raw = subprocess.check_output(["git", "-C", str(HERE), "show",
                               f"{MODEL}:core/continuity/testdata/validator_quality_reference.py"])
assert hashlib.sha256(raw).hexdigest() == SHA
model = types.ModuleType("quality_model")
sys.modules[model.__name__] = model
exec(compile(raw, "quality_model", "exec"), model.__dict__)


def vectors():
    rng = random.Random(130704)
    results = []
    for size in range(4, 17):
        for trial in range(24):
            maximum = 16 if trial % 4 else max(4, size - 1)
            minimum = 4 if trial % 4 else min(maximum, size + 1)
            p = dataclasses.replace(model.Parameters(max_voting_stake=2**64-1), minimum=minimum, maximum=maximum)
            scale = (1, 1000, 1000000000)[trial % 3]
            units = tuple((1 + rng.randrange(1, 21)) * scale for _ in range(size))
            if trial % 3 == 0:
                units = (1,) * size
            old = model.reweight(tuple(model.Seat(i + 1, x) for i, x in enumerate(units)), p)
            old = tuple(sorted(old, key=lambda x: x.identity))
            n = min(16, max(4, size + rng.randrange(-2, 3)))
            removed = rng.sample(list(old), min(size - 1, max(size - n, rng.randrange(0, 4))))
            keep = tuple(s for s in old if s not in removed)
            n = max(n, len(keep))
            entrants = tuple(model.Seat(size + i + 1, (rng.randrange(1, 22) * scale)) for i in range(n - len(keep)))
            if trial % 3 == 0:
                entrants = tuple(dataclasses.replace(s, principal=1) for s in entrants)
            candidate = keep + entrants
            if trial % 7 == 0 and keep:
                candidate = tuple(dataclasses.replace(s, binding=1) if s == keep[0] else s for s in candidate)
            next_ = model.reweight(candidate, p)
            poor = frozenset(s.identity for s in old if rng.randrange(4) == 0)
            unknown = frozenset(s.identity for s in old if s.identity not in poor and rng.randrange(5) == 0)
            silent = set()
            for s in old:
                if s.identity in poor and model.weight(old, silent) + s.weight <= model.fault(old) and rng.randrange(2):
                    silent.add(s.identity)
            healthy = frozenset(s.identity for s in old) - poor - unknown
            classes = model.Classes(healthy, poor, frozenset(silent), unknown, {i: 1 for i in poor})
            mode = (model.Mode.ROUTINE, model.Mode.REPAIR, model.Mode.HOLD)[trial % 3]
            oi, ni, u = model.shared(old, next_)
            next_ids = {s.identity for s in next_}
            reasons = [0 if s.authority in u else 7 if s.identity in next_ids else 3 for s in old]
            if mode == model.Mode.ROUTINE and len(oi)-len(u)==len(ni)-len(u)==1:
                i = next(i for i, s in enumerate(old) if s.authority not in u)
                if reasons[i] != 7 and old[i].identity in poor:
                    reasons[i] = 4
            expected = not model.limits(old, next_, classes, mode, p, lost=classes.silent)
            def distance(n):
                return max(minimum - n, n - maximum, 0)
            expected &= distance(len(next_)) == 0 or distance(len(next_)) < distance(len(old))
            def seats(roster):
                raw, vote = model.effective(tuple(s.principal for s in roster), p)
                return [[s.identity, s.binding, str(s.principal), str(raw[i]), str(vote[i])] for i, s in enumerate(roster)]
            def mask(ids):
                return sum(1 << i for i, s in enumerate(old) if s.identity in ids)
            results.append(dict(old=seats(old), next=seats(next_), minimum=minimum, maximum=maximum,
                                mode=(model.Mode.HOLD, model.Mode.ROUTINE, model.Mode.REPAIR).index(mode),
                                healthy=mask(healthy), poor=mask(poor), silent=mask(silent), unknown=mask(unknown),
                                reasons=reasons, accepted=expected))
    # Explicit feasible full-fault repair and Routine boundary cases at every
    # size. Unconstrained random weights are predominantly refusals.
    for size in range(4, 17):
        old = tuple(model.Seat(i + 1) for i in range(size))
        for mode, count in ((model.Mode.REPAIR, model.fault(old)),
                            (model.Mode.ROUTINE, min(size // 4, max(1, model.fault(old) - 1)))):
            departed = set(rng.sample([s.identity for s in old], count))
            nxt = tuple(s for s in old if s.identity not in departed) + tuple(model.Seat(size+i+1) for i in range(count))
            silent = frozenset(departed) if mode == model.Mode.REPAIR else frozenset()
            poor = silent
            healthy = frozenset(s.identity for s in old) - poor
            classes = model.Classes(healthy, poor, silent, frozenset(), {i:1 for i in poor})
            expected = not model.limits(old, nxt, classes, mode, lost=silent)
            assert expected
            def mask(ids):
                return sum(1 << i for i,s in enumerate(old) if s.identity in ids)
            def seats(roster):
                return [[s.identity, 0, "1", "1", "1"] for s in roster]
            results.append(dict(id=f"{mode.value}-{size}-boundary",old=seats(old),next=seats(nxt),minimum=4,maximum=16,
                                mode=2 if mode==model.Mode.REPAIR else 1,healthy=mask(healthy),poor=mask(poor),silent=mask(silent),unknown=0,
                                reasons=[(4 if mode==model.Mode.REPAIR else 3) if s.identity in departed else 0 for s in old],accepted=expected))
    # Keep the service classes fixed while changing the voting unit.
    for size, count in ((7, 2), (10, 3)):
        for votes in (1, 10):
            old = tuple(model.Seat(i + 1, votes, votes) for i in range(size))
            nxt = old[1:] + (model.Seat(size + 1, votes, votes),)
            poor = frozenset(range(1, count + 1))
            healthy = frozenset(range(1, size + 1)) - poor
            classes = model.Classes(healthy, poor, frozenset(), frozenset(), {i: 1 for i in poor})
            expected = not model.limits(old, nxt, classes, model.Mode.ROUTINE, model.Parameters(max_voting_stake=20))
            assert expected
            def seats(roster):
                return [[s.identity, 0, str(votes), str(votes), str(votes)] for s in roster]
            mask = (1 << count) - 1
            results.append(dict(id=f"replacement-{size}-{votes}", old=seats(old), next=seats(nxt),
                                minimum=4, maximum=16, mode=1, healthy=(1 << size) - 1 - mask,
                                poor=mask, silent=0, unknown=0, reasons=[4] + [0] * (size - 1),
                                accepted=expected))
    # Import the shared continuity cases verbatim at their corpus pin. The Go
    # fixture represents principal in bond units only; the candidate admission
    # tests separately bind the full 256-bit base-unit principal.
    raw_shared = subprocess.check_output(["git", "-C", str(HERE), "show",
        f"{SHARED}:core/continuity/testdata/validator_quality/vectors.json"])
    for vector in json.loads(raw_shared)["cases"]:
        c, e = vector["input"], vector["expect"]
        if c["group"] != "continuity":
            continue
        unit = int(c["policy"]["bondUnit"])
        def seats(roster):
            return [[int(s["id"]), 0, str(int(s["principal"]) // unit), s["rawWeight"], s["weight"]]
                    for s in roster]
        old, nxt = c["old"], c["trial"]
        assert c["return"] == old
        ids = {s["id"] for s in nxt}
        results.append(dict(id=c["id"], old=seats(old), next=seats(nxt),
                            minimum=int(c["policy"]["minSeats"]), maximum=int(c["policy"]["maxSeats"]),
                            mode=1, healthy=(1 << len(old))-1, poor=0, silent=0, unknown=0,
                            reasons=[0 if s["id"] in ids else 3 for s in old],
                            accepted=e["forward"]["accept"] and e["reverse"]["accept"]))
    return dict(model=MODEL, shared=SHARED, cases=results)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    data = (json.dumps(vectors(), sort_keys=True, separators=(",", ":")) + "\n").encode()
    out = HERE / "governed-limits.json"
    if args.check:
        assert out.read_bytes() == data, "vector drift"
    else:
        out.write_bytes(data)
