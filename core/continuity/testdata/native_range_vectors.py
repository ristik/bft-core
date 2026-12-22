#!/usr/bin/env python3
"""Supplemental native-governance range cases from the independent model."""
import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import types

MODEL = "13b5515f42a7b07d7dd70fcfb891049a311b02b2"
SHA = "825239da85092c55b0befe7ba5de8ae8dd64711f531fa48389fdbcda84046bb7"
HERE = Path(__file__).resolve().parent
raw = subprocess.check_output(["git", "-C", str(HERE), "show",
                               f"{MODEL}:core/continuity/testdata/validator_quality_reference.py"])
assert hashlib.sha256(raw).hexdigest() == SHA
model = types.ModuleType("native_range_model")
sys.modules[model.__name__] = model
exec(compile(raw, "native_range_model", "exec"), model.__dict__)


def vectors():
    old = tuple(model.Seat(i + 1) for i in range(5))
    changed = model.reweight(old[:-1] + (dataclasses.replace(old[-1], principal=2),), model.Parameters())
    rebound = old[:-1] + (dataclasses.replace(old[-1], binding=1),)
    empty = model.Classes(frozenset(), frozenset(), frozenset(), frozenset(), {})
    results = []
    for name, new, minimum, maximum, native, work in (
        ("same-below", old, 6, 16, True, True),
        ("same-above", old, 4, 4, True, True),
        ("same-inside", old, 4, 16, True, True),
        ("no-work", old, 6, 16, True, False),
        ("service-same", old, 6, 16, False, True),
        ("changed-principal-below", changed, 6, 16, True, True),
        ("changed-principal-above", changed, 4, 4, True, True),
        ("rebound", rebound, 6, 16, True, True),
        ("shrink-toward", old[:-1], 4, 4, True, True),
        ("shrink-away", old[:-1], 6, 16, True, True),
        ("hard-floor", old[:3], 4, 16, True, True),
    ):
        p = dataclasses.replace(model.Parameters(), minimum=minimum, maximum=maximum)
        reasons = [0 if s.authority in {v.authority for v in new} else 7 if s.identity in {v.identity for v in new} else 3 for s in old]
        results.append(dict(name=name, old=[dataclasses.asdict(s) for s in old], new=[dataclasses.asdict(s) for s in new],
                            minimum=minimum, maximum=maximum, native=native, work=work, reasons=reasons,
                            accepted=not model.limits(old, new, empty, model.Mode.ROUTINE, p, native=native, scheduled_work=work)))
    return dict(model=MODEL, cases=results)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    data = (json.dumps(vectors(), sort_keys=True, separators=(",", ":")) + "\n").encode()
    out = HERE / "native-range.json"
    if args.check:
        assert out.read_bytes() == data, "vector drift"
    else:
        out.write_bytes(data)
