"""Reproduce the 200/100 issue. Run python3 -B committee_r2_witness.py."""
from collections import Counter
from dataclasses import replace
from fractions import Fraction
import validator_quality_reference as ref

EMPTY = frozenset()


def healthy(roster):
    return ref.Classes(frozenset(s.identity for s in roster), EMPTY, EMPTY, EMPTY, {})


def admitted(p, old, out=None, bid=None, bar=None):
    marked = frozenset() if bar is None else frozenset([bar])
    exits = () if out is None or out == bar else ((1, out),)
    offers = () if bid is None else (ref.Offer(bid),)
    d = ref.select(old, healthy(old), offers, p, marked, exits=exits, double_signed=marked)
    assert d.seats != old and (out is None or out not in {s.identity for s in d.seats})
    return d.seats


def path(p):
    old = ref.reweight(tuple(ref.Seat(i, 2 if i == 1 else 1) for i in range(1, 9)), p)
    # The original path now stops on the W=10 -> 9 step. Even
    # proven departure may not lift three remaining unit votes over F.
    ten = admitted(p, old, 2, ref.Seat(9, 2))
    nine = tuple(s for s in ten if s.identity != 3)
    assert 'group' in ref.limits(ten, nine, healthy(ten), ref.Mode.ROUTINE, p,
                                 barred=frozenset([3]), double_signed=frozenset([3]))
    # Exercise the six-seat starting state directly, independent of genesis.
    old = tuple(s for s in nine if s.identity != 4)
    assert tuple(s.weight for s in old) == (2, 1, 1, 1, 1, 2)
    return old


def check(limit):
    p = ref.Parameters(max_voting_stake=limit)
    old = path(p)
    bar = frozenset([9])
    # Six seats imply d,a <= 1. Include every possible outgoing member,
    # even with a governance removal, plus every eligible new key.
    counts = Counter()
    for out in (None, *old):
        keep = tuple(s for s in old if s != out)
        for entrant in (None, *range(1, limit + 1)):
            if out is None and entrant is None:
                continue
            for rebind in (False, True):
                if rebind and (not out or not entrant or out.identity == 9 or entrant > out.principal):
                    continue
                new = keep
                if entrant:
                    # Use the awarded units even for a larger bid. All trials
                    # retain a unit seat, so excluding capped bids from mu
                    # gives exactly the same reserve as a natural unit bid.
                    new += (ref.Seat(out.identity if rebind else 10, entrant, binding=1),)
                new = ref.reweight(new, p)
                errors = ref.limits(old, new, healthy(old), ref.Mode.ROUTINE, p,
                                    barred=bar, double_signed=bar)
                assert errors, (out, entrant, rebind, new)
                counts[errors] += 1
                if out is None or out.identity == 9:
                    print('out', out and out.identity, 'in', entrant, 'distance',
                          ref.share_distance(old, new), errors)
                if out is None and entrant == 1:
                    assert errors == ('retained-exclusion',)
                    assert ref.share_distance(old, new) == Fraction(2, 9)
                    assert not ref.limits(old, new, healthy(old), ref.Mode.ROUTINE, p)
                    assert admitted(p, new, 9, ref.Seat(11, 1), 9)
    print('cap', limit, 'rejected without reduction', sum(counts.values()), counts)
    # The approved reduced carry must leave principal and exact return untouched.
    grown = admitted(p, old, bid=ref.Seat(10, 1), bar=9)
    offender = next(s for s in grown if s.identity == 9)
    assert (offender.principal, offender.weight) == (2, 1)
    assert old[-1].weight == 2 and ref.total(grown) == ref.total(old)
    assert ref.share_distance(old, grown) == Fraction(1, 4)
    assert not ref.limits(old, grown, healthy(old), ref.Mode.ROUTINE, p, barred=bar, double_signed=bar)
    assert "barred-increase" in ref.limits(grown, old, healthy(grown), ref.Mode.ROUTINE, p,
                                            barred=bar, double_signed=bar)
    assert 9 not in {s.identity for s in admitted(p, grown, 9, ref.Seat(11, 1), 9)}
    assert ref.select(old, healthy(old), (ref.Offer(ref.Seat(10)),), p, bar).seats == old
    # Reducing the policy to one unit on this very roster also fails.
    low = replace(p, max_voting_stake=1)
    assert ref.fault(old) == 2 and ref.fault(ref.reweight(old, low)) == 1
    assert any(ref.fault(old) * t.weight // s.weight > 1
               for s,t in zip(old, ref.reweight(old, low)))
    # Control: if one unit applied from the start on these six principals,
    # a unit replacement works. This is not a legal repricing of O.
    control = ref.reweight(old, low)
    assert 9 not in {s.identity for s in admitted(low, control, 9, ref.Seat(11, 1), 9)}


if __name__ == '__main__':
    for limit in (2, 4):
        check(limit)
