"""Finite-state traversal of the two-unit profile. Run python3 -B committee_public.py.

An edge is a whole election, not a calendar tick. Group by ordinary unit,
temporarily capped unit, heavy and at most one outstanding proven offence.
Explore all duty outcomes of that offender, all turnover counts, incoming
awards and all promotion counts. No scheduling or tie-breaking assumption.
"""
from collections import Counter, defaultdict, deque
from functools import lru_cache
from itertools import product
from dataclasses import replace
from fractions import Fraction

import validator_quality_reference as ref
from committee_r2_witness import admitted, healthy


@lru_cache(None)
def splits(l, c, h, maximum):
    return [(i, j, k) for i in range(min(l, maximum)+1)
            for j in range(min(c, maximum-i)+1)
            for k in range(min(h, maximum-i-j)+1)]


def transitions(old):
    light, capped, heavy, x = old
    n = light+capped+heavy+bool(x)
    w = light+capped+2*heavy+x
    f = (w-1)//3
    mu = 1 if light+capped or x == 1 else 2
    for drop in range(1+bool(x)):
        for dl, dc, dh in splits(light, capped, heavy, n//4-drop):
            d = dl+dc+dh+drop
            leaving = dl+dc+2*dh+x*drop
            if 3*leaving >= w:
                continue
            for al, ac, ah in splits(16, 16, 16, min(n//4, 16-n+d, 20-n)):
                a = al+ac+ah
                m = n-d+a
                if m < 4 or max(a,d) > min(n,m)//4:
                    continue
                new = al+ac+2*ah
                for y, promote in product(([0] if drop or not x else range(1,x+1)),
                                          range(capped-dc+1)):
                    # Recompute the quarter cap, including incidental clipping
                    # of ordinary survivors, without ever restoring a bar.
                    u = light-dl+capped-dc-promote
                    h = heavy-dh
                    v = u+2*(h+promote)+new+y
                    if v < 8 and h+promote+ah+(y==2):
                        if promote or ah or (y==2):
                            continue  # represented by a one-unit award instead
                        clipped, v = h, m
                    else:
                        clipped = 0
                    g = (v-1)//3
                    if new*3 >= v or (a and new+y > g):
                        continue
                    # Maximize over all groups at old cost <= F, including
                    # those without the offender. 1->2, 2->2, 1->1, 2->1.
                    # Spend intact pairs first to avoid stranding an odd unit.
                    take = min(promote, f)
                    same = min((f-take)//2, (0 if clipped else h) + int(y==2))
                    units = min(u + int(y and x==1), f-take-2*same)
                    cut = min((f-take-2*same-units)//2, clipped + int(x==2 and y==1))
                    best = 2*take + units + 2*same + cut
                    if best > g:
                        continue
                    t = (leaving*v + new*w + u*abs(w-v) + h*abs((1 if clipped else 2)*w-2*v)
                         + promote*abs(2*w-v) + (abs(y*w-x*v) if y else 0))
                    if not d and not a and not t:
                        continue
                    least = 1 if u or clipped or y==1 or al else 2
                    # A healthy signer gives the least restrictive Routine
                    # test except for the certified poor sole swap. Silent
                    # repair may only remove the one outstanding signer.
                    routine = 2*t<=w*v and (new<=max(least,g-least) or
                              (drop and d==a==1 and new<=g and w*(g-new)>=v*(f-x)))
                    repair = (drop and d==1 and a<=1 and f-x<mu and 3*t<2*w*v and
                              w*g>v*(f-x) and w*(g-new)>=v*(f-x))
                    if not (routine or repair):
                        continue
                    yield (light-dl+al, capped-dc-promote+ac+clipped,
                           h-clipped+promote+ah, y), best>g, promote


def run():
    # The offence counter is a graph layer. A back edge within a layer
    # covers arbitrarily long sequences of non-offence changes and retries.
    start = (7,0,1,0)
    q = deque([(start,0)])
    seen = set(q)
    edges, unsafe, offence = Counter(), Counter(), Counter()
    adjacent = {}
    reverse = defaultdict(set)
    while q:
        s,k = q.popleft()
        if s not in adjacent:
            adjacent[s] = set(transitions(s))
        def push(t, layer):
            if (t,layer) not in seen:
                seen.add((t,layer))
                q.append((t,layer))
        l,c,h,x = s
        if not x and k<4:
            for i, count in enumerate([l,c,h]):
                if not count:
                    continue
                dest = list(s)
                dest[i] -= 1
                dest[3] = 2 if i==2 else 1
                push(tuple(dest),k+1)
                offence[k+1] += 1
        for t,bad,promote in adjacent[s]:
            assert not bad
            edges[k] += 1
            unsafe[k] += int(bad)
            reverse[t].add(s)
            push(t,k)
    good = {s for s in adjacent if not s[-1]}
    q = deque(good)
    while q:
        for s in reverse[q.popleft()]:
            if s not in good:
                good.add(s)
                q.append(s)
    print("layer states edges unsafe offence-entries no-removal-path")
    for k in range(5):
        row = {s for s,j in seen if j==k}
        print(k,len(row),edges[k],unsafe[k],offence[k],len(row-good))
    print("no-removal-path", sorted(set(adjacent)-good))


def promotion():
    p = ref.Parameters(max_voting_stake=2)
    public = ref.reweight(tuple(ref.Seat(i,2 if i==1 else 1) for i in range(1,9)),p)
    seven = admitted(p,public,1)
    old = admitted(p,seven,2,ref.Seat(9,2))
    assert old[-1].weight == 1 and old[-1].principal == 2
    new = ref.reweight(tuple(replace(s, allocation=None) for s in old if s.identity!=3)
                       +(ref.Seat(10),),p)
    assert "group" in ref.limits(old,new,healthy(old),ref.Mode.ROUTINE,p)
    assert ref.select(old,healthy(old),(),p).seats[-1].weight == 1
    nine = ref.reweight(old+(ref.Seat(10),ref.Seat(11)), p)
    assert ref.select(nine,healthy(nine),(),p).seats[6].weight == 2
    assert ref.share_distance(old,new) == Fraction(13,28)
    assert ref.fault(old) == ref.fault(new) == 2
    assert ref.weight(old,{4,9})==2 and ref.weight(new,{4,9})==3
    print("promotion without offences",ref.total(old),ref.total(new),ref.share_distance(old,new))


if __name__ == '__main__':
    promotion()
    run()
