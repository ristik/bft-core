# Committee progress checks

Run from this directory. The two exhaustive partitions can run concurrently.
Each line searches every exclusion state with no applicant, one minimum bid,
one maximum bid, a replenished heavy pool and a replenished mixed pool.

```sh
c++ -O3 -std=c++17 committee_search.cpp -o /tmp/committee-search
/tmp/committee-search 2 4 15
/tmp/committee-search 2 16 16
/tmp/committee-search 1 4 16
/tmp/committee-search 4 4 16
python3 -B committee_public.py
python3 -B committee_progress_test.py
python3 -B committee_r2_witness.py
```

With two bond units, enumerate every installed distribution up to renaming,
including the quarter ceiling. Nonordinary seats together cost at most F.
A seat label is the sum of its duty (0 healthy, 1 poor, 2 silent,
3 unmeasured) and highest pending action (0 normal, 4 exit, 8 rebinding,
12 proven exclusion). The other two caps use 10,000 seeded samples per size.
Group 1 freezes unmeasured duties indefinitely to identify evidence waits.
The printed blocked count there includes these waits. A full-only failure
needs a smaller applicant or fresh evidence. RejectedShare counts rejected
trials, not accepted transitions.

The path search tests existence with fixed duties and successful handovers.
It explores individual actions with reductions, assuming new arrivals can
subsequently prove service. The public graph instead explores aggregate
turnovers and promotions over up to four successive offences. Both abstract
away identity tie breaks and elapsed time. The Python progress test exercises
the ordered selector, clocks, claims and native recovery on concrete rosters.
