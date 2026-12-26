#!/usr/bin/env python3
"""Independent reference for passing over faulty EVM leaders; no Go code is called.

It keeps the complete history of an epoch and derives every value from it. Each
trace gives validators changing faults and records whom the rule passes over."""
import argparse
import importlib.util
import json
from pathlib import Path
import random

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('evm_order', HERE.parents[1] / 'evmorder/testdata/generate.py')
evm_order = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evm_order)

WINDOW = {1: 8, 2: 64}


class Epoch:
    def __init__(self, profile, number, weights, inherited=None):
        self.ids = sorted(weights)
        self.weights = weights
        self.fault = (sum(weights.values()) - 1) // 3
        self.window, self.number = WINDOW[profile], number
        self.samples = []                              # (collector, voters)
        self.turns = []                                # (leader, owner, success)
        self.health = {i: (inherited or {}).get(i, (0, 0, 0)) for i in self.ids}  # absent, failed, passed
        self.cycles = evm_order.order(8, bytes.fromhex('80'), number, [f'{i:016x}' for i in self.ids], 200)
        self.out, self.leader = frozenset(), self.owner()

    def owner(self):
        return int(self.cycles[len(self.turns)], 16)

    def weigh(self, members):
        return sum(self.weights[i] for i in members)

    def certificate(self, collector, voters):
        self.samples.append((collector, voters))
        retained = self.samples[-len(self.ids) * self.window:]
        for i in self.ids:
            absent, failed, passed = self.health[i]
            if i in voters:
                self.health[i] = (0, failed, passed)
                continue
            last = max((k for k, s in enumerate(retained) if i in s[1]), default=-1)
            since = retained[last + 1:]
            if len(since) >= max(8, len(self.ids)) and self.weigh({c for c, _ in since}) > self.fault:
                self.health[i] = (1, failed, passed)

    def resolve(self, success):
        owner = self.owner()
        self.turns.append((self.leader, owner, success))
        absent, failed, _ = self.health[self.leader]
        self.health[self.leader] = (absent, 0 if success else min(4, failed + 1), 0)
        if owner != self.leader:
            absent, failed, passed = self.health[owner]
            self.health[owner] = (absent, failed, min(8, passed + 1))
        # The next authorization.
        faulty = {i for i, (absent, failed, _) in self.health.items() if failed >= 2 or absent and failed}
        if self.weigh(faulty) > self.fault:
            faulty = set()
            for i, (absent, failed, _) in list(self.health.items()):
                if failed >= 2 and not absent:
                    self.health[i] = (0, 1, 0)
        owner = self.owner()
        absent, failed, passed = self.health[owner]
        if owner in faulty and passed >= (min(8, self.window // 2 - 2) if absent else {2: 2, 3: 4, 4: 8}[failed]):
            faulty.remove(owner)
        n = len(self.ids)
        first = len(self.turns) // n * n
        cycle = [int(x, 16) for x in self.cycles[first:first + n]]
        at = cycle.index(owner)
        self.out = frozenset(faulty)
        self.leader = next(i for i in cycle[at:] + cycle[:at] if i not in faulty)

    def evidence(self, i):
        """Turns and successes that the election sees."""
        slots = [(k, s if l == i else None) for k, (l, o, s) in enumerate(self.turns)
                 if l == i or o == i]
        # Which entries exist depends on when a success deleted the passed-over ones,
        # and both limits apply at every step.
        kept = []
        for k, result in slots:
            if result:
                kept = [x for x in kept if x[1] is not None]
            kept.append((k, result))
            # Up to eight turns that wait for a trial are kept besides the window.
            last = max((j + 1 for j, x in enumerate(kept) if x[1] is not None), default=0)
            kept = kept[:last][-self.window:] + kept[last:][-8:]
        kept = [x for x in kept if x[0] >= len(self.turns) - 2 * len(self.ids) * self.window]
        if not self.health[i][0]:                       # it votes: only a failed trial confirms them
            while kept and kept[-1][1] is None:
                kept.pop()
        kept = kept[-self.window:]
        return len(kept), sum(1 for x in kept if x[1])


def trace(rng, profile, weights, steps, epochs, faults):
    """Faults maps a member to a function of the step: 'ok', 'dead', 'evm', 'far' or 'once'.

    'once' never makes a block and votes only in the last certificate before its own turn is authorized."""
    out = []
    state = None
    step = 0
    for number in range(1, epochs + 1):
        if state is not None and number == epochs:
            weights = {**weights}
            gone = max(weights)
            weights[gone + 1] = weights.pop(gone)      # the last epoch replaces one member
        state = Epoch(profile, number, weights, state and state.health)
        events = []
        ids, w = state.ids, sum(weights.values())
        quorum = 2 * w // 3 + 1
        mode = lambda i: faults.get(i, lambda _: 'ok')(step)
        for _ in range(steps):
            following = int(state.cycles[len(state.turns) + 1], 16)
            count = rng.choice((1, 2, 5))
            for at in range(count):
                live = [i for i in ids if mode(i) != 'dead']
                collector = rng.choice(live)
                first = rng.sample([i for i in live if mode(i) in ('ok', 'evm')], len([i for i in live if mode(i) in ('ok', 'evm')]))
                voters = set()
                for i in first + [i for i in live if mode(i) == 'far']:
                    if state.weigh(voters) < quorum or mode(i) != 'far' and rng.random() < .5:
                        voters.add(i)
                if mode(following) == 'once' and at == count - 1:
                    voters.add(following)
                state.certificate(collector, frozenset(voters))
                events.append(['c', collector, sum(1 << ids.index(i) for i in voters)])
            success = mode(state.leader) in ('ok', 'far') and rng.random() > .02
            state.resolve(success)
            step += 1
            events.append(['t', int(success), state.leader, sum(1 << ids.index(i) for i in state.out),
                           ''.join(f'{a}{f}{p}' for a, f, p in (state.health[i] for i in ids)),
                           [state.evidence(i) for i in ids]])
        out.append({'epoch': number, 'members': [[i, weights[i]] for i in ids], 'events': events})
    return {'profile': profile, 'epochs': out}


def vectors():
    rng = random.Random(1872)
    until = lambda k, a, b='ok': lambda s: a if s < k else b
    since = lambda k, a: lambda s: a if s >= k else 'ok'
    units = lambda n: {i: 1 for i in range(1, n + 1)}
    cases = {
        'one dead of four': trace(rng, 1, units(4), 60, 3, {2: since(3, 'dead')}),
        'dead member returns': trace(rng, 1, units(5), 80, 2, {3: until(60, 'dead')}),
        'only the EVM fails': trace(rng, 1, units(7), 150, 2, {1: since(5, 'evm')}),
        'only the EVM fails, then works': trace(rng, 1, units(4), 100, 2, {4: until(70, 'evm')}),
        'distant member': trace(rng, 1, units(4), 80, 2, {2: lambda s: 'far'}),
        'distant member after one failure': trace(rng, 1, units(4), 80, 2, {2: lambda s: 'far' if s > 6 else 'dead'}),
        'one vote before each own turn': trace(rng, 1, units(4), 160, 1, {2: since(3, 'once')}),
        'one vote before each own turn, long windows': trace(rng, 2, units(16), 640, 1, {5: since(3, 'once')}),
        'distant member, long windows': trace(rng, 2, units(4), 200, 1, {2: lambda s: 'dead' if s in range(20, 28) else 'far'}),
        'too many EVMs fail': trace(rng, 1, units(7), 120, 1, {1: since(10, 'evm'), 3: since(20, 'evm'), 5: since(40, 'evm')}),
        'all EVMs stall, then recover': trace(rng, 1, units(7), 120, 1, {i: until(40, 'evm') for i in units(7)}),
        'weighted members': trace(rng, 1, {1: 40, 2: 25, 3: 20, 4: 10, 5: 30}, 120, 2, {3: since(8, 'dead'), 4: since(50, 'evm')}),
        'five dead of sixteen': trace(rng, 1, units(16), 200, 2, {i: since(4 * i, 'dead') for i in (2, 5, 6, 11, 14)}),
        'long windows': trace(rng, 2, units(4), 160, 2, {3: since(20, 'dead')}),
    }
    return json.dumps(cases, separators=(',', ':')) + '\n'


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    path = HERE / 'faulty-leaders.json'
    raw = vectors()
    if args.check:
        if path.read_text() != raw:
            raise SystemExit('vectors differ')
    else:
        path.write_text(raw)
        for name, case in json.loads(raw).items():
            turns = [e for epoch in case['epochs'] for e in epoch['events'] if e[0] == 't']
            print(f"{name}: {len(turns)} turns, {sum(not e[1] for e in turns)} lost")
