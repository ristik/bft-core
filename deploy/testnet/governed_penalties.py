"""Conflicting votes on a disposable governed generation: evidence from two roots, the penalty, the departure and a held exit.

Six genesis validators with 200, 100, 100, 200, 200 and 100 UCT. Every quorum holds without validator2 or validator3, and the network can
release both, one per election.

1. validator2 requests its exit, then signs two statements for one round its root was down for. Each statement reaches another root, so only both journals together
   show the conflict. A reporter submits them. Its process is killed once the transaction is out and a new one continues.
2. The next election releases validator2. Its exit waits for the open case, then the case is settled and the reporter is paid.
3. In epoch 2 the handover of the next result is held (the vrdev marker of the root build) while validator3 signs two statements. The result
   names validator3, so the admission makes it lost. The roots close it and a new election releases validator3.

The amounts are computed from the policy's parameters and the stakes in the genesis plan, never from the case the contract reports.
"""
import json
import os
import re
import subprocess
import threading
import time
from types import SimpleNamespace

import docker_guard
import governed_rehearsal
import handoff_ops
import pos_owner
import vr_genesis
import vr_recover
from governed_rehearsal import ASSESSMENT, RAISE_CADENCE, quality, reference
from scripts.s4 import s4_assert
from vr_contracts import SEAL_REGISTRY, VR_REGISTRY
from vr_exactk import word_hex, words
from vr_weighted_roster import assert_weights, frozen_members

UNITS = (2, 1, 1, 2, 2, 1)       # genesis stake in 100 UCT, validator1 first
OFFENDERS = (2, 3)               # validator2 leaves with a requested exit, validator3 stays a member until its own case
REBOUND = 6                      # its new payee gives the second election a result
RECIPIENT = '0x' + '89' * 20     # empty before the claims
EXCLUDED = 1                     # Departure.EvidenceExclusion
MAX_GAP = 120                    # seconds without a new certified block, handovers included
MEMBERS = 'frozenMembers(bytes32)((uint64,uint64,uint64,uint64,bytes32)[])'
VOTE = '(uint64,bytes32,uint64,bool,bytes32,uint64,uint64,uint64,bytes,bytes)'
SUBMIT = f'submitSeatEvidence((bytes32,uint8,bytes,uint64,uint64),{VOTE},{VOTE},bytes32,uint256,bytes32)'
ACCEPTED = 'EvidenceAccepted(bytes32,bytes32,bytes32,address,uint256)'
SENT = re.compile(r'sending (?:vote to next leader \w+, round (\d+)|block (\d+) vote after recovery)')
LOT = ('id', 'generation', 'initial', 'remaining', 'penalized', 'category', 'capBps', 'refCount')


def require_profile(r):
    governed_rehearsal.require_profile(r, RAISE_CADENCE, validators=len(UNITS))
    services = handoff_ops.load_compose(r.gen)['services']
    if not r.vote_harness or any('--evidence-journal' not in services[f'root{i}']['entrypoint'] for i in range(1, len(UNITS) + 1)):
        raise ValueError('governed penalties need --vote-harness and an evidence journal on every private root')
    stakes = [int(i['principal']) for i in vr_genesis.genesis_plan(r.gen)['identities']]
    if sorted(stakes) != sorted(u * vr_genesis.POS_BOND_UNIT for u in UNITS):
        raise ValueError(f'governed penalties need genesis stakes {UNITS}, got {stakes}')


def missed_round(log, first_round, behind=3):
    """The latest finished round this root signed nothing for. The retained certificate of any other round may carry its genuine signature, and a
    root holding that certificate sees the conflict with one statement alone."""
    signed = {int(a or b) for a, b in SENT.findall(log)}
    newest = max(signed, default=0)
    return max((n for n in range(max(min(signed, default=0), first_round + behind), newest - behind) if n not in signed), default=None)


def vote_args(statement):
    """One statement of the harness as cast's tuple, in the order of the contract's SignedVote."""
    s = statement
    hexed = lambda v, empty: '0x' + v if v else empty
    return '(' + ','.join(map(str, (s['parent'], '0x' + s['exec'], s['timestamp'], str(s['committing']).lower(),
                                   hexed(s.get('commitHash'), '0x' + '00' * 32), s.get('commitRound', 0), s.get('commitEpoch', 0),
                                   s.get('commitTimestamp', 0), '0x' + s['signature'], hexed(s.get('sealSignature'), '0x')))) + ')'


def changed(statement):
    """The same signatures over another executed state."""
    return dict(statement, exec=f"{int(statement['exec'], 16) ^ 1:064x}")


def model_decision(old, masks, offender, exits=()):
    """The reference model's roster for an election with one proven offender, from the certified service classes."""
    healthy, poor, unmeasured, silent = (frozenset(s.identity for j, s in enumerate(old) if mask >> j & 1) for mask in masks[:4])
    duties = {s.identity: sum(mask >> j & 1 for mask in masks[4:]) for j, s in enumerate(old)}
    params = reference.Parameters(bond_unit=vr_genesis.QUALITY_VOTE_UNIT, min_bond=vr_genesis.POS_BOND_UNIT,
                                  max_voting_stake=vr_genesis.QUALITY_MAX_VOTING_STAKE)
    decision = reference.select(old, reference.Classes(healthy, poor, silent, unmeasured, duties), (), params,
                                barred=frozenset({offender}), exits=exits, double_signed=frozenset({offender}))
    return decision, params


def longest_gap(samples):
    """The longest time between two samples that saw a new highest block, the tail included: (seconds, height it stood at)."""
    best, since, height = (0, None), None, -1
    for at, number in samples:
        if since is not None and at - since > best[0]:
            best = (at - since, height)
        if number is not None and number > height:
            since, height = at, number
    return best


def interrupted(running, killed, code, said):
    """`ubft evidence submit` prints the case once its receipt is there. 137 is docker's exit for a killed process."""
    return running and killed and code == 137 and ' case=' not in said


def check_span(samples, began, ended, slack=35):
    """The samples cover the stage and saw progress. Otherwise a sampler that never ran would look like a network without a gap."""
    seen = [(at, number) for at, number in samples if number is not None]
    if len(seen) < 2 or seen[0][0] - began > slack or ended - seen[-1][0] > slack:
        raise ValueError(f'{len(seen)} answered samples do not cover the stage')
    if seen[-1][1] <= seen[0][1]:
        raise ValueError(f'no new finalized block between the first and the last sample ({seen[0][1]})')


class Heads:
    """The finalized height as a client sees it, once a second for the whole stage."""

    def __init__(self, r):
        self.r, self.samples, self.done = r, [], threading.Event()
        self.thread = threading.Thread(target=self.sample, daemon=True)

    def sample(self):
        while not self.done.is_set():
            try:
                status, text = self.r.rpc({'jsonrpc': '2.0', 'id': 1, 'method': 'eth_getBlockByNumber', 'params': ['finalized', False]},
                                          '198.51.100.77')
                number = int(json.loads(text)['result']['number'], 16) if status == 200 else None
            except Exception:   # an unanswered sample is one without progress
                number = None
            self.samples.append((time.monotonic(), number))
            self.done.wait(1)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.done.set()
        self.thread.join(timeout=30)


class Penalties:
    def __init__(self, r):
        self.r, self.rec = r, vr_recover.Recovery(r, 1)
        self.ev = r.evidence / 'penalties'
        self.ev.mkdir(exist_ok=True)
        self.custody = self.rec.deployment['custody']
        self.evidence = self.address(self.custody, 'evidence()')
        self.network = self.word(self.evidence, 'network()')
        plan = vr_genesis.genesis_plan(r.gen)
        weights = vr_genesis.genesis_weights(plan)
        stakes = {i['rootNodeID']: int(i['principal']) for i in plan['identities']}
        self.funding = int(plan['pos'].get('rewardFunding', vr_genesis.POS_REWARD_FUNDING))
        self.seats = {}
        for i in r.members():
            ident, payee, root, evm = vr_recover.genesis_identity(r.gen, i)
            info = json.loads((r.gen / f'validator{i}/root/node-info.json').read_text())
            self.seats[i] = dict(ident=ident, payee=payee, root=root, evm=evm, weight=weights[root], stake=stakes[root],
                                 key=info['sigKey'].lower())
        # Journals, votes and the reporter's key stay in the generation, where the secret scan covers them.
        self.work = r.gen / 'reporter'
        self.work.mkdir(mode=0o700)
        self.sent = 0

    # --- reads at one canonical block of validator1 ---
    def read(self, address, signature, *args, at='latest'):
        data = self.r.cast_run('calldata', signature, *map(str, args))
        return words(self.r.ureth(1, 'eth_call', [{'to': address, 'data': data}, at]))

    def read_all(self, calls, at):
        """Many views at one block from one container exec: an exec for each takes a second."""
        requests = [{'jsonrpc': '2.0', 'id': 1, 'method': 'eth_call', 'params': [
            {'to': address, 'data': self.r.cast_run('calldata', signature, *map(str, args))}, at]} for address, signature, *args in calls]
        code = ('import json,sys,urllib.request as u;print(json.dumps([json.load(u.urlopen(u.Request("http://ureth1:8545",json.dumps(x).encode(),'
                '{"Content-Type":"application/json"}),timeout=10)) for x in json.loads(sys.argv[1])]))')
        replies = json.loads(self.r.compose('exec', '-T', 'rpc', 'python3', '-c', code, json.dumps(requests)))
        return [words(reply['result']) for reply in replies]

    def word(self, address, signature, *args):
        return word_hex(self.read(address, signature, *args)[0])

    def address(self, address, signature):
        return f'0x{self.read(address, signature)[0]:040x}'

    def snapshot(self, name, case=None):
        """Balances, lots, holds and credits at one block."""
        custody, evidence = self.custody, self.evidence
        block = self.r.ureth(1, 'eth_getBlockByNumber', ['latest', False])
        at = {'blockHash': block['hash'], 'requireCanonical': True}
        last, treasury = self.read(custody, 'nextLotID()', at=at)[0], self.address(custody, 'treasury()')   # the last allocated lot
        calls = [(custody, 'totalCredits()'), (custody, 'credit(address)', self.reporter), (custody, 'credit(address)', treasury),
                 (custody, 'totalFree()'), (custody, 'totalEncumbered()'), (custody, 'totalDraining()')]
        for n in range(1, last + 1):
            calls += [(custody, 'lots(uint256)', n), (evidence, 'pendingHolds(uint256)', n)]
        credits, reporter, treasury, free, encumbered, draining, *rows = self.read_all(calls, at)
        lots = {n: dict(zip(LOT, rows[2 * n - 2]), holds=rows[2 * n - 1][0]) for n in range(1, last + 1)}
        got = dict(block=int(block['number'], 16), lots=lots, credits=credits[0], reporter=reporter[0], treasury=treasury[0],
                   categories=[free[0], encumbered[0], draining[0]], balance=int(self.r.ureth(1, 'eth_getBalance', [custody, at]), 16),
                   case=self.read(evidence, 'caseInfo(bytes32)', case, at=at) if case else None)
        held = sum(lot['remaining'] for lot in lots.values())
        self.r.expect(sum(got['categories']) == held and got['balance'] == held + got['credits'],
                      f'custody holds exactly the stakes and the credits ({name})', f"{got['balance']} = {held} + {got['credits']}")
        (self.ev / f'{name}.json').write_text(json.dumps(got, indent=2))
        return got

    def reverts(self, error, address, signature, *args, seconds=60):
        """Wait out unrelated states (records on their way) and require exactly this error."""
        selector = self.r.cast_run('sig', error)
        last = []

        def probe():
            last[:] = [pos_owner.revert_data(self.r, self.reporter, address, signature, *args)]
            return last[0].startswith(selector)
        try:
            self.r.wait(f'{signature.split("(")[0]} is refused with {error}', probe, seconds)
        except Exception:
            self.r.expect(False, f'{signature.split("(")[0]} is refused with {error}', f'got {last}')
        self.r.say(f'  ok   {signature.split("(")[0]} is refused with {error}')

    # --- processes in a validator's own network namespace ---
    def command(self, pod, entry, *args, mounts=(), name=None):
        out = ['docker', 'run', '--rm', '--network', f'container:{self.rec.transport.holder(pod)}', '--user', '10001:10001', '--read-only',
               '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--tmpfs', '/tmp', '-e', 'HOME=/tmp', '-v', f'{self.work}:/home']
        for source, target in mounts:
            out += ['-v', f'{source}:{target}:ro']
        return out + (['--name', name, *docker_guard.label_args(self.r.gen.name)] if name else []) + ['--entrypoint', entry, self.rec.image, *map(str, args)]

    def harness(self, member, *args):
        done = subprocess.run(self.command(member, '/harness', args[0], '--keys', '/keys.json', *args[1:], mounts=[
            (self.r.vote_harness, '/harness'), (self.r.gen / f'validator{member}/root/keys.json', '/keys.json')]),
            text=True, capture_output=True, timeout=180)
        self.r.expect(done.returncode == 0, f'the harness signer ran {args[0]}', self.r.scrub((done.stdout + done.stderr).strip()[-300:]))

    def make(self, member, epoch, number, name):
        network, = self.read(self.evidence, 'rootNetwork()')
        self.harness(member, 'make', '--network', network, '--genesis', self.word(self.evidence, 'rootGenesis()'), '--utb',
                     '--epoch', epoch, '--round', number, '--out', f'/home/{name}')
        made = json.loads((self.work / name / 'statements.json').read_text())
        (self.ev / f'{name}.json').write_text(json.dumps(made, indent=2))
        return made

    def scan(self, *receivers):
        paths = [part for i in receivers for part in ('--journal', f'/home/journal-{i}.db')]
        found = json.loads(self.rec.cli(1, self.work, 'evidence', 'scan', *paths).stdout)
        self.r.expect(found['Gaps'] == found['BudgetRefusals'] == 0, f'the journals of roots {receivers} have no gap')
        return found['Pairs'] or []

    def copy_journal(self, i):
        """A paused root's journal is a consistent copy: bbolt writes its meta page last."""
        container = self.rec.container(f'root{i}')
        copy = self.work / f'journal-{i}.db'
        subprocess.run(['docker', 'pause', container], check=True, capture_output=True, timeout=30)
        try:
            copy.write_bytes((self.r.gen / f'validator{i}/root/evidence.db').read_bytes())
        finally:
            subprocess.run(['docker', 'unpause', container], check=True, capture_output=True, timeout=30)
        os.chown(copy, 10001, 10001)

    # --- the scenario ---
    def fund_reporter(self):
        r = self.r
        wallet = json.loads(r.cast_run('wallet', 'new', '--json'))
        wallet, = wallet['data'] if isinstance(wallet, dict) else wallet
        path = self.work / 'reporter.cred'
        path.touch(mode=0o600)
        path.write_text(wallet.get('private_key', wallet.get('privateKey')) + '\n')
        r.rescan()
        vr_recover.chown(self.work)
        self.reporter = wallet['address'].lower()
        r.wait_receipt_block(r.funder_send(self.reporter, 10 ** 18))

    def nonce(self):
        return int(self.r.ureth(1, 'eth_getTransactionCount', [self.reporter, 'latest']), 16)

    def offence(self, member, epoch):
        """Two different statements for one past round, each delivered to another root over the root vote protocol."""
        r, seat, name = self.r, self.seats[member], f'offence-{epoch}'
        assignment = self.word(self.custody, 'lastAckedAssignment()')
        state = self.read(self.custody, 'assignments(bytes32)', assignment)
        r.expect(state[2] == epoch, 'the acknowledged assignment is the voting epoch', str(state[2]))
        keyhash = int(r.cast_run('keccak', seat['key']), 16)
        count, = self.read(self.custody, 'assignmentSeatCount(bytes32)', assignment)
        rows = [self.read(self.custody, 'assignmentSeat(bytes32,uint256)', assignment, n) for n in range(count)]
        ordinal, = [n for n, row in enumerate(rows) if row[3] == keyhash]
        row = rows[ordinal]
        r.expect(row[0] == seat['ident'], f'validator{member} holds seat {ordinal}')
        since = time.time() - 5
        r.compose('stop', f'root{member}')
        time.sleep(8)   # several rounds: a quick restart can lead the round it left and miss none
        r.compose('start', f'root{member}')
        number = r.wait(f'root{member} votes again after rounds without it', lambda: missed_round(
            self.rec.dc('logs', '--no-color', '--since', str(int(since)), f'root{member}').stdout, state[5]), 240)
        roots = {i: s['root'] for i, s in self.seats.items() if i not in OFFENDERS}
        receivers = list(roots)[-2:]
        made = self.make(member, epoch, number, name)
        for half, receiver in zip('ab', receivers):
            self.harness(member, 'send', '--vote', f'/home/{name}/{half}.vote', '--to', f'/dns4/root{receiver}/tcp/8000/p2p/{roots[receiver]}')

        def merged():
            for receiver in receivers:
                self.copy_journal(receiver)
            return [p for p in self.scan(*receivers) if '0x' + p['Key'].lower() == seat['key']]
        pair, = r.wait('the merged journals show the conflict', merged, 90, every=5)
        r.expect((pair['Author'], pair['Epoch'], pair['Round']) == (seat['root'], epoch, number)
                 and {pair['DigestA'], pair['DigestB']} == {s['digest'] for s in made['statements']}, 'the pair is the two signed statements')
        r.expect(all('0x' + p['Key'].lower() != seat['key'] for i in receivers for p in self.scan(i)),
                 f'neither root{receivers[0]} nor root{receivers[1]} holds the conflict alone')
        return SimpleNamespace(member=member, seat=seat, epoch=epoch, round=number, name=name, assignment=assignment, ordinal=ordinal,
                               exposure=word_hex(row[10]), lot=row[12], receivers=receivers, first=state[5],
                               statements=sorted(made['statements'], key=lambda s: s['digest']))

    def seat_call(self, off, a, b, number=None):
        header = f"({self.network},1,{off.seat['key']},{off.epoch},{off.round if number is None else number})"
        return SUBMIT, header, vote_args(a), vote_args(b), off.assignment, str(off.ordinal), off.exposure

    def submit_args(self, off, *more):
        journals = [part for i in off.receivers for part in ('--journal', f'/home/journal-{i}.db')]
        return ('evidence', 'submit', *journals, '--eth-rpc', 'http://127.0.0.1:8545', '--evidence', self.evidence, '--assignment', off.assignment,
                '--sender-key', '/home/reporter.cred', '--offender-key', off.seat['key'].removeprefix('0x'), *more)

    def rerun(self, off, label, *more, check=True):
        done = self.rec.cli(1, self.work, *self.submit_args(off, *more), check=False)
        output = done.stdout + done.stderr
        self.r.keep_redacted(self.ev / f'{off.name}-{label}.log', output)
        self.r.expect('already-admitted' in output and (done.returncode == 0) == check, f'the restarted submitter knows the case ({label})')
        return output

    def admit(self, off):
        r, evidence = self.r, self.evidence
        a, b = off.statements
        self.reverts('IdenticalStatements()', evidence, *self.seat_call(off, a, a))
        for bad in ((changed(a), b), (a, changed(b))):
            self.reverts('BadSignature()', evidence, *self.seat_call(off, *bad))
        before, self.sent = self.snapshot(f'{off.name}-before'), self.nonce()
        r.expect(not any(lot['holds'] for lot in before['lots'].values()), 'no lot is held before the submission')
        topics = [r.cast_run('keccak', ACCEPTED)]

        def accepted():
            logs = r.ureth(1, 'eth_getLogs', [{'address': evidence, 'topics': topics, 'fromBlock': hex(before['block']), 'toBlock': 'latest'}])
            return logs[0] if logs else None
        container = f'{r.gen.name}-{off.name}'
        first = subprocess.Popen(self.command(1, 'ubft', *self.submit_args(off), name=container), stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        killed = False
        try:
            r.wait('the submission is on its way', lambda: first.poll() is not None or int(
                r.ureth(1, 'eth_getTransactionCount', [self.reporter, 'pending']), 16) > self.sent, 240, every=0.2)
            running = first.poll() is None
        finally:
            try:
                docker_guard.kill(container, owner=r.gen.name)
                killed = True
            except (docker_guard.Refused, docker_guard.DockerError):   # it ended by itself
                pass
            said = first.communicate(timeout=60)[0]
            r.keep_redacted(self.ev / f'{off.name}-submit.log', said)
        r.expect(interrupted(running, killed, first.returncode, said), 'the submitter was killed after it sent its transaction and before it knew the outcome',
                 f'running {running}, killed {killed}, exit {first.returncode}')
        log = r.wait('the evidence is admitted', accepted, 120, every=1)
        off.case = log['topics'][1]
        at = {'blockHash': log['blockHash'], 'requireCanonical': True}
        off.progress, = self.read(SEAL_REGISTRY, 'progress()', at=at)
        tx = r.ureth(1, 'eth_getTransactionByHash', [log['transactionHash']])
        receipt = r.ureth(1, 'eth_getTransactionReceipt', [log['transactionHash']])
        signature, *args = self.seat_call(off, a, b)
        r.expect(tx['from'].lower() == self.reporter and tx['input'].lower() == r.cast_run('calldata', signature, *args).lower(),
                 'the transaction carries both statements with their original signatures')
        for pair in ((a, b), (b, a)):
            pos_owner.expect_reverts(r, 'DuplicateOffence()', self.reporter, evidence, *self.seat_call(off, *pair), receipt=receipt)
        pos_owner.expect_reverts(r, 'PenaltyAwaitingDeparture()', self.reporter, evidence, 'settleEvidence(bytes32,uint256[])', off.case,
                                 f'[{off.lot}]', receipt=receipt)
        self.rerun(off, 'seated', '--settle', check=False)
        admitted = self.snapshot(f'{off.name}-admitted', off.case)
        r.expect(self.nonce() == self.sent + 1 and admitted['case'][6] == 0, 'one submission and no early settlement')
        r.expect({n for n, lot in admitted['lots'].items() if lot['holds']} == {off.lot} and admitted['lots'][off.lot]['holds'] == 1
                 and all(admitted['lots'][n][k] == lot[k] for n, lot in before['lots'].items() for k in ('initial', 'remaining', 'penalized')),
                 'the case holds only the offender\'s lot and nothing is taken yet')
        off.before = before
        off.summary = dict(member=off.member, epoch=off.epoch, round=off.round, receivers=off.receivers, case=off.case, submitterKilled=True,
                           admittedBlock=int(log['blockNumber'], 16))

    def depart(self, off, before, exits=()):
        """The next acknowledged committee against the reference model and the continuity share."""
        r, rec, ident = self.r, self.rec, off.seat['ident']

        def successor():
            q = quality(r)
            return q if q['rootEpoch'] > off.epoch and q['acknowledged'] and q['caughtUp'] else None
        after = r.wait(f'the election after epoch {off.epoch} is installed', successor, 1500, every=10)
        r.expect(after['rootEpoch'] == off.epoch + 1, 'exactly one handover')
        raw = json.loads(r.cast_run('abi-decode', ASSESSMENT, r.ureth(1, 'eth_call', [
            {'to': VR_REGISTRY, 'data': r.cast_run('calldata', 'lastAssessment()')}, 'latest']), '--json'))
        exists, assessment, _ = raw['data'] if isinstance(raw, dict) else raw
        stakes = {s['ident']: s['stake'] for s in self.seats.values()}
        old = tuple(reference.Seat(s['id'], stakes[s['id']], s['weight']) for s in before['seats'])
        decision, params = model_decision(old, assessment[-2], ident, exits)
        installed = {s['id']: s['weight'] for s in after['seats']}
        r.expect(exists and assessment[-1] == [EXCLUDED if s.identity == ident else 0 for s in old],
                 f'only identity {ident} left, and the reason is the evidence', str(assessment[-1]))
        r.expect(decision.departures == ((ident, 'excluded'),) and installed == {s.identity: s.weight for s in decision.seats},
                 'the reference model gives the same committee', str(installed))
        total = sum(s.weight for s in old)
        distance = reference.share_distance(old, decision.seats)
        r.expect(off.seat['weight'] <= params.turnover * total and distance <= params.distance,
                 'the change stays within the continuity share', f"{off.seat['weight']} of {total}, distance {float(distance):.3f}")
        seats = [dict(s, weight=installed[s['ident']]) for s in self.seats.values() if s['ident'] in installed]
        election = rec.deployment['election']
        frozen = frozen_members(r.view_text(election, MEMBERS, after['lastAssessment']['resultId']))
        trust = json.loads(rec.fetch('root1', 'q3', 'trust-base', '--root-rpc', rec.root_rpc, '--epoch', str(after['rootEpoch'])))
        conf = json.loads(rec.fetch('root1', 'q3', 'shard-conf', '--root-rpc', rec.root_rpc, '--epoch', str(after['shardEpoch'])))
        assert_weights(r, seats, frozen, trust, conf)
        (self.ev / f'{off.name}-departure.json').write_text(json.dumps(dict(before=before, after=after, assessment=assessment), indent=2))
        off.summary['distance'] = float(distance)
        return after

    def held_exit(self, off):
        """The operator's own claim anchors the closed term. Only the open case then keeps the exit back."""
        r, custody, lot = self.r, self.custody, f'[{off.lot}]'
        r.wait('the roots authorized the exit', lambda: self.read(custody, 'retirements(uint64,uint64)', off.seat['ident'], 1)[0], 600, every=5)
        home = self.rec.home(off.member, 'exit-operator')
        auth = vr_recover.authority_dir(r.gen, self.rec.compose, off.member)
        done = self.rec.cli(off.member, home, 'validator', 'claim', mounts=[(auth, '/home/authority:ro')], check=False)
        r.keep_redacted(self.ev / 'held-claim.log', done.stdout + done.stderr)
        r.expect(done.returncode != 0, 'the operator cannot take the stake out')
        r.wait('the closed term is anchored', lambda: not self.read(custody, 'lotUnanchoredTerms(uint256)', off.lot)[0], 60)
        self.reverts('EvidenceHoldPending()', custody, 'mature(uint256[])', lot, seconds=180)

    def settle(self, off):
        r = self.r
        r.expect('settled in 1 transactions' in self.rerun(off, 'settle', '--settle'), 'the restarted submitter settled the case')
        settled = self.snapshot(f'{off.name}-settled', off.case)
        r.expect('settled in 0 transactions' in self.rerun(off, 'again', '--settle') and self.nonce() == self.sent + 2,
                 'one submission and one settlement, a further run sends nothing')
        policy = dict(zip(s4_assert.POLICY_FIELDS, self.read(self.custody, 'policyTerms(bytes32)', off.assignment)))
        stake = off.seat['stake']
        want = s4_assert.expected_settlement(policy, [dict(initial=stake, remaining=stake, penalized=0, capBps=policy['lifetimeCapBps'])], stake)
        lot, before = settled['lots'][off.lot], off.before
        r.expect(want['debit'] > 0 and [lot[k] for k in ('initial', 'remaining', 'penalized', 'holds')] == [stake, stake - want['debit'], want['debit'], 0]
                 and settled['case'][4:8] == [want['budget'], want['debit'], 1, 1], 'the amount taken equals the independent calculation', str(want['debit']))
        r.expect([settled[k] - before[k] for k in ('reporter', 'treasury', 'credits', 'balance')]
                 == [want['bounty'], want['treasury'], want['debit'], 0], 'reward and treasury share add up to the amount taken',
                 f"{want['bounty']} + {want['treasury']}")
        r.expect(all(settled['lots'][n][k] == old[k] for n, old in before['lots'].items() if n != off.lot for k in ('initial', 'remaining', 'penalized')),
                 'no other stake changed')
        for pair in (off.statements, off.statements[::-1]):
            self.reverts('DuplicateOffence()', self.evidence, *self.seat_call(off, *pair))
        off.summary |= {k: str(want[k]) for k in ('debit', 'bounty', 'treasury')} | dict(settledBlock=settled['block'])
        self.claim(off, want['bounty'])

    def claim(self, off, bounty):
        r, custody = self.r, self.custody
        paid, held = r.balance(RECIPIENT, validator=1), r.balance(custody, validator=1)
        data = r.cast_run('calldata', 'claim(uint256,address)', str(bounty), RECIPIENT)
        key = (self.work / 'reporter.cred').read_text().strip()
        raw = r.cast_run('mktx', '--private-key', key, '--legacy', '--nonce', str(self.nonce()), '--gas-price', str(2 * int(r.call('eth_gasPrice'), 16)),
                         '--gas-limit', '200000', '--chain', str(r.chain_id), custody, data)
        tx = r.call('eth_sendRawTransaction', [raw])
        receipt = r.wait('the reporter\'s claim is mined', lambda: r.call('eth_getTransactionReceipt', [tx]), 120)
        r.expect(receipt['status'] == '0x1', 'the reporter claimed its reward', tx)
        r.expect_receipt_balance(RECIPIENT, receipt, paid + bounty, 'the reward arrived')
        r.expect_receipt_balance(custody, receipt, held - bounty, 'custody paid exactly the reward')
        pos_owner.expect_reverts(r, 'InsufficientCredit()', self.reporter, custody, 'claim(uint256,address)', 1, RECIPIENT, receipt=receipt)
        self.snapshot(f'{off.name}-claimed', off.case)

    def lost_result(self, member, before):
        """A result that names the member is open while its evidence is admitted."""
        r, election = self.r, self.rec.deployment['election']
        markers = [r.gen / f'validator{i}/root/vr-handoff.hold' for i in r.members()]
        for marker in markers:
            marker.touch(exist_ok=False)
        try:
            governed_rehearsal.election_work(r, REBOUND, self.ev / 'rebind.log')
            r.wait('the next result is open', lambda: self.read(election, 'openResult()')[0], 1500, every=5)
            result = self.word(election, 'openResult()')
            named = {m['stakingId'] for m in frozen_members(r.view_text(election, MEMBERS, result))}
            r.expect(named == {s['id'] for s in before['seats']} and not self.read(election, 'publication(bytes32)', result)[13],
                     'the held result names every present member and is not lost')
            off = self.offence(member, before['rootEpoch'])
            early = self.make(member, off.epoch, off.first - 1, 'early')
            self.reverts('RoundBeforeEpoch()', self.evidence, *self.seat_call(off, *sorted(early['statements'], key=lambda s: s['digest']),
                                                                              number=off.first - 1))
            self.admit(off)
            r.expect(self.word(self.custody, 'lastAckedAssignment()') == off.assignment and self.read(election, 'publication(bytes32)', result)[13] == 1,
                     'the admission made the held result lost, the committee is unchanged', result)
            r.wait('the roots closed the lost result', lambda: self.word(election, 'openResult()') != result, 600, every=5)
        finally:
            for marker in markers:
                marker.unlink(missing_ok=True)
        off.summary['lostResult'] = result
        return off, result

    def run(self):
        r = self.r
        self.fund_reporter()
        genesis = r.wait('the participant reads the acknowledged genesis', lambda: q if (q := quality(r))['acknowledged'] and q['caughtUp'] else None, 180)
        r.expect(genesis['rootEpoch'] == 1 and {s['id']: s['weight'] for s in genesis['seats']} == {s['ident']: s['weight'] for s in self.seats.values()},
                 'the genesis committee has the planned weights')
        total, first = sum(s['weight'] for s in self.seats.values()), self.seats[OFFENDERS[0]]
        r.expect(3 * (total - first['weight']) > 2 * total, 'the quorum holds without the first offender')
        began = time.monotonic()
        with Heads(r) as heads:
            pos_owner.retire(self.rec)
            off = self.offence(OFFENDERS[0], 1)
            r.expect(not int(self.word(self.rec.deployment['election'], 'openResult()'), 16), 'the evidence comes before the election')
            self.admit(off)
            second = self.depart(off, genesis, exits=((1, first['ident']),))
            self.held_exit(off)
            self.settle(off)
            self.reverts('RoundGateNotMet()', self.custody, 'mature(uint256[])', f'[{off.lot}]')
            other, lost = self.lost_result(OFFENDERS[1], second)
            third = self.depart(other, second)
            r.expect(third['lastAssessment']['resultId'] != lost, 'a new result replaced the lost one')
            self.settle(other)
            payee = self.seats[1]['payee']
            r.wait_receipt_block(r.funder_send(payee, 10 ** 18))
            receipt = governed_rehearsal.claim_rewards(self.rec, self.rec.home(1, 'reward-operator'), payee)
            stops = {case.seat['ident']: (case.assignment, case.progress) for case in (off, other)}
            replay = governed_rehearsal.replay_rewards(self.rec, receipt, self.funding, stops=stops)
            for case in (off, other):
                case.summary['rewardStop'] = replay['state']['stops'][case.seat['ident']]
            r.wait('custody applied every root record', lambda: self.read(self.custody, 'recordCursor()') == self.read(SEAL_REGISTRY, 'recordCount()'), 180)
        check_span(heads.samples, began, time.monotonic())
        gap, height = longest_gap(heads.samples)
        summary = dict(offences=[off.summary, other.summary], longestGapSeconds=round(gap, 1), stoodAt=height, samples=len(heads.samples))
        (self.ev / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
        r.expect(gap <= MAX_GAP, 'the network certified blocks throughout', f'longest gap {gap:.1f} s at block {height}')


def run(r):
    require_profile(r)
    Penalties(r).run()
