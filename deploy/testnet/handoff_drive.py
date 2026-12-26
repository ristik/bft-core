#!/usr/bin/env python3
"""One host command for a proof-of-stake handoff of a running package generation (owner decision 2026-11-12: an operator runs it when an election result is
reserved; no daemon yet, this is the core a later daemon calls).

    handoff_drive.py <generation> [<resultID>] --ubft UBFT [--cast CAST] [--restore-pin H4PIN] [--plan] [--min-window-rounds N] [--joiner STAKINGID=ENTITY ...]

This driver requires the earlier package's pos-deployment.json and pos-plan.json.
On revision 5 the roots order the election handoff themselves. The governed-removal,
governed-raise and governed-join rehearsals check that path. See OPERATOR.md 5b.
The earlier package uses these resumable steps:

  preflight    every entity service running, the roots of the committee being left at one epoch E (or the successor epoch, on a resume), the result Reserved, the
               reservation window (16,384 registry progress rounds, storage.ResultReservationLifetimeProgress) not about to lapse, the membership change classified
  trust-base   the root trust base of epoch E+1 over the elected members, each at the weight its frozen result records for it (the result's weight is the
               registry's committed weight: it is read, never assumed 1), signed in each member's root home; its epoch start is above the root's
               current round, with the rehearsal's 200000*(N-1) for epoch N as the floor (a numbering floor in the file: the install does not wait for that round)
  proposal     the EVM context, the election's proposal, each member's EVM possession proof made in its own signing authority, the candidate, each authority's
               sign-pop, assemble, submit-pops and finalize (skipped when the election already holds the publication), the published assignment
  propose      the roots' candidate, every successor entity's readiness receipt made by its own root, then `handoff_ops.py propose` (plan, intent, endorse) to the
               committee being left
  install      every root at once (#1080 latency), each only once it has verified evidence to install from: a root of the committee being left once it
               serves the new epoch's activation from its OWN committed state (q3/bundle), a joiner (or an old root without the commit) once a root that has
               already installed the epoch serves it. No root is stopped on elapsed time: without evidence it is left running and the step fails. Then each
               is stopped, its stores kept as root.pre-epoch-N and recreated with the install override (handoff.install_override); then the activation record
  advance      the shard configuration of the activated shard epoch published to network/handoff/, then every entity at once: authority advance-epoch and
               replace-session (a joiner: complete-enrollment and the restore of its shard node), shard started if it is not running. It starts as soon as
               the roots are installed: a shard cannot sign in the new epoch before its authority has advanced, so the new committee's first certificate
               and these checks no longer wait for each other. The authority is NEVER restarted or recreated
  verify       every elected root certifies at E+1 (waited for here, off the advance's path), every incumbent shard logged the activation, the result Acknowledged and the EVM block that acknowledged it, the served /api/v1/trustbases history verifying to E+1 (with
               --utb), blocks still produced, recordCursor == recordCount

Every step and sub-step is a row of <generation>/handoff/log.jsonl (event "drive", with the result and the target epoch; handoff_ops.py writes its plan/intent/
endorse rows to the same file). A second run continues after the last completed one. Nothing here reads a key: keys stay in the root homes (`ubft trust-base sign
--home`), the authorities (sockets) and the relayer's staged key copy (rehearse.Rehearsal.relayer).

Membership: the elected identities (frozenMembers of the result) map to entities by the genesis plan (identity k is entity k) and by --joiner STAKINGID=ENTITY
(or <generation>/handoff/joiners.json, {"<stakingId>": entity}). A joiner must have been prepared and started as a follower before the election; its trust base of epoch E+1 then already exists and is reused when it names exactly the elected roots. A retirement (an incumbent not elected) has
never been rehearsed on the package: the drive refuses it unless --allow-unrehearsed-retirement.

Unattended use (handoff_auto.py, a timer): --only-if-members 1,2,3,4 drives a result only when its elected committee is exactly those entities (exit 4,
SKIPPED, before any step otherwise), so a join or a retirement stays an operator act. A drive holds <generation>/handoff/drive.lock for its whole run; a
second drive started meanwhile exits 5 (BUSY) and changes nothing. --funder DIR (keystore.json, password) pays the owner's gas top-up from an operator
account instead of the generation's funder account (funder-secrets/). Never from the faucet account: its nonces belong to the public faucet's signer (bft-core#1287).
"""
import compose_guard
import service_lifecycle
import argparse
import concurrent.futures
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

import handoff
import handoff_ops
import operator_rpc
import rehearse
import remote_entity

JOINER_READY_SECONDS = 120   # bft-core#1086 PR 2: how long the propose step waits for a joiner's image and staged-committee connections before it fails unendorsed
JOINER_FIRST_SECONDS = 180   # how long the incumbents wait for the joiners' installs (bft-core#1082) before the step fails with them still running
INSTALL_GATE_SECONDS = 120  # how long a root waits for verified evidence of the activation before the install step fails closed: the root is left
                            # running, never stopped without evidence it can install from (bft-core#1080, astra on #1084)
LIFETIME = 16384            # storage.ResultReservationLifetimeProgress: a result not prepared within this many registry progress rounds is rejected by the roots
MIN_WINDOW_ROUNDS = 1800    # default margin: the steps up to the Prepare take ~10 min; at ~2 rounds/s this is ~15 min
ZERO = '0x' + '00' * 32
STEPS = ('preflight', 'trust-base', 'proposal', 'propose', 'install', 'advance', 'verify')
WINDOW_STEPS = frozenset(('trust-base', 'proposal', 'propose'))   # the steps before the Prepare: the window must still be open for them
OPERATOR = ('--operator-socket', '/authority/operator.sock', '--operator-credential', '/authority/operator.cred')


class Refused(RuntimeError):
    """The drive will not continue: the reason is for the operator (a lapsing window, an unrehearsed change, a state it cannot explain)."""


# --- pure helpers (unit tested) --------------------------------------------------------------------------------------------------
def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def epoch_start(target, root_round, previous_start=0):
    """The trust base's epoch start: the rehearsal's 200000*(target-1) on a young network, else the next 100000 boundary at least 100000 above the root's round,
    and always above the previous trust base's start (research note gap (c): a running network is past the hard-coded value)."""
    start = max(200000 * (target - 1), (root_round // 100000 + 2) * 100000)
    while start <= previous_start:
        start += 100000
    return start


def window(reserved_at, progress, rate=None):
    """(rounds left before the roots reject the result, seconds left at `rate` rounds/s or None)."""
    left = reserved_at + LIFETIME - progress
    return left, (left / rate if rate and rate > 0 else None)


def classify(current, successor):
    """'no-change' | 'join' | 'retire' | 'mixed' for the sets of entities of the committee being left and of the elected one."""
    current, successor = set(current), set(successor)
    if current == successor:
        return 'no-change'
    if current < successor:
        return 'join'
    if successor < current:
        return 'retire'
    return 'mixed'


def frozen_members(text):
    """The frozen members of `cast abi-decode frozenMembers(bytes32)((uint64,uint64,uint64,uint64,bytes32)[])`: stakingId, generation, weight (the
    registry's committed weight q) and raw weight, in the result's order. The weight is what the member's bond covers: the successor trust base (root
    weight) and the EVM validator's stake must both be it (the coupling checks equal weights), so nothing here may assume 1."""
    rows = []
    for m in re.finditer(r'\((\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*0x([0-9a-fA-F]*)\)', text):
        rows.append({'stakingId': int(m.group(1)), 'generation': int(m.group(2)), 'weight': int(m.group(3)), 'raw': int(m.group(4)), 'bindingHash': m.group(5)})
    if not rows:
        raise ValueError(f'no frozen members in {text[:200]!r}')
    return rows


def frozen_ids(text):
    """The staking ids of `cast abi-decode frozenMembers(...)` output, sorted."""
    return sorted({m['stakingId'] for m in frozen_members(text)})


def root_weights(entities, weights):
    """The `--root-weights` list of the elected entities, in `entities` order: each entity's frozen weight, never an assumed 1."""
    missing = [e for e in entities if e not in weights]
    if missing:
        raise ValueError(f'entities {missing} have no frozen weight')
    bad = [e for e in entities if int(weights[e]) < 1]
    if bad:
        raise ValueError(f'entities {bad} have a weight below 1')
    return ','.join(str(int(weights[e])) for e in entities)


def identity_entities(plan, joiners):
    """{stakingId: entity}: identity k of the genesis plan is entity k (generate.py writes them in order), joiners as given."""
    found = {int(ident['stakingId']): k for k, ident in enumerate(plan['identities'], 1)}
    for ident, entity in joiners.items():
        found[int(ident)] = int(entity)
    return found


class Journal:
    """The drive's rows in handoff/log.jsonl for one (result, target): which steps and sub-steps are done. Rows of other drives and of handoff_ops are ignored."""

    def __init__(self, path, result=None, target=None, echo=lambda line: print(f'{now()} {line}', flush=True)):
        self.path, self.result, self.target, self.echo = Path(path), result, target, echo

    def rows(self):
        if not self.path.is_file():
            return []
        out = []
        for line in self.path.read_text().splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict) and row.get('event') == 'drive':
                out.append(row)
        return out

    def mine(self):
        return [r for r in self.rows() if r.get('result') == self.result and r.get('target') == self.target]

    def last_drive(self):
        """(result, target) of the newest drive row that is not a finished drive, or None: a resume picks it up even once the election has moved on."""
        rows = self.rows()
        finished = {(r['result'], r['target']) for r in rows if (r.get('step') == 'verify' and r.get('status') == 'done' and not r.get('sub')) or r.get('status') == 'abandoned'}
        for row in reversed(rows):
            key = (row.get('result'), row.get('target'))
            if key not in finished:
                return key
        return None

    def done(self, step, sub=None):
        return any(r.get('step') == step and r.get('sub') == sub and r.get('status') == 'done' for r in self.mine())

    def value(self, step, key, sub=None):
        for r in reversed(self.mine()):
            if r.get('step') == step and r.get('sub') == sub and key in r:
                return r[key]
        return None

    def write(self, step, status, sub=None, **detail):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        row = {'event': 'drive', 'time': now(), 'result': self.result, 'target': self.target, 'step': step, 'status': status, **({'sub': sub} if sub else {}), **detail}
        with self.path.open('a') as f:
            f.write(json.dumps(row, sort_keys=True) + '\n')
        return row

    def run(self, step, fn, sub=None):
        """Run `fn` once for (step, sub): skipped when the journal has it done; timed; a failure is recorded and raised. Returns fn's detail dict (or the recorded one)."""
        label = step + (f' {sub}' if sub else '')
        if self.done(step, sub):
            self.echo(f'skip  {label} (done in an earlier run)')
            return None
        self.write(step, 'start', sub)
        self.echo(f'start {label}')
        started = time.monotonic()
        try:
            detail = fn() or {}
        except Exception as error:
            seconds = round(time.monotonic() - started, 1)
            self.write(step, 'fail', sub, seconds=seconds, error=str(error)[-800:])
            self.echo(f'FAIL  {label} after {seconds} s: {error}')
            raise
        seconds = round(time.monotonic() - started, 1)
        self.write(step, 'done', sub, seconds=seconds, **detail)
        self.echo(f'done  {label} in {seconds} s' + (f' {json.dumps(detail, sort_keys=True)}' if detail else ''))
        return detail


def parallel(jobs):
    """Run the callables of `jobs` ({key: fn}) at once and wait for every one; the first failure (in key order) is raised once all have finished, so no job
    is left running behind a failed step. Returns {key: result}."""
    if not jobs:
        return {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        futures = {key: pool.submit(fn) for key, fn in jobs.items()}
    failed = [f.exception() for _, f in sorted(futures.items()) if f.exception() is not None]
    if failed:
        raise failed[0]
    return {key: f.result() for key, f in futures.items()}


def norm_hex(value):
    """A hex string as the comparisons use it: lower case, without 0x; '' for anything else."""
    return value.lower().removeprefix('0x') if isinstance(value, str) else ''


def binding_refusal(mine, reference, epoch, promoted, expect):
    """Why joiner health report `mine` is not evidence about the intended node under the intended assignment, or None (https://github.com/ristik/bft-core/issues/1057). `reference` is a host incumbent's report (validator 1), `expect` what the drive expects: nodeId
    (the joiner's registered EVM node id), bodyId (the activation body of `epoch`, from the roots' activation record) and, after the election,
    sigKey (the key the installed shard configuration names for the joiner). Checked:
      - the report is about the expected node, of the incumbent's network, partition and shard;
      - the expected handoff is in the node's verified activation history at `epoch` (a later epoch counts only with it in its ancestry), and
        that history agrees with the incumbent's on every epoch both hold;
      - after the election: the node's installed configuration is the incumbent's (shard epoch and configuration hash) and names it, with the
        expected key.
    This decides only whether the drive may call the join complete; the node's role and its signing authority decide what it signs."""
    mb, rb = (mine or {}).get('binding'), (reference or {}).get('binding')
    if not isinstance(mb, dict) or not isinstance(rb, dict):
        return 'no binding in the health report'
    if not expect or not expect.get('nodeId') or mb.get('nodeId') != expect['nodeId']:
        return f"the report is about node {mb.get('nodeId')}, not {(expect or {}).get('nodeId')}"
    for key in ('networkId', 'partitionId', 'shardId'):
        if mb.get(key) is None or mb.get(key) != rb.get(key):
            return f'{key} {mb.get(key)} is not the incumbent\'s {rb.get(key)}'
    mine_h = {e.get('epoch'): norm_hex(e.get('bodyId')) for e in mb.get('history') or []}
    ref_h = {e.get('epoch'): norm_hex(e.get('bodyId')) for e in rb.get('history') or []}
    want = norm_hex(expect.get('bodyId'))
    if not want or mine_h.get(epoch) != want:
        return f'the expected activation {want or "?"} of epoch {epoch} is not in the node\'s verified history ({mine_h.get(epoch) or "absent"})'
    if any(ref_h[e] != body for e, body in mine_h.items() if e in ref_h):
        return 'the node\'s verified history differs from the incumbent\'s'
    if promoted:
        if mb.get('member') is not True:
            return 'the installed configuration does not name the node'
        if not norm_hex(expect.get('sigKey')) or norm_hex(mb.get('sigKey')) != norm_hex(expect.get('sigKey')):
            return f"the installed configuration names key {mb.get('sigKey')} for it, not {expect.get('sigKey')}"
        if not mb.get('shardConfHash') or (mb.get('shardEpoch'), norm_hex(mb.get('shardConfHash'))) != (rb.get('shardEpoch'), norm_hex(rb.get('shardConfHash'))):
            return (f"installed configuration {mb.get('shardEpoch')}/{mb.get('shardConfHash')} is not the incumbent's "
                    f"{rb.get('shardEpoch')}/{rb.get('shardConfHash')}")
    return None


def expectation_complete(expect, promoted):
    """Whether a binding expectation has every value binding_refusal needs (an incomplete one is derived again, not kept)."""
    return bool(expect and expect.get('nodeId') and expect.get('bodyId') and (not promoted or expect.get('sigKey')))


def follower_ready(mine, reference, epoch, promoted, expect=None, later=None):
    """A follower's own report, compared with an incumbent's. Before the election (promoted False) the joiner is a non-active follower by
    design: it must have installed the current epoch's activation (roleEpoch >= epoch), with either role, and follow the incumbents' certified
    progress. After it (promoted True) its role must be active at the target epoch. Either way its execution recovery must be explicitly
    ready (missing or empty is not ready) and its certified (admitted) round within two of the incumbent's, never ahead by more."""
    if mine.get('executionRecovery') != 'ready':
        return False
    if (mine.get('roleEpoch') or 0) < epoch or mine.get('role') not in ('active', 'follower'):
        return False
    if promoted and mine.get('role') != 'active':
        return False
    # A member admits the very certificates the incumbent admits (one per shard round), so a joiner that follows differs from it only by
    # a certificate in delivery. What the drive sees differs more: the joiner's report comes through its agent (seconds; on the
    # 2026-11-14 gate run ~4.5 s, three rounds at ~1.5 s per round, bft-core#1061), read after the incumbent's. So the incumbent is read
    # before (`reference`) and after (`later`) the joiner's report: in step, the joiner's round lies in that bracket, give or take the one
    # certificate in delivery at either edge. Without `later` the bracket is the one reading.
    have, low = mine.get('lastUCRound') or 0, reference.get('lastUCRound') or 0
    high = max(low, (later or reference).get('lastUCRound') or 0)
    if not (have > 0 and low - 1 <= have <= high + 1):
        return False
    # progress alone is not completion: the report must be about the intended node and assignment (bft-core#1057); without an
    # expectation this is only the progress predicate
    return expect is None or binding_refusal(mine, reference, epoch, promoted, expect) is None


# --- the drive -------------------------------------------------------------------------------------------------------------------
class Drive(rehearse.Rehearsal):
    """The rehearsal's primitives (gateway calls, exec in a service, one-shot node containers, the relayer, the scrubbed log) on a generation in service."""
    remote, require, allow_excluding = {}, frozenset(), False   # set by __init__ (remote_entity.load): defaults for a Drive made without it

    cold_restore = False   # set by __init__: the explicit cold bootstrap (wipe, pin, replay) instead of the follower

    def __init__(self, generation, cast, ubft, restore_pin=None, joiners=None, require=(), allow_excluding=False, funder=None, cold_restore=False):
        generation = Path(generation).resolve()
        self.cold_restore = cold_restore
        self.funder = Path(funder).resolve() if funder else None
        super().__init__(generation, generation / 'handoff' / 'drive', cast)
        self.ubft, self.restore_pin = Path(ubft).resolve(), (Path(restore_pin).resolve() if restore_pin else None)
        # entities on another machine (remote_entity.py register): their per-entity steps run through the laptop's agent
        self.remote = remote_entity.load(self.gen)
        docker = handoff_ops.DockerTransport(self.gen)
        self.n = max(docker.entities + list(self.remote))   # every entity of the generation, a prepared joiner's (local or remote) included
        self.joiner_map = dict(joiners or {})
        saved = self.gen / 'handoff' / 'joiners.json'
        if saved.is_file():
            self.joiner_map = {**json.loads(saved.read_text()), **self.joiner_map}
        self.transport = remote_entity.EntityTransport(docker, self.remote)
        self.docker = docker
        self.require, self.allow_excluding = set(require or ()), allow_excluding
        self.net, self.work = self.gen / 'network', self.gen / 'network' / 'handoff'
        self.deployment = json.loads((self.net / 'pos-deployment.json').read_text())
        self.election, self.custody = self.deployment['election'], self.deployment['custody']
        self.root_rpc, self.shard_rpc = operator_rpc.common_urls(handoff_ops.load_compose(self.gen))
        self.old, self.new = [], []   # entities of the committee being left / elected
        self.weights = {}             # entity -> its frozen weight in the result (the registry's committed q), from the result's frozenMembers

    def funder_dir(self):
        """--funder, or else the generation's funder account (generate.py: funder-secrets/). Never the faucet account (bft-core#1287)."""
        directory = self.funder or self.gen / 'funder-secrets'
        if not (directory / 'keystore.json').is_file():
            raise Refused(f'no funder account at {directory}: pass --funder DIR (the faucet account\'s nonces belong to the faucet signer alone)')
        return directory

    def fund(self, to, wei):
        """A value transfer from the --funder account (an operator keystore), or else from the generation's funder account."""
        directory = self.funder_dir()
        sender = funder_address(directory)
        nonce = int(self.call('eth_getTransactionCount', [sender, 'pending']), 16)
        raw = self.cast_run('mktx', '--keystore', str(directory / 'keystore.json'), '--password-file', str(directory / 'password'), '--legacy', '--nonce', str(nonce),
                            '--gas-price', str(int(self.call('eth_gasPrice'), 16)), '--gas-limit', '21000', '--chain', str(self.chain_id), '--value', str(wei), to)
        sent = self.call('eth_sendRawTransaction', [raw])
        receipt = self.wait(f'the funding of {to} is mined', lambda: self.call('eth_getTransactionReceipt', [sent]), 180)
        self.expect(receipt['status'] == '0x1', f'{wei} wei reach {to} from the funder account {sender}', sent)

    def evh(self):
        path = self.evidence / f'epoch{self.target}'
        path.mkdir(parents=True, exist_ok=True)
        return path

    def restore_body_ids(self):
        """`<epoch>=<V3 body id>` of every activated epoch 2..target: the drive's own activation records, and for an epoch a drive did not install (an earlier
        rehearse run, a manual handoff) the record read from root 1 (`q3-activation`)."""
        found = {}
        for path in sorted(self.evidence.glob('epoch*/activation-record-*.json')):
            record = json.loads(path.read_text())
            found[record['epoch']] = record['v3BodyId']
        for epoch in range(2, self.target + 1):
            if epoch not in found:
                self.exec_in('root1', 'ubft', 'root', 'handoff', 'q3-activation', '--root-rpc', self.root_rpc, '--epoch', str(epoch), '--out', '/tmp/drive-activation.json')
                found[epoch] = json.loads(self.exec_in('root1', 'cat', '/tmp/drive-activation.json'))['v3BodyId']
        return ','.join(f'{e}={found[e]}' for e in sorted(found))

    def scrub(self, text, patterns=False):
        """rehearse's scrub, with the secret scan retried: on a live generation the shard's archive renames its `.writing-*` files while the scan walks it, and
        a vanished file fails the scan (fail-closed: the line is withheld)."""
        for _ in range(5):
            out = super().scrub(text, patterns)
            if not out.startswith('[output withheld: the secret scan failed'):
                return out
            self.rescan()
            time.sleep(0.2)
        return out

    def host_ubft(self, *args):
        """rehearse's host_ubft without its per-call 'ok' line (the drive calls it dozens of times)."""
        run = subprocess.run([str(self.ubft), *map(str, args)], text=True, capture_output=True)
        if run.returncode:
            raise rehearse.Failure(f'ubft {" ".join(map(str, args[:4]))}: exit {run.returncode}: {run.stderr.strip()[-500:]}')
        return run.stdout

    # --- reads ---
    def running(self):
        """The running services of the generation's Compose project, and those of every remote entity whose agent answers."""
        out = set(self.compose('ps', '--services', '--status', 'running').split())
        for remote in self.remote.values():
            try:
                out |= remote.running()
            except remote_entity.AgentError as error:
                self.say(f'  remote entity {remote.entity}: {error}')
        return out

    def pending_remote(self):
        """Remote entities prepared for a join (their delegation admitted, their authority at the successor scope) but not yet members, read from the
        registry NOW (a join's prepare may have changed it since this drive started). A record that cannot be read refuses the drive (fail closed)."""
        try:
            states = remote_entity.fresh_states(self.gen)
        except remote_entity.RegistryError as error:
            raise Refused(f'the remote joiners\' registry cannot be read: {error}; a result that leaves a prepared joiner out cannot be ruled out') from None
        return {i for i, state in states.items() if state in ('preparing', 'prepared')}   # preparing: its authority may already run at the successor scope

    def root_info(self, i):
        status, body = self.transport.post(i, '/api/v1/q3/signers', b'{}')
        if status != 200:
            raise Refused(f'root {i} /api/v1/q3/signers: {status} {body[:200]!r}')
        return json.loads(body)

    def root_node_id(self, i):
        if i in self.remote:
            return self.remote[i].root_node_id
        return self.host_ubft('node-id', '--home', self.gen / f'validator{i}' / 'root').strip().splitlines()[-1]

    def evm_node_id(self, i):
        if i in self.remote:
            return self.remote[i].evm_node_id
        command = handoff_ops.load_compose(self.gen)['services'][f'authority{i}']['entrypoint']
        return command[command.index('--node-id') + 1]

    def node_info(self, i):
        return self.remote[i].node_info_path() if i in self.remote else self.gen / f'validator{i}' / 'root' / 'node-info.json'

    def progress(self):
        return self.view(self.REGISTRY, 'progress()(uint64)')[0]

    def result_words(self, result):
        return rehearse.pos_reject.words(self.call('eth_call', [{'to': self.election, 'data': self.cast_run('calldata', 'result(bytes32)', result)}, 'latest']))

    def published(self, result, block='latest'):
        raw = self.call('eth_call', [{'to': self.election, 'data': self.cast_run('calldata', 'publication(bytes32)', result)}, block])
        return int(raw[2 + 64 * 10:2 + 64 * 11], 16) == 1

    def open_result(self):
        out = self.view_text(self.election, 'openResult()(bytes32)').strip()
        return None if out == ZERO else out

    def trust_base_file(self, epoch):
        return self.net / ('trust-base.json' if epoch == 1 else f'handoff/trust-base-epoch{epoch}.json')

    def committee_of(self, trust_base):
        """The entities whose root node id the trust base names."""
        named = {node['nodeId'] for node in json.loads(trust_base.read_text())['rootNodes']}
        return sorted(i for i in range(1, self.n + 1) if self.root_node_id(i) in named)

    def rate(self, seconds=6):
        first, t0 = self.progress(), time.monotonic()
        time.sleep(seconds)
        return (self.progress() - first) / (time.monotonic() - t0)

    def check_window(self, result, minimum):
        state, _, attempt, reserved_at = self.result_words(result)[:4]
        progress, rate = self.progress(), self.rate()
        left, seconds = window(reserved_at, progress, rate)
        eta = f'~{seconds / 60:.0f} min' if seconds is not None else 'unknown time'
        self.say(f'  window: reserved at progress {reserved_at}, now {progress} ({rate:.2f} rounds/s): {left} rounds left, {eta}')
        if state != rehearse.RESULT_RESERVED:
            raise Refused(f'result {result} is not Reserved (state {state}): it was acknowledged or closed; nothing to drive')
        if left < minimum:
            raise Refused(f'the reservation window is about to lapse: {left} rounds left (< {minimum}, {eta}); the roots reject the result at progress '
                          f'{reserved_at + LIFETIME}. Let it be rejected and drive the next result')
        return {'reservedAt': reserved_at, 'progress': progress, 'roundsLeft': left, 'rate': round(rate, 2), 'electionAttempt': attempt}

    # --- the plan ---
    def plan(self, result_arg, journal):
        """Target epoch, result, committees and the kind of change, from the chain and the roots (and the journal on a resume)."""
        running = self.running()
        epochs = {}
        pending = {i for i, r in self.remote.items() if r.state != 'member'}   # a remote follower's root is at no epoch of the committee
        for i in range(1, self.n + 1):
            if f'root{i}' in running and i not in pending:
                try:
                    epochs[i] = self.root_info(i).get('epoch')
                except (Refused, handoff_ops.HandoffError, ValueError):
                    epochs[i] = None
        resume = journal.last_drive()
        if resume and (result_arg is None or resume[0] == result_arg):
            result, target = resume
            journal.result, journal.target = resume
            if not journal.done('propose') and self.result_words(result)[0] != rehearse.RESULT_RESERVED:
                # the window lapsed (or the result was closed) before the Prepare: that drive is over, the next result is a new one
                journal.write('drive', 'abandoned', state=self.result_words(result)[0])
                self.say(f'  the unfinished drive of {result} to epoch {target} is abandoned: the result is no longer Reserved')
                return self.plan(result_arg if result_arg != result else None, journal)
            self.say(f'  resuming the drive of {result} to epoch {target} (handoff/log.jsonl)')
        else:
            result, target = result_arg or self.open_result(), None
            if result_arg and self.open_result() not in (result_arg, None):
                raise Refused(f'the open result is {self.open_result()}, not {result_arg}')
        if result is None:
            raise Refused('the election has no open result, and handoff/log.jsonl has no unfinished drive')
        known = sorted(e for e in epochs.values() if e is not None)
        if not known:
            raise Refused('no root answers /api/v1/q3/signers')
        if target is None:
            if len(set(known)) != 1:
                raise Refused(f'the roots are at different epochs {epochs} and the journal has no drive to resume')
            target = known[0] + 1
        self.target = target
        old_tb = self.trust_base_file(target - 1)
        if not old_tb.is_file():
            raise Refused(f'{old_tb} is missing: the epoch-{target - 1} trust base is not where the package keeps it')
        self.old = self.committee_of(old_tb)
        members = self.view_text(self.election, 'frozenMembers(bytes32)((uint64,uint64,uint64,uint64,bytes32)[])', result)
        rows = frozen_members(members)
        ids = sorted(m['stakingId'] for m in rows)
        mapping = identity_entities(json.loads((self.net / 'pos-plan.json').read_text()), self.joiner_map)
        unknown = [x for x in ids if x not in mapping]
        if unknown:
            raise Refused(f'elected identities {unknown} map to no entity: pass --joiner STAKINGID=ENTITY for a joiner prepared with pos_join/joiner.py')
        self.new = sorted(mapping[x] for x in ids)
        self.weights = {mapping[m['stakingId']]: m['weight'] for m in rows}
        kind = classify(self.old, self.new)
        self.joiners = set(self.new) - set(self.old)
        left_out = sorted((self.require | (self.pending_remote() if not self.allow_excluding else set())) - set(self.new))
        if left_out:
            raise Refused(f'the result {result} elects {self.new} and leaves out entity {left_out}, '
                          + ('which --require-member names' if set(left_out) <= self.require else 'a remote joiner prepared for this join (its authority is at the scope of '
                             'the next epoch: driving this result moves the epoch past it)')
                          + '. Let it lapse, or rerun with --allow-excluding-joiner if the join is abandoned')
        return {'result': result, 'target': target, 'epochs': epochs, 'old': self.old, 'new': self.new, 'kind': kind, 'electedIds': ids,
                'weights': {str(i): self.weights[i] for i in self.new}, 'totalWeight': sum(self.weights[i] for i in self.new)}

    # --- steps ---
    def step_preflight(self, info, minimum, allow_retire):
        if info['kind'] == 'mixed':
            raise Refused(f'the election replaces members ({info["old"]} -> {info["new"]}): a join and a retirement in one handoff were never rehearsed')
        if info['kind'] == 'retire' and not allow_retire:
            raise Refused(f'retirement {sorted(set(info["old"]) - set(info["new"]))}: a handoff without an incumbent was never rehearsed on the package '
                          '(research note section 3, retirement 3); rerun with --allow-unrehearsed-retirement to drive it anyway')
        running = self.running()
        # once proposed, a root or shard may be down mid-install or mid-advance (the steps start them again); an authority never is (its key is only in memory)
        roles = ('pod', 'authority', 'ureth') if info['proposed'] else ('pod', 'root', 'shard', 'authority', 'ureth')
        needed = {f'{role}{i}' for i in set(info['old']) | set(info['new']) for role in roles}
        if not needed <= running:
            raise Refused(f'entity services not running: {sorted(needed - running)}')
        for i in (self.joiners if not info['proposed'] else ()):   # once proposed, the joiner's root has installed the new epoch: it is no follower any more
            status, body = self.transport.post(i, '/api/v1/q3/status', b'{}')
            if status != 200 or json.loads(body).get('follower') is not True:
                raise Refused(f'joiner entity {i}: its root is not a follower ({status} {body[:200]!r}); start it as pos_join.py part 3 does')
        detail = {'kind': info['kind'], 'old': info['old'], 'new': info['new'], 'electedIds': info['electedIds']}
        if not info['proposed']:
            detail |= self.check_window(info['result'], minimum)
        return detail

    def step_trust_base(self, result):
        detail = self.ensure_trust_base()
        (self.work / f'result-epoch-{self.target}.txt').write_text(result + '\n')
        return detail

    def ensure_trust_base(self):
        """handoff/trust-base-epoch<target>.json over self.new at their frozen weights, signed by every member in its own root home (a remote member on its
        machine). A file that names the elected roots at those weights and carries every signature is reused: a remote joiner's was made when it was prepared, and
        its authority started at that scope. A file at other stakes is refused, not silently reused: a unit-weight trust base over a weighted result would
        authorise a committee the candidate and the shard configuration disagree with."""
        self.work.mkdir(parents=True, exist_ok=True)
        path = self.work / f'trust-base-epoch{self.target}.json'
        want = {self.root_node_id(i) for i in self.new}
        if path.is_file():
            named = {node['nodeId'] for node in json.loads(path.read_text())['rootNodes']}
            if named != want:
                raise Refused(f'{path} exists and names other roots than the elected ones; move it aside to regenerate')
            # a trust base made before the result (a joiner's, or an earlier unit-weight one) carries no weights: its stakes must be the elected ones
            stakes = {node['nodeId']: node.get('stake', 1) for node in json.loads(path.read_text())['rootNodes']}
            wrong = {i: (stakes[self.root_node_id(i)], self.weights[i]) for i in self.new if stakes[self.root_node_id(i)] != self.weights[i]}
            if wrong:
                raise Refused(f'{path} names the elected roots at weights {wrong} (stake, elected) but the result elects them at '
                              f'{root_weights(self.new, self.weights)}: it was made before this result; regenerate it with `trust-base generate --root-weights`')
            signed = json.loads(path.read_text()).get('signatures') or {}
            if len(signed) >= len(want):
                return {'reused': str(path), 'epochStartRound': json.loads(path.read_text()).get('epochStartRound')}
        else:
            previous = json.loads(self.trust_base_file(self.target - 1).read_text())
            start = epoch_start(self.target, self.root_info(self.old[0])['round'], previous.get('epochStartRound', 0))
            self.host_ubft('trust-base', 'generate', '--home', self.work, '--network-id', str(previous['networkId']), '--epoch', str(self.target), '--epoch-start', str(start),
                           '--previous-trust-base', self.trust_base_file(self.target - 1), '--root-weights', root_weights(self.new, self.weights),
                           '--output-file-name', path.name, *[x for i in self.new for x in ('--node-info', self.node_info(i))])
        signed = set((json.loads(path.read_text()).get('signatures') or {}))
        for i in sorted(self.new, key=lambda i: i in self.remote):   # the host's roots first: the laptop gets the file once, signs last
            if self.root_node_id(i) in signed:
                continue
            if i in self.remote:
                self.remote[i].sign_trust_base(path)
            else:
                self.host_ubft('trust-base', 'sign', '--home', self.gen / f'validator{i}' / 'root', '--trust-base', path)
        tb = json.loads(path.read_text())
        return {'file': str(path), 'epochStartRound': tb.get('epochStartRound'), 'signatures': len(tb.get('signatures') or {})}

    def assignment(self, tag, result, reserved, evm_pops=None):
        """rehearse.build_assignment over the elected entities (it numbers the entities 1..n)."""
        work = self.work
        self.exec_in('root1', 'ubft', 'root', 'handoff', 'evm-context', '--root-rpc', self.root_rpc, '--out', '/tmp/context.json')
        context = work / f'{tag}-context.json'
        context.write_text(self.exec_in('root1', 'cat', '/tmp/context.json'))
        # the relayer resolves the incumbent committee's node ids too (a retiring member is in K but not elected): every entity of old and new is named,
        # the possession proofs below are made by the elected ones only
        ids = {i: (self.root_node_id(i), self.evm_node_id(i)) for i in sorted(set(self.old) | set(self.new))}
        subprocess.run(['chown', '-R', '10001:10001', str(work)], check=True)
        args = ['pos-relayer', 'proposal', *(['--reserved'] if reserved else []), '--eth-rpc', 'http://ureth1:8545', '--pos-deployment', '/deployment.json',
                '--context', f'/work/{tag}-context.json', '--result-id', result, '--node-ids', ','.join(f'{r},{e}' for r, e in ids.values()),
                '--trust-base', '/trust-base.json', '--out-dir', f'/work/{tag}-proposal']
        if evm_pops:
            args += ['--evm-pops', f'/work/{evm_pops}']
        run = self.node_run(args, [f'{work}:/work', f'{self.net / "pos-deployment.json"}:/deployment.json:ro', f'{self.trust_base_file(self.target - 1)}:/trust-base.json:ro'])
        self.expect(run.returncode == 0, f'{tag}: pos-relayer proposal', run.stderr.strip()[-500:])
        proposal = work / f'{tag}-proposal'
        pops = []
        for i, (_, evm) in ((i, ids[i]) for i in self.new):
            if i in self.remote:
                (work / f'{tag}-pop-{i}.json').write_text(self.remote[i].evm_pop(context, proposal / 'validators.json', proposal / 'identities.json'))
                pops.append(str(work / f'{tag}-pop-{i}.json'))
                continue
            auth = self.gen / f'validator{i}' / 'auth'
            for name, source in (('context.json', context), ('validators.json', proposal / 'validators.json'), ('identities.json', proposal / 'identities.json')):
                shutil.copy(source, auth / name)
                os.chown(auth / name, 10001, 10001)
            out = self.exec_in(f'authority{i}', 'ubft', 'root', 'handoff', 'evm-pop', '--context', '/authority/context.json', '--validators', '/authority/validators.json',
                               '--identities', '/authority/identities.json', '--node-id', evm, '--authority-socket', '/authority/operator.sock',
                               '--authority-credential', '/authority/operator.cred')
            (work / f'{tag}-pop-{i}.json').write_text(out)
            pops.append(str(work / f'{tag}-pop-{i}.json'))
        assignment = work / f'{tag}-assignment.json'
        self.host_ubft('root', 'handoff', 'evm-assemble', '--context', context, '--validators', proposal / 'validators.json', '--identities', proposal / 'identities.json',
                       '--authorization', proposal / 'authorization.json', '--pops', ','.join(pops), '--bindings', proposal / 'bindings.json',
                       *(['--evm-pops', proposal / 'evm-pops.json'] if evm_pops else []), '--out', assignment)
        return assignment, proposal, context

    def step_proposal(self, result):
        """rehearse.pos_proposal steps 2-4 over the elected entities; the submission is skipped when the election already holds the publication (a resume, or the
        next attempt after a lapse: the proofs bind the attempt, so they are made again, the publication stays)."""
        tb = self.work / f'trust-base-epoch{self.target}.json'
        assignment, proposal, context = self.assignment('reserved', result, True)
        attempt = (proposal / 'attempt.txt').read_text().strip()
        self.host_ubft('pos-relayer', 'candidate', '--context', context, '--assignment', assignment, '--next-trust-base', tb, '--out', self.work / 'candidate.hex')
        collected = []
        for i in self.new:
            if i in self.remote:
                (self.work / f'evmpop-{i}.json').write_text(self.remote[i].sign_pop(self.work / 'candidate.hex', attempt))
                collected += ['--pop', self.work / f'evmpop-{i}.json']
                continue
            auth = self.gen / f'validator{i}' / 'auth'
            for name, source in (('candidate.hex', self.work / 'candidate.hex'), ('pos-deployment.json', self.net / 'pos-deployment.json')):
                shutil.copy(source, auth / name)
                os.chown(auth / name, 10001, 10001)
            self.exec_in(f'authority{i}', 'ubft', 'pos-relayer', 'sign-pop', '--candidate', '/authority/candidate.hex', '--pos-deployment', '/authority/pos-deployment.json',
                         '--attempt', attempt, '--authority-socket', '/authority/operator.sock', '--authority-credential', '/authority/operator.cred', '--out', '/authority/evmpop.json')
            shutil.copy(auth / 'evmpop.json', self.work / f'evmpop-{i}.json')
            collected += ['--pop', self.work / f'evmpop-{i}.json']
        self.host_ubft('pos-relayer', 'assemble', '--candidate', self.work / 'candidate.hex', '--pos-deployment', self.net / 'pos-deployment.json', '--attempt', attempt,
                       *collected, '--out', self.work / 'evm-pops-collected.json')
        submitted = False
        if not self.published(result):
            identity = json.loads((self.net / 'pos-plan.json').read_text())['identities'][0]
            if self.balance(identity['owner']) < 10 ** 17:
                self.say(f'  funding the owner of identity {identity["stakingId"]} with 1 UCT for gas ({"operator account" if self.funder else "funder account"})')
                self.fund(identity['owner'], 10 ** 18)
            owner_key = self.gen / self.manifest['pos']['owner_keys'] / f'identity-{identity["stakingId"]}' / 'owner.key'
            subprocess.run(['chown', '-R', '10001:10001', str(self.work)], check=True)
            for step, extra in (('submit-pops', ['--evm-pops', '/work/evm-pops-collected.json']), ('finalize', [])):
                status, out = self.relayer(owner_key, step, '--result-id', result, *extra, mounts=[f'{self.work}:/work:ro'])
                self.expect(status == 0, f'pos-relayer tx {step}', out.strip()[-500:])
            receipt = self.relayer_receipt(out, 'finalizeCandidate')
            self.expect(self.published(result, receipt['blockNumber']), 'the result is published (the election holds the proofs)')
            submitted = True
        published, _, _ = self.assignment('published', result, False, 'evm-pops-collected.json')
        self.expect(published.stat().st_size > 0, 'the published assignment is written', str(published))
        lines = [f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(self.work)}' for p in sorted(self.work.rglob('*'))
                 if p.is_file() and p.suffix in ('.json', '.hex', '.txt')]
        (self.evh() / 'sha256.txt').write_text('\n'.join(lines) + '\n')
        # the election's attempt (attempt.txt) and the root's handoff attempt are different counters: the root's is what the proofs bind (popContext)
        return {'electionAttempt': int(attempt), 'rootAttempt': self.context_attempt(), 'submitted': submitted}

    def context_attempt(self):
        self.exec_in('root1', 'ubft', 'root', 'handoff', 'evm-context', '--root-rpc', self.root_rpc, '--out', '/tmp/drive-context.json')
        return json.loads(self.exec_in('root1', 'cat', '/tmp/drive-context.json'))['attempt']

    def candidate(self):
        """rehearse.pos_candidate over the successor entities: the candidate from root 1, a readiness receipt from each elected entity's own root."""
        work = self.work
        subprocess.run(['chmod', '-R', 'a+rX', str(work)], check=True)
        self.exec_in('root1', 'rm', '-rf', '/tmp/candidate')
        self.exec_in('root1', 'ubft', 'root', 'handoff', 'q3-candidate', '--next-trust-base', f'/network/handoff/trust-base-epoch{self.target}.json',
                     '--next-evm-assignment', '/network/handoff/published-assignment.json', '--root-rpc', self.root_rpc, '--out-dir', '/tmp/candidate')
        for name in ('candidate.cbor', 'config.json', 'v3-body-id.txt', 'root-weights.json', 'evm-weights.json'):
            (work / name).write_bytes(self.exec_in('root1', 'cat', f'/tmp/candidate/{name}', binary=True))
        subprocess.run(['chmod', '-R', 'a+rX', str(work)], check=True)
        config = json.loads((work / 'config.json').read_text())
        self.expect(config.get('signingScheme') == 2, 'the candidate selects signing scheme 2', str(config)[:200])
        genesis = self.call('eth_getBlockByNumber', ['0x0', False])['hash']
        spec = json.loads((self.net / 'genesis.json').read_text())['alloc']
        code = {k.lower().removeprefix('0x'): v for k, v in spec.items()}[self.REGISTRY.lower().removeprefix('0x')]['code']
        code_hash = hashlib.sha256(bytes.fromhex(code.removeprefix('0x'))).hexdigest()
        receipts = []
        # the host entities' receipts first: each readiness stages the candidate in that entity's shard node, whose archive server then admits the
        # joiner the candidate names (activePeers.Stage, shard_node_run.go). Only then can a remote joiner's shard node restore from those replicas
        # (before, they refuse a non-member: run of 2026-11-13 00:35, "unavailable from both replicas"); its catch-up comes next, then its receipt
        late = sorted(self.joiners & set(self.remote))
        for i in [j for j in self.new if j not in late] + late:
            if i in late:
                self.catch_up_remote(i)
            if i in self.remote:
                (work / f'receipt-{i}.json').write_text(self.remote[i].readiness(work / 'candidate.cbor', genesis, code_hash))
                receipts.append(str(work / f'receipt-{i}.json'))
                continue
            self.exec_in(f'root{i}', 'ubft', 'root', 'handoff', 'q3-readiness', '--candidate', '/network/handoff/candidate.cbor', '--key-conf', '/state/keys.json',
                         '--root-rpc', self.root_rpc, '--shard-rpc', self.shard_rpc, '--eth-url', f'http://ureth{i}:8545', '--engine-url', f'http://ureth{i}:8551',
                         '--jwt-secret', '/jwt/jwt.hex', '--execution-genesis-hash', genesis, '--execution-code-hash', code_hash, '--out', '/tmp/receipt.json')
            (work / f'receipt-{i}.json').write_text(self.exec_in(f'root{i}', 'cat', '/tmp/receipt.json'))
            receipts.append(str(work / f'receipt-{i}.json'))
        return receipts

    def catch_up_remote(self, i, root=True):
        """A remote joiner's root started at the genesis trust base and, as a non-member, receives no consensus traffic: on a network past its first handoff it
        stays at epoch 1, and its readiness is refused ("the candidate is not the next epoch of this chain"). Its install restart to the CURRENT epoch makes it
        fetch and verify every activation bundle from the incumbents (installQ3Epochs; it stays a follower), so that the candidate is its next epoch."""
        current = self.target - 1
        epoch = self.follower_epoch(i)
        if epoch is not None and epoch > current:
            raise Refused(f'the joiner\'s root {i} is at epoch {epoch}, past the epoch {current} being left')
        if epoch != current and not root:
            self.say(f'  remote joiner {i}: its root is at epoch {epoch}: left to the join drive (a follower root fetches the records an install needs only '
                     'once a staged candidate names it, after q3-candidate)')
        elif epoch != current:
            self.say(f'  remote joiner {i}: its root is at epoch {epoch}; install restart to epoch {current} (activation bundles from the incumbents)')
            self.remote[i].install_root(current)
            self.wait(f'the joiner\'s root {i} installed epoch {current}', lambda: self.follower_epoch(i) == current, 300)
        if current >= 3 and self.remote[i].info.get('shardCaughtUp') != current:
            # the shard node's own follower installs epoch 2 and then needs the terminal records of the previous EVM configuration, which a staging-only node
            # has in neither journal nor archive: its verified history stays at epoch 2 and its stage of the candidate is refused. Restored from a survivor's
            # pin of the CURRENT epoch, its history tip is that epoch (the restore after its enrollment repeats this at the new epoch).
            if self.cold_restore:
                self.say(f'  remote joiner {i}: its shard node is restored at epoch {current} before its readiness (--cold-restore)')
                target, self.target = self.target, current
                try:
                    self.restore_remote(i, follow=False)
                finally:
                    self.target = target
            else:
                # the root-free follower (--follow-source) installs every activation from the incumbents' mirrors and executes the certified blocks
                # from their archives: nothing is emptied, pinned or replayed here
                self.follow_joiner(i, current, promoted=False)   # before the election: following the current epoch, not active
            self.remote[i].info['shardCaughtUp'] = current
            self.remote[i].save()

    def q3_status(self, i):
        """Root i's q3/status answer, or None while it does not answer."""
        try:
            status, body = self.transport.post(i, '/api/v1/q3/status', b'{}')
            return json.loads(body) if status == 200 else None
        except (handoff_ops.HandoffError, ValueError):
            return None

    def follower_epoch(self, i):
        """The installed epoch of a root that holds no quorum certificate (a follower: q3/signers answers 422), from q3/status: for an image that reports its
        in-process switch (bft-core#1086) only a published one (handoff.status_epoch), never a raw activeEpoch."""
        try:
            status, body = self.transport.post(i, '/api/v1/q3/status', b'{}')
            return handoff.status_epoch(json.loads(body)) if status == 200 else None
        except (handoff_ops.HandoffError, ValueError):
            return None

    def incumbent_switched(self, i):
        """bft-core#1086 PR 2: whether incumbent root i switched into the target in process at its own commit (waited for as handoff.awaits_switch says). One
        that did is installed, without waiting for the joiners: nothing of it restarts. The outcome is kept for install_root. A root whose status does not
        answer here is not waited for: it takes the joiner-first restart path, through the same gate."""
        status = self.q3_status(i)
        wait = handoff.awaits_switch(status, True) if status is not None else None
        switch = handoff.switched_in_process(lambda: self.q3_status(i), self.target, wait=wait) if wait is not None else None
        if not hasattr(self, 'switch_seen'):
            self.switch_seen = {}
        self.switch_seen[i] = switch
        return switch is not None

    def staged_committee_connected(self, i):
        """bft-core#1086 PR 2 (#1082): joiner i's own view of the staged successor's committee: every other member connected (handoff.staged_connected).
        An unavailable or malformed answer is not connected."""
        try:
            status, body = self.transport.post(i, '/api/v1/committee', b'{}')
            return status == 200 and handoff.staged_connected(json.loads(body), self.target)
        except (handoff_ops.HandoffError, ValueError):
            return False

    def joiner_ready(self, i):
        """One probe of joiner i's readiness to be endorsed into the successor: 'legacy' for a well-formed status of an image that does not acquire (installed
        first across a restart, as before), 'connected' for an acquiring image whose staged committee is all connected, None otherwise (asked again)."""
        capability = handoff.joiner_capability(self.q3_status(i))
        if capability == 'legacy':
            return 'legacy'
        if capability == 'acquires' and self.staged_committee_connected(i):
            return 'connected'
        return None

    def await_joiners_connected(self):
        """bft-core#1086 PR 2 (#1082, #1088): a joiner whose image switches in process is not installed before the incumbents any more: it switches into the
        successor at its first messages. So before the plan is endorsed (after which the commit follows in a few rounds), each such joiner must hold
        connections to the whole staged committee; behind NAT, only its own dials reach the others. Fail closed (astra on #1133): an unavailable or malformed
        status or committee view is asked again within JOINER_READY_SECONDS, never taken for an older image; a joiner whose image and readiness are not
        established by then leaves the handoff unendorsed. Only a well-formed status of an image that does not acquire takes the joiner-first restart path."""
        for i in sorted(set(self.new) - set(self.old)):
            try:
                how = self.wait(f'joiner root {i}: its image and its connections to the staged committee of epoch {self.target} (bft-core#1082)',
                                lambda i=i: self.joiner_ready(i), JOINER_READY_SECONDS, every=0.5)
            except rehearse.Failure as error:
                raise rehearse.Failure(f'joiner root {i} is not ready to be endorsed into epoch {self.target}: the handoff is left unendorsed: '
                                       f'{str(error)[-300:]}') from None
            if how == 'legacy':
                self.say(f'  joiner root {i} does not switch in process: it is installed first, across a restart (bft-core#1082)')

    def step_propose(self, result, journal):
        recorded = journal.value('proposal', 'rootAttempt')
        current = self.context_attempt()
        if recorded is not None and current != recorded:
            # the possession proofs bind the attempt: a lapsed or aborted attempt needs them made again (rehearse.pos_abort's resubmit=False path)
            self.say(f'  the roots plan attempt {current}, the proofs were made for {recorded}: making them again')
            journal.write('proposal', 'redo', rootAttemptWas=recorded, rootAttemptNow=current)
            journal.write('proposal', 'done', **self.step_proposal(result))
        receipts = self.candidate()
        self.await_joiners_connected()   # bft-core#1086 PR 2: before the endorsements, a switch-aware joiner holds its staged committee's connections
        log = self.gen / 'handoff' / 'log.jsonl'
        run = subprocess.run([sys.executable, str(Path(__file__).resolve().parent / 'handoff_ops.py'), 'propose', str(self.gen), '--ubft', str(self.ubft),
                              '--next-trust-base', str(self.work / f'trust-base-epoch{self.target}.json'), '--next-evm-assignment', str(self.work / 'published-assignment.json'),
                              '--readiness-receipts', ','.join(receipts), '--committee', ','.join(map(str, self.old))], text=True, capture_output=True)
        self.keep_redacted(self.evh() / 'propose.log', run.stdout + run.stderr)
        if run.returncode:
            raise rehearse.Failure('handoff_ops.py propose: ' + (run.stdout + run.stderr).strip()[-600:])
        accepted = int(run.stdout.strip().splitlines()[-1].split()[1])
        # handoff_ops.py exits 0 only when the endorsers' weight reaches the incumbent committee's threshold: a count of roots says nothing
        self.say(f'  a quorum of weight endorsed the one plan: {accepted} of the {len(self.old)} roots')
        for path in sorted(self.work.glob('receipt-*.json')) + [self.work / 'candidate.cbor', self.work / 'config.json', self.work / 'v3-body-id.txt']:
            shutil.copy(path, self.evh() / path.name)
        shutil.copy(log, self.evh() / 'log.jsonl')
        return {'endorsed': accepted, 'of': len(self.old), 'v3BodyId': (self.work / 'v3-body-id.txt').read_text().strip()}

    def install_root(self, i, files, base):
        """rehearse.pos_install for one root: stop, keep the stores (once), recreate with the install flag, wait for its listener."""
        # bft-core#1086: a root that reports a switch state is installed only once it is published Running or Following in the target, never from an
        # epoch it shows while Switching or Faulted; one that reports none (an older image) is judged by its committed certificate as before
        status = self.q3_status(i)
        complete = handoff.switch_complete(status, self.target)
        if complete:
            return handoff.installed_result(status, self.target)
        if complete is None and self.root_epoch(i, self.transport) == self.target:
            return {'already': True}
        # bft-core#1086: a root of the committee being left (staying or leaving) switches into the epoch inside its process at its own commit; with PR 2 a
        # joiner or follower switches too, from an activation a root peer serves. Only one that does not (an older image, a faulted switch, no evidence)
        # is restarted. An incumbent step_install has already waited for is not waited for again.
        seen = getattr(self, 'switch_seen', {})
        if i in seen:
            switch = seen.pop(i)
        else:
            wait = handoff.awaits_switch(status, i in self.old)
            switch = handoff.switched_in_process(lambda: self.q3_status(i), self.target, wait=wait) if wait is not None else None
        if switch is not None:
            return {'already': True, 'inProcess': True, 'switchMs': switch.get('tookMs')}
        service_lifecycle.compose_run(self.gen, 'stop', f'root{i}', extra_files=base, check=True)
        state, backup = self.gen / f'validator{i}' / 'root', self.gen / f'validator{i}' / f'root.pre-epoch-{self.target}'
        if not backup.exists():
            # copied under a temporary name and renamed when complete: an interrupted copy is never taken for the rollback copy
            partial = backup.with_name(backup.name + '.partial')
            if partial.exists():
                shutil.rmtree(partial)
            subprocess.run(['cp', '-a', str(state), str(partial)], check=True)
            os.rename(partial, backup)
        run = service_lifecycle.compose_run(self.gen, 'up', '-d', '--no-deps', '--force-recreate', f'root{i}', extra_files=files, check=False)
        self.expect(run.returncode == 0, f'root {i} recreated with the install flag', run.stderr.strip()[-400:])
        self.wait(f'root {i} listens again', lambda: self.root_listens(i, self.transport), 120, every=0.2)
        return {'backup': str(backup)}

    def serves_own_activation(self, i):
        """Whether root i serves the target epoch's activation bundle from its own state (q3/bundle: the committed checkpoint into the epoch, or the bundle
        it staged at its install). A root restarted before it holds it has to fetch it from a peer that does (bft-core#1080)."""
        status, _ = self.transport.post(i, '/api/v1/q3/bundle', json.dumps({'epoch': self.target}).encode())
        return status == 200

    def installed_source(self, i, installed):
        """A root other than i that has completed its install of the target epoch in this drive (`installed`, journal rows) and serves the activation
        (q3/bundle: the bundle its install journal staged and verified), or None. It is never stopped again by this drive, so it stays the source
        that a root without the commit installs from."""
        for j in sorted(set(installed) - {i}):
            if self.serves_own_activation(j):
                return j
        return None

    def running_source(self, candidates):
        """An old root that has not been stopped yet and serves the activation from its own committed state, or None. The drive keeps every old
        root running until the joiners have installed (step_install), so it stays the joiners' source while they do."""
        for j in sorted(candidates):
            if self.serves_own_activation(j):
                return j
        return None

    def await_install_evidence(self, i, installed, running_sources=None):
        """The install gate (bft-core#1080; astra on #1084: fail closed, never on elapsed time). Root i is stopped only when it can install from
        verified, retained evidence of the activation:
          - a root of the committee being left that serves the activation from its OWN committed state (it holds the commit, and its stores keep it
            across the restart). Stopping it earlier would take it out of the old committee while that committee may still have the commit to make;
          - otherwise (a joiner, or an old root that has not committed it) only once a root that has already installed the epoch serves it.
        Without either within INSTALL_GATE_SECONDS the root is left running and the step fails: an old committee with no commit is never dismantled
        into installers that nobody can serve."""
        own = i in self.old
        def ready():
            if own and self.serves_own_activation(i):
                return 'own'
            source = self.installed_source(i, installed())
            if source is None and running_sources is not None:
                source = self.running_source(running_sources())
                return f'root{source} (running)' if source is not None else None
            return f'root{source}' if source is not None else None
        try:
            return self.wait(f'root {i} has verified evidence of epoch {self.target} to install from', ready, INSTALL_GATE_SECONDS, every=0.2)
        except rehearse.Failure as error:
            raise rehearse.Failure(f'root {i} is left running: neither it nor an installed root serves the activation of epoch {self.target} '
                                   f'(the handoff is not committed, or no root installed it yet): {str(error)[-300:]}') from None

    def install_one(self, journal, i, files, base, source):
        if i in self.remote:
            return journal.run('install', lambda: {**(self.remote[i].install_root(self.target) or {}), 'evidence': source}, sub=f'root{i}')
        return journal.run('install', lambda: {**self.install_root(i, files, base), 'evidence': source}, sub=f'root{i}')

    def committee_connected(self, i):
        """Root i's own view of its committee (bft-core#1082, POST /api/v1/committee): a member of the target epoch, connected to every other
        member. A joiner behind NAT is reachable only over connections it opened, so this is its readiness to lead and to collect votes."""
        status, body = self.transport.post(i, '/api/v1/committee', b'{}')
        if status != 200:
            return None
        view = json.loads(body)
        return view if view.get('epoch') == self.target and view.get('member') and not view.get('missing') else None

    def step_install(self, journal):
        override = self.gen / f'compose.install-epoch-{self.target}.json'
        if not override.exists():
            override.write_text(json.dumps(handoff.install_override(handoff_ops.load_compose(self.gen), self.target), indent=1) + '\n')
        # the override files, not a `-p`/`-f` argv prefix: compose_guard builds that from the generation and these files
        base = handoff_ops.overrides(self.gen)
        files = base + [override]
        roots = sorted(set(self.old) | set(self.new))
        def installed():
            return {j for j in roots if journal.done('install', f'root{j}')}
        # bft-core#1082: the joiners install FIRST, from an old root that holds the commit and is not stopped until they are done, so a joiner is up
        # (keeping its committee connected: it dials the others itself) before the incumbents restart into the new epoch and its first rounds
        # can reach it. Installed after them, a joiner behind NAT came up after those rounds, and its leader slots timed out (2 x 10 s on staging).
        joiners = sorted(set(self.new) - set(self.old))
        # each joiner's outcome: None while it installs, True once installed, False when it failed; the incumbents restart only once every
        # joiner installed (astra on #1088): a failed or slow joiner leaves them, and so the joiner's source, running, and the step fails
        outcome = {j: (True if journal.done('install', f'root{j}') else None) for j in joiners}
        settled = threading.Condition()
        def joiner_outcome(j, ok):
            with settled:
                outcome[j] = ok
                settled.notify_all()
        def joiners_installed():
            with settled:
                settled.wait_for(lambda: all(v is not None for v in outcome.values()) or False in outcome.values(), timeout=JOINER_FIRST_SECONDS)
                failed = sorted(j for j, v in outcome.items() if v is False)
                running = sorted(j for j, v in outcome.items() if v is None)
            if failed or running:
                why = f'the install of joiner root(s) {failed} failed' if failed else f'joiner root(s) {running} did not install within {JOINER_FIRST_SECONDS} s'
                raise rehearse.Failure(f'{why}: the incumbents are left running (they are its source of the activation and its committee); '
                                       f'inspect the joiner, then run the drive again')
        def install(i):
            # sequential installs cost ~2.5 s per root before the new committee's first leader (the lowest node id) was up; at once they cost one restart
            if journal.done('install', f'root{i}'):
                return journal.run('install', lambda: {}, sub=f'root{i}')   # skipped, echoed
            if i in joiners:
                ok = False
                try:
                    source = self.await_install_evidence(i, installed, running_sources=lambda: set(self.old) - installed())
                    result = self.install_one(journal, i, files, base, source)
                    ok = True
                    return result
                finally:
                    joiner_outcome(i, ok)
            source = self.await_install_evidence(i, installed)
            if not self.incumbent_switched(i):
                joiners_installed()   # bft-core#1082: never restart an incumbent before the joiners are up
            return self.install_one(journal, i, files, base, source)
        parallel({i: (lambda i=i: install(i)) for i in roots})
        for i in sorted(set(roots) - set(self.new)):   # a leaver installs the epoch (it holds the commit) but certifies nothing in it: it is a follower there
            self.wait(f'the leaving root {i} installed epoch {self.target}', lambda i=i: self.follower_epoch(i) == self.target or self.root_epoch(i, self.transport) == self.target, 300, every=0.5)
        self.exec_in('root1', 'ubft', 'root', 'handoff', 'q3-activation', '--root-rpc', self.root_rpc, '--epoch', str(self.target), '--out', '/tmp/activation.json')
        record = json.loads(self.exec_in('root1', 'cat', '/tmp/activation.json'))
        (self.evh() / f'activation-record-{self.target}.json').write_text(json.dumps(record, indent=1) + '\n')
        self.expect(record.get('epoch') == self.target and record.get('signingScheme') == 2, f'the activation record is epoch {self.target} under scheme 2', str(record)[:200])
        self.expect(record.get('v3BodyId') == (self.work / 'v3-body-id.txt').read_text().strip(), 'the activation record names the candidate\'s V3 body id')
        return {'activationRound': record['activationRound'], 'v3BodyId': record['v3BodyId']}

    def shard_logged_activation(self, i):
        logs = self.remote[i].logs(f'shard{i}') if i in self.remote else self.compose('logs', '--no-color', '--since', '30m', f'shard{i}', check=False)
        return any('"message":"handoff activated"' in line and f'"rootEpoch":{self.target},' in line for line in logs.splitlines())

    def authority_status(self, i):
        """`signing-authority status` of entity i (its enrollment: rootEpoch, shardEpoch, enrollmentComplete, generation, faulted, keyLost)."""
        return json.loads(self.exec_in(f'authority{i}', 'ubft', 'signing-authority', 'status', *OPERATOR))

    def keep_credential(self, i):
        """The entity's client credential before the switch, kept once as client.cred.pre-epoch-N (never overwritten: a rerun after the replace-session would
        otherwise keep the NEW session's credential under the old name)."""
        auth = self.gen / f'validator{i}' / 'auth'
        kept = auth / 'client' / f'client.cred.pre-epoch-{self.target}'
        if kept.exists():
            return
        tmp = auth / 'client' / f'.client.cred.pre-epoch-{self.target}.tmp'
        shutil.copy(auth / 'client' / 'client.cred', tmp)
        os.chmod(tmp, 0o600)
        os.chown(tmp, 10001, 10001)
        os.rename(tmp, kept)

    def advance_entity(self, i, shard_epoch, journal):
        """Entity i's switch as sub-steps (advance/entity<i>/...), each resumable. The authority refuses a repeated advance (signingauthority/advance.go), so its
        status is read first and an advance it already holds is not sent again; replace-session may be repeated (the newest session wins). The shard node
        keeps running through every authority order (phase 2): an order fences its session and the node reads the replaced credential in-process
        (service.ReloadingClient); the last sub-step only starts a node that is not running."""
        unit = f'entity{i}'
        if i in self.remote:
            return self.advance_remote(i, shard_epoch, journal)
        def stop():
            pass   # phase 2: authority orders no longer stop the shard node (it follows the session replacement in-process)
        def advanced(status):
            return status.get('rootEpoch') == self.target and status.get('shardEpoch') == shard_epoch
        def healthy(status):
            if status.get('faulted') or status.get('keyLost'):
                raise Refused(f'authority {i} reports faulted={status.get("faulted")} keyLost={status.get("keyLost")}: stop and inspect it; the drive will not continue')
            return status
        if i in self.joiners:
            def enroll():
                status = healthy(self.authority_status(i))
                if status.get('enrollmentComplete') and status.get('shardEpoch') == shard_epoch:
                    return {'already': True, 'generation': status.get('generation')}
                stop()
                self.exec_in(f'authority{i}', 'ubft', 'signing-authority', 'complete-enrollment', *OPERATOR, '--shard-conf', f'/network/handoff/shard-conf-{shard_epoch}.json')
                return {'generation': self.authority_status(i).get('generation')}
            journal.run('advance', enroll, sub=f'{unit}/complete-enrollment')
            def session():
                stop()
                self.exec_in(f'authority{i}', 'ubft', 'signing-authority', 'replace-session', *OPERATOR, '--out', '/authority/client/client.cred')
                return {'generation': self.authority_status(i).get('generation')}
            journal.run('advance', session, sub=f'{unit}/replace-session')
            if self.cold_restore:
                journal.run('advance', lambda: self.restore_joiner(i) or {}, sub=f'{unit}/restore')   # empties and restores its shard node (rehearse)
            else:
                journal.run('advance', lambda: self.follow_joiner(i, self.target, promoted=True) or {}, sub=f'{unit}/follow')   # the same follower, started again on its retained state
            return {'joiner': True}
        if healthy(self.authority_status(i)).get('lineagePinned'):
            # bft-core#1085: the authority verifies the activation itself from its pinned lineage, and the one operation also issues the next
            # session as needed. A rerun also reports a deliberate alternate session held for this scope.
            def proof():
                status = self.authority_status(i)
                self.keep_credential(i)
                # from the lineage tip on, and always the target's: a resume after the authority accepted it (its tip already the target) replays
                # it, a no-op that lets the one operation repair the session and credential (astra on #1087)
                files = self.activation_bundles(min(status.get('lineageEpoch') or 1, self.target - 1))
                report = json.loads(self.exec_in(f'authority{i}', 'ubft', 'signing-authority', 'advance-with-proof', *OPERATOR,
                                                 *[a for f in files for a in ('--proof', f'/network/handoff/{f.name}')],
                                                 '--out', '/authority/client/client.cred', '--client-socket', '/authority/client/client.sock'))
                status = healthy(self.authority_status(i))
                self.expect(not report.get('retired') and advanced(status), f'authority {i} verified and holds root epoch {self.target} and shard epoch {shard_epoch}',
                            str(report)[:300])
                detail = {'generation': status.get('generation'), 'steps': len(report.get('steps') or []), 'sessionIssued': report.get('sessionIssued')}
                if report.get('activeAlternate'):
                    detail['activeAlternate'] = report['activeAlternate']
                return detail
            journal.run('advance', proof, sub=f'{unit}/advance-with-proof')
            journal.run('advance', lambda: self.compose('start', f'shard{i}') and {}, sub=f'{unit}/shard-start')
            return {'proof': True}
        def advance():
            status = healthy(self.authority_status(i))
            if advanced(status):
                return {'already': True, 'generation': status.get('generation')}
            stop()
            self.keep_credential(i)
            self.exec_in(f'authority{i}', 'ubft', 'signing-authority', 'advance-epoch', *OPERATOR, '--trust-base', f'/network/handoff/trust-base-epoch{self.target}.json',
                         '--shard-conf', f'/network/handoff/shard-conf-{shard_epoch}.json')
            return {'generation': self.authority_status(i).get('generation')}
        journal.run('advance', advance, sub=f'{unit}/advance-epoch')
        def session():
            status = healthy(self.authority_status(i))
            self.expect(advanced(status), f'authority {i} holds root epoch {self.target} and shard epoch {shard_epoch} before its new session', str(status)[:200])
            stop()
            self.exec_in(f'authority{i}', 'ubft', 'signing-authority', 'replace-session', *OPERATOR, '--out', '/authority/client/client.cred')
            return {'generation': self.authority_status(i).get('generation')}
        journal.run('advance', session, sub=f'{unit}/replace-session')
        journal.run('advance', lambda: self.compose('start', f'shard{i}') and {}, sub=f'{unit}/shard-start')
        return {}

    def advance_remote(self, i, shard_epoch, journal):
        """advance_entity for an entity on another machine: the same sub-steps and status checks, each order run there by its agent (remote_joiner.py)."""
        remote, unit = self.remote[i], f'entity{i}'
        conf = self.work / f'shard-conf-{shard_epoch}.json'
        remote.put({f'handoff/{conf.name}': conf, f'handoff/trust-base-epoch{self.target}.json': self.work / f'trust-base-epoch{self.target}.json'})
        def healthy(status):
            if status.get('faulted') or status.get('keyLost'):
                raise Refused(f'authority {i} (laptop) reports faulted={status.get("faulted")} keyLost={status.get("keyLost")}: stop and inspect it')
            return status
        def advanced(status):
            return status.get('rootEpoch') == self.target and status.get('shardEpoch') == shard_epoch
        if i in self.joiners:
            def enroll():
                status = healthy(remote.authority_status())
                if status.get('enrollmentComplete') and status.get('shardEpoch') == shard_epoch:
                    return {'already': True, 'generation': status.get('generation')}
                remote.authority_step('complete-enrollment', self.target, shard_epoch)
                return {'generation': remote.authority_status().get('generation')}
            journal.run('advance', enroll, sub=f'{unit}/complete-enrollment')
            def session():
                remote.authority_step('replace-session', self.target, shard_epoch)
                return {'generation': remote.authority_status().get('generation')}
            journal.run('advance', session, sub=f'{unit}/replace-session')
            if self.cold_restore:
                journal.run('advance', lambda: self.restore_remote(i) or {}, sub=f'{unit}/restore')
            else:
                journal.run('advance', lambda: self.follow_joiner(i, self.target, promoted=True) or {}, sub=f'{unit}/follow')
            return {'joiner': True, 'remote': True}
        if healthy(remote.authority_status()).get('lineagePinned'):
            def proof():   # bft-core#1085, as for a host entity: the laptop's authority verifies the bundles itself
                files = self.activation_bundles(min(remote.authority_status().get('lineageEpoch') or 1, self.target - 1))   # the target's always (a resume replays it)
                remote.put({f'handoff/{f.name}': f for f in files})
                report = remote.authority_step('advance-with-proof', self.target, shard_epoch)
                status = healthy(remote.authority_status())
                self.expect(advanced(status), f'authority {i} (laptop) verified and holds root epoch {self.target} and shard epoch {shard_epoch}', str(report)[:300])
                detail = {'generation': status.get('generation')}
                if report.get('activeAlternate'):
                    detail['activeAlternate'] = report['activeAlternate']
                return detail
            journal.run('advance', proof, sub=f'{unit}/advance-with-proof')
            journal.run('advance', lambda: remote.authority_step('shard-start', self.target, shard_epoch) and {}, sub=f'{unit}/shard-start')
            return {'remote': True, 'proof': True}
        def advance():
            status = healthy(remote.authority_status())
            if advanced(status):
                return {'already': True, 'generation': status.get('generation')}
            remote.authority_step('advance-epoch', self.target, shard_epoch)   # the laptop keeps client.cred.pre-epoch-N once, then advances
            return {'generation': remote.authority_status().get('generation')}
        journal.run('advance', advance, sub=f'{unit}/advance-epoch')
        def session():
            status = healthy(remote.authority_status())
            self.expect(advanced(status), f'authority {i} (laptop) holds root epoch {self.target} and shard epoch {shard_epoch} before its new session', str(status)[:200])
            remote.authority_step('replace-session', self.target, shard_epoch)
            return {'generation': remote.authority_status().get('generation')}
        journal.run('advance', session, sub=f'{unit}/replace-session')
        journal.run('advance', lambda: remote.authority_step('shard-start', self.target, shard_epoch) and {}, sub=f'{unit}/shard-start')
        return {'remote': True}

    def step_advance(self, journal):
        # the roots have installed (step install): the activation is verified and committed, and the EVM shard has been frozen since the Prepare, so
        # nothing is left for an authority to sign in the old epoch. The new committee's first certificate is NOT waited for: until an authority has
        # advanced, its shard can sign nothing in the new epoch (signing-context-mismatch), so waiting here only adds to the block gap.
        self.expect(journal.done('install'), f'every root installed epoch {self.target}')
        shard_epoch = journal.value('advance', 'shardEpoch', sub='shard-conf') or self.successor_shard_epoch()
        def publish():
            self.exec_in('root1', 'ubft', 'q3', 'shard-conf', '--root-rpc', self.root_rpc, '--epoch', str(shard_epoch), '--out', '/tmp/shard-conf.json')
            conf = json.loads(self.exec_in('root1', 'cat', '/tmp/shard-conf.json'))
            self.expect(conf.get('epoch') == shard_epoch and conf.get('partitionId') == 8, f'a root holds the EVM shard configuration of epoch {shard_epoch}', str(conf)[:200])
            tmp = self.work / f'.shard-conf-{shard_epoch}.json.tmp'   # atomic: a reader of network/handoff never sees a partial file (#996)
            tmp.write_text(json.dumps(conf, indent=1) + '\n')
            os.chmod(tmp, 0o644)
            os.replace(tmp, self.work / f'shard-conf-{shard_epoch}.json')
            subprocess.run(['chmod', '-R', 'a+rX', str(self.work)], check=True)
            return {'shardEpoch': shard_epoch}
        journal.run('advance', publish, sub='shard-conf')
        # every entity at once: each order touches only that entity's authority and shard (~2 s each, which in turn were the tail of the block gap)
        parallel({i: (lambda i=i: journal.run('advance', lambda: self.advance_entity(i, shard_epoch, journal), sub=f'entity{i}')) for i in self.new})
        return {'shardEpoch': shard_epoch}

    def follow_joiner(self, i, epoch, promoted):
        """Idempotent replacement of the joiner restores (phase 1 follower). The joiner's shard node runs as a root-free follower from its
        provisioning on (--follow-source): it installs each activation from the incumbents' mirrors and executes the certified blocks from their
        archives, and the completed activation naming it publishes its role as active in the same process. This only (re)starts the shard
        container on its RETAINED state (an authority order stops it) and waits until the node itself reports ready (follower_ready): before
        the election (promoted False) caught up in the current epoch as a follower, after it (promoted True) active at the target epoch.
        Nothing is emptied, pinned or replayed, and a timeout is a failure, never a restore.

        Not yet the hot-promotion latency objective: an authority order still stops and restarts the shard process (state kept)."""
        remote = self.remote.get(i)
        if remote is not None:
            if f'shard{i}' not in remote.running():
                remote.authority_step('shard-start', self.target, 0)
        else:
            self.compose('start', f'shard{i}')
        self.wait_ready(i, epoch, promoted, 'no restore')

    def wait_ready(self, i, epoch, promoted, how):
        """Wait until joiner i's shard node itself reports follower_ready (its /api/v1/health against validator 1's): the one completion check of
        the follower path and of the explicit cold restore alike; a timeout is a failure."""
        remote = self.remote.get(i)
        health = (lambda: remote.status().get('shardHealth')) if remote is not None else (lambda: self.docker.shard_health(i))
        expected = {}
        def ready():
            reference, mine, later = self.docker.shard_health(1), health(), self.docker.shard_health(1)   # the joiner's read bracketed
            if not mine or not reference or not later:
                self.say(f'  joiner {i}: shard health not readable yet')
                return False
            if not expectation_complete(expected, promoted):
                # derived again on every poll until complete: a transient failure (the roots' activation record not readable yet, the
                # installed configuration not written yet) is retried, never cached
                expected.clear()
                expected.update(self.binding_expectation(i, epoch, promoted, reference))
            refusal = binding_refusal(mine, reference, epoch, promoted, expected)
            self.say(f'  joiner {i}: role {mine.get("role")} at epoch {mine.get("roleEpoch")}, recovery {mine.get("executionRecovery")}, '
                     f'certified round {mine.get("lastUCRound")} (validator 1 {reference.get("lastUCRound")}..{(later or {}).get("lastUCRound")}), '
                     f'binding {refusal or "ok"}')
            return follower_ready(mine, reference, epoch, promoted, expected, later)
        what = 'active at epoch %d' % epoch if promoted else 'following epoch %d' % epoch
        self.wait(f'the joiner {i} is {what} and certified at the head ({how})', ready, 3600)

    def binding_expectation(self, i, epoch, promoted, reference):
        """What joiner i's health binding must say (binding_refusal): its EVM node id as registered, the activation body of `epoch` as the roots
        record it, and after the election the signing key the installed shard configuration names for it (network/handoff/shard-conf-<N>.json
        of the incumbent's installed shard epoch, as the drive fetched it from a root). A value that cannot be read stays None: the check fails."""
        node_id = self.evm_node_id(i)
        out = {'nodeId': node_id, 'bodyId': self.activation_body(epoch), 'sigKey': None}
        if promoted:
            shard_epoch = ((reference or {}).get('binding') or {}).get('shardEpoch')
            conf = self.work / f'shard-conf-{shard_epoch}.json'
            try:
                named = [v for v in json.loads(conf.read_text())['validators'] if v.get('nodeId') == node_id]
                out['sigKey'] = named[0].get('sigKey') if len(named) == 1 else None
            except (OSError, ValueError, KeyError, TypeError):
                pass
        return out

    def activation_body(self, epoch):
        """The V3 body id of the activation of root epoch `epoch` as the roots record it (the drive's activation record, else root 1's
        `q3-activation`), or None."""
        path = self.evidence / f'epoch{epoch}' / f'activation-record-{epoch}.json'
        try:
            if path.is_file():
                return json.loads(path.read_text()).get('v3BodyId')
            self.exec_in('root1', 'ubft', 'root', 'handoff', 'q3-activation', '--root-rpc', self.root_rpc, '--epoch', str(epoch), '--out', '/tmp/drive-activation.json')
            return json.loads(self.exec_in('root1', 'cat', '/tmp/drive-activation.json')).get('v3BodyId')
        except (rehearse.Failure, OSError, ValueError):
            return None

    def restore_remote(self, i, follow=True):
        """The explicit cold restore (--cold-restore only) of an entity on another machine: the pin (the latest certified record of the epoch, its technical
        record, the trust history's body id) is read HERE from a survivor's archive and shipped; the laptop empties ONLY its selected execution and
        bootstrap stores (remote_joiner.COLD_RESTORE_VOLUMES: never the signing authority's anti-equivocation and session history), restores, and runs
        the node again. It always starts over: no height or log shortcut decides that an earlier restore is done. It ends with the same runtime readiness as the follower path (wait_ready: the node's own health; a close execution height is not
        completion): following the current epoch before the election (follow False), active at the target after it."""
        self.expect(bool(self.restore_pin), 'the joiner\'s restore needs --restore-pin (scripts/h4-restore-pin of the pinned source)')
        bodies = self.restore_body_ids()
        self.expect(bool(bodies), 'an activation record names the V3 body id the restore is anchored to')
        env = dict(os.environ, H4_RESTORE_BODY_IDS=bodies)
        newest = bodies.split(',')[-1].split('=')[1]
        out = Path(tempfile.mkdtemp(prefix='drive-pin-'))
        attempts = []
        try:
            def pinned():
                for j in sorted(set(self.new) - set(self.remote)):
                    run = subprocess.run([str(self.restore_pin), str(self.gen / f'validator{j}' / 'archive'), str(self.net / 'trust-base.json'), str(out / 'tip')],
                                         text=True, capture_output=True, env=env)
                    attempts.append(f'validator {j} archive: exit {run.returncode}: {(run.stdout + run.stderr).strip()[-300:]}')
                    if run.returncode == 0 and f'bodyID=0x{newest}' in run.stdout:
                        return run
                return None
            pin = self.wait('a survivor\'s archive yields a certified record of the new epoch to pin', pinned, 180)
            (self.evh() / f'joiner-restore-pin-{i}.txt').write_text('\n'.join(attempts) + '\n')
            body = re.search(r'bodyID=(0x[0-9a-fA-F]+)', pin.stdout)
            self.expect(bool(body), 'the pin names the trust history\'s body id', pin.stdout.strip()[-300:])
            started = self.remote[i].restore_start((out / 'tip.uc.cbor').read_bytes(), (out / 'tip.tr.cbor').read_bytes(), body.group(1))
            self.say(f'  remote entity {i}: restore started: {started}')
        finally:
            shutil.rmtree(out, ignore_errors=True)
        seen = []
        def replayed():
            head = self.remote[i].status().get('urethHead')
            seen.append(head)
            self.say(f'  remote entity {i}: execution client at {head} (replaying to the pin)')
            return head and len(seen) >= 5 and len(set(seen[-5:])) == 1
        # restore mode stops at the pin (it asks its archive for nothing later): that only ends restore mode, it is not completion. The node then runs
        # as provisioned (the root-free follower), walks its seeded archive and follows the head, and is done only when it reports itself ready
        self.wait(f'the laptop\'s execution client {i} replays to the pin', replayed, 7200)
        self.remote[i].seed_archive()   # the records certified during the replay
        finished = self.remote[i].restore_finish()
        self.expect(finished.get('running') is True, f'the laptop\'s shard node {i} runs again', str(finished)[:300])
        self.wait_ready(i, self.target, follow, 'after a cold restore')

    def ack_block(self, result, head):
        """(the first block whose state has the result Acknowledged, None) by bisection on eth_call at a block; (None, why) when the client keeps no state that
        far back or the lookup failed (a transport error is reported, not hidden)."""
        data = self.cast_run('calldata', 'result(bytes32)', result)
        def acked(block):
            raw = self.ureth(1, 'eth_call', [{'to': self.election, 'data': data}, hex(block)])
            if not raw or raw == '0x':
                raise ValueError(f'no state at block {block}')
            return int(raw[2:66], 16) == rehearse.RESULT_ACKNOWLEDGED
        lo, hi = max(0, head - 20000), head
        try:
            if acked(lo):
                return None, f'already acknowledged at block {lo}, the oldest one looked at'
            while hi - lo > 1:
                mid = (lo + hi) // 2
                lo, hi = (lo, mid) if acked(mid) else (mid, hi)
            return hi, None
        except Exception as error:   # no state at a block, or the RPC failed: the step still passes (the result IS acknowledged), the reason is recorded
            return None, f'{type(error).__name__}: {error}'[:300]

    def step_verify(self, result, journal):
        transport = self.transport
        for i in sorted(self.new):
            self.wait(f'root {i} certifies at epoch {self.target}', lambda i=i: self.root_epoch(i, transport) == self.target, 300, every=1)
        for i in sorted(self.new):   # bft-core#1082: every member, a joiner behind NAT included, holds connections to the whole committee
            self.wait(f'root {i} is connected to its whole committee of epoch {self.target}', lambda i=i: self.committee_connected(i), 120, every=1)
        epochs = {i: self.root_epoch(i, transport) for i in self.new}
        self.expect(all(e == self.target for e in epochs.values()), f'every elected root certifies at epoch {self.target}', str(epochs))
        for i in sorted(set(self.old) & set(self.new)):
            self.wait(f'shard {i} logs the activation of root epoch {self.target}', lambda i=i: self.shard_logged_activation(i), 120)
        state = self.wait(f'the election records {result[:10]}.. Acknowledged', lambda: self.result_words(result)[0] == rehearse.RESULT_ACKNOWLEDGED, 600)
        head = int(self.call('eth_blockNumber'), 16)
        block, why = self.ack_block(result, head)
        self.expect(bool(state), 'the result is Acknowledged', str(self.result_words(result)[0]))
        self.say(f'  acknowledged by block {block} (head {head})' + (f'; the block is unknown: {why}' if why else ''))
        detail = {'epochs': epochs, 'acknowledged': True, 'ackBlock': block, **({'ackBlockUnknown': why} if why else {})}
        utb = self.manifest.get('utb')
        if utb:
            def reached():
                status, body = self.utb_page(f'from={self.utb_genesis_epoch()}&maxEntries=64')
                if status != 200 or not body:
                    return None
                path = self.evh() / 'utb-history.cbor'
                path.write_bytes(body)
                ok, first, tip, tip_id, _ = self.utb_verify(path, utb['genesis_id'])
                return (tip, tip_id) if ok and tip >= self.target else None
            tip, tip_id = self.wait(f'/api/v1/trustbases serves a verifying history reaching epoch {self.target}', reached, 300)
            detail |= {'utbTip': tip, 'utbTipEntryId': tip_id}
        first = int(self.call('eth_blockNumber'), 16)
        later = self.wait('the chain keeps producing blocks', lambda: (lambda b: b if b > first + 2 else None)(int(self.call('eth_blockNumber'), 16)), 120)
        def applied():
            count = self.view(self.REGISTRY, 'recordCount()(uint64)')[0]
            return count if count == self.view(self.custody, 'recordCursor()(uint64)')[0] else None
        records = self.wait('the custody has applied every root record', applied, 300)
        return detail | {'blocks': [first, later], 'records': records}


def funder_address(directory):
    """The 0x address a V3 keystore names (its `address` field); the key itself is never read here."""
    address = json.loads((Path(directory) / 'keystore.json').read_text()).get('address', '')
    if not re.fullmatch(r'(0x)?[0-9a-fA-F]{40}', address) or not (Path(directory) / 'password').is_file():
        raise Refused(f'--funder {directory}: needs keystore.json with an address and a password file')
    return '0x' + address.removeprefix('0x')


def parse_members(text):
    try:
        members = sorted(int(x) for x in text.split(','))
    except ValueError:
        raise argparse.ArgumentTypeError(f'--only-if-members wants entity numbers, comma separated, got {text!r}')
    if not members or members[0] < 1 or len(set(members)) != len(members):
        raise argparse.ArgumentTypeError(f'--only-if-members wants distinct entity numbers from 1, got {text!r}')
    return members


def hold_lock(generation):
    """The open lock file of the generation's drives (handoff/drive.lock), locked exclusively; None when another drive holds it. remote_entity's: the
    registry writes of this process then know it holds the lock (they take it themselves otherwise)."""
    return remote_entity.hold_lock(generation)


def parse_joiners(values):
    out = {}
    for value in values or ():
        ident, _, entity = value.partition('=')
        if not ident.isdigit() or not entity.isdigit():
            raise argparse.ArgumentTypeError(f'--joiner wants STAKINGID=ENTITY, got {value!r}')
        out[ident] = int(entity)
    return out


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('generation', type=Path)
    p.add_argument('result', nargs='?', help='the election result to drive (default: the open one, or the unfinished drive in handoff/log.jsonl)')
    p.add_argument('--ubft', type=Path, required=True, help='the pinned ubft binary of the generation')
    p.add_argument('--cast', default='cast')
    p.add_argument('--restore-pin', type=Path, help='h4-restore-pin (scripts/h4-restore-pin built from the pinned source): needed for --cold-restore')
    p.add_argument('--cold-restore', action='store_true',
                   help='the explicit cold bootstrap of a joiner (empty its state, pin, replay) instead of the root-free follower; never needed on the election path')
    p.add_argument('--joiner', action='append', help='STAKINGID=ENTITY of a prepared joiner (also read from handoff/joiners.json)')
    p.add_argument('--min-window-rounds', type=int, default=MIN_WINDOW_ROUNDS, help='refuse the steps before the Prepare with fewer progress rounds left')
    p.add_argument('--allow-unrehearsed-retirement', action='store_true')
    p.add_argument('--require-member', type=int, action='append', default=[], metavar='ENTITY',
                   help='refuse a result that does not elect this entity (a joiner being prepared); repeatable')
    p.add_argument('--allow-excluding-joiner', action='store_true',
                   help='drive a result that leaves out a remote joiner prepared for this join (handoff/remote-joiners/*.json, state prepared): abandons that join')
    p.add_argument('--plan', action='store_true', help='print what the drive would do and the window, change nothing')
    p.add_argument('--only-if-members', type=parse_members, help='drive only when the elected committee is exactly these entities (e.g. 1,2,3,4); else exit 4 before any step')
    p.add_argument('--funder', type=Path, help='a directory with keystore.json and password: the operator account that pays the owner\'s gas top-up (default: the generation\'s funder-secrets/, never the faucet account)')
    a = p.parse_args(argv)
    if os.geteuid() != 0:
        p.error('run as root (sudo -E env PATH=$PATH ...): the generation directory is uid 10001, mode 0700')
    lock = None
    if not a.plan:
        lock = hold_lock(Path(a.generation).resolve())
        if lock is None:
            print('BUSY: another handoff-drive holds handoff/drive.lock; nothing done', flush=True)
            return 5
    d = Drive(a.generation, a.cast, a.ubft, a.restore_pin, parse_joiners(a.joiner), a.require_member, a.allow_excluding_joiner, a.funder, a.cold_restore)
    if d.funder:
        try:
            funder_address(d.funder)
        except Refused as refusal:
            p.error(str(refusal))
    journal = Journal(d.gen / 'handoff' / 'log.jsonl', echo=d.say)
    started = time.monotonic()
    try:
        info = d.plan(a.result, journal)
        journal.result, journal.target = info['result'], info['target']
        info['proposed'] = journal.done('propose')
        d.say(f'== handoff-drive {info["result"]} -> root epoch {info["target"]}: {info["kind"]}, committee {info["old"]} -> {info["new"]}, roots {info["epochs"]}')
        d.say('   steps done earlier: ' + (', '.join(s for s in STEPS if journal.done(s)) or 'none'))
        if a.only_if_members is not None and info['new'] != a.only_if_members:
            d.say(f'SKIPPED: the elected committee {info["new"]} is not {a.only_if_members} (--only-if-members); drive {info["result"]} by hand')
            return 4
        if a.plan:
            if not info['proposed']:
                d.check_window(info['result'], a.min_window_rounds)
            return 0
        result = info['result']
        steps = (('preflight', lambda: d.step_preflight(info, a.min_window_rounds, a.allow_unrehearsed_retirement)),
                 ('trust-base', lambda: d.step_trust_base(result)),
                 ('proposal', lambda: d.step_proposal(result)),
                 ('propose', lambda: d.step_propose(result, journal)),
                 ('install', lambda: d.step_install(journal)),
                 ('advance', lambda: d.step_advance(journal)),
                 ('verify', lambda: d.step_verify(result, journal)))
        for name, fn in steps:
            if name in WINDOW_STEPS and not journal.done(name) and not journal.done('propose'):
                d.check_window(result, a.min_window_rounds)
            if name == 'preflight':   # re-checked on every run: the state may have changed since
                journal.write('preflight', 'checked', **fn())
                continue
            journal.run(name, fn)
        d.say(f'== handoff-drive DONE: root epoch {info["target"]} active, {result[:10]}.. acknowledged, {time.monotonic() - started:.0f} s this run')
        return 0
    except Refused as refusal:
        d.say(f'REFUSED: {refusal}')
        return 3
    except Exception as error:
        d.say(f'STOPPED: {d.scrub(str(error))}. Rerun the same command to continue from handoff/log.jsonl')
        return 1
    finally:
        if lock is not None:
            lock.close()


if __name__ == '__main__':
    sys.exit(main())
