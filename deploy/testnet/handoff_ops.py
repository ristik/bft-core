#!/usr/bin/env python3
"""The host wrapper of the packaged handoff (#437 item 1).

`ubft root handoff propose` runs the plan, intent and endorse phases of ONE attempt in one process against every old root's loopback-only operator endpoint.
In the package each validator entity's root and shard share a private network namespace and the operator listeners bind to the generation's loopback address
(`generate.py --rpc-bind`, 127.0.0.1 by default; read from the generated compose.yaml, which must carry the same address on every root), so no process outside an
entity's namespace may call them (and no forwarder exists). This wrapper therefore performs the same phases from the host, each HTTP call made INSIDE the
target entity's namespace by a one-shot helper container (`docker run --network container:<pod>`), and it keeps what `propose` guarantees:

  * ONE plan: the request is built once by the pinned `ubft root handoff plan-request` (the code `propose` uses), posted to the first entity's root only, and
    the plan it returns is distributed byte for byte as the other roots' intent; the endorsements of an attempt are requests for that plan only. Independent
    `propose` commands would each build their own attempt and are never run.
  * Prepare-bound endorsements: roots that hold the intent are asked to endorse in parallel; a refusal "before the handoff is prepared" is retried until --prepare-timeout; a
    lapsed Prepare ("the Prepare's freeze has lapsed") ends the attempt and re-plans, at most --max-attempts times (the typed outcome is `HandoffLapsed`).
  * The quorum is the incumbent trust base's weights and threshold, never a count of roots. Revision 5 also goes on past roots that do not answer, and reports them.

Inputs (trust base, candidate, receipts, assignment) are files written by the host; outputs go to the generation directory's `handoff/` with a record of the
SHA-256 of the request and of the plan and of every attempt (`handoff/log.jsonl`). No key and no authority credential passes through these files.

    handoff_ops.py propose <generation> --ubft UBFT --next-trust-base F [--next-evm-assignment F] [--readiness-receipts F,F] [--q3]
    handoff_ops.py hold    <generation> --ubft UBFT --next-trust-base F [--old-trust-base F] [...the propose options]   (rehearsal: plan, intents, ONE endorsement; prints the abort target)
    handoff_ops.py abort   [--exec-timeout SECONDS] [--committee N,N] [--old-trust-base F] <generation> -- <the `ubft root handoff abort` flags except --root-rpc>
"""
import argparse
import base64
import concurrent.futures
from contextlib import contextmanager, suppress
import hashlib
import json
import math
import os
from pathlib import Path
import re
import signal
import subprocess
import time

import compose_guard
import operator_rpc
import utb_protocol

NOT_PREPARED = 'before the handoff is prepared'
LATER_ATTEMPT = 'committed state plans attempt'   # the root's refusal of an intent whose attempt's Prepare has lapsed (its text names the attempt it plans now)
LAPSED = "the Prepare's freeze has lapsed"

# stdlib only: runs in the rpc image, inside one entity's namespace. Prints the status on the first line and the body after it.
HELPER = r'''
import sys, urllib.request, urllib.error
request = urllib.request.Request(sys.argv[1], sys.stdin.buffer.read(), {'Content-Type': 'application/json'}, method='POST')
try:
    with urllib.request.urlopen(request, timeout=int(sys.argv[2])) as response:
        status, body = response.status, response.read(1 << 20)
except urllib.error.HTTPError as error:
    status, body = error.code, error.read(1024)
sys.stdout.buffer.write(str(status).encode() + b'\n' + body)
'''


GET_HELPER = r'''
import sys, urllib.request, urllib.error
try:
    with urllib.request.urlopen(urllib.request.Request(sys.argv[1], method='GET'), timeout=int(sys.argv[2])) as response:
        status, body = response.status, response.read(1 << 20)
except urllib.error.HTTPError as error:
    status, body = error.code, error.read(1024)
sys.stdout.buffer.write(str(status).encode() + b'\n' + body)
'''


class HandoffError(RuntimeError):
    pass


class HandoffLapsed(HandoffError):
    """No Freeze followed the Prepare in time: the attempt is dead and the bounded re-plans are used up."""


class IncumbentUnavailable(HandoffError):
    """The wrapper could not get a decision from an incumbent."""


JOINER_OVERRIDE = 'compose.joiner.json'
RESTORE_OVERRIDE = 'compose.joiner-restore.json'   # exists only while the joiner's shard node is being restored
RECOVER_OVERRIDE = 'compose.recover.json'   # vr_recover.py (#1286): a recovered entity's authority, root and shard node on its fresh node slot


def compose_project(generation):
    """The generation's verified Compose project (compose_guard.project_of): the directory's own name, which the file must declare, and never
    the environment's. An inherited COMPOSE_PROJECT_NAME overrides the file's top-level `name` for every Compose call, so a run in a fresh
    private directory could select another generation's project — the public testnet's, whose `down -v --remove-orphans` would then remove its
    services; compose_guard clears it from every child and passes `-p`."""
    return compose_guard.project_of(generation)


def overrides(generation):
    """The generation's override files (joiner, restore, recover), in the order Compose applies them: for a caller that adds one of its own."""
    generation = Path(generation)
    return [generation / name for name in (JOINER_OVERRIDE, RESTORE_OVERRIDE, RECOVER_OVERRIDE) if (generation / name).is_file()]


def compose_files(generation):
    """The project and `-f` arguments of the generation's Compose files: the project pinned by its own compose.yaml (compose_project), and
    compose.yaml plus, once joiner.py prepared an entity, its override (the joiner's pod, root, shard node, authority and execution client are
    then entities of every operation like the genesis ones). `-p` wins over COMPOSE_PROJECT_NAME, so a foreign environment cannot select
    another project through these calls."""
    return compose_guard.files(Path(generation), overrides(generation))


def load_compose(generation):
    """compose.yaml with the joiner override's services added (see compose_files)."""
    generation = Path(generation)
    compose = json.loads((generation / 'compose.yaml').read_text())
    if (generation / JOINER_OVERRIDE).is_file():
        compose['services'] = {**compose['services'], **json.loads((generation / JOINER_OVERRIDE).read_text())['services']}
    for override in (RESTORE_OVERRIDE, RECOVER_OVERRIDE):
        if (generation / override).is_file():
            for name, change in json.loads((generation / override).read_text())['services'].items():
                compose['services'][name] = {**compose['services'][name], **change}
    return compose


class DockerTransport:
    """HTTP POSTs to an entity's root operator endpoint from inside that entity's network namespace."""

    def __init__(self, generation, project=None):
        self.generation = Path(generation)
        self.overrides = overrides(self.generation)   # compose_guard adds these itself: an argv prefix is not a file list
        compose = load_compose(self.generation)
        self.project = project or compose['name']
        self.image = compose['services']['rpc']['image']
        self.root_rpc = operator_rpc.common_urls(compose)[0]   # the listener the generated Compose file configured, the same on every root
        self.entities = sorted(int(n[3:]) for n in compose['services'] if n.startswith('pod') and n[3:].isdigit())

    def holder(self, i, timeout=10, *, public=False):
        done = compose_guard.run(self.generation, 'ps', '-q', f'pod{i}', extra_files=self.overrides, check=False,
                                 timeout=timeout, public=public, require_root=public)
        cid = done.stdout.strip()
        if done.returncode != 0 or not cid:
            raise HandoffError(f'pod{i} is not running: {done.stderr.strip()}')
        return cid

    def root_node_id(self, i):
        return json.loads((self.generation / f'validator{i}' / 'root' / 'node-info.json').read_text())['nodeId']

    def command(self, i, path, timeout, *, holder_timeout=10):
        # a one-node sidecar of that entity's namespace: read-only, no capabilities, no mounts, the helper script on stdin of python -c
        return ['docker', 'run', '--rm', '-i', '--network', f'container:{self.holder(i, timeout=holder_timeout)}', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
                '--user', '10001:10001', '--entrypoint', 'python3', self.image, '-c', HELPER, self.root_rpc + path, str(timeout)]

    def shard_health(self, i, timeout=10):
        """The shard node's own /api/v1/health of entity i (its published role, certified round, execution recovery), read inside its namespace."""
        url = operator_rpc.common_urls(load_compose(self.generation))[1] + '/api/v1/health'
        cmd = ['docker', 'run', '--rm', '--network', f'container:{self.holder(i)}', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
               '--user', '10001:10001', '--entrypoint', 'python3', self.image, '-c', GET_HELPER, url, str(timeout)]
        done = subprocess.run(cmd, capture_output=True, timeout=timeout + 30)
        status, _, payload = done.stdout.partition(b'\n')
        if done.returncode != 0 or status != b'200':
            return None
        return json.loads(payload)

    def post(self, i, path, body, timeout=10):
        done = subprocess.run(self.command(i, path, timeout), input=body, capture_output=True, timeout=timeout + 30)
        if done.returncode != 0:
            raise HandoffError(f'entity {i}: the helper failed: {done.stderr.decode(errors="replace")[:500]}')
        status, _, payload = done.stdout.partition(b'\n')
        return int(status), payload


def sha(data):
    return hashlib.sha256(data).hexdigest()


def incumbent_quorum(transport, entities, trust_base=None):
    """Associate the targets with the complete incumbent roster before any operator call."""
    if trust_base is None:
        return dict.fromkeys(entities, 1), len(entities) * 2 // 3 + 1
    trust = json.loads(trust_base.read_text())
    nodes = trust['rootNodes']
    weights = {node['nodeId']: node['stake'] for node in nodes}
    ids = {i: transport.root_node_id(i) for i in entities}
    if len(weights) != len(nodes) or len(ids) != len(entities) or len(ids) != len(weights) or set(ids.values()) != weights.keys():
        raise HandoffError('the handoff targets do not match the incumbent trust base')
    threshold = trust['quorumThreshold']
    if (any(type(weight) is not int or weight <= 0 for weight in weights.values()) or
            type(threshold) is not int or not 0 < threshold <= sum(weights.values())):
        raise HandoffError('invalid weights or quorum in the incumbent trust base')
    return {i: weights[node] for i, node in ids.items()}, threshold


class Wrapper:
    def __init__(self, transport, entities, log, prepare_timeout=60.0, max_attempts=3, sleep=time.sleep, now=time.monotonic, intent_delay=0.0,
                 incumbent_trust_base=None, tolerate_unavailable=None):
        self.transport, self.entities, self.log = transport, list(entities), log
        self.prepare_timeout, self.max_attempts, self.sleep, self.now = prepare_timeout, max_attempts, sleep, now
        self.intent_delay = intent_delay   # a pause before each intent: slow delivery on purpose (the rehearsal reproduces #795 with it)
        self.allow_unavailable = incumbent_trust_base is not None if tolerate_unavailable is None else tolerate_unavailable
        self.weights, self.threshold = incumbent_quorum(transport, self.entities, incumbent_trust_base)

    def record(self, **row):
        self.log(dict(row, time=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())))

    def plan(self, request, attempt):
        """ONE plan, from the first entity's root. A re-plan right after a lapse may find a root that has not committed far enough to see the lapse: retried for 30 s."""
        first = self.entities[0]
        deadline = self.now() + (30 if attempt > 1 else 0)
        while True:
            status, body = self.transport.post(first, '/api/v1/handoff/plan', request)
            if 200 <= status < 300:
                return body
            if self.now() >= deadline:
                raise HandoffError(f'entity {first} refused the plan: {status} {body.decode(errors="replace")}')
            self.sleep(1)

    def incumbent_post(self, entity, path, plan):
        try:
            status, body = self.transport.post(entity, path, plan)
        except (HandoffError, ConnectionError, TimeoutError, subprocess.TimeoutExpired) as error:
            if not self.allow_unavailable:
                raise
            raise IncumbentUnavailable(str(error)) from error
        text = body.decode(errors='replace')
        if self.allow_unavailable and status in (408, 502, 503, 504):
            raise IncumbentUnavailable(f'HTTP {status}: {text.strip()}')
        return status, text

    def endorse(self, entity, plan, deadline):
        while True:
            status, text = self.incumbent_post(entity, '/api/v1/handoff/endorse', plan)
            if 200 <= status < 300:
                return None
            if NOT_PREPARED not in text or self.now() > deadline:
                return f'entity {entity}: {status} {text}'
            self.sleep(1)

    def intent(self, entity, plan, number):
        """The plan as this root's intent. A refusal that says this validator's committed state already plans a LATER attempt is a lapse: the plan's Prepare was
        ordered and ran out its freeze window before the intent arrived, so the attempt is dead and propose re-plans (the root accepts a late intent for a Prepare
        that is still open, #795). Any other refusal is final and recorded."""
        if self.intent_delay:
            self.sleep(self.intent_delay)
        status, text = self.incumbent_post(entity, '/api/v1/handoff/intent', plan)
        if 200 <= status < 300:
            return
        self.record(event='intent-refused', attempt=number, entity=entity, status=status, body=text)
        if LATER_ATTEMPT in text:
            raise HandoffLapsed(f'validator {entity}: {text.strip()}')
        raise HandoffError(f'validator {entity} refused the plan: {status} {text}')

    def distribute_intents(self, plan, number):
        # A successful /plan has already installed the intent at the first incumbent.
        eligible = self.entities[:1]
        unavailable = {}
        for entity in self.entities[1:]:
            try:
                self.intent(entity, plan, number)
            except IncumbentUnavailable as error:
                unavailable[entity] = str(error)
            else:
                eligible.append(entity)
        self.record(event='intent', attempt=number, plan_sha256=sha(plan), entities=eligible[1:], unavailable=unavailable)
        weight = sum(self.weights[entity] for entity in eligible)
        if weight < self.threshold:
            raise HandoffError(f'incumbents holding the intent have weight {weight}, need {self.threshold} (unavailable: {sorted(unavailable)})')
        return eligible, unavailable

    def attempt(self, request, number, plan=None):
        if plan is None:
            plan = self.plan(request, number)
        try:
            planned, next_body_id = plan_identity(plan)
        except (ValueError, KeyError, TypeError):   # an opaque plan (a fake transport's): the rows say nothing about its identity, and pos-too-late then refuses to run
            planned = next_body_id = None
        self.record(event='plan', attempt=number, request_sha256=sha(request), plan_sha256=sha(plan), entity=self.entities[0], plan_attempt=planned, next_body_id=next_body_id)
        eligible, unavailable = self.distribute_intents(plan, number)
        deadline = self.now() + self.prepare_timeout
        accepted = []
        refusals = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(eligible)) as pool:
            jobs = {entity: pool.submit(self.endorse, entity, plan, deadline) for entity in eligible}
            for entity, job in jobs.items():
                try:
                    refusal = job.result()
                except IncumbentUnavailable as error:
                    unavailable[entity] = str(error)
                else:
                    if refusal is None:
                        accepted.append(entity)
                    else:
                        refusals.append(refusal)
        weight = sum(self.weights[entity] for entity in accepted)
        self.record(event='endorse', attempt=number, plan_sha256=sha(plan), accepted=len(accepted), of=len(self.entities),
                    weight=weight, threshold=self.threshold, refusals=refusals, unavailable=unavailable)
        if weight < self.threshold:
            if any(LAPSED in r for r in refusals):
                raise HandoffLapsed('; '.join(refusals))
            raise HandoffError(f'only {len(accepted)}/{len(self.entities)} validators endorsed '
                               f'(weight {weight}, need {self.threshold}, unavailable: {sorted(unavailable)})' +
                               (': ' + '; '.join(refusals) if refusals else ''))
        return len(accepted)

    def hold(self, request, plan=None):
        """A rehearsal of Abort: distribute the intent as `attempt` does, then endorse at the first entity only (its weight is below the quorum, so no Freeze
        follows). Returns the plan; the Prepare has been ordered when this returns, and lapses by itself after PrepareFreezeLapseRounds."""
        if plan is None:
            plan = self.plan(request, 1)
        self.record(event='plan', attempt=1, request_sha256=sha(request), plan_sha256=sha(plan), entity=self.entities[0])
        _, unavailable = self.distribute_intents(plan, 1)
        first = self.entities[0]
        if self.weights[first] >= self.threshold:
            raise HandoffError('the first incumbent can endorse a quorum on its own; cannot hold the Prepare')
        try:
            refusal = self.endorse(first, plan, self.now() + self.prepare_timeout)
        except IncumbentUnavailable as error:
            unavailable[first] = str(error)
            refusal = f'entity {first} did not answer the endorsement'
        self.record(event='hold', plan_sha256=sha(plan), endorsed=[first] if not refusal else [], refusal=refusal, unavailable=unavailable)
        if refusal:
            raise HandoffError(refusal)
        return plan

    def propose(self, request, first_plan=None):
        for number in range(1, self.max_attempts + 1):
            try:
                return self.attempt(request, number, first_plan if number == 1 else None)
            except HandoffLapsed as lapse:
                self.record(event='lapsed', attempt=number)
                if number >= self.max_attempts:
                    raise HandoffLapsed(f'gave up after {number} attempts: {lapse}') from None
        raise AssertionError('unreachable')


def abort_commands(generation, entities, flags):
    """Manual Abort: the same target is dispatched locally to every old root (exec in that entity, one --root-rpc), each result collected by the
    caller. Each value is a ready-to-run call — the argv and the cleared child environment — so the caller cannot run it with its own COMPOSE_*."""
    root_rpc = operator_rpc.common_urls(load_compose(generation))[0]
    return {i: compose_guard.command(generation, 'exec', '-T', f'root{i}', 'ubft', 'root', 'handoff', 'abort', *flags, '--root-rpc', root_rpc)
            for i in entities}


ABORT_COMMITTED = re.compile(r'^(?:committed Abort record |Abort already committed: record )(0x[0-9a-f]{64}) ordered at round \d+;', re.M)
ABORT_EXEC_TIMEOUT = 150.0  # the native default is 120 s, plus submission and Docker overhead


def kill_abort_exec(process):
    # Compose can spawn a child that holds the output pipes open after the parent dies.
    with suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGKILL)


def wait_abort_exec(process, timeout):
    try:
        return process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        kill_abort_exec(process)
        process.communicate()
        raise


def run_abort(generation, flags, weights, threshold, output=print, *, exec_timeout=ABORT_EXEC_TIMEOUT):
    """Return as soon as a quorum reports the same committed record for this target."""
    commands = abort_commands(generation, weights, flags)
    records = {}
    jobs = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(commands)) as pool:
        try:
            for i, (cmd, child_env) in commands.items():
                process = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                           text=True, start_new_session=True, env=child_env)
                jobs[pool.submit(wait_abort_exec, process, exec_timeout)] = (i, process)
            for job in concurrent.futures.as_completed(tuple(jobs)):
                i, process = jobs.pop(job)
                try:
                    stdout, stderr = job.result()
                except subprocess.TimeoutExpired:
                    output(f'entity {i} (root{i}): Docker exec timed out after {exec_timeout:g} s')
                    continue
                output(f'entity {i}: exit {process.returncode}\n{stdout}{stderr}')
                matched = set(ABORT_COMMITTED.findall(stdout)) if process.returncode == 0 else set()
                if len(matched) != 1:
                    continue
                record = matched.pop()
                roots = records.setdefault(record, [])
                roots.append(i)
                weight = sum(weights[i] for i in roots)
                if weight >= threshold:
                    output(f'Abort quorum confirmed record {record} with weight {weight} (threshold {threshold})')
                    if missing := sorted(weights.keys() - set(roots)):
                        output('roots without a matching Abort confirmation: ' + ', '.join(f'root{i}' for i in missing))
                    return record, sorted(roots)
        finally:
            for job, (i, process) in jobs.items():
                if not job.done():
                    kill_abort_exec(process)
                    output(f'root{i}: stopped waiting for Abort confirmation')
    output(f'Abort has no matching quorum (threshold {threshold})')
    return None, []


def abort_context(transport, entity):
    """The root's context (network, predecessor, the attempt it plans). Read BEFORE the plan: the root answers only while idle, a committed Prepare makes it refuse."""
    status, body = transport.post(entity, '/api/v1/handoff/evm-assignment/context', b'{}')
    if status != 200:
        raise HandoffError(f'entity {entity} refused the context: {status} {body.decode(errors="replace")}')
    return json.loads(body)


def plan_identity(plan):
    """(attempt, successor body identity) of a plan: the SHA-256 of its canonical body is what Abort names as the next body."""
    held = json.loads(plan)
    return held['Attempt'], '0x' + sha(base64.b64decode(held['Body'], validate=True))


def abort_target(context, plan, old_epoch):
    """The exact target of Abort for the plan held (the fields scripts/h6/prepare-handoff.py derives): network, predecessor and attempt from the context read before
    the plan, the successor body identity as the SHA-256 of the plan's canonical body."""
    attempt, next_body_id = plan_identity(plan)
    if attempt != context['attempt']:
        raise HandoffError(f'the context planned attempt {context["attempt"]}, the plan is attempt {attempt}')
    return {'network': context['network'], 'oldEpoch': old_epoch, 'predecessorBodyId': '0x' + context['predecessor'].removeprefix('0x'),
            'attempt': attempt, 'nextBodyId': next_body_id}


def build_request(ubft, out, next_trust_base, assignment=None, receipts=None, q3=False):
    args = [str(ubft), 'root', 'handoff', 'plan-request', '--next-trust-base', str(next_trust_base), '--out', str(out)]
    if assignment: args += ['--next-evm-assignment', str(assignment)]
    if receipts: args += ['--readiness-receipts', str(receipts)]
    if q3: args.append('--q3')
    done = subprocess.run(args, text=True, capture_output=True)
    if done.returncode != 0:
        raise HandoffError('plan-request failed: ' + done.stdout + done.stderr)
    return Path(out).read_bytes().rstrip(b'\n')


def proposal_transport(generation, committee=None):
    import remote_entity   # an entity on another machine is reached through its agent
    transport = DockerTransport(generation)
    if remote := remote_entity.load(generation):
        transport = remote_entity.EntityTransport(transport, remote)
    if committee is not None:
        transport.entities = sorted(committee)
    return transport


def registry_generation(generation):
    manifest_path = generation / 'manifest.json'
    manifest = json.loads(manifest_path.read_text()) if manifest_path.is_file() else {}
    return utb_protocol.derived(utb_protocol.generation_rule(manifest.get('utb') or {}))


def incumbent_base(generation, epoch, old_trust_base):
    path = old_trust_base or generation / 'network' / ('trust-base.json' if epoch == 1 else f'handoff/trust-base-epoch{epoch}.json')
    if json.loads(path.read_text())['epoch'] != epoch:
        raise HandoffError(f'{path} does not name incumbent epoch {epoch}')
    return path


def proposal_incumbent_base(generation, next_trust_base, old_trust_base):
    epoch = json.loads(next_trust_base.read_text())['epoch'] - 1
    return incumbent_base(generation, epoch, old_trust_base)


@contextmanager
def logged_wrapper(generation, transport, output=None, *, readiness_grace=False, prepare_timeout=60.0, **options):
    work = generation / 'handoff'
    work.mkdir(mode=0o700, exist_ok=True)
    if readiness_grace:
        # A sufficient subset can wait up to LongEpochReadinessGrace before the root orders Prepare.
        prepare_timeout += 120
    with (work / 'log.jsonl').open('a') as log:
        def record(row):
            line = json.dumps(row, sort_keys=True)
            log.write(line + '\n')
            log.flush()
            if output is not None:
                output(line)

        yield Wrapper(transport, transport.entities, record, prepare_timeout=prepare_timeout, **options)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest='action', required=True)
    q = sub.add_parser('propose')
    q.add_argument('generation', type=Path)
    q.add_argument('--ubft', type=Path, required=True)
    q.add_argument('--old-trust-base', type=Path, help='incumbent trust base (default: the generation’s trust base for the preceding epoch)')
    q.add_argument('--next-trust-base', type=Path, required=True)
    q.add_argument('--next-evm-assignment', type=Path)
    q.add_argument('--readiness-receipts')
    q.add_argument('--q3', action='store_true')
    q.add_argument('--prepare-timeout', type=float, default=60)
    q.add_argument('--max-attempts', type=int, default=3)
    q.add_argument('--intent-delay', type=float, default=0.0, help='seconds to wait before handing each validator the intent (testing slow delivery)')
    q.add_argument('--committee', help='comma separated entities of the committee being LEFT (default: every entity of the generation); a joiner is not one of them: it gets no intent and endorses nothing')
    h = sub.add_parser('hold')
    h.add_argument('generation', type=Path)
    h.add_argument('--ubft', type=Path, required=True)
    h.add_argument('--old-trust-base', type=Path, help='the trust base of the epoch being left (default: the generation\'s network/trust-base.json, the first handoff\'s)')
    h.add_argument('--next-trust-base', type=Path, required=True)
    h.add_argument('--next-evm-assignment', type=Path)
    h.add_argument('--readiness-receipts')
    h.add_argument('--q3', action='store_true')
    h.add_argument('--prepare-timeout', type=float, default=60)
    r = sub.add_parser('abort')
    r.add_argument('--committee', help='comma separated incumbent entities (default: all entities of the generation)')
    r.add_argument('--old-trust-base', type=Path, help='incumbent trust base (default: the generation’s trust base for --old-epoch)')
    r.add_argument('--exec-timeout', type=float, default=ABORT_EXEC_TIMEOUT, help='host Docker exec deadline in seconds (default: %(default)g)')
    r.add_argument('generation', type=Path)
    r.add_argument('flags', nargs=argparse.REMAINDER)
    a = p.parse_args()
    if a.action == 'abort':
        if not math.isfinite(a.exec_timeout) or a.exec_timeout <= 0:
            r.error('--exec-timeout must be a positive finite number of seconds')
        transport = DockerTransport(a.generation)
        flags = a.flags[1:] if a.flags[:1] == ['--'] else a.flags
        if '--' in flags or utb_protocol.flag_values(flags, '--root-rpc'):
            r.error('Abort uses each entity’s own --root-rpc')
        epochs = utb_protocol.flag_values(flags, '--old-epoch')
        if len(epochs) != 1 or not epochs[0] or not epochs[0].isdecimal() or int(epochs[0]) < 1:
            r.error('Abort requires one positive --old-epoch')
        try:
            entities = sorted(map(int, a.committee.split(','))) if a.committee else transport.entities
            if len(set(entities)) != len(entities) or not entities or not set(entities) <= set(transport.entities):
                raise HandoffError('Abort requires distinct incumbent entities in the generation')
            incumbent = incumbent_base(a.generation, int(epochs[0]), a.old_trust_base)
            weights, threshold = incumbent_quorum(transport, entities, incumbent)
        except (HandoffError, OSError, ValueError, KeyError) as error:
            r.error(str(error))
        record, _ = run_abort(a.generation, flags, weights, threshold, exec_timeout=a.exec_timeout)
        raise SystemExit(0 if record else 1)
    committee = getattr(a, 'committee', None)
    transport = proposal_transport(a.generation, map(int, committee.split(',')) if committee else None)
    incumbent = proposal_incumbent_base(a.generation, a.next_trust_base, a.old_trust_base)
    with_registry = registry_generation(a.generation)   # only a chain with a registry goes on without a root that does not answer
    work = a.generation / 'handoff'
    work.mkdir(mode=0o700, exist_ok=True)
    request = build_request(a.ubft, work / f'plan-request-{int(time.time())}.json', a.next_trust_base, a.next_evm_assignment, a.readiness_receipts, a.q3)
    if a.action == 'hold':
        old_epoch = json.loads(incumbent.read_text())['epoch']
        with logged_wrapper(a.generation, transport, prepare_timeout=a.prepare_timeout, readiness_grace=with_registry,
                            incumbent_trust_base=incumbent, tolerate_unavailable=with_registry) as wrapper:
            context = abort_context(transport, transport.entities[0])
            plan = wrapper.hold(request)
        print(json.dumps(abort_target(context, plan, old_epoch), sort_keys=True))
        return
    with logged_wrapper(a.generation, transport, print, prepare_timeout=a.prepare_timeout,
                        max_attempts=a.max_attempts, intent_delay=a.intent_delay, readiness_grace=with_registry,
                        incumbent_trust_base=incumbent, tolerate_unavailable=with_registry) as wrapper:
        accepted = wrapper.propose(request)
    print(f'submitted {accepted} root endorsements')


if __name__ == '__main__':
    main()
