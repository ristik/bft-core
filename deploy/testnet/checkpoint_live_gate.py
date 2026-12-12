"""Live private qualification of checkpoint-started voting (design section 4, live gate): the signer custody parts.

The rehearsal stages here run on a fresh, private revision-4 VR generation (`generate.py --vr-pos --successor-derivation --utb`) of a package
built for that one generation: the generation's UTB genesis entry ID is the checkpoint-voting allowlist of the `ubft` the package ships
(`build-images.py --checkpoint-voting-generation`, checked back through `ubft build-info` and `generate.py --checkpoint-voting-generation`).
So the qualification build is the package build itself: every entity of the generation runs the same allowlisted `ubft`, and no stage mounts a
separate binary. The one generation in the allowlist is the whole trial: a release build permits none, and a build that permits one runs no
other generation. The duties prerequisite is the root's own duty reconstruction at the committed head, as in every build.

  cp-returning  a host replacement of the last validator: archive of the newest boundary, `root-node checkpoint-import` into a new home,
                `signer-custody import-prepare` there, the old root stopped, `signer-custody export` from its ordinary home, `import`, the gate
                turned on, the new home started with --signer-custody. Passes when the incumbents' committed certificates carry the returning
                signer's signature, in its epoch and after the next epoch change.
  cp-returning-retry  cp-returning with the suffix sources unreachable at the replacement's first QC jump, then served: the vr duty has to
                reconstruct the range the failed attempt owed. Instead of cp-returning, not with it. Expected to fail until #1591 retries a failed
                first attempt (its suffixOwed fix).
  cp-twin       a whole-home copy of the running replacement started beside it with both gates on, after the original went on signing: records
                the time to the copy's fault, the conflicting slots of the two journals, the leaders' "equivocating vote" lines and whether the
                original faulted (a conflicting statement of the copy in a certificate the original verified). Passes when the copy faults or
                signs nothing, the chain keeps committing and the epoch keeps changing.
  cp-gate-off   the gate turned off on the stopped replacement: after a restart it signs nothing (no new journal decision, its node id in no
                committed certificate), the journal is kept, and the chain keeps committing and changing epochs with three of four.
  cp-fresh-identity  a fifth entity (joiner.py) whose root home is imported from the newest boundary and whose consensus key is a first-use
                key generated in that home's fence (`signer-custody init-first-use`). `validator apply` reads no root key: it stops for each root
                proof, `signer-custody sign-enrollment` signs the typed statement, apply runs again. The entity's own pos-publish takes part in
                the elections. Passes when an activation names it, a committed certificate carries its signature, no incumbent saw a conflicting
                statement of it, and the next epoch change completes.

What waits for duty reconstruction (#1581) is listed in docs/operations/root-signer-custody.md ("Live qualification").
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path

import docker_guard
import handoff_ops
import vr_recover
from vr_recover import Recovery, utc

NETWORK_ID = 3
STOP_SECONDS = 30
FAULT_LINE = 'signer custody faulted'
SUFFIX_PORT = 18002
# The suffix source a checkpoint-started root reconstructs a QC jump's rounds from (--checkpoint-suffix-source): an incumbent's operator RPC
# listens on its pod's loopback only, so a relay in that pod serves exactly one route of it, POST /api/v1/checkpoint/observations, on the
# generation's internal network. Standard library only (the package's rpc image).
SUFFIX_RELAY = r"""
import http.server, sys, urllib.error, urllib.request
ROUTE = '/api/v1/checkpoint/observations'
class Relay(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get('Content-Length') or 0)
        if self.path != ROUTE or n > 65536:
            self.send_error(404 if self.path != ROUTE else 413)
            return
        request = urllib.request.Request('http://127.0.0.1:8002' + ROUTE, self.rfile.read(n), {'Content-Type': 'application/json'})
        try:
            with urllib.request.urlopen(request, timeout=120) as r:
                code, data, kind = r.status, r.read(), r.headers.get('Content-Type', 'application/json')
        except urllib.error.HTTPError as e:
            code, data, kind = e.code, e.read(), e.headers.get('Content-Type', 'text/plain')
        except OSError as e:
            code, data, kind = 502, str(e).encode(), 'text/plain'
        self.send_response(code)
        self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(('0.0.0.0', int(sys.argv[1])), Relay).serve_forever()
"""
# "equivocating vote" is logged at WARN with the error text only: `vote_register.go` renders it as `equivocating vote, previous %X, new %X`,
# and its wrappers (`pacemaker.go: RegisterVote`, `consensus_manager.go: processing *abdrc.VoteMsg`) log it as the VoteMsg error without the
# voter, so a line carries the two hashes and the *logging* root's own node id (`service.node.name`), never the equivocator's. Matching "the
# warning and the replacement's node id on the same line" therefore counted zero on every incumbent whatever happened — the run-5 "no
# equivocations" was vacuous. The warning is counted with any voter it happens to name (some errors do), per lane: these logs are this
# generation's incumbents only, and the identity's own journals are the attributed evidence.
EQUIVOCATION_LINE = 'equivocating vote'
# cp-gate-off: the fenced signer's absence is only asserted over certificates that were actually read, so the stage needs that many distinct
# committed positions from after the switch
GATE_OFF_MIN_READS = 10
# the proof envelope of a boundary is fetched until this deadline, not once: it is written a moment after the epoch switch
ENVELOPE_SECONDS = 120
# the replacement's recovery to the head the first jump aims at: bounded, and measured on its own status
JUMP_SECONDS = 600
# cp-twin: how long both instances run (the bound of the whole observation), and the interval without a signature that the copy must be observed
# for before its silence counts
TWIN_SECONDS = 900
TWIN_MIN_OBSERVATION = 300

def twin_silence_ok(fault, twin_signed, seconds, baseline, position):
    """The twin check's verdict: a confirmed fault passes at once (it is the evidence, and it may come at the first read); without one the copy
    must have signed nothing for the whole observed interval, and the epoch must have changed inside it with both instances running. A copy that
    signed nothing before the interval began is not a copy that signed nothing while it was observed."""
    if fault is not None:
        return True, f'faulted {fault:.1f} s after start'
    if twin_signed:
        return False, f'{twin_signed} signature lines in the copy\'s log'
    if seconds < TWIN_MIN_OBSERVATION:
        return False, f'{seconds:.0f} s observed, {TWIN_MIN_OBSERVATION} s required'
    if not (baseline and position and position[0] > baseline[0]):
        return False, f'no epoch change observed while both ran (baseline {baseline}, last {position})'
    return True, f'no signature in {seconds:.0f} s, epoch {baseline[0]} -> {position[0]}'

def advancing_at_or_beyond(seen, switch):
    """The read positions that count toward the gate-off threshold: distinct certificates at or beyond the observed switch. A certificate of the
    epoch the switch left says nothing about the gate being off in the new one."""
    return {p for p in seen if p >= switch}

def jump_shape_verified(landed, start=None, at_head=None):
    """Whether the first jump's shape can be read. `recoveryJumps` is cumulative and the status's epoch is the current head's, so only the
    first status that reports a jump establishes the first install: it must report exactly one, and the position it reports must be past the
    head the replacement started from and not past the head it caught up to (bft-core#1589 review 5: a count alone does not say which epoch the
    install landed in, so the reading is tied to the two positions it sits between). Anything else is reported as unverified, not guessed."""
    if ((landed or {}).get('recoveryJumps') or 0) != 1:
        return False
    position = ((landed or {}).get('epoch'), (landed or {}).get('round'))
    if start and (not all(isinstance(x, int) for x in position) or position <= (start[0], start[1])):
        return False
    if at_head and (not isinstance(position[1], int) or position > (at_head.get('epoch'), at_head.get('round'))):
        return False
    return True


def equivocation_lines(log_text):
    """(count, voters) of the equivocation warnings in a log, from either log format. The roots log JSON (slog: `message`, `error.message`),
    and a text handler renders the same fields as `msg=... error=...`; the warning is counted from the rendered line, so both work, and a
    voter is only ever reported when some error text names one."""
    lines = [line for line in log_text.splitlines() if EQUIVOCATION_LINE in line]
    voters = set()
    for line in lines:
        for m in re.finditer(r'from "([1-9A-HJ-NP-Za-km-z]{20,})"', line):
            voters.add(m.group(1))
    return len(lines), sorted(voters)


# The stage methods start containers before their first expectation (cp-fresh-identity prepares a validator and edits the override), so the
# run must be refused before dispatch, and a stage invoked on its own refuses it too: a private checkpoint-voting generation only.
PRIVATE_GENERATION = re.compile(r'tn-cp-live[a-z0-9._-]*')
PUBLIC_PROJECT_RE = re.compile(r'tn-public[a-z0-9._-]*')
PUBLIC_PROJECTS = frozenset({'tn-public-regen10'})


# the public testnet's JSON-RPC gateway port: a private generation on lane slot N publishes 8545 + 1000*N on 127.0.0.1 (scripts/lane-slot.sh)
PUBLIC_GATEWAY_PORT = 8545
PRIVATE_SLOTS = (1, 2, 3)

def published_gateway(gen):
    """The host address this generation publishes its JSON-RPC gateway on, read from its own compose.yaml (the one service that publishes
    container port 8545 on 127.0.0.1)."""
    text = (gen / 'compose.yaml').read_text()
    ports = sorted({int(m.group(1)) for m in re.finditer(r'127\.0\.0\.1:(\d+):8545(?![0-9])', text)})
    if len(ports) != 1:
        raise RuntimeError(f'{gen.name}/compose.yaml publishes {len(ports)} JSON-RPC gateway ports {ports}: refusing a run whose gateway is unknown')
    return f'127.0.0.1:{ports[0]}'

def require_private_gateway(gen, r=None):
    """The gateway this run must reach, derived from the generation and checked against the lane's private slot, and the one the rehearsal uses
    from here on. Run directly, the rehearsal defaults to the public testnet's 127.0.0.1:8545 (rehearse.py's PUBLIC_RPC): an archive read or a
    funding transfer from a kept private generation would then go to slot 0. A TN_PUBLIC_RPC naming another gateway is refused rather than
    silently overridden, so a deliberate cross-generation read stays visible.

    `r` is the rehearsal instance the stage is dispatched to: the gateway is bound to *it* (rehearse.Rehearsal.rpc_host), not to an imported
    module, because the CLI runs rehearse.py as __main__ — a different module object that an `import rehearse` assignment never reaches."""
    gateway = published_gateway(gen)
    port = int(gateway.rsplit(':', 1)[1])
    offset = port - PUBLIC_GATEWAY_PORT
    if port == PUBLIC_GATEWAY_PORT or offset % 1000 or offset // 1000 not in PRIVATE_SLOTS:
        raise RuntimeError(f'the generation {gen.name} publishes its gateway on {gateway}: that is the public testnet\'s port or not a lane '
                           f'slot (8545 + 1000*{PRIVATE_SLOTS}); refusing to read archives or fund accounts through it')
    given = os.environ.get('TN_PUBLIC_RPC')
    if given and given.removeprefix('http://').rstrip('/') != gateway:
        raise RuntimeError(f'TN_PUBLIC_RPC={given!r} is not the generation\'s own gateway {gateway!r}: refusing a run that would read another '
                           f'generation\'s chain')
    os.environ['TN_PUBLIC_RPC'] = gateway   # what the tools this stage spawns read (checkpoint-evidence --rpc, loadgen, ...)
    if r is not None:
        r.rpc_host = gateway   # the instance the stage runs on, whatever module object it was imported as
    import rehearse
    rehearse.PUBLIC_RPC = gateway   # module-level helpers of an imported rehearsal (pos_* through r.http); the instance is bound above
    return gateway

def refuse_unless_private(r):
    """The checks a stage's first line must make before it prepares, starts or edits anything of the generation: its directory name, its
    Compose project and its allowlist (private_run_reason), and the gateway it would read archives and fund accounts through."""
    project = handoff_ops.compose_project(r.gen)
    reason = private_run_reason(r.gen.name, project, r.manifest)
    if reason:
        raise RuntimeError(f'refusing to run a checkpoint-live stage: {reason}')
    return require_private_gateway(r.gen, r)

def private_run_reason(generation, project, manifest):
    """Why this generation is not a private checkpoint-voting run (None when it is), from the manifest and the compose project alone: the
    compose project is the generation's own name (not the inherited environment's: see handoff_ops.compose_files), and it is neither the public
    testnet's project nor a public one's, so `docker compose down -v` in it cannot reach slot 0."""
    if not generation or not PRIVATE_GENERATION.fullmatch(generation):
        return f'the generation directory {generation!r} is not a tn-cp-live* private run'
    if not project or PUBLIC_PROJECT_RE.fullmatch(project) or project in PUBLIC_PROJECTS:
        return f'compose project {project!r} is a public one: this harness never runs (or tears down) the public generation'
    if project != generation:
        return f'compose project {project!r} is not the generation {generation!r}: another project is selected'
    utb = (manifest or {}).get('utb') or {}
    allow = (manifest or {}).get('checkpoint_voting_generation')
    if not allow:
        return ('the generation records no checkpoint-voting allowlist (generate.py --checkpoint-voting-generation): a run of an ordinary '
                'generation is outside this harness')
    if utb.get('genesis_id') != allow:
        return f'the generation\'s UTB genesis id {utb.get("genesis_id")!r} is not the allowlisted {allow!r}'
    return None
# cp-reference compares the replacement's own round with the incumbents' served committed certificate. Both reads are container runs a few
# seconds apart on a chain that commits about a round a second, so the stage brackets the status read between two incumbent reads and allows
# this many rounds of slack on either end; the sample's real content is the duties and the vote, not the arithmetic.
REFERENCE_TOLERANCE = 2
# ... and a sample is only a bracket when the status and both incumbent reads agree on the epoch, so cp-reference also needs a count: a
# replacement stuck in an epoch the incumbents left yields no bracket at all, and one usable sample out of ten must not pass the stage.
REFERENCE_MIN_SAMPLES = 7
# cp-reference's vote check is a bounded wait on the replacement's own status, not one instant of the ten samples: the status's `voting` is a
# readiness indicator, and a stage must not call it closed on a single reading, but a replacement that stays closed for this long has stopped
# voting (run 5 before #1597's merge: `vr: missing … the open intent's first certified publication is not established`, for 20 minutes).
REFERENCE_VOTE_SECONDS = 300
# cp-timing: how far behind the incumbents the checkpoint-started root runs, and its own round time. #1602 measured a custody root at 0.5-1.6 s
# per proposal in a cluster test; the question this stage answers live is whether the checkpoint path costs the follower rounds (its lag grows)
# or whether it follows at the lane's timing (its lag is stable).
TIMING_SECONDS = 300
TIMING_LAG_GROWTH = 25
TIMING_SECONDS_PER_ROUND = 2.0     # an absolute cap on its round time
TIMING_RATIO = 1.5                 # ... and the real test: against the incumbents' own round time in the same window (the lane's timing)
TIMING_MIN_SAMPLES = 6             # each sample is four container reads (~25 s), so a 300 s window holds about eleven
TIMING_MIN_WINDOW = 120.0          # ... and the samples must cover the measured window, not be split across epochs (two runs of three are not a
#                                    window: the rates come from the longest single-epoch run, and three samples 20 s apart qualify nothing)
# the build under test is expected to lack --checkpoint-suffix-source (integration before the suffix-backfill work): the returning stage then
# fails on the missing reconstruction, as the product gap, and a build that does have the flag fails the run as mislabelled.
PRE_BACKFILL = os.environ.get('CHECKPOINT_LIVE_PRE_BACKFILL') == '1'


def suffix_expectation(flag, pre_backfill=PRE_BACKFILL):
    """(passes, detail) of the returning stage's check on the build's --checkpoint-suffix-source. It fails closed both ways: a run that is not
    marked PRE_BACKFILL needs the flag (the reconstruction is the property under test), and a run that is marked must not have it (otherwise
    the marker would excuse a stage that never exercised the flag)."""
    if flag and not pre_backfill:
        return True, "the shipped ubft's root-node run --help names it"
    if pre_backfill and not flag:
        return True, 'the build has no such flag (PRE_BACKFILL=1: the expected product gap)'
    if flag:
        return False, 'PRE_BACKFILL=1 but the build has the flag: this run is mislabelled'
    return False, "the shipped ubft's root-node run --help names no --checkpoint-suffix-source"


def reference_lag(sample):
    """(behind, ahead) of one cp-reference sample: rounds the replacement is behind the incumbents' position read before its own status, and
    ahead of the position read after it. None when a read failed or the epochs differ (the chain rotated between two reads)."""
    epoch, round_ = sample['replacement']
    before, after = sample.get('incumbentsBefore'), sample.get('incumbentsAfter')
    if round_ is None or not before or not after or before[0] != epoch or after[0] != epoch:
        return None
    return before[1] - round_, round_ - after[1]


def reference_verdict(samples):
    """(passes, detail) of cp-reference's position check. The brackets are what pass, so the stage needs a count as well as the tolerance: a
    replacement that is stuck in an epoch the incumbents left yields no bracket at all, and one usable sample out of ten must not pass."""
    lags = [lag for lag in map(reference_lag, samples) if lag is not None]
    behind = max((lag[0] for lag in lags), default=None)
    ahead = max((lag[1] for lag in lags), default=None)
    ok = len(lags) >= REFERENCE_MIN_SAMPLES and behind is not None and behind <= REFERENCE_TOLERANCE and ahead <= REFERENCE_TOLERANCE
    return ok, (f'{len(lags)} of {len(samples)} brackets usable (need {REFERENCE_MIN_SAMPLES}), worst (behind, ahead) {(behind, ahead)} in '
                f'rounds, tolerance {REFERENCE_TOLERANCE}: {lags}')


# Where the archive's boundary falls relative to the epoch the chain is in decides how long the replacement's first jump is, and so whether
# that jump crosses an epoch boundary:
#   fresh     the boundary the chain has just entered: the jump is the rounds since that switch (a minute or two), inside one epoch.
#   previous  the boundary before the chain's current epoch: the jump always crosses one (what cp-returning-crossing exists to exercise).
#   current   the epoch the chain is in, taken after a settle (run 5's behaviour: the jump is as long as the part of the epoch already
#             spent, so whether it crosses is a matter of when the archive happened to land).
BOUNDARY_MODES = ('fresh', 'previous', 'current')
BOUNDARY_SETTLE = 10
# cp-returning's mode: `fresh` unless a run is reproducing run 5's timing (`current`) on purpose
BOUNDARY = os.environ.get('CHECKPOINT_LIVE_BOUNDARY') or 'fresh'


def boundary_epoch(mode, fresh_epoch, live_epoch):
    """The epoch whose boundary the archive is built from."""
    if mode == 'fresh':
        return fresh_epoch
    if mode == 'previous':
        return live_epoch - 1
    if mode == 'current':
        return live_epoch
    raise ValueError(f'boundary mode {mode!r}: one of {BOUNDARY_MODES}')


def boundary_verdict(mode, boundary_epoch_, head_epoch):
    """(passes, detail) of the first jump's shape: `previous` exists to cross an epoch boundary, the other modes must stay inside one. The
    stage fails here, on its own shape, rather than later on the product's: a `fresh` run whose lane crossed again before the replacement
    started would otherwise look like a backfill defect."""
    crosses = head_epoch > boundary_epoch_
    wanted = mode == 'previous'
    return crosses == wanted, (f'boundary epoch {boundary_epoch_} -> head epoch {head_epoch}: the first jump '
                               f'{"crosses" if crosses else "stays inside"} a boundary, mode {mode!r} wants it to '
                               f'{"cross" if wanted else "stay inside"}')


def timing_summary(samples):
    """The window's numbers for cp-timing, from the longest run of usable samples inside one epoch: a sample is usable when the status and both
    incumbent reads agree on the epoch, and the lag is read against the earlier incumbent read (the replacement is at least that far behind).
    Round time is measured only over increments inside one epoch: rounds restart at an epoch boundary, so a delta across one is not a rate."""
    usable = [s for s in samples if s['replacement'][1] is not None and s['incumbentsBefore'] and s['incumbentsAfter']
              and s['incumbentsBefore'][0] == s['replacement'][0] == s['incumbentsAfter'][0]]
    runs, current = [], []
    for s in usable:
        if current and s['replacement'][0] != current[-1]['replacement'][0]:
            runs.append(current)
            current = []
        current.append(s)
    if current:
        runs.append(current)
    window = max(runs, key=len) if runs else []
    if len(window) < 2:
        return {'samples': len(samples), 'usable': len(usable), 'epochSamples': len(window), 'epoch': None, 'epochUsable': len(window),
                'windowSamples': len(window), 'roundsCommitted': 0,
                'secondsPerRound': None, 'leadSecondsPerRound': None, 'lagFirst': None, 'lagLast': None, 'lagGrowth': None,
                'lagMin': None, 'lagMax': None, 'windowSeconds': 0}
    lag = [s['incumbentsBefore'][1] - s['replacement'][1] for s in window]
    pairs = [(b['at'] - a['at'], b['replacement'][1] - a['replacement'][1]) for a, b in zip(window, window[1:])]
    rounds, seconds = sum(r for _, r in pairs), sum(t for t, _ in pairs)
    lead = [(b['at'] - a['at'], b['incumbentsBefore'][1] - a['incumbentsBefore'][1]) for a, b in zip(window, window[1:])]
    lead_rounds, lead_seconds = sum(r for _, r in lead), sum(t for t, _ in lead)
    return {'samples': len(samples), 'usable': len(usable), 'epochSamples': len(window), 'epoch': window[0]['replacement'][0],
            'epochUsable': len(window), 'windowSamples': len(window),
            'roundsCommitted': rounds, 'secondsPerRound': round(seconds / rounds, 3) if rounds > 0 else None,
            'leadSecondsPerRound': round(lead_seconds / lead_rounds, 3) if lead_rounds > 0 else None,
            'lagFirst': lag[0], 'lagLast': lag[-1], 'lagGrowth': lag[-1] - lag[0], 'lagMin': min(lag), 'lagMax': max(lag),
            'windowSeconds': round(window[-1]['at'] - window[0]['at'], 1)}


class LiveGate:
    def __init__(self, r, index=None, evidence='checkpoint-live'):
        self.r, self.gen = r, r.gen
        self.i = index or r.n   # the entity whose host is replaced (cp-fresh-identity: the fifth entity)
        self.compose = handoff_ops.load_compose(self.gen)
        self.project = handoff_ops.compose_project(self.gen)
        # every stage starts containers (cp-fresh-identity prepares a validator and edits the override) before its first expectation, so the
        # run is refused here, on the generation's own manifest and compose project, before anything of it is touched
        reason = private_run_reason(self.gen.name, self.project, r.manifest)
        if reason:
            raise RuntimeError(f'refusing to run a checkpoint-live stage: {reason}')
        # ...and the gateway the stage reads archives and funds accounts through is this generation's own, derived from its compose file
        self.gateway = require_private_gateway(self.gen, r)
        self.rec = Recovery(r, self.i)
        self.image = self.compose['services'][f'root{self.i}']['image']
        self.transport = self.rec.transport
        utb = r.manifest.get('utb') or {}
        self.gid, self.config_id = utb.get('genesis_id'), utb.get('protocol_config_id')
        self.ev = r.evidence / evidence
        self.ev.mkdir(parents=True, exist_ok=True)
        # the new host's directory: the imported home, its archive copy, the transfer package and the copy of the home (cp-twin)
        self.work = self.gen / f'validator{self.i}' / 'checkpoint-live'
        self.node_id = handoff_ops.DockerTransport(self.gen).root_node_id(self.i)
        self.times = {}

    # --- helpers --------------------------------------------------------------------------------------------------------------------------
    def mark(self, name):
        self.times[name] = time.time()
        self.r.say(f'  [{utc()}] {name}')
        (self.ev / 'times.json').write_text(json.dumps(self.times, indent=1) + '\n')

    def container(self, role):
        return f'{self.project}-root{self.i}-{role}'

    def chown(self, path):
        subprocess.run(['chown', '-R', '10001:10001', str(path)], check=True, timeout=120)

    def ubft(self, *args, mounts=(), check=True, timeout=600):
        """A one-off `ubft` in the entity's network namespace as the node user, with the new host's directory at /w. It is the image's own
        ubft, so it is the allowlisted binary the package ships."""
        command = ['docker', 'run', '--rm', '--network', f'container:{self.transport.holder(self.i)}', '--user', '10001:10001', '--read-only',
                   '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--tmpfs', '/tmp', '-e', 'HOME=/tmp',
                   '-v', f'{self.work}:/w', '-v', f'{self.gen / "network"}:/network:ro']
        for source, target in mounts:
            command += ['-v', f'{source}:{target}']
        done = subprocess.run(command + ['--entrypoint', 'ubft', self.image, *map(str, args)], text=True, capture_output=True,
                              stdin=subprocess.DEVNULL, timeout=timeout)
        if check and done.returncode:
            raise RuntimeError(f'ubft {" ".join(map(str, args[:3]))}: exit {done.returncode}: {self.r.scrub(done.stderr.strip()[-800:])}')
        return done

    def require_allowlisted(self):
        """The package's own ubft permits checkpoint-started voting in this generation and in no other: the trial is the build, not a binary
        the harness mounts (build-images.py --checkpoint-voting-generation, read back through ubft build-info)."""
        report = self.ubft('build-info', '--json', check=False)
        try:
            permitted = json.loads(report.stdout)['checkpointVotingGenerations']
        except (ValueError, KeyError):
            permitted = None
        self.r.expect(permitted == [self.gid], 'the package\'s ubft permits checkpoint-started voting in this generation only',
                      f'reported {json.dumps(permitted)} for generation {self.gid} (exit {report.returncode})')

    def tool(self, binary, *args, timeout=300):
        done = subprocess.run([str(binary), *map(str, args)], text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout)
        if done.returncode:
            raise RuntimeError(f'{Path(binary).name} {args[0]}: exit {done.returncode}: {self.r.scrub((done.stdout + done.stderr).strip()[-800:])}')
        return done.stdout

    def post(self, url, body=b'{}', timeout=10):
        """POST to a URL inside the entity's namespace (the replacement's or the copy's operator listener)."""
        command = self.transport.command(self.i, '', timeout)
        command[-2] = url
        done = subprocess.run(command, input=body, capture_output=True, timeout=timeout + 30)
        if done.returncode:
            return None, b''
        status, _, payload = done.stdout.partition(b'\n')
        return int(status), payload

    def checkpoint_status(self, port):
        status, body = self.post(f'http://127.0.0.1:{port}/api/v1/checkpoint/status')
        return json.loads(body) if status == 200 else None

    def signers(self, j):
        try:
            status, body = self.transport.post(j, '/api/v1/q3/signers', b'{}')
            return json.loads(body) if status == 200 else None
        except (handoff_ops.HandoffError, ValueError, subprocess.TimeoutExpired):
            return None

    def incumbents(self):
        return [j for j in range(1, self.r.n + 1) if j != self.i]

    def chain_position(self):
        """The highest (epoch, round) of a committed certificate any incumbent serves, and whether the returning signer signed it."""
        best, signed = None, False
        for j in self.incumbents():
            s = self.signers(j)
            if not s:
                continue
            at = (s.get('epoch', 0), s.get('round', 0))
            if best is None or at > best:
                best = at
                signed = any(x.get('nodeId') == self.node_id for x in s.get('signers') or [])
        return best, signed

    def wait_signed(self, what, seconds, after=None):
        """The first committed certificate (above `after`) that carries the returning signer's signature, as an incumbent serves it. A timeout
        records the replacement's own status first: why it was not voting is the evidence, and a failed wait used to leave none."""
        def probe():
            at, signed = self.chain_position()
            return at if signed and at and (after is None or at > after) else None
        try:
            return self.r.wait(what, probe, seconds, every=2)
        except Exception:
            try:
                status = self.checkpoint_status(8002)
            except (subprocess.TimeoutExpired, OSError):
                status = None
            if status:
                (self.ev / 'status-at-timeout.json').write_text(json.dumps(status, indent=1) + '\n')
            (self.ev / 'replacement-at-timeout.log').write_text(self.r.scrub(self.logs(self.container('replacement')), True))
            raise

    def wait_epoch_after(self, epoch, seconds):
        def probe():
            at, _ = self.chain_position()
            return at if at and at[0] > epoch else None
        return self.r.wait(f'the chain changes epoch after {epoch}', probe, seconds, every=5)

    def wait_progress(self, seconds=120):
        start, _ = self.chain_position()
        self.r.expect(start is not None, 'an incumbent serves its committed certificate')
        if start is None:   # the expectation above fails the stage; do not compare with None inside the probe
            return None, None
        at = self.r.wait('the incumbents keep committing', lambda: (p := self.chain_position()[0]) and p > start and p, seconds, every=3)
        return start, at

    def logs(self, name, since=None, tail=None):
        args = ['docker', 'logs', '--timestamps'] + (['--since', since] if since else []) + (['--tail', str(tail)] if tail else []) + [name]
        done = subprocess.run(args, text=True, capture_output=True, timeout=120)
        return done.stdout + done.stderr

    def checked_logs(self, name, since=None, tail=None):
        """A log read that fails is the stage's failure: an unreadable copy is not a copy that signed nothing (the twin check counts what it is
        given, so a silently empty read would pass it)."""
        args = ['docker', 'logs', '--timestamps'] + (['--since', since] if since else []) + (['--tail', str(tail)] if tail else []) + [name]
        done = subprocess.run(args, text=True, capture_output=True, timeout=120)
        if done.returncode:
            raise RuntimeError(f'logs of {name}: exit {done.returncode}: {self.r.scrub((done.stdout + done.stderr).strip()[-400:])}')
        return done.stdout + done.stderr

    def watch_stopped(self, role):
        """Start sampling a stopped container's state every two seconds; the returned call stops the sampling and gives the samples. A stage
        that claims a seat was out has to know it stayed out, not that two inspections found it out.

        An inspection that times out is a sample with no answer (None), not the end of the sampler: a `docker inspect` that hangs must not kill
        the thread and leave the stage with the samples collected before it, which is exactly the shape a seat that came back would produce."""
        samples, errors, stop = [], [], threading.Event()

        def loop():
            while not stop.is_set():
                try:
                    state = self.running(role)
                except (subprocess.TimeoutExpired, OSError) as error:
                    errors.append(f'{utc()}: {type(error).__name__}: {error}')
                    state = None
                samples.append((time.time(), state))
                stop.wait(2)
        thread = threading.Thread(target=loop, daemon=True)
        thread.start()

        def finish():
            stop.set()
            thread.join(30)
            if thread.is_alive():
                raise RuntimeError(f'the stopped-seat sampler of {role} did not finish 30 s after the stop: its samples are incomplete')
            if errors:
                raise RuntimeError(f'the stopped-seat sampler of {role} failed {len(errors)} inspections: {errors[0]}')
            return samples
        return finish

    def stayed_stopped(self, what, samples, role='replacement', after=None):
        """The sampling of watch_stopped as an expectation: it saw the container (not None), never running, over a real interval — and, when
        `after` is given, a final inspection after that moment, so the record covers the whole rotation and not only its start."""
        states = [state for _, state in samples]
        covered = after is None or (samples and samples[-1][0] >= after)
        self.r.expect(states and all(state is False for state in states) and len(states) >= 5 and covered, what,
                      f'{len(states)} samples, any running: {any(state for state in states)}, unreadable: '
                      f'{sum(1 for state in states if state is None)}' +
                      (f', last sample {samples[-1][0] - after:.0f} s after the second rotation' if samples and after else ''))

    def compose_logs(self, service, since):
        """One service's logs since a time. A read that fails is the stage's failure, not an empty log: the equivocation check counts what it
        is given, and a silently empty read would pass it."""
        done = self.rec.dc('logs', '--no-color', '--timestamps', '--since', since, service, check=False)
        if done.returncode:
            raise RuntimeError(f'logs of {service} since {since}: exit {done.returncode}: '
                               f'{self.r.scrub((done.stdout + done.stderr).strip()[-400:])}')
        if not done.stdout.strip():
            raise RuntimeError(f'logs of {service} since {since} are empty: the incumbents log every round they commit')
        return done.stdout

    def remove(self, role):
        """Stop and remove one container this stage started (by its exact name, and only when it carries this generation's owner label)."""
        name = self.container(role)
        docker_guard.stop(name, owner=self.project, seconds=STOP_SECONDS)
        (self.ev / f'{role}.log').write_text(self.r.scrub(self.logs(name), True))
        docker_guard.remove('container', name, owner=self.project)

    def running(self, role):
        """Whether the container is running, from `docker inspect`: None when it cannot be inspected at all."""
        done = subprocess.run(['docker', 'inspect', '--format', '{{.State.Running}}', self.container(role)], text=True, capture_output=True,
                              timeout=30)
        if done.returncode:
            return None
        return done.stdout.strip() == 'true'

    def stop(self, role):
        """Stop, and check that it stopped: an ignored stop turns the late seat into four seats (nothing is late) and the twin copy into a
        copy of a running home."""
        name = self.container(role)
        done = docker_guard.stop(name, owner=self.project, seconds=STOP_SECONDS)
        if done.returncode or self.running(role) is not False:
            # docker_guard runs docker with text=True, so the detail is already a string
            raise RuntimeError(f'stopping {name}: exit {done.returncode}, still running: {self.r.scrub((done.stderr or "")[-300:])}')

    def start(self, role):
        # a restart is a use of an existing container, so it goes through the guard like a stop: verified as this generation's, and addressed by
        # the inspected identity (bft-core#1623 review)
        name = self.container(role)
        done = docker_guard.start(name, owner=self.project)   # verified as this generation's, and started by its inspected identity
        state = subprocess.run(['docker', 'inspect', '--format', '{{.State.Running}}', name], text=True, capture_output=True, timeout=30)
        if done.returncode or state.stdout.strip() != 'true':
            raise RuntimeError(f'starting {name}: exit {done.returncode}, running {state.stdout.strip()!r}: '
                               f'{self.r.scrub(((done.stderr or "") + (state.stderr or ""))[-300:])}')

    def host_home(self):
        """The imported home's directory on the host: the published home is a link to the completed directory beside it, written in the
        importer's view (/w)."""
        link = self.work / 'home'
        target = os.readlink(link) if link.is_symlink() else str(link)
        if target.startswith('/w/'):
            target = str(self.work / target[3:])
        return (link.parent / target).resolve()

    def custody_status(self, home):
        done = self.ubft('root-node', 'signer-custody', 'status', '--home', home, '--decisions')
        return json.loads(done.stdout)

    # --- the archive of the newest boundary -----------------------------------------------------------------------------------------------
    def archive(self, boundary='fresh'):
        """Assemble a boundary's archive with the operator commands of docs/operations/root-checkpoint-start.md; returns
        (epoch, entry id, entry file names). `boundary` picks which epoch's boundary (BOUNDARY_MODES): the length of the replacement's first
        jump, and whether it crosses an epoch boundary, follows from it."""
        r = self.r
        raw, entries, parts = self.ev / 'raw', self.ev / 'entries', self.ev / 'parts'
        archive = self.work / 'archive'
        for d in (raw, entries, parts):
            shutil.rmtree(d, ignore_errors=True)
            d.mkdir(parents=True)
        if boundary not in BOUNDARY_MODES:
            raise ValueError(f'boundary mode {boundary!r}: one of {BOUNDARY_MODES}')
        start, _ = self.chain_position()
        need = 3 if boundary == 'previous' else 2          # `previous` takes one boundary back, so the chain must be one epoch further on
        at = r.wait('the generation changes epoch (a boundary to build the archive from)',
                    lambda: (p := self.chain_position()[0]) and p[0] > (start or (0, 0))[0] and p[0] >= need and p, 1800, every=5)
        time.sleep(BOUNDARY_SETTLE)   # the activation's entry and proof envelope are written a moment after the switch
        live = self.chain_position()[0]
        epoch = boundary_epoch(boundary, at[0], live[0] if live else at[0])
        r.expect(epoch >= 2, 'the boundary to start from', f'epoch {epoch} in mode {boundary} (the change seen at round {at[1]} of epoch {at[0]})')
        for e in range(2, epoch + 1):
            # the activation's proof envelope is written a moment after the switch: polled to a deadline, not fetched once (the settle above is
            # not a guarantee, and a single failed fetch used to fail the stage before the archive existed)
            deadline = time.monotonic() + ENVELOPE_SECONDS
            while True:
                try:
                    (raw / f'proof-envelope-{e}.cbor').write_bytes(
                        self.rec.fetch('root1', 'q3', 'proof-envelope', '--root-rpc', self.rec.root_rpc, '--epoch', str(e)))
                    break
                except (handoff_ops.HandoffError, subprocess.CalledProcessError, subprocess.TimeoutExpired, RuntimeError, OSError) as e_:
                    if time.monotonic() > deadline:
                        raise RuntimeError(f'the proof envelope of epoch {e} is not available after {ENVELOPE_SECONDS} s: {e_}') from e_
                    time.sleep(5)
        confs = 0
        for n in range(0, 12):
            # one deadline per epoch (a shared one starved the later epochs), the bytes reset each round so a failed fetch can never be written
            # under the next epoch's name, and only a successful fetch counted
            content, deadline = None, time.monotonic() + ENVELOPE_SECONDS
            while True:
                try:
                    content = self.rec.fetch('root1', 'q3', 'shard-conf', '--root-rpc', self.rec.root_rpc, '--epoch', str(n))
                    break
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as e_:
                    if time.monotonic() > deadline:
                        r.say(f'  shard-conf {n}: not served in {ENVELOPE_SECONDS} s: {e_}')
                        break
                    time.sleep(2)
            if content is None or not content:
                continue   # the retries ran out for this epoch: the expectation below names the count that was served
            (raw / f'shard-conf-{n}.json').write_bytes(content)
            confs += 1
        r.expect(confs >= 1, 'root 1 served its shard configurations', str(confs))
        # the signed history from a copy of root 1's entry store (a running root holds the file)
        store = self.ev / 'utb-entries.db'
        shutil.copyfile(self.gen / 'validator1/root/utb-entries.db', store)
        bundle = self.ev / 'utb-bundle.cbor'
        bundle.unlink(missing_ok=True)
        self.tool(r.ubft, 'trust-base', 'utb-export', '--utb-entries-db', store, '--utb-genesis', self.gen / 'network/utb-genesis.cbor',
                  '--utb-genesis-id', self.gid, '--out', bundle)
        split = self.tool(r.checkpoint_evidence, 'split', '--bundle', bundle, '--out', entries)
        (self.ev / 'split.out').write_text(split)
        ids = {int(m.group(1)): m.group(2) for m in re.finditer(r'entry epoch=(\d+) file=\S+ bytes=\d+ entryId=(0x[0-9a-f]{64})', split)}
        r.expect(epoch in ids, 'the signed history reaches the boundary', f'epochs {min(ids)}..{max(ids)}, boundary {epoch}')
        (self.ev / 'boundary.json').write_text(json.dumps({'mode': boundary, 'boundaryEpoch': epoch,
                                                           'changedAt': list(at), 'liveAtBuild': list(live) if live else None},
                                                          indent=1) + '\n')
        entry_id = ids[epoch]
        names = [f'e{n:02d}.cbor' for n in range(1, epoch + 1)]
        built = self.tool(r.checkpoint_evidence, 'build', '--epoch', epoch, '--raw', raw, '--entries', entries, '--out', parts,
                          '--rpc', 'http://' + os.environ.get('TN_PUBLIC_RPC', '127.0.0.1:8545'))
        (self.ev / 'build.out').write_text(built)
        r.expect('library==entry:true independent==entry:true' in built,
                 'the boundary descriptor from the library and from the independent writer equal the entry\'s StateHash', f'epoch {epoch}')
        shutil.rmtree(archive, ignore_errors=True)
        archive.mkdir(parents=True)
        p = parts
        self.tool(r.ubft, 'trust-base', 'checkpoint-export', '--body', p / 'body.cbor', '--commit-proof', p / 'commit-proof.cbor',
                  '--descriptor', p / 'descriptor.cbor', '--entry', p / 'entry.cbor', '--header', p / 'header.rlp', '--input-record', p / 'input-record.cbor',
                  '--shard-conf', p / 'shard-conf.cbor', '--shard-path', p / 'shard-path.cbor', '--tr-hash', (p / 'tr-hash.txt').read_text().strip(),
                  '--unicity-path', p / 'unicity-path.cbor', '--out', archive / 'sidecar.cbor')
        history_dir = self.ev / 'history'
        shutil.rmtree(history_dir, ignore_errors=True)
        history_dir.mkdir()
        for name in names:
            shutil.copyfile(entries / name, history_dir / name)
        self.tool(r.checkpoint_archive, 'history', '--entries', history_dir, '--out', archive / 'history.cbor')
        files = ['sidecar=sidecar.cbor', 'history=history.cbor']
        if epoch == 2:
            shutil.copyfile(raw / 'proof-envelope-2.cbor', archive / 'activation.cbor')
            files.append('activation=activation.cbor')
        else:
            self.tool(r.checkpoint_archive, 'activations', '--dir', raw, '--pattern', 'proof-envelope-%d.cbor', '--from', 2, '--to', epoch,
                      '--out', archive / 'activations')
            files += [f'activation-page={f.name}' for f in sorted(archive.glob('activations-*.cbor'))]
        pos = self.tool(r.checkpoint_archive, 'pos', '--bundle', raw / f'proof-envelope-{epoch}.cbor')
        (self.ev / 'pos.out').write_text(pos)
        m = re.search(r'records epoch \d+ firstRound \d+ count (\d+)', pos)
        r.expect(m is not None, 'the boundary\'s record position reads', pos.strip()[-200:])
        count = int(m.group(1))   # the boundary's own Count: the exact prefix through it (First is a round, not a record index)
        db = self.ev / 'rootchain.db'
        shutil.copyfile(self.gen / 'validator1/root/rootchain.db', db)
        pages = archive / 'records'
        pages.mkdir()
        self.tool(r.checkpoint_archive, 'records', '--db', db, '--bundle', raw / f'proof-envelope-{epoch}.cbor',
                  '--count', count, '--out', pages)
        files += [f'record-page=records/{f.name}' for f in sorted(pages.glob('records-*.cbor'))]
        export = [r.ubft, 'root-node', 'checkpoint-export', '--dir', archive, '--network', NETWORK_ID, '--utb-genesis-id', self.gid,
                  '--config-id', self.config_id, '--entry-id', entry_id]
        for f in files:
            export += ['--file', f]
        self.tool(*export)
        hist = self.work / 'history'
        shutil.rmtree(hist, ignore_errors=True)
        shutil.copytree(history_dir, hist)
        self.chown(self.work)
        (self.ev / 'archive.json').write_text(json.dumps({'epoch': epoch, 'entryId': entry_id, 'files': files, 'records': count}, indent=1) + '\n')
        self.mark('archive-ready')
        return epoch, entry_id, names

    # --- the replacement root -------------------------------------------------------------------------------------------------------------
    def run_args(self, home, address=None, rpc=None, bundle=None, member=True):
        """The entity's own root command line, with the imported home, its entry store and signer custody."""
        base = list(self.compose['services'][f'root{self.i}']['entrypoint'][1:])
        out, skip = [], 0
        drop = set() if member else {'--vr-evm-authority-socket', '--vr-evm-authority-credential', '--vr-shard-rpc'}
        replace = {'--home': home, '--utb-entries-db': f'{home}/root-utb-entries.db'}
        if address:
            replace['--address'] = address
        if rpc:
            replace['--rpc-server-address'] = rpc
        if bundle:
            replace['--utb-bundle-address'] = bundle
        for k, arg in enumerate(base):
            if skip:
                skip -= 1
                continue
            if arg in drop:
                skip = 1
                continue
            out.append(arg)
            if arg in replace and k + 1 < len(base):
                out.append(replace[arg])
                skip = 1
        return out + ['--signer-custody']

    def suffix_sources(self, start=True):
        """The --checkpoint-suffix-source URLs: a relay of the observations route in each genesis entity's pod that this gate never replaces.
        With start=False the URLs are named and nothing serves them yet (cp-returning-retry)."""
        image = self.compose['services']['rpc']['image']
        urls = []
        for j in range(1, self.r.n):
            if j == self.i:
                continue
            name = f'{self.project}-suffix-source{j}'
            if start and subprocess.run(['docker', 'inspect', name], capture_output=True, timeout=60).returncode != 0:
                subprocess.run(['docker', 'run', '-d', '--name', name, *docker_guard.label_args(self.project),
                                '--network', f'container:{self.transport.holder(j)}', '--restart', 'no',
                                '--user', '10001:10001', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
                                '--memory', '64m', '--entrypoint', 'python3', image, '-c', SUFFIX_RELAY, str(SUFFIX_PORT)],
                               check=True, capture_output=True, timeout=120)
            urls.append(f'http://root{j}:{SUFFIX_PORT}')
        return urls

    def suffix_flag(self):
        """Whether the shipped ubft's `root-node run` takes --checkpoint-suffix-source (it arrives with the suffix-backfill work). The probe
        fails closed: a help page that cannot be read, or exits non-zero, is not "no flag", and the decision is an expectation of the returning
        stage (PRE_BACKFILL names a run that is *expected* to lack it), so a stage cannot pass without exercising the reconstruction."""
        if getattr(self, '_suffix_flag', None) is None:
            done = subprocess.run(['docker', 'run', '--rm', '--network', 'none', '--entrypoint', 'ubft', self.image, 'root-node', 'run', '--help'],
                                  text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=120)
            if done.returncode:
                raise RuntimeError(f'the shipped ubft\'s root-node run --help: exit {done.returncode}: '
                                   f'{self.r.scrub((done.stdout + done.stderr).strip()[-400:])}')
            self._suffix_flag = '--checkpoint-suffix-source' in (done.stdout + done.stderr)
        return self._suffix_flag

    def launch(self, role, home, sources=True, **kw):
        member = kw.get('member', True)
        mounts = ['-v', f'{self.work}:/w', '-v', f'{self.gen / "network"}:/network:ro', '-v', f'{self.gen / f"validator{self.i}/jwt"}:/jwt:ro']
        if member:
            mounts += ['-v', f'{self.gen / f"validator{self.i}/auth/pop"}:/pop:ro']
        suffix = []
        if self.suffix_flag():
            suffix = [a for url in self.suffix_sources(sources) for a in ('--checkpoint-suffix-source', url)]
        else:
            self.r.say('  this build takes no --checkpoint-suffix-source: a QC jump cannot be reconstructed from the incumbents (the backfill work)')
        command = ['docker', 'run', '-d', '--name', self.container(role), *docker_guard.label_args(self.project),
                   '--network', f'container:{self.transport.holder(self.i)}',
                   '--restart', 'no', '--user', '10001:10001', '--read-only', '--tmpfs', '/tmp:size=64m,mode=1777', '--cap-drop', 'ALL',
                   '--security-opt', 'no-new-privileges:true', '--memory', '384m', '--pids-limit', '128', *mounts,
                   self.image, 'root-node', 'run', *self.run_args(home, **kw), *suffix]
        subprocess.run(command, check=True, capture_output=True, timeout=120)
        self.mark(f'{role}-started')

    def checkpoint_home(self, boundary='fresh'):
        """A new home at /w/home from a boundary's archive (`root-node checkpoint-import`); `boundary` is BOUNDARY_MODES."""
        self.require_allowlisted()
        if self.work.exists():
            shutil.rmtree(self.work)
        self.work.mkdir(mode=0o700)
        self.chown(self.work)
        epoch, entry_id, names = self.archive(boundary)
        self.boundary_mode, self.boundary_epoch = boundary, epoch
        self.ubft('root-node', 'checkpoint-import', '--target-home', '/w/home', '--network', NETWORK_ID, '--utb-genesis-id', self.gid,
                  '--config-id', self.config_id, '--confirmed-entry-id', entry_id, '--archive', '/w/archive',
                  '--genesis', '/network/trust-base.json', '--genesis-entry', '/network/utb-genesis.cbor',
                  '--history', ','.join(f'/w/history/{n}' for n in names),
                  '--shard-conf', '/network/full-shard-conf.json,/network/aggregator-conf.json',
                  '--genesis-identities', '/network/genesis-identities.json', '--vr-deployment', '/network/vr-deployment.json', timeout=1800)
        self.mark('checkpoint-imported')

    # --- stages ---------------------------------------------------------------------------------------------------------------------------
    def returning(self, hold_sources=False, boundary='fresh'):
        """`boundary` (BOUNDARY_MODES) is where the archive's boundary falls relative to the chain: `fresh` (the default) makes the first jump
        a few dozen rounds inside one epoch, `previous` makes it cross an epoch boundary on purpose (cp-returning-crossing)."""
        r = self.r
        r.expect(boundary in BOUNDARY_MODES, 'the boundary mode is one of BOUNDARY_MODES', f'{boundary!r}: {BOUNDARY_MODES}')
        r.expect(self.gid and self.config_id, 'the generation runs the signed trust-base profile (a UTB genesis id and protocol configuration id)')
        r.expect(bool(r.checkpoint_evidence and r.checkpoint_archive and r.ubft),
                 'the stage has --checkpoint-evidence, --checkpoint-archive and --ubft')
        self.checkpoint_home(boundary)
        dest = self.ubft('root-node', 'signer-custody', 'import-prepare', '--home', '/w/home').stdout.strip()
        r.expect(re.fullmatch(r'0x[0-9a-f]{64}', dest) is not None, 'the new home prepared its one-time receiving key', dest[:18])
        # the old host stops; its ordinary home transfers the key and the signing state and is fenced
        self.rec.dc('stop', '-t', str(STOP_SECONDS), f'root{self.i}')
        self.mark('old-root-stopped')
        old = self.gen / f'validator{self.i}/root'
        exported = self.ubft('root-node', 'signer-custody', 'export', '--home', '/state', '--utb-genesis-id', self.gid,
                             '--utb-genesis', '/network/utb-genesis.cbor', '--utb-entries-db', '/state/utb-entries.db', '--to', dest, '--out', '/w/transfer.pkg', mounts=[(old, '/state')])
        (self.ev / 'export.json').write_text(exported.stdout)
        self.mark('exported')
        # the new host's transport key: the old home's keys.json, from which export removed the consensus key
        home = self.host_home()
        shutil.copyfile(old / 'keys.json', home / 'keys.json')
        os.chmod(home / 'keys.json', 0o600)
        self.chown(home)
        imported = self.ubft('root-node', 'signer-custody', 'import', '--home', '/w/home', '--package', '/w/transfer.pkg',
                             '--utb-genesis-id', self.gid)
        (self.ev / 'import.json').write_text(imported.stdout)
        self.mark('imported')
        # the gate is the build's to open: the package's allowlist names this generation, so no refusal to work around here
        gate = self.ubft('root-node', 'signer-custody', 'gate', '--enable', '--home', '/w/home', '--utb-genesis-id', self.gid)
        (self.ev / 'gate-on.json').write_text(gate.stdout)
        self.mark('gate-on')
        start, _ = self.chain_position()
        r.expect(start is not None, 'an incumbent serves its committed certificate before the replacement starts')
        if start is None:   # the expectation fails the stage; the jump's shape cannot be stated against no head
            raise RuntimeError('no committed position to measure the first jump against')
        self.launch('replacement', '/w/home', sources=not hold_sources)
        # The first *install*, not the current head: `recoveryJumps` is cumulative and the status's epoch describes the head, so a later status
        # cannot establish which epoch the first install landed in. Polling every second for the first status that reports a jump gives that
        # install; seeing 2 means the first one was missed and the shape is unverified (jump_shape_verified).
        landed = r.wait('the replacement installs its first recovery (a QC jump past the checkpoint)',
                        lambda: (st := self.checkpoint_status(8002)) and (st.get('recoveryJumps') or 0) >= 1 and st,
                        JUMP_SECONDS, every=1)
        at_head = r.wait('the replacement recovers to the head position it started from',
                         lambda: (st := self.checkpoint_status(8002)) and st.get('round') and st.get('round') >= start[1] and st,
                         JUMP_SECONDS, every=3)
        ok, detail = boundary_verdict(boundary, self.boundary_epoch, landed['epoch'])
        detail = f'{detail} (head at {at_head.get("epoch")}/{at_head.get("round")} after {at_head.get("recoveryJumps")} jumps)'
        # a status that merely reached the baseline round proves nothing about the jump: the shape is read over a recovery install (a QC jump
        # the store installed), so a status with no jump is reported as unverified and fails the stage instead of passing on a round number
        verified = jump_shape_verified(landed, start, at_head)
        # the catch-up target is compared as a position too: a status that reports the same round in a later epoch has not caught up
        caught_up = bool(at_head and (at_head.get('epoch'), at_head.get('round')) >= (start[0], start[1]))
        (self.ev / 'first-jump.json').write_text(json.dumps(
            {'mode': boundary, 'boundaryEpoch': self.boundary_epoch, 'headAtStart': list(start),
             'landed': {'epoch': landed.get('epoch'), 'round': landed.get('round'), 'contiguousRound': landed.get('contiguousRound'),
                        'recoveryJumps': landed.get('recoveryJumps')}, 'caughtUp': caught_up,
             'verifiedInstall': verified, 'detail': detail}, indent=1) + '\n')
        r.expect(caught_up, 'the replacement reached the head position it started from',
                 f'head at start {tuple(start)}, status {at_head.get("epoch")}/{at_head.get("round")}')
        r.expect(verified, 'the first install is a recovery install between the start and the head, so the jump\'s shape is verified',
                 f'recoveryJumps {landed.get("recoveryJumps")} at epoch {landed.get("epoch")} round {landed.get("round")} (unverified)')
        r.expect(ok, 'the first jump\'s shape (the archive boundary against where the replacement landed)', detail)
        if hold_sources:
            # cp-returning-retry: the sources are named but unreachable at the first jump, then served. The duty must reconstruct the
            # range that attempt owed (EXPECTED TO FAIL before #1591's fix of the retry of a failed first attempt).
            r.expect(self.suffix_flag(), 'the build takes --checkpoint-suffix-source: this stage needs it to fail one attempt on purpose')
            failed = r.wait('the first backfill attempt fails with no source reachable',
                            lambda: (self.checkpoint_status(8002) or {}).get('backfillAttempt'), 900, every=3)
            (self.ev / 'retry-first-attempt.json').write_text(json.dumps({'backfillAttempt': failed}, indent=1) + '\n')
            self.mark('first-attempt-failed')
            self.suffix_sources()
            self.mark('sources-served')
            r.say(f'  the first attempt failed ({r.scrub(str(failed))[-200:]}); the sources are served from now on')
        else:
            ok, detail = suffix_expectation(self.suffix_flag())
            r.expect(ok, 'the build takes --checkpoint-suffix-source: a QC jump cannot be reconstructed without it', detail)
        at = self.wait_signed('a committed certificate carries the returning signer\'s signature' +
                              (' after a failed first backfill attempt (expected to fail before the #1591 retry fix)' if hold_sources else ''),
                              900, after=start)
        self.mark('first-signed-certificate')
        r.expect(True, 'the returning signer votes from the checkpoint-started home',
                 f'epoch {at[0]} round {at[1]}, {self.times["first-signed-certificate"] - self.times["replacement-started"]:.1f} s after start')
        status = self.checkpoint_status(8002)
        (self.ev / 'replacement-status.json').write_text(json.dumps(status, indent=1) + '\n')
        r.expect(status and (status.get('voting') or {}).get('voting') is True, 'the replacement reports its voting gate open',
                 json.dumps((status or {}).get('voting')))
        after = self.wait_epoch_after(at[0], 1500)
        self.mark('epoch-changed')
        signed = self.wait_signed(f'the returning signer signs in epoch {after[0]}', 600, after=(after[0], 0))
        r.expect(True, 'the epoch changed with the returning signer and it signs in the new epoch', f'epoch {signed[0]} round {signed[1]}')

    def twin(self):
        """A whole-home copy of the running replacement, started beside it after the original went on signing. The copy must fault (its own fence
        sees the journal of a home that signed) or sign nothing, and the lane must keep committing — and changing epoch — while both run: a copy
        that never started, or one that exits and is never observed, is not a copy that signed nothing."""
        r = self.r
        name, twin = self.container('replacement'), self.container('twin')
        r.expect(subprocess.run(['docker', 'inspect', name], capture_output=True, timeout=60).returncode == 0, 'cp-returning left the replacement running')
        r.expect(self.running('replacement') is True, 'the replacement is running before the copy is taken')
        home = self.host_home()
        copy = self.work / 'twin'
        shutil.rmtree(copy, ignore_errors=True)
        self.stop('replacement')   # checked: a copy of a running home is not a copy of a committed one
        self.mark('original-stopped-for-copy')
        shutil.copytree(home, copy, symlinks=True)   # the whole home: fence, journal, root store, entry store, keys
        self.chown(copy)
        self.start('replacement')
        self.mark('original-restarted')
        since = utc()
        # the original signs on, so the copy's marks fall behind what the chain carries
        start, _ = self.chain_position()
        r.expect(start is not None, 'an incumbent serves its committed certificate before the copy starts')
        self.wait_signed('the original signs again after the copy was taken', 600, after=start)
        time.sleep(20)
        self.mark('twin-start')
        self.launch('twin', '/w/twin', address='/ip4/0.0.0.0/tcp/8020', rpc='127.0.0.1:8022', bundle='127.0.0.1:8021', member=False)
        # positive startup: the copy runs, and its operator listener answers (a container that exits at once is not an observation)
        r.expect(self.running('twin') is True, 'the copy started')
        r.wait('the copy\'s operator listener answers', lambda: self.checkpoint_status(8022) is not None, 180, every=3)
        # the baseline is taken now, with the copy up and its listener answering: an epoch change that happened before (or while) the copy was
        # launched is not an observation of it. The loop runs until the duration and an epoch change are both seen, and a confirmed fault ends it
        # at once (a fault is the pass, not an early exit that then fails a read count).
        baseline, _ = self.chain_position()
        r.expect(baseline is not None, 'an incumbent serves its committed certificate when the copy starts')
        fault, reads, observed = None, 0, time.monotonic()
        position = baseline
        deadline = time.monotonic() + TWIN_SECONDS
        while time.monotonic() < deadline:
            reads += 1
            if FAULT_LINE in self.checked_logs(twin, tail=400):   # a failed read raises: an unreadable copy signed nothing is not a pass
                fault = time.time() - self.times['twin-started']
                break
            # both instances, every read: the original is the one the chain needs, and a lane that progressed with it stopped has not observed
            # the copy under the conditions this stage is about
            if self.running('twin') is not True:
                raise RuntimeError('the copy stopped running without logging its custody fault: it was not observed for the interval')
            if self.running('replacement') is not True:
                raise RuntimeError('the original stopped running during the observation: the lane did not progress under both instances, '
                                   'so the copy\'s silence was not observed')
            at, _ = self.chain_position()
            if at:
                position = at
            seconds = time.monotonic() - observed
            if baseline is not None and seconds >= TWIN_MIN_OBSERVATION and position[0] > baseline[0]:
                break   # the whole interval was observed with both instances running, and the epoch changed inside it
            time.sleep(5)
        self.mark('twin-observed')
        seconds = time.monotonic() - observed
        (self.ev / 'twin-observation.json').write_text(json.dumps(
            {'seconds': round(seconds, 1), 'reads': reads, 'faulted': fault is not None, 'position': list(position),
             'start': list(start), 'baseline': list(baseline) if baseline else None,
             'epochChanged': bool(baseline and position[0] > baseline[0])}, indent=1) + '\n')
        # the progress is the one measured inside the interval (the old probe started after it and could be satisfied by a lane that advanced only
        # once the copy was gone)
        progress = (baseline, position)
        orig_log, twin_log = self.checked_logs(name, since), self.checked_logs(twin)
        # a successful read that returned nothing is not evidence that the copy signed nothing
        r.expect(bool(twin_log.strip()), 'the copy\'s log was read, not empty', f'{len(twin_log)} bytes read from {twin}')
        leaders = {j: equivocation_lines(l)[0] for j, l in ((j, self.compose_logs(f'root{j}', since)) for j in self.incumbents())}
        self.remove('twin')
        self.stop('replacement')
        original = self.custody_status('/w/home')
        copied = self.custody_status('/w/twin')
        self.start('replacement')
        (self.ev / 'twin-original-status.json').write_text(json.dumps(original, indent=1) + '\n')
        (self.ev / 'twin-copy-status.json').write_text(json.dumps(copied, indent=1) + '\n')
        a = {(d['kind'], d['epoch'], d['round']): d['statement'] for d in original.get('decisions') or []}
        b = {(d['kind'], d['epoch'], d['round']): d['statement'] for d in copied.get('decisions') or []}
        conflicts = sorted(k for k in a.keys() & b.keys() if a[k] != b[k])
        copy_only = sorted(b.keys() - a.keys())
        twin_signed = sum('signed vote' in l or 'signed timeout vote' in l for l in twin_log.splitlines())
        result = {'timeToFaultSeconds': fault, 'twinSignedLines': twin_signed, 'conflictingSlots': [list(k) for k in conflicts],
                  'copyOnlySlots': [list(k) for k in copy_only], 'originalFaulted': FAULT_LINE in orig_log,
                  'leaderEquivocationLines': leaders, 'observation': {'seconds': round(seconds, 1), 'reads': reads},
                  'progress': [list(progress[0]), list(progress[1])], 'epochChanged': position[0] > start[0]}
        (self.ev / 'twin.json').write_text(json.dumps(result, indent=1) + '\n')
        r.say('  twin: ' + json.dumps(result))
        # a fault ends the observation at its first read and is evidence by itself; without one the interval above is the evidence
        silent, why = twin_silence_ok(fault, twin_signed, seconds, baseline, position)
        r.expect(silent, 'the copy faults, or signs nothing for the whole observed interval', f'{why} ({reads} reads)')
        # A fault confirms the copy at its own read, and that read may be the first one: no silence interval is claimed then, and the progress
        # checks of the interval are not made (bft-core#1589 review 5 — they used to reject the outcome the fault had just confirmed).
        if fault is None:
            # progress by position, not by epoch alone: a lane that kept committing inside one epoch has progressed too
            r.expect(bool(progress[0] and progress[1] and tuple(progress[1]) > tuple(progress[0])),
                     'the incumbents kept committing while both instances ran', f'{progress[0]} -> {progress[1]}')
            r.expect(baseline and tuple(position) > tuple(baseline), 'the epoch changed while both instances ran',
                     f'epoch {(baseline or (0, 0))[0]} -> {position[0]} in {seconds:.0f} s')
        r.expect(True, 'conflicting statements the two journals released', f'{len(conflicts)} slots, {len(copy_only)} decisions only the copy made, '
                 f'original faulted: {result["originalFaulted"]}, leader equivocation warnings: {sum(leaders.values())}')

    def gate_off(self):
        r = self.r
        name = self.container('replacement')
        r.expect(subprocess.run(['docker', 'inspect', name], capture_output=True, timeout=60).returncode == 0, 'the replacement exists')
        self.stop('replacement')
        off = self.ubft('root-node', 'signer-custody', 'gate', '--disable', '--home', '/w/home', '--utb-genesis-id', self.gid)
        (self.ev / 'gate-off.json').write_text(off.stdout)
        before = self.custody_status('/w/home')
        self.mark('gate-off')
        start, _ = self.chain_position()
        r.expect(start is not None, 'an incumbent serves its committed certificate before the gate is turned off')
        self.start('replacement')
        epoch_at = self.wait_epoch_after(start[0], 1500)
        self.mark('gate-off-epoch-changed')
        # a read that failed is not a sample: the check is that the fenced signer is missing from certificates that were read, and a loop that
        # counts failed reads as observations could pass having inspected none
        # the samples must be at or beyond the switch (a read of the epoch the switch left is not a read of the gate being off), and each of the
        # ten is a distinct certificate: ten reads of five positions is five observations of the fenced signer being absent
        reads, failed, seen, signed = 0, 0, set(), []
        deadline = time.monotonic() + 240
        while time.monotonic() < deadline:
            at, s = self.chain_position()
            if at is None:
                failed += 1
            else:
                reads += 1
                seen |= advancing_at_or_beyond({at}, epoch_at)   # only certificates of the switched-to epoch count toward the threshold
                if s and at > start:
                    signed.append(list(at))
            if len(seen) >= GATE_OFF_MIN_READS:
                break
            time.sleep(2)
        (self.ev / 'gate-off-reads.json').write_text(json.dumps({'reads': reads, 'failed': failed, 'distinct': len(seen),
                                                                 'positions': [list(p) for p in sorted(seen)], 'start': list(start),
                                                                 'switch': list(epoch_at), 'signed': signed}, indent=1) + '\n')
        r.expect(len(seen) >= GATE_OFF_MIN_READS,
                 'distinct, advancing certificates at or beyond the switch were read', f'{reads} reads ({failed} failed), {len(seen)} distinct '
                 f'positions at or beyond the switch {list(epoch_at)}, from {sorted(seen)[:1]} to {sorted(seen)[-1:]}, start {list(start)}')
        status = self.checkpoint_status(8002)
        (self.ev / 'gate-off-status.json').write_text(json.dumps(status, indent=1) + '\n')
        self.stop('replacement')
        after = self.custody_status('/w/home')
        (self.ev / 'gate-off-journal.json').write_text(json.dumps({'before': before, 'after': after}, indent=1) + '\n')
        r.expect((before.get('decisions') or []) == (after.get('decisions') or []), 'with the gate off the journal recorded no decision and kept every one',
                 f'{len(after.get("decisions") or [])} decisions')
        r.expect(not signed, 'no committed certificate carries the fenced signer\'s signature', f'{reads} readable certificates, {failed} failed reads')
        voting = (status or {}).get('voting') or {}
        r.expect(voting.get('voting') is False and voting.get('missing') == 'gate', 'the replacement reports voting closed on the gate', json.dumps(voting))
        r.expect(True, 'the chain changed epoch with the signer fenced', f'epoch {epoch_at[0]} round {epoch_at[1]}')
        self.remove('replacement')

    # --- post-#1581 stages: the replacement keeps voting through outages and activations ----------------------------------------------
    def equivocations(self, since):
        """The incumbents' equivocation warnings since a time, per incumbent (equivocation_lines: the warning names no voter, so this is the
        lane's count; the identity's own journals are the attributed evidence)."""
        return {j: equivocation_lines(self.compose_logs(f'root{j}', since)) for j in self.incumbents()}

    def equivocation_total(self, since, evidence, name):
        """The count of the three incumbents' warnings, written to the stage's evidence, and the voters any of them named."""
        counted = self.equivocations(since)
        total = sum(n for n, _ in counted.values())
        voters = sorted({v for _, vs in counted.values() for v in vs})
        (self.ev / f'{name}-equivocations.json').write_text(json.dumps(
            {'since': since, 'perIncumbent': {str(j): n for j, (n, _) in counted.items()}, 'total': total, 'voters': voters,
             'matcher': EQUIVOCATION_LINE}, indent=1) + '\n')
        return total, voters, counted

    def require_running(self):
        r = self.r
        state = subprocess.run(['docker', 'inspect', '--format', '{{.State.Running}}', self.container('replacement')],
                               text=True, capture_output=True, timeout=30)
        r.expect(state.returncode == 0 and state.stdout.strip() == 'true', 'cp-returning left the replacement running',
                 f'inspect exit {state.returncode}' + (f': {self.r.scrub(state.stderr.strip()[-200:])}' if state.returncode else ''))

    def kill(self, role):
        """`docker kill` (no clean stop) of a container this stage runs, checked: a kill that killed nothing is not a crash test, so a
        container that is not running before the kill fails the stage rather than turning it into a plain restart."""
        name = self.container(role)
        state = subprocess.run(['docker', 'inspect', '--format', '{{.State.Running}}', name], text=True, capture_output=True, timeout=30)
        if state.returncode or state.stdout.strip() != 'true':
            raise RuntimeError(f'{name} is not running before the kill (inspect exit {state.returncode}): '
                               f'{self.r.scrub(state.stderr.strip()[-300:])}')
        docker_guard.kill(name, owner=self.project)

    def first_vote_after_start(self, what, seconds):
        """Restart-to-first-signed-certificate time of the replacement."""
        start, _ = self.chain_position()
        t0 = time.time()
        at = self.wait_signed(what, seconds, after=start)
        return at, time.time() - t0

    def late_seat(self):
        """One seat late: the replacement is stopped across two epoch changes (three seats keep the chain going), then restarted from its
        own store with no newer archive. It must catch up and vote again without a re-import, with no conflicting statement."""
        r = self.r
        self.require_running()
        since = utc()
        self.stop('replacement')   # checked: an ignored stop makes all four seats present, and nothing is late
        self.mark('late-seat-stopped')
        out = self.watch_stopped('replacement')   # sampled until the restart: "it stayed stopped through both rotations" is a record
        at, _ = self.chain_position()
        first = self.wait_epoch_after(at[0], 1500)
        second = self.wait_epoch_after(first[0], 1500)
        # a final synchronous sample, taken after the second rotation completed: the sampler's own last sample normally predates that moment, and
        # requiring it to be later made a healthy run fail unless an inspection happened to be in flight
        final_at, final = time.time(), self.running('replacement')
        r.expect(final is False, 'the seat is still stopped after the second rotation',
                 f'sample {final_at - self.times["late-seat-stopped"]:.0f} s after the stop: {final}')
        self.stayed_stopped('the seat stayed stopped through both rotations', out())   # the final synchronous sample above closes the interval
        self.mark('late-seat-two-rotations')
        r.expect(True, 'the three incumbents changed epoch twice without the seat', f'epoch {at[0]} -> {first[0]} -> {second[0]}')
        self.start('replacement')
        self.mark('late-seat-restarted')
        signed, latency = self.first_vote_after_start('the late seat votes again from its own store (no newer archive)', 1800)
        self.mark('late-seat-first-signed')
        status = self.checkpoint_status(8002)
        (self.ev / 'late-seat-status.json').write_text(json.dumps(status, indent=1) + '\n')
        total, voters, eq = self.equivocation_total(since, self.ev, 'late-seat')
        (self.ev / 'late-seat.json').write_text(json.dumps({'rotations': [list(at), list(first), list(second)], 'signed': list(signed),
                                                            'firstVoteSeconds': latency, 'equivocations': total, 'voters': voters,
                                                            'recoveryJumps': (status or {}).get('recoveryJumps'),
                                                            'contiguousRound': (status or {}).get('contiguousRound')}, indent=1) + '\n')
        r.expect(total == 0, 'no incumbent logged an equivocation warning on this lane', f'{total} warnings: {json.dumps({str(k): v[0] for k, v in eq.items()})}')
        r.expect(True, 'the late seat catches up and votes', f'epoch {signed[0]} round {signed[1]}, {latency:.1f} s after the restart')

    def activation_crash(self):
        """A crash at an epoch activation: the replacement is killed (no clean stop) the moment the chain's first certificate of a new epoch
        is seen, and restarted. It must vote in the new epoch, with no conflicting statement and no epoch lockup."""
        r = self.r
        self.require_running()
        since = utc()
        at, _ = self.chain_position()
        new = self.r.wait(f'the next epoch after {at[0]} activates', lambda: (p := self.chain_position()[0]) and p[0] > at[0] and p, 1500, every=1)
        self.kill('replacement')
        self.mark('activation-crash-killed')
        progress = self.wait_progress()
        self.start('replacement')
        self.mark('activation-crash-restarted')
        signed, latency = self.first_vote_after_start('the replacement votes again after the crash at the activation', 1200)
        self.mark('activation-crash-first-signed')
        total, voters, eq = self.equivocation_total(since, self.ev, 'activation-crash')
        (self.ev / 'activation-crash.json').write_text(json.dumps({'killedAt': list(new), 'signed': list(signed), 'firstVoteSeconds': latency,
                                                                  'progress': [list(progress[0]), list(progress[1])],
                                                                  'equivocations': total, 'voters': voters}, indent=1) + '\n')
        r.expect(progress[1] > progress[0], 'the incumbents kept committing across the crash', f'{progress[0]} -> {progress[1]}')
        r.expect(signed[0] >= new[0], 'the replacement votes in the activated epoch', f'killed at {new}, signed at {signed}')
        r.expect(total == 0, 'no incumbent logged an equivocation warning on this lane', f'{total} warnings: {json.dumps({str(k): v[0] for k, v in eq.items()})}')
        later = self.wait_epoch_after(signed[0], 1500)
        r.expect(True, 'the next epoch change completes (no lockup)', f'epoch {later[0]} round {later[1]}')

    def wait_voting(self, seconds):
        """The replacement's own status saying it votes now, within `seconds`; the stage fails with the status's own reason if it does not.
        (cp-reference's position check samples the status ten times; the vote is not one of those instants.)"""
        # A monotonic budget for the whole wait: every read and every sleep is bounded by what is left, and a vote reported after the deadline
        # is a failure, not a success (bft-core#1589 review 5 — wall time and a sleep that ignored the remaining budget let two reads and two
        # three-second sleeps outlast a five-second wait).
        deadline = time.monotonic() + seconds
        status, failures, first = None, 0, True
        while True:
            remaining = deadline - time.monotonic()
            if not first and remaining <= 0:
                break
            first = False
            # a transiently unreadable listener is retried: only the deadline is a verdict. A status read that times out is one of those reads
            # (its subprocess timeout used to escape the loop and fail the stage with the timeout instead of the replacement's own reason).
            try:
                read = self.checkpoint_status(8002)
            except (subprocess.TimeoutExpired, OSError):
                read = None
            if read is not None:
                status = read
            else:
                failures += 1
            voting = (status or {}).get('voting') or {}
            if voting.get('voting') is True and time.monotonic() <= deadline:
                return status
            time.sleep(max(0.0, min(3.0, deadline - time.monotonic())))
        # the loop only ends on the deadline, so the verdict carries the last status the replacement reported
        if status is None:
            self.r.expect(False, f'the replacement reports itself voting at the head (within {seconds} s)',
                          f'no status from the operator listener in {seconds} s ({failures} failed reads)')
        voting = (status or {}).get('voting') or {}
        self.r.expect(False, f'the replacement reports itself voting at the head (within {seconds} s)',
                      f'missing {voting.get("missing")!r}: {voting.get("detail")} (last read after {failures} failed reads)')
        return status

    def timing(self):
        """The checkpoint-started root's round against the incumbents' over a window: does it keep the lane's timing, or does the checkpoint
        path cost it rounds (a lag that grows)? Each sample brackets the status between two incumbent reads, so a read that straddles a round
        is not mistaken for a position."""
        r = self.r
        self.require_running()
        start = time.monotonic()
        samples = []
        while time.monotonic() - start < TIMING_SECONDS:
            before, _ = self.chain_position()
            status = self.checkpoint_status(8002) or {}
            after, _ = self.chain_position()
            samples.append({'at': round(time.monotonic() - start, 2), 'replacement': [status.get('epoch'), status.get('round')],
                            'incumbentsBefore': list(before) if before else None, 'incumbentsAfter': list(after) if after else None,
                            'voting': (status.get('voting') or {}).get('voting')})
            time.sleep(3)
        (self.ev / 'timing.json').write_text(json.dumps(samples, indent=1) + '\n')
        summary = timing_summary(samples)
        (self.ev / 'timing-summary.json').write_text(json.dumps(summary, indent=1) + '\n')
        r.say('  timing: ' + json.dumps(summary))
        r.expect(summary['epochUsable'] >= TIMING_MIN_SAMPLES and summary['windowSeconds'] >= TIMING_MIN_WINDOW
                 and summary['roundsCommitted'] > 0,
                 'the replacement commits rounds through one measured window',
                 f"{summary['epochUsable']} usable samples covering {summary['windowSeconds']} s of epoch {summary['epoch']} "
                 f"(need {TIMING_MIN_SAMPLES} over {TIMING_MIN_WINDOW:.0f} s; {summary['usable']} usable in all), {summary['roundsCommitted']} rounds")
        r.expect(summary['lagGrowth'] is not None and summary['lagGrowth'] <= TIMING_LAG_GROWTH,
                 'the replacement does not fall further behind the incumbents over the window',
                 f"lag {summary['lagFirst']} -> {summary['lagLast']} rounds in {summary['windowSeconds']} s (bound {TIMING_LAG_GROWTH})")
        r.expect(summary['secondsPerRound'] is not None and summary['secondsPerRound'] <= TIMING_SECONDS_PER_ROUND
                 and summary['leadSecondsPerRound'] and summary['secondsPerRound'] <= TIMING_RATIO * summary['leadSecondsPerRound'],
                 'its round time keeps the lane\'s timing (against the incumbents\' own)',
                 f"{summary['secondsPerRound']} s per round, incumbents {summary['leadSecondsPerRound']} s "
                 f"(bounds {TIMING_RATIO}x theirs and {TIMING_SECONDS_PER_ROUND} s; #1602 measured 0.5-1.6 s per proposal)")
        r.expect(True, 'the checkpoint-started root at the lane\'s timing (its own progress: this measures the follower, not voting throughput)',
                 json.dumps(summary))

    def reference(self):
        """The checkpoint-started replacement against the full-replay incumbents: the same committed position, the replacement's duties all
        reconstructed at that position, and whether it reached it contiguously or by recovery jumps."""
        r = self.r
        self.require_running()
        samples = []
        for _ in range(10):
            # the incumbents' position before and after the replacement's own status: each of these is a separate container run a few seconds
            # apart on a chain that commits about a round a second, so a single pair of reads cannot be compared across that gap.
            before, _ = self.chain_position()
            status = self.checkpoint_status(8002) or {}
            after, signed = self.chain_position()
            samples.append({'replacement': [status.get('epoch'), status.get('round')],
                            'incumbentsBefore': list(before) if before else None, 'incumbentsAfter': list(after) if after else None,
                            'signed': signed, 'contiguousRound': status.get('contiguousRound'), 'recoveryJumps': status.get('recoveryJumps'),
                            'duties': [(d.get('Kind'), d.get('State')) for d in ((status.get('duties') or {}).get('Duties') or [])],
                            'voting': status.get('voting')})
            time.sleep(6)
        (self.ev / 'reference.json').write_text(json.dumps(samples, indent=1) + '\n')
        last = samples[-1]
        ok, detail = reference_verdict(samples)
        r.expect(ok, 'the replacement holds the incumbents\' committed position (full-replay reference)', detail)
        r.expect(bool(last['duties']) and all(state == 'reconstructed' for _, state in last['duties']), 'every duty is reconstructed at the head',
                 json.dumps(last['duties']))
        voted = self.wait_voting(REFERENCE_VOTE_SECONDS)
        (self.ev / 'reference-vote.json').write_text(json.dumps(voted, indent=1) + '\n')
        r.expect(any(s['signed'] for s in samples), 'a committed certificate in the samples carries the replacement\'s signature',
                 f'{sum(1 for s in samples if s["signed"])} of {len(samples)}')
        r.expect(True, 'the replacement votes', f'{json.dumps((voted.get("voting") or {}).get("missing"))} missing, '
                 f'{(voted.get("voting") or {}).get("state")} at epoch {voted.get("epoch")} round {voted.get("round")}')
        r.expect(True, 'how the replacement reached the head', f'contiguous to round {last["contiguousRound"]}, {last["recoveryJumps"]} recovery jumps')


    # --- stage 1: a fresh fifth identity whose first-use key lives only in a checkpoint-started custody home ------------------------------
    def fresh_identity(self, info):
        """The joiner entity `info` (joiner.prepare) with a checkpoint-started custody home and a first-use key: `validator apply` takes its
        root proof from the custody (`sign-enrollment`), the election admits it, and its root votes."""
        import pos_join
        import vr_late_joiner
        r, gen, j = self.r, self.gen, self.i
        val = gen / f'validator{j}'
        rec = vr_recover.Recovery(r, 1)
        standing = vr_recover.standing_pin(gen)
        since = utc()
        # the generated root keys: only the transport key (authKey) is kept, so the entity's Compose root service cannot run a second key
        for keys in (val / 'root' / 'keys.json',):
            kc = json.loads(keys.read_text())
            kc.pop('sigKey', None)
            keys.write_text(json.dumps(kc, indent=2) + '\n')
        shipped = (gen / 'network' / 'ureth-flags.txt').read_text().split()
        override_path = gen / handoff_ops.JOINER_OVERRIDE
        override = json.loads(override_path.read_text())
        services = override['services']
        services[f'ureth{j}']['entrypoint'] = vr_late_joiner.release_ureth_entry(services[f'ureth{j}']['entrypoint'], shipped)
        override_path.write_text(json.dumps(override, indent=1, sort_keys=True) + '\n')
        vr_recover.chown(val)
        r.rescan()
        rec.dc('up', '-d', '--no-deps', f'pod{j}', f'ureth{j}')
        self.mark('fresh-pod-up')

        # 1. the custody home: the newest boundary imported, the transport key, a first-use key generated inside the fence, the gate on
        self.checkpoint_home()
        home = self.host_home()
        shutil.copyfile(val / 'root' / 'keys.json', home / 'keys.json')
        os.chmod(home / 'keys.json', 0o600)
        wallet = pos_join.new_wallet(r)
        owner, owner_key = wallet['address'], wallet['private_key']
        (self.work / 'first-use.json').write_text(json.dumps({'purpose': 'checkpoint live gate: a fresh identity', 'owner': owner,
                                                               'generation': self.gid}) + '\n')
        self.chown(self.work)
        first = json.loads(self.ubft('root-node', 'signer-custody', 'init-first-use', '--home', '/w/home', '--statement', '/w/first-use.json',
                                     '--utb-genesis-id', self.gid, '--utb-genesis', '/network/utb-genesis.cbor').stdout)
        (self.ev / 'first-use.json').write_text(json.dumps(first, indent=1) + '\n')
        key = first.get('key', '')
        r.expect(re.fullmatch(r'0x[0-9a-f]{66}', key) is not None, 'the custody home generated a first-use key', key[:20])
        gate = self.ubft('root-node', 'signer-custody', 'gate', '--enable', '--home', '/w/home', '--utb-genesis-id', self.gid)
        (self.ev / 'gate-on.json').write_text(gate.stdout)
        self.mark('fresh-first-use')

        # 2. its signing authority at the current scope (vr-late-joiner), its shard node following the genesis shard nodes
        epoch = rec.root_view(1)['activeEpoch']
        certified = json.loads(rec.exec('root1', 'ubft', 'validator', 'last-signed-uc', '--execution', 'http://127.0.0.1:8545',
                                        '--root-rpc', rec.root_rpc, '--epoch', str(epoch)).stdout)
        auth = val / 'auth'
        (auth / 'pop').mkdir(mode=0o700, exist_ok=True)
        (auth / 'client').mkdir(mode=0o700, exist_ok=True)
        subprocess.run([str(r.ubft), 'signing-authority', 'credential', '--out', str(auth / 'pop' / 'pop.cred')], check=True,
                       capture_output=True, timeout=120)
        (auth / 'current-trust.json').write_bytes(rec.fetch('root1', 'q3', 'trust-base', '--root-rpc', rec.root_rpc, '--epoch', str(epoch)))
        vr = json.loads((gen / 'network' / 'vr-deployment.json').read_text())
        policy = {'network': vr['networkWord'], 'chainId': r.manifest['chain_id'], 'registry': rec.deployment['registry'],
                  'authorized': [{'action': 'register', 'owner': owner, 'payee': owner, 'rootNodeId': self.node_id, 'rootKey': key}]}
        if standing is not None:
            policy = {**policy, 'authorized': [], 'standing': {**standing, 'authorized': []}}
        (auth / 'registration.json').write_text(json.dumps(policy) + '\n')
        (auth / 'lifetime').write_text('fail-stop\n')
        (auth / 'pos-policy-template.json').write_text(json.dumps({'network': vr['networkWord'], 'chainId': r.manifest['chain_id'],
                                                                   'election': rec.deployment['election']}) + '\n')
        override = json.loads(override_path.read_text())
        services = override['services']
        services[f'authority{j}']['entrypoint'] = vr_recover.authority_entrypoint(services[f'authority{j}']['entrypoint'], info['evm'], epoch,
            certified['shardEpoch'] + 1, '/authority/current-trust.json', r.manifest['genesis_hash']) + ['--pending-join-scope']
        override_path.write_text(json.dumps(override, indent=1, sort_keys=True) + '\n')
        vr_recover.chown(val)
        r.rescan()
        rec.dc('up', '-d', '--no-deps', f'authority{j}')
        r.wait('the fresh identity\'s authority answers', lambda: rec.auth_status(j), 120)
        rec.exec(f'authority{j}', 'ubft', 'signing-authority', 'node-info', *vr_recover.OPERATOR, '--out', '/authority/node-info.json')
        rec.dc('up', '-d', '--no-deps', f'shard{j}')
        vr_recover.chown(auth)
        self.mark('fresh-authority-up')

        # 3. the operator home: the custody home's keys.json is its root key file, so `validator apply` reads no root signing key
        op = val / 'fresh-operator'
        shutil.rmtree(op, ignore_errors=True)
        op.mkdir(mode=0o700)
        for rel in ('jwt/jwt.hex', 'ureth-key/p2p-secret'):
            (op / rel).parent.mkdir(mode=0o700, exist_ok=True)
            shutil.copyfile(val / rel, op / rel)
        for d in ('root', 'authority', 'operator'):
            (op / d).mkdir(mode=0o700, exist_ok=True)
        (op / 'operator/owner.key').write_text(owner_key + '\n')
        config = vr_recover.operator_config(r.manifest, rec.deployment, owner, 0)
        if standing is not None:
            config['evmTransportKeys'] = 'evm-node/keys.json'
        (op / 'validator.json').write_text(json.dumps(config) + '\n')
        proofs = self.work / 'proofs'
        proofs.mkdir(mode=0o700, exist_ok=True)
        self.chown(self.work)
        vr_recover.chown(op)
        r.rescan()
        r.funder_send(owner, 200 * 10**18)
        mounts = [(auth, '/home/authority'), (home, '/home/root'), (proofs, '/home/proofs')]
        if standing is not None:
            mounts.append((val / 'evm', '/home/evm-node:ro'))
        flags = ['--root-proof', '/home/proofs/root.json'] + ([] if standing is not None else ['--custody-pop', '/home/proofs/custody.json'])
        signed_requests, requests = set(), []
        for attempt in range(1, 7):
            applied = rec.cli(1, op, 'validator', 'apply', '--wait', '5m', '--pin-pos-policy', '/home/authority/pos-policy-template.json', *flags,
                              mounts=mounts, check=False)
            text = applied.stdout + applied.stderr
            r.keep_redacted(self.ev / f'apply-{attempt}.log', text)
            if applied.returncode == 0:
                break
            pending = [f for f in sorted(proofs.glob('*.request.json')) if hashlib.sha256(f.read_bytes()).hexdigest() not in signed_requests]
            r.expect(bool(pending), f'validator apply (run {attempt}) stopped for a custody proof it has not been given', r.scrub(text.strip()[-500:]))
            for f in pending:
                signed_requests.add(hashlib.sha256(f.read_bytes()).hexdigest())
                out = f.name[:-len('.request.json')]
                request = json.loads(f.read_text())
                signed = self.ubft('root-node', 'signer-custody', 'sign-enrollment', '--home', '/w/home', '--request', f'/w/proofs/{f.name}',
                                   '--out', f'/w/proofs/{out}', '--utb-genesis-id', self.gid)
                requests.append({'run': attempt, 'kind': request.get('kind'), 'summary': request.get('summary'), 'out': out})
                r.say(f'  apply run {attempt}: the custody signed a {request.get("kind")} statement ({out}): {signed.stdout.strip()[-200:]}')
        else:
            raise RuntimeError('validator apply did not complete after six runs')
        ident = json.loads((op / 'validator.json').read_text()).get('id')
        r.expect(bool(ident) and bool(requests), 'validator apply enrolled the fresh identity with proofs from the custody only',
                 f'identity {ident}, {len(requests)} proof(s): {[q["kind"] for q in requests]}')
        decisions = self.custody_status('/w/home')
        (self.ev / 'enrollment-decisions.json').write_text(json.dumps({'requests': requests, 'status': decisions}, indent=1) + '\n')
        self.mark('fresh-applied')

        # 4. the custody root, a follower of the checkpoint until an activation names it
        self.launch('fresh', '/w/home')
        parts = {j: (ident, op, auth)}
        activated, joined = None, None
        deadline = time.monotonic() + 5400
        signed_at = None
        while time.monotonic() < deadline:
            at, signed = self.chain_position()
            if signed:
                signed_at = at
                break
            try:
                e = rec.root_view(1)['activeEpoch']
                status = rec.auth_status(j)
                if activated is None:
                    uc = rec.newest_uc(1, epoch=e)
                    conf = json.loads(rec.fetch('root1', 'q3', 'shard-conf', '--root-rpc', rec.root_rpc, '--epoch', str(uc['shardEpoch'])))
                    if any(v['nodeId'] == info['evm'] for v in conf['validators']):
                        activated = (e, uc['shardEpoch'])
                        self.mark('fresh-activated')
                        (self.ev / f'shard-conf-{uc["shardEpoch"]}.json').write_text(json.dumps(conf, indent=1) + '\n')
                        (auth / 'activated-shard.json').write_text(json.dumps(conf))
                        vr_recover.chown(auth)
                        rec.exec(f'authority{j}', 'ubft', 'signing-authority', 'complete-enrollment', *vr_recover.OPERATOR,
                                 '--shard-conf', '/authority/activated-shard.json')
                        joined = vr_late_joiner.advance_joiner(rec, j, auth, e, 1)
                        r.say(f'  fresh identity {ident}: a member from root epoch {e} (shard epoch {uc["shardEpoch"]}); authority {joined}')
                    elif status['rootEpoch'] < e:
                        vr_late_joiner.advance_joiner(rec, j, auth, e, 1, scope_only=True)
                elif status['rootEpoch'] < e:
                    vr_late_joiner.advance_joiner(rec, j, auth, e, 1)
                rec.participate_once(parts, pods={j: 1})
            except (RuntimeError, handoff_ops.HandoffError, subprocess.CalledProcessError, subprocess.TimeoutExpired, KeyError, ValueError) as error:
                r.say(f'  fresh identity: {r.scrub(str(error))[-300:]}')
            time.sleep(10)
        status = self.checkpoint_status(8002)
        (self.ev / 'fresh-status.json').write_text(json.dumps(status, indent=1) + '\n')
        r.keep_redacted(self.ev / 'fresh-root.log', self.logs(self.container('fresh')))
        r.expect(activated is not None, 'an election admitted the fresh identity (its EVM node in the activated shard configuration)', str(activated))
        r.expect(signed_at is not None, 'a committed certificate carries the fresh identity\'s signature',
                 f'activated {activated}, voting {json.dumps((status or {}).get("voting"))}')
        self.mark('fresh-identity-signed')
        latency = self.times['fresh-identity-signed'] - self.times['fresh-activated']
        total, voters, eq = self.equivocation_total(since, self.ev, 'fresh-identity')
        later = self.wait_epoch_after(signed_at[0], 1500)
        again, _ = self.chain_position()
        result = {'identity': ident, 'key': key, 'activated': list(activated), 'firstSigned': list(signed_at), 'firstVoteSecondsAfterActivation': latency,
                  'requests': requests, 'equivocations': total, 'voters': voters, 'nextEpoch': list(later), 'joinedAuthority': joined}
        (self.ev / 'fresh-identity.json').write_text(json.dumps(result, indent=1) + '\n')
        r.expect(total == 0, 'no incumbent logged an equivocation warning on this lane', f'{total} warnings: {json.dumps({str(k): v[0] for k, v in eq.items()})}')
        r.expect(True, 'the fresh identity votes from its first-use custody key',
                 f'activated in root epoch {activated[0]}, first signed certificate {signed_at}, {latency:.1f} s after the activation was seen')
        r.expect(True, 'the next epoch change completes with the fresh identity (no lockup)', f'epoch {later[0]} round {later[1]}')


def cp_late_seat(r):
    LiveGate(r).late_seat()


def cp_activation_crash(r):
    LiveGate(r).activation_crash()


def cp_reference(r):
    LiveGate(r).reference()


def cp_returning(r):
    LiveGate(r).returning(boundary=BOUNDARY)


def cp_returning_crossing(r):
    """cp-returning with the archive's boundary one epoch back: the replacement's first jump crosses an epoch boundary on purpose, so the
    suffix backfill has to reconstruct a run that enters a new epoch (the product gap run 5 found; expected to fail until it is fixed)."""
    LiveGate(r).returning(boundary='previous')


def cp_returning_retry(r):
    LiveGate(r).returning(hold_sources=True)


def cp_twin(r):
    LiveGate(r).twin()


def cp_timing(r):
    LiveGate(r).timing()


def cp_gate_off(r):
    LiveGate(r).gate_off()


def cp_fresh_identity(r):
    import joiner as joiner_lib
    # the guard LiveGate applies runs first: joiner.prepare prepares a validator and edits the generation's override, so it must not run on a
    # generation (or through a gateway) this harness would not touch
    refuse_unless_private(r)
    info = joiner_lib.prepare(r.gen, r.ubft)
    r.rescan()
    LiveGate(r, info['index'], 'checkpoint-live/fresh-identity').fresh_identity(info)
