#!/usr/bin/env python3
"""Entrypoint for the public VR validator's two container roles."""
import argparse
import contextlib
import fcntl
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import recovery_election
import ureth_key
import utb_protocol

HOME = Path('/data')
RELEASE = HOME / 'release'
CONFIG = HOME / 'validator.json'
# #1286: the node slot names the authority, shard home, execution data and activation journal the node runs on. Slot 1 is the original
# layout (authority/, evm/, ureth/, shard-active.json). `recover` adds slot k >= 2 (authority-k/, evm-k/, ureth-k/, shard-active-k.json):
# a fresh authority, a fresh shard node key, an empty shard data directory and an empty execution data directory (a fresh shard node
# cannot admit an execution head certified in an epoch its own verified history does not hold yet: it syncs the execution from genesis,
# as a joiner does). A slot's directories are never reused once its authority lifetime started.
SLOT, RECOVERY = 'node-slot', 'recover.json'   # under HOME
RECOVERING = ('authority', 'transactions', 'linking', 'electing', 'activation')
LOCK = '/opt/validator/release-lock.json'
ROOT = 'http://127.0.0.1:26852'
SHARD = 'http://127.0.0.1:29352'
# The proof window the generation's ureths run (vr_genesis.EVM_PROOF_WINDOW, the value generate.py puts on every genesis ureth and
# validate-pos.py checks): a joiner keeps the same history provable and prunes the rest, exactly as the validator it replaces did. The container
# cannot import vr_genesis (it is not shipped with the image), so the value is restated here and test_validator_container.JoinerUrethFlags holds
# the two equal.
PROOF_WINDOW = 2 * 8192
EXECUTION = 'http://127.0.0.1:18552'
ENGINE = 'http://127.0.0.1:18553'
RPC = 'http://127.0.0.1:18485'
CHECKPOINT_DUTY = 'http://127.0.0.1:29453'
CHECKPOINT_HEAD_LAG = 2
BOND_UNIT = 100  # UCT, the default stake of a new identity (vr_genesis.POS_BOND_UNIT)
UTB = ['--utb-genesis', RELEASE/'utb-genesis.cbor']
MAX_RELEASE_FILE = 32 << 20
FILES = frozenset({
    'manifest.json', 'deployment.json', 'vr-deployment.json', 'genesis.json', 'genesis-identities.json',
    'full-shard-conf.json', 'b1-profile.json', 'trust-base.json', 'utb-genesis.cbor', 'utb-genesis.id',
    'ureth-flags.txt', 'fee-collector.txt', 'aggregator-conf.json', 'root-peers.txt', 'shard-peers.txt',
})
# #1297/#1309: shipped by a release made after the retired-root-key list existed (vr_release.py, root_keys.FILE). `ubft validator apply` and
# `rotate` read release/retired-root-keys.json under the validator home (/data) by default, as the host package's do; a release without it
# checks nothing.
OPTIONAL_FILES = frozenset({'retired-root-keys.json', utb_protocol.MANIFEST, 'governed-genesis.json',
                            'vr-input.json', 'vr-hook-measurement-fresh.json', 'funded-accounts.json'})
# Invoke the same paths we hash.
BINARIES = {'ubft': '/usr/local/bin/ubft', 'unicity-reth': '/usr/local/bin/unicity-reth'}
BUILD_PINS = {'ubft': 'VALIDATOR_UBFT_SHA256', 'unicity-reth': 'VALIDATOR_UNICITY_RETH_SHA256'}


AUTHORITY_LOST = (
    'Preserve the volume and fail-stop marker. A registered and bonded identity recovers in place: run '
    '`ubft-validator recover --yes` in the node container, start the fresh authority container it names on the same volume, '
    'then run `recover --yes` again. Recovery uses a fresh authority directory, a fresh shard node key and an empty shard '
    'data directory, never the marked ones. If chain evidence confirms the identity is unregistered and has no pending '
    'registration or bond, initialize a fresh identity in a separate volume instead. See Authority loss in the validator handbook.'
)


def slot():
    try:
        value = (HOME/SLOT).read_text().strip()
    except FileNotFoundError:
        return 1
    if not re.fullmatch(r'[1-9][0-9]{0,3}', value):
        raise ValueError(f'invalid node slot {value!r} in {HOME/SLOT}')
    return int(value)


def auth_name(k):
    return 'authority' if k == 1 else f'authority-{k}'


def auth_dir(k=None):
    return HOME/auth_name(slot() if k is None else k)


def evm_name(k):
    return 'evm' if k == 1 else f'evm-{k}'


def evm_dir(k=None):
    return HOME/evm_name(slot() if k is None else k)


def ureth_dir(k=None):
    k = slot() if k is None else k
    return HOME/('ureth' if k == 1 else f'ureth-{k}')


def active_file(k=None):
    k = slot() if k is None else k
    return HOME/('shard-active.json' if k == 1 else f'shard-active-{k}.json')


def auth_flags(d=None):
    d = auth_dir() if d is None else d
    return ['--operator-socket', d/'operator.sock', '--operator-credential', d/'operator.cred']


# How long a step depends on the disk, the CPU and the size of the state is not known in advance. A limit on such a step is therefore the time
# it always gets; past it, the step goes on for as long as it moves, and stops once nothing moved for min(limit, STALL) seconds (or its
# process ended). Movement is at least 1 % of one CPU or 4 KiB/s of reads and writes over that window, or a new block height.
STALL, POLL, REPORT = 300, 2, 60
LOOK = 'look for errors in this log, check `ubft-validator status` and the disk (handbook, "Disk speed")'


def usage(pids):
    """CPU seconds, bytes read and bytes written by these processes so far (Linux; zero where /proc does not tell)."""
    cpu = read = written = 0
    for pid in pids:
        try:
            stat = Path(f'/proc/{pid}/stat').read_text().rsplit(') ', 1)[1].split()
            cpu += (int(stat[11]) + int(stat[12])) / os.sysconf('SC_CLK_TCK')
            io = dict(line.split(': ') for line in Path(f'/proc/{pid}/io').read_text().splitlines())
            read += max(int(io['rchar']), int(io['read_bytes']))
            written += max(int(io['wchar']), int(io['write_bytes']))
        except (OSError, ValueError, IndexError, KeyError):
            pass
    return cpu, read, written


class Progress:
    """Watches the processes that do a step's work, and the values (block heights) that show how far it is."""

    def __init__(self, procs=None, values=None):
        self.procs, self.values = {} if procs is None else procs, values
        self.window, self.mark, self.seen = STALL, None, None
        self.moved = time.monotonic()

    def idle(self):
        """Seconds since something last moved."""
        now = time.monotonic()
        cpu, read, written = usage([p.pid for p in list(self.procs.values())])
        value = self.values() if self.values else None
        if (self.mark is None or cpu - self.mark[0] >= self.window / 100 or read + written - self.mark[1] >= self.window * 4096
                or (value is not None and value != self.seen)):
            self.mark, self.moved = (cpu, read + written), now
            self.seen = self.seen if value is None else value
        return now - self.moved

    def check_alive(self):
        for name, process in list(self.procs.items()):
            if process.poll() is not None:
                raise RuntimeError(f'{name} exited with status {process.returncode}')

    def describe(self):
        parts = [] if self.seen is None else [f'block {self.seen}']
        if self.procs:
            cpu, read, written = usage([p.pid for p in list(self.procs.values())])
            parts.append(f'{", ".join(self.procs)} used {cpu:.0f} s CPU, read {read / 2**20:.0f} MiB, wrote {written / 2**20:.0f} MiB')
        return ', '.join(parts)


class Child:
    def __init__(self, process):
        self.pid, self.poll = process.pid, lambda: None    # communicate() reports the end of a command


def command(*args, output=False, check=True, timeout=120, input_bytes=None, poll=False):
    """Run a command. `timeout` is the time it always gets; past it, it is stopped only when it does nothing any more. A `poll` (a status
    query, repeated or read by somebody waiting for it) is stopped at `timeout` whatever it does."""
    args = [str(arg) for arg in args]
    pipe = subprocess.PIPE if output else None
    with subprocess.Popen(args, text=True, stdout=pipe, stderr=pipe, stdin=subprocess.DEVNULL, cwd=HOME) as process:
        try:
            progress = Progress({Path(args[0]).name: Child(process)})
            if timeout is not None:
                progress.window = min(timeout, STALL)
            started = time.monotonic()
            report = started + REPORT
            while True:
                try:
                    out, err = process.communicate(timeout=POLL if timeout is None else max(0.01, min(POLL, timeout / 4)))
                    break
                except subprocess.TimeoutExpired:
                    now = time.monotonic()
                    idle = progress.idle()
                    if timeout is not None and now - started >= timeout and (poll or idle >= progress.window):
                        print(f'validator: stopping {" ".join(args[:3])} after {now - started:.0f} s', file=sys.stderr, flush=True)
                        raise subprocess.TimeoutExpired(args, timeout) from None
                    if now >= report:
                        report = now + REPORT
                        done = ''
                        if input_bytes:
                            read = usage([process.pid])[1]
                            if 0 < read < input_bytes:
                                left = (input_bytes - read) * (now - started) / read
                                done = f', about {100 * read / input_bytes:.0f} % of the input read, roughly {left / 60:.0f} min of reading left'
                            elif read >= input_bytes:
                                done = ', input read, still processing (no estimate)'
                        if timeout is not None and now - started >= timeout:
                            done += f'; longer than the usual {timeout} s: {LOOK}'
                        print(f'validator: {" ".join(Path(a).name for a in args[:3])} still working after {now - started:.0f} s: '
                              f'{progress.describe()}{done}', file=sys.stderr, flush=True)
        except BaseException:
            process.kill()
            raise
    if check and process.returncode:
        raise subprocess.CalledProcessError(process.returncode, args, out, err)
    return subprocess.CompletedProcess(args, process.returncode, out, err)


def ubft(*args, executable=None, **options):
    return command(executable or BINARIES['ubft'], *args, **options)


def read(path):
    return json.loads(Path(path).read_text())


def write(path, data):
    fd, tmp = tempfile.mkstemp(prefix='.' + path.name + '-', dir=path.parent)
    with contextlib.ExitStack() as clean:
        clean.callback(Path(tmp).unlink, missing_ok=True)
        with os.fdopen(fd, 'wb') as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(tmp, path)
        with directory(path.parent) as parent:
            os.fsync(parent)


@contextlib.contextmanager
def directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        yield fd
    finally:
        os.close(fd)


@contextlib.contextmanager
def lock(name, wait=False, waiting=None):
    """An exclusive lock on HOME/name: refused at once (BlockingIOError) unless `wait`; `waiting` is printed when the wait begins."""
    with (HOME/name).open('a') as file:
        try:
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if not wait:
                raise
            if waiting:
                print(waiting, flush=True)
            fcntl.flock(file, fcntl.LOCK_EX)
        yield


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_digest(path):
    with Path(path).open('rb') as file:
        return hashlib.file_digest(file, 'sha256').hexdigest()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError('redirects are refused for release artifacts')


def download(url, limit):
    with urllib.request.build_opener(NoRedirect()).open(url, timeout=15) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError('release artifact exceeds the size limit')
    return data


def check_release_pins(release, pins):
    if (release/'utb-genesis.id').read_text().strip() != pins['utb_genesis_id']:
        raise ValueError('UTB genesis EntryID differs from the image pin')
    pin = utb_protocol.generation_pin(release, read(release/'manifest.json').get('utb'))
    if pin != pins.get('utb_protocol_config_id'):
        raise ValueError('UTB protocol config differs from the image pin')


def check_cpu():
    if os.uname().machine != 'x86_64':
        raise ValueError('validator requires Linux amd64')
    # Linux names for the x86-64-v2 extensions above the amd64 baseline.
    required = {'cx16', 'lahf_lm', 'popcnt', 'pni', 'ssse3', 'sse4_1', 'sse4_2'}
    flags = re.findall(r'^flags[ \t]*:(.*)$', Path('/proc/cpuinfo').read_text(), re.MULTILINE)
    if not flags:
        print('warning: no flags in /proc/cpuinfo, cannot verify x86-64-v2 support', file=sys.stderr)
        return
    missing = set()
    for line in flags:
        features = set(line.split())
        missing.update(required - features)
        # Portable blst selects the MULX path when CPUID advertises ADX.
        if 'adx' in features and 'bmi2' not in features:
            raise ValueError('CPU exposes ADX without BMI2. Enable BMI2 or mask ADX in the VM.')
    if missing:
        print(f'warning: below the supported x86-64-v2 minimum, missing CPU flags: {", ".join(sorted(missing))}', file=sys.stderr)


def check_binaries(entries=None, pins=None):
    """Check explicit pins on every invocation and the remaining binaries during bootstrap."""
    own = {}
    node = (pins or {}).get('node_build')
    if node is not None:
        if not re.fullmatch(r'[0-9a-f]{40}', node['revision']) or not re.fullmatch(r'[0-9a-f]{64}', node['sha256']):
            raise ValueError('invalid renewed node pin')
    for name, path in BINARIES.items():
        key = BUILD_PINS[name]
        if key in os.environ:
            sha = os.environ[key]
            if not re.fullmatch('[0-9a-fA-F]{64}', sha):
                raise ValueError(f'{key} must contain exactly 64 hexadecimal digits')
            if file_digest(path) != sha.lower():
                raise ValueError(f'{name} differs from the operator build pinned by {key}')
            own[name] = sha.lower()
        elif node and name == 'ubft':
            if file_digest(path) != node['sha256']:
                raise ValueError(f'{path} differs from the renewed image pin')
        elif entries is not None and file_digest(path) != entries[name]:
            raise ValueError(f'{name} differs from the authenticated release')
    if node:
        # A local build may replace both executables or leave the packaged handoff in place.
        if file_digest('/usr/local/bin/handoff-ubft') not in (node['sha256'], own.get('ubft')):
            raise ValueError('handoff-ubft differs from the renewed image pin and any pinned operator build')
    return own


def bootstrap(a, pins):
    sums = download(a.release_url + '/SHA256SUMS', 1 << 16)
    if digest(sums) != pins['sha256sums']:
        raise ValueError('release SHA256SUMS differs from the authenticated image pin')
    entries = {}
    for line in sums.decode('ascii').splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  ([a-zA-Z0-9._-]+(?:/[a-zA-Z0-9._-]+)?)', line)
        if not match:
            raise ValueError('invalid release checksum entry')
        sha, name = match.groups()
        if name in entries or any(part in ('.', '..') for part in name.split('/')):
            raise ValueError('duplicate or invalid release path')
        entries[name] = sha
    release_files = FILES | (OPTIONAL_FILES & entries.keys()) | {name for name in entries if name.startswith('seed/')}
    if not (release_files | BINARIES.keys()) <= entries.keys() or 'seed/manifest.json' not in release_files:
        raise ValueError('release is missing a required file')
    check_binaries(entries, pins)
    if RELEASE.exists():
        for name in release_files:
            if name in OPTIONAL_FILES and not (RELEASE/name).exists():
                # a volume bootstrapped by an image that did not fetch it yet: the same authenticated release, so fetch it now
                data = download(a.release_url + '/' + name, MAX_RELEASE_FILE)
                if digest(data) != entries[name]:
                    raise ValueError(f'release checksum mismatch: {name}')
                write(RELEASE/name, data)
            if file_digest(RELEASE/name) != entries[name]:
                raise ValueError(f'cached release file differs: {name}')
    else:
        with tempfile.TemporaryDirectory(prefix='.release-', dir=HOME) as temp:
            stage = Path(temp)/'release'
            (stage/'seed').mkdir(parents=True)
            for name in sorted(release_files):
                data = download(a.release_url + '/' + name, MAX_RELEASE_FILE)
                if digest(data) != entries[name]:
                    raise ValueError(f'release checksum mismatch: {name}')
                write(stage/name, data)
            check_release_pins(stage, pins)
            stage.rename(RELEASE)
            with directory(HOME) as parent:
                os.fsync(parent)
    check_release_pins(RELEASE, pins)
    if 'public_peers' in pins:
        output = HOME/'public-peers'
        output.mkdir(mode=0o700, exist_ok=True)
        for name, expected in pins['public_peers'].items():
            data = download(a.release_url + '/validator-container/' + name, 4096)
            if digest(data) != expected:
                raise ValueError(f'public peer list differs from the image pin: {name}')
            write(output/name, data)
    if checkpoint_start().exists():
        return
    proof = HOME/'bootstrap.json'
    if not proof.exists():
        for name in ('root', 'evm'):
            (HOME/name).mkdir(mode=0o700, exist_ok=True)
        utb = ['--utb-genesis-id', pins['utb_genesis_id']]
        full = ['--full-shard-conf', RELEASE/'full-shard-conf.json']
        args = ['--dir', RELEASE/'seed', *utb, *full]
        with tempfile.TemporaryDirectory(prefix='.pin-', dir=HOME) as temp:
            prefix = Path(temp)/'seed-pin'
            restored = ubft('seed', 'restore-pin', *args, '--trust-base', RELEASE/'trust-base.json',
                            *utb_protocol.flag(pins.get('utb_protocol_config_id')),
                            '--out', prefix, output=True).stdout
            body = re.search(r'bodyID=(0x[0-9a-f]{64})', restored)
            if body is None:
                raise ValueError('seed verification returned no trust body ID')
            for name in ('seed-pin.uc.cbor', 'seed-pin.tr.cbor'):
                write(HOME/name, (Path(temp)/name).read_bytes())
        ubft('seed', 'import', *args, '--home', HOME, '--source', a.release_url + '/seed', *UTB,
             '--root-utb-db', 'root/root-utb-entries.db', '--shard-utb-db', 'evm/shard-utb-entries.db')
        write(proof, json.dumps({'body':body[1]}).encode())


def rpc(url, method, params, *, evm=True, timeout=12):
    data = {'jsonrpc':'2.0', 'id':1, 'method':method, 'params':params} if evm else params
    req = urllib.request.Request(url, json.dumps(data).encode(), {'Content-Type':'application/json'})
    with urllib.request.urlopen(req, timeout=timeout) as response:
        result = json.load(response)
    if evm and 'result' not in result:
        raise ValueError(f'{method} failed: {result.get("error")}')
    return result['result'] if evm else result


def wait_for(description, read_value, limit=None, *, progress=None, usual=None):
    """Poll read_value until it returns a value. Without progress, `limit` is a deadline; with it, the time the wait always gets, after
    which it lasts as long as something moves (STALL above), and it ends at once when a watched process has exited. `usual` is how long a
    wait without a limit normally takes; past it (or the limit) the report says so."""
    started = time.monotonic()
    report = started + REPORT
    usual = limit if usual is None else usual
    if progress is not None and limit is not None:
        progress.window = min(limit, STALL)
    while True:
        try:
            value = read_value()
            if value:
                return value
        except recovery_election.ScopeConsumed:
            raise
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        if progress is not None:
            progress.check_alive()
        now = time.monotonic()
        idle = None if progress is None else progress.idle()
        if limit is not None and now - started >= limit and (idle is None or idle >= progress.window):
            raise RuntimeError(f'timed out waiting for {description}' + ('' if idle is None else f': nothing moved for {idle:.0f} s'))
        if now >= report:
            report = now + REPORT
            detail = progress.describe() if progress is not None else ''
            late = f'; longer than the usual {usual} s: {LOOK}' if usual is not None and now - started >= usual else ''
            print(f'validator: waiting for {description}, {now - started:.0f} s so far' + (f': {detail}' if detail else '') + late,
                  file=sys.stderr, flush=True)
        time.sleep(2)


def local_height():
    """The local execution client's finalized height, or None."""
    try:
        return int(rpc(EXECUTION, 'eth_getBlockByNumber', ['finalized', False], timeout=5)['number'], 16)
    except (OSError, ValueError, TypeError, KeyError):
        return None


def init(a, pins):
    with lock('.init.lock'):
        if use_checkpoint(a):
            with lock('.node.lock'):
                init_checkpoint(a, pins)
                if getattr(a, 'action', '') == 'init':
                    init_checkpoint_validator(a, pins)
            return
        bootstrap(a, pins)
        init_identity(a)
        if not (HOME/'network.json').exists():
            write(HOME/'network.json', json.dumps({
                'rpc':a.rpc_url, 'release':a.release_url, 'ports':a.ports, 'announce':a.announce_addresses,
                'rootEpoch':a.root_epoch, 'shardEpoch':a.shard_epoch,
            }).encode())
        info = read(CONFIG)
        print(f"Payee {info['payee']}. Fund the bond ({BOND_UNIT} UCT unless join --bond says more) plus gas. One faucet claim pays 200 UCT.")


def init_identity(a):
    if not CONFIG.exists():
        ubft('validator', 'init', '--rpc', a.rpc_url, '--local-rpc', EXECUTION, '--shard-rpc', SHARD,
             '--chain-id', read(RELEASE/'manifest.json')['chain_id'], '--ports', ','.join(map(str, a.ports)))


def init_checkpoint_validator(a, pins):
    if getattr(a, 'freshness_rpc', None):
        network = read(HOME/'network.json')
        network['freshnessRpc'] = a.freshness_rpc
        write(HOME/'network.json', json.dumps(network).encode())
    if not CONFIG.exists() and ((HOME/'root/keys.json').exists() or (HOME/'root/rootchain.db').exists()
                               or (auth_dir()/'lifetime').exists()):
        raise ValueError('existing signer material has no validator configuration; restore its identity and signing state')
    init_identity(a)
    ubft('trust-base', 'utb-import', '--bundle', HOME/'checkpoint-seed/utb-bundle.cbor', *UTB,
         '--utb-genesis-id', pins['utb_genesis_id'], '--utb-entries-db', HOME/'root/root-utb-entries.db')
    print(f"Payee {read(CONFIG)['payee']}. Start the node and authority, then join after checkpoint catch-up.", flush=True)


def checkpoint_start():
    return HOME/'checkpoint-start.json'


def use_checkpoint(a):
    if checkpoint_start().exists():
        if getattr(a, 'full_replay', False):
            raise ValueError('full replay requires a fresh volume; this volume has a certified checkpoint selection')
        return True
    # Keep the existing validator volume on its original startup path.
    if CONFIG.exists() or (HOME/'bootstrap.json').exists() or evm_dir().exists() or ureth_dir().exists():
        if getattr(a, 'seed_url', None) or getattr(a, 'new_checkpoint', False):
            raise ValueError('checkpoint startup requires a fresh volume; this volume uses full replay')
        return False
    return not getattr(a, 'full_replay', False) and (
        getattr(a, 'action', '') == 'follow' or bool(getattr(a, 'seed_url', None)) or getattr(a, 'new_checkpoint', False))


def check_pin_age(a, pin):
    path = HOME/'utb-confirmation.json'
    max_age = getattr(a, 'max_pin_age', None)
    try:
        record = read(path)
    except (OSError, ValueError):
        record = None
    age = None
    if (isinstance(record, dict) and all(record.get(k) == pin[k] for k in ('network', 'epoch', 'entryId'))
            and type(record.get('confirmedAt')) is int and 0 < record['confirmedAt'] <= time.time()):
        age = (time.time() - record['confirmedAt']) / 86400
    if age is None or age > 7 or (max_age is not None and age > max_age):
        how_old = 'has no local independent confirmation' if age is None else f'was confirmed {age:.1f} days ago'
        command = (f"ubft trust-base utb-compare --epoch {pin['epoch']} --network {pin['network']} "
                   f"--expect-id {pin['entryId']} --source <independent-mirror-1> --source <independent-mirror-2> "
                   '--confirmation-out /data/utb-confirmation.json')
        message = f'checkpoint pin {how_old}. Confirm the independent EntryID with: {command}'
        if max_age is not None and (age is None or age > max_age):
            raise ValueError(message)
        print(f'warning: {message}', file=sys.stderr, flush=True)


def import_checkpoint(checkpoint, pin, limit):
    target = ureth_dir()
    if target.is_symlink():
        raise ValueError('checkpoint execution destination must be a real directory')
    if target.exists():
        return  # the shard restore checks the client's exact head and finality before admitting N
    stage = HOME/'.checkpoint-execution'
    imported = stage/target.name
    if stage.is_symlink() or imported.is_symlink():
        raise ValueError('checkpoint execution staging paths must be real directories')
    if not imported.exists():
        # This directory belongs to this volume's checkpoint importer. A killed
        # import may leave a hidden staging tree inside it that would use space on retry.
        if stage.exists():
            shutil.rmtree(stage)
        stage.mkdir(mode=0o700)
        # The signed release uses --unicity.flag=value tokens. Builder and engine flags
        # are for `node` only; the import re-executes with the same Unicity settings.
        execution = [arg for arg in (RELEASE/'ureth-flags.txt').read_text().split() if arg.startswith('--unicity.')]
        started = time.monotonic()
        print(f"importing certified checkpoint at block {pin['height']}", flush=True)
        size = sum(f.stat().st_size for f in [checkpoint/'state', *(checkpoint/'state').rglob('*')] if f.is_file())
        command(BINARIES['unicity-reth'], 'checkpoint-import', '--chain', RELEASE/'genesis.json', '--datadir', imported,
                '--input', checkpoint/'state', '--trusted-hash', pin['blockHash'], '--admission', HOME/'seed-pin.admission.json',
                '--max-input-bytes', limit, *execution, timeout=3600, input_bytes=size)
        print(f'checkpoint state import completed in {time.monotonic() - started:.1f} s', flush=True)
    imported.rename(target)
    with directory(HOME) as parent:
        os.fsync(parent)
    stage.rmdir()


def imported_checkpoint_exists():
    target = ureth_dir()
    journal = evm_dir()/'execution-journal.db'
    return any(os.path.lexists(path) for path in (target, HOME/'.checkpoint-execution'/target.name, journal))


def discard_checkpoint(checkpoint):
    if imported_checkpoint_exists():
        raise ValueError('this volume already has an execution checkpoint or BFT journal; use a fresh volume to choose another snapshot')
    remove_checkpoint_dirs(checkpoint, checkpoint.with_name(checkpoint.name + '.download'), HOME/'.checkpoint-execution')


def remove_checkpoint_dirs(*paths):
    for path in paths:
        if os.path.lexists(path):
            if path.is_symlink() or not path.is_dir():
                raise ValueError(f'checkpoint staging path {path} must be a real directory')
            shutil.rmtree(path)


def check_checkpoint_release(selection, pins):
    if selection['genesis'] != pins['utb_genesis_id']:
        raise ValueError('this volume belongs to a different UTB genesis')
    if selection.get('protocolConfigId') != pins.get('utb_protocol_config_id'):
        raise ValueError('this checkpoint volume belongs to a different UTB protocol config')


def init_checkpoint(a, pins):
    marker = checkpoint_start()
    if marker.exists():
        selection = read(marker)
    else:
        source = getattr(a, 'seed_url', None) or a.release_url.rstrip('/') + '/checkpoints'
        selection = {'source': source, 'genesis': pins['utb_genesis_id']}
        if 'utb_protocol_config_id' in pins:
            selection['protocolConfigId'] = pins['utb_protocol_config_id']
        write(marker, json.dumps(selection).encode())
    check_checkpoint_release(selection, pins)
    new_checkpoint = getattr(a, 'new_checkpoint', False)
    if new_checkpoint and ('pin' in selection or imported_checkpoint_exists()):
        raise ValueError('this volume already has an execution checkpoint or BFT journal; use a fresh volume to choose another snapshot')
    bootstrap(a, pins)
    if 'pin' in selection:
        check_pin_age(a, selection['pin'])
    else:
        checkpoint = HOME/'checkpoint-seed'
        if new_checkpoint:
            remove_checkpoint_dirs(HOME/'.checkpoint-execution')
        if (refused := selection.get('refused')):
            discard_checkpoint(checkpoint)  # finish cleanup if the previous invocation was interrupted
            if not new_checkpoint:
                raise ValueError(f'checkpoint {refused} was refused; use --new-checkpoint and, if needed, another --seed-url')
            remember_refused_checkpoint(selection, refused)
            del selection['refused']
            write(marker, json.dumps(selection).encode())
        source = getattr(a, 'seed_url', None) or selection['source']
        limit = getattr(a, 'max_checkpoint_bytes', None) or selection.get('maxBytes', 64 << 30)
        if selection.get('maxBytes') != limit or selection['source'] != source:
            selection.update(maxBytes=limit, source=source)
            write(marker, json.dumps(selection).encode())
        flags = ['--utb-genesis-id', pins['utb_genesis_id'], '--full-shard-conf', RELEASE/'full-shard-conf.json',
                 '--trust-base', RELEASE/'trust-base.json', *utb_protocol.flag(pins.get('utb_protocol_config_id'))]
        downloading = new_checkpoint or not checkpoint.exists()
        if downloading:
            started = time.monotonic()
            policy = ['--pin-confirmation', HOME/'utb-confirmation.json', '--checkpoint-head-rpc', a.rpc_url]
            if (days := getattr(a, 'max_pin_age', None)) is not None:
                policy.extend(('--max-pin-age', f'{days * 24}h'))
            if (hours := getattr(a, 'max_snapshot_age', None)) is not None:
                policy.extend(('--max-snapshot-age', f'{hours}h'))
            if new_checkpoint:
                policy.append('--new-checkpoint')
            for digest in selection.get('refusedDigests', []):
                policy.extend(('--exclude-checkpoint', digest))
            # The separately reviewed handoff tooling can be refreshed against
            # this generation's immutable base release, including download fixes.
            ubft('seed', 'fetch', '--checkpoint', '--from', source, '--out', checkpoint,
                 '--max-checkpoint-bytes', limit, *flags, *policy, timeout=None, executable='handoff-ubft')
            print(f'checkpoint download completed in {time.monotonic() - started:.1f} s', flush=True)
        with tempfile.TemporaryDirectory(prefix='.checkpoint-pin-', dir=HOME) as temp:
            prefix = Path(temp)/'seed-pin'
            try:
                pin = json.loads(ubft('seed', 'restore-pin', '--checkpoint', '--json', '--dir', checkpoint,
                                     '--out', prefix, '--base-evidence', checkpoint/'checkpoint-evidence.cbor',
                                     '--genesis', RELEASE/'genesis.json', '--b1-profile', RELEASE/'b1-profile.json',
                                     *flags, output=True).stdout)
            except subprocess.CalledProcessError as error:
                detail = (error.stderr or str(error)).strip()
                raise ValueError(f'{detail}; to select a new snapshot before import, use --new-checkpoint') from error
            if not downloading:
                check_pin_age(a, pin)
            if (hours := getattr(a, 'max_snapshot_age', None)) is not None:
                now = time.time()
                certified = pin.get('certifiedAt', 0)
                if not 0 < certified <= now or now - certified > hours * 3600:
                    raise ValueError('certified snapshot exceeds --max-snapshot-age; use --new-checkpoint to start over')
            for name in ('seed-pin.uc.cbor', 'seed-pin.tr.cbor', 'seed-pin.admission.json'):
                write(HOME/name, (Path(temp)/name).read_bytes())
        try:
            import_checkpoint(checkpoint, pin, limit)
        except subprocess.CalledProcessError as error:
            # Signals and an already-published EL directory are an interruption.
            # An ordinary refusal needs another selection, and its payload can go.
            if error.returncode < 0 or imported_checkpoint_exists():
                raise
            manifest = checkpoint/'manifest.json'
            refused = '0x' + file_digest(manifest)
            selection['refused'] = refused
            remember_refused_checkpoint(selection, refused)
            write(marker, json.dumps(selection).encode())
            print(f'execution client refused checkpoint {refused}', file=sys.stderr, flush=True)
            discard_checkpoint(checkpoint)
            raise ValueError(f'checkpoint {refused} was refused; use --new-checkpoint and, if needed, another --seed-url') from error
        evm = evm_dir()
        if not evm.exists():
            with tempfile.TemporaryDirectory(prefix='.checkpoint-shard-', dir=HOME) as temp:
                staged = Path(temp)/'evm'
                ubft('shard-node', 'init', '--home', staged, '--generate')
                staged.rename(evm)
                with directory(HOME) as parent:
                    os.fsync(parent)
        peer_key = HOME/ureth_key.DIR/ureth_key.FILE
        if not peer_key.exists():
            peer_key.parent.mkdir(mode=0o700, exist_ok=True)
            write(peer_key, ureth_key.new_secret().encode())
        jwt = HOME/'jwt/jwt.hex'
        if not jwt.exists():
            jwt.parent.mkdir(mode=0o700, exist_ok=True)
            write(jwt, (secrets.token_hex(32) + '\n').encode())
        ubft('trust-base', 'utb-import', '--bundle', checkpoint/'utb-bundle.cbor', *UTB,
             '--utb-genesis-id', pins['utb_genesis_id'], '--utb-entries-db', evm/'shard-utb-entries.db')
        selection['pin'] = pin
        write(marker, json.dumps(selection).encode())
    if not (HOME/'network.json').exists():
        write(HOME/'network.json', json.dumps({'rpc': a.rpc_url, 'release': a.release_url, 'ports': a.ports,
                                               'announce': a.announce_addresses}).encode())
    a.checkpoint_pin_checked = True
    print('Certified checkpoint installed. Validator duties wait for verified catch-up and signing authority readiness.', flush=True)


def remember_refused_checkpoint(selection, digest):
    recent = [item for item in selection.get('refusedDigests', []) if item != digest]
    selection['refusedDigests'] = [*recent, digest][-8:]


def authority(*args, home=None, binary='ubft', **options):
    if binary == 'ubft':
        return ubft('signing-authority', *args, *auth_flags(home), **options)
    return command(binary, 'signing-authority', *args, *auth_flags(home), **options)


def authority_status(home=None):
    return json.loads(authority('status', home=home, output=True, timeout=8, poll=True).stdout)


def authority_lost(home=None):
    """Whether the authority in `home` is gone: it does not answer, or answers that its key is lost or it latched faulted."""
    try:
        status = authority_status(home)
    except (OSError, ValueError, subprocess.SubprocessError):
        return True
    return bool(status.get('keyLost') or status.get('faulted'))


def recovery():
    return read(HOME/RECOVERY) if (HOME/RECOVERY).exists() else None


def recovering():
    rec = recovery()
    return rec is not None and rec['phase'] in RECOVERING


def authority_target():
    """(slot, directory, recovery) of the authority this container may start. The slot's own directory while its lifetime has not
    started; once it has, only the fresh directory a pending `recover` prepared, never the marked one."""
    k = slot()
    d = auth_dir(k)
    if not (d/'lifetime').exists():
        return k, d, None
    rec = recovery()
    if rec and rec['phase'] == 'authority' and rec['old'] == k and rec['new'] != k:
        fresh = auth_dir(rec['new'])
        if not (fresh/'lifetime').exists():
            return rec['new'], fresh, rec
    raise ValueError(f'The authority lifetime has already started. {AUTHORITY_LOST}')


def read_initial_authority_scope():
    scope = read(HOME/'authority-scope.json')
    if checkpoint_start().exists():
        ready = checkpoint_scope(read(HOME/'network.json'))
        if not ready or scope != {'rootEpoch': ready['rootEpoch'], 'shardEpoch': ready['shardEpoch'] + 1}:
            return None
    return scope


def checkpoint_authority_trust(epoch, path):
    trust = rpc(SHARD + '/api/v1/checkpoint-installed-trust', '', {'epoch': epoch}, evm=False, timeout=5)
    if trust.get('epoch') != epoch:
        return False
    write(path, json.dumps(trust).encode())
    return True


def authority_process(a, pins):
    with lock('.authority.lock'):
        k, d, rec = authority_target()
        if rec is None:
            if checkpoint_start().exists() and read(CONFIG).get('id'):
                raise ValueError('this checkpoint identity needs its surviving authority and signing history')

            # no limit: the node writes the scope when its root is ready, and this container cannot tell how far it is
            n = wait_for('the node’s verified initial authority scope', read_initial_authority_scope, usual=360)
        else:
            n = rec['scope']
        if pins.get('utb_protocol_config_id') is not None:
            check_release_pins(RELEASE, pins)
        d.mkdir(mode=0o700, exist_ok=True)
        for name in ('operator.cred', 'pop.cred'):
            if not (d/name).exists():
                ubft('signing-authority', 'credential', '--out', d/name)
        owner = read(CONFIG)['payee']
        root = read(HOME/'root/node-info.json')
        deployment = read(RELEASE/'vr-deployment.json')
        # a recovering identity's fresh key proves possession for VR.proposeBinding of the registered identity (the binding domain)
        entry = ({'action':'register', 'owner':owner, 'payee':owner} if rec is None else
                 {'action':'binding', 'owner':owner, 'id':rec['id'], 'payee':owner})
        doc = {'network':deployment['networkWord'], 'chainId':read(RELEASE/'manifest.json')['chain_id'],
               'registry':read(RELEASE/'deployment.json')['registry'],
               'authorized':[{**entry, 'rootNodeId':root['nodeId'], 'rootKey':root['sigKey']}]}
        if utb_protocol.derived(utb_protocol.generation_rule(
                read(RELEASE/'manifest.json').get('utb') or {})):
            utb_manifest = read(RELEASE/utb_protocol.MANIFEST)
            pos = read(RELEASE/'deployment.json')
            doc['authorized'] = []
            doc['standing'] = {'rootNetwork': utb_manifest['inputs']['networkId'],
                               'rootGenesis': utb_manifest['derived']['rootGenesisId'],
                               'custody': pos['custody'], 'election': pos['election'], 'authorized': []}
        write(d/'registration.json', json.dumps(doc).encode())
        node = ubft('node-id', '--home', evm_dir(k), output=True).stdout.strip().splitlines()[-1]
        trust = RELEASE/'trust-base.json'
        if n['rootEpoch'] > 1:
            trust = d/'current-trust.json'
            if checkpoint_start().exists():
                wait_for('the checkpoint shard’s verified incumbent trust epoch',
                         lambda: checkpoint_authority_trust(n['rootEpoch'], trust), usual=300)
            else:
                wait_for('the local root to verify the incumbent trust epoch',
                         lambda: ubft('q3', 'trust-base', '--root-rpc', ROOT, '--epoch', n['rootEpoch'],
                                      '--out', trust, output=True).returncode == 0, usual=300)
        # A lost process must never be recreated with the old enrollment.
        write(d/'lifetime', b'fail-stop\n')
        args = ['handoff-ubft', 'signing-authority', 'run', '--home', d, '--authority-id', node,
                '--network-id', read(RELEASE/'trust-base.json')['networkId'], '--partition-id', 8, '--shard-id', '0x80', '--node-id', node,
                '--shard-epoch', n['shardEpoch'], '--root-epoch', n['rootEpoch'], '--trust-base', trust,
                '--client-socket', d/'client.sock', *auth_flags(d),
                '--pop-socket', d/'pop.sock', '--pop-credential', d/'pop.cred',
                '--registration-policy', d/'registration.json', '--require-pos-policy',
                '--lineage-genesis-trust-base', RELEASE/'trust-base.json', '--lineage-utb-genesis',
                *utb_protocol.flag(pins.get('utb_protocol_config_id'), utb_protocol.AUTHORITY_FLAG),
                '--b1-profile', RELEASE/'b1-profile.json', '--activation-source-url', EXECUTION,
                '--execution-genesis-hash', read(RELEASE/'manifest.json')['genesis_hash']]
        if rec is None:
            args += ['--pending-join-scope']
        proc = subprocess.Popen([str(x) for x in args], cwd=HOME)
        signal.signal(signal.SIGTERM, lambda *_: proc.terminate())
        raise SystemExit(proc.wait())


def peers(role):
    folder = HOME/'public-peers'
    file = (folder if folder.exists() else RELEASE)/f'{role}-peers.txt'
    return file.read_text().splitlines()


def p2p(n, role, index):
    port = n['ports'][index]
    result = ['--address', f'/ip4/0.0.0.0/tcp/{port}']
    if n['announce']:
        result.extend(['--announce-addresses', f'{n["announce"]}/tcp/{port}'])
    return result


def root_status():
    r = rpc(ROOT + '/api/v1/q3/status', '', {}, evm=False)
    if r.get('switch') and r['switch']['phase'] not in ('running', 'following'):
        return None
    return r


def registry_root_epoch():
    result = ubft('validator', 'status', '--rpc', RPC, '--sample', 0, '--json', output=True, check=False, timeout=20, poll=True)
    return json.loads(result.stdout).get('rootEpoch') if result.stdout else None


def follower_root_catchup_epoch(enrolled):
    if recovering():
        return None
    if not enrolled:
        progress = HOME/'join.json'
        if not progress.exists() or read(progress)['phase'] not in ('applying', 'electing', 'activation'):
            return None
    view = root_status()
    if not view or not view.get('follower', False):
        return None
    epoch = view['activeEpoch']
    observed = registry_root_epoch()
    if not observed or observed <= epoch:
        return None
    # The root could have switched while the registry RPC was in flight.
    view = root_status()
    if view and view.get('follower', False) and view['activeEpoch'] == epoch:
        return epoch + 1


def active_member_epoch(status, previous):
    if status and not status.get('follower', False) and status['activeEpoch'] > previous:
        return status['activeEpoch']
    return None


def provision_scope(network, epoch):
    view = root_status()
    if not view or view['activeEpoch'] != epoch or not view.get('follower'):
        return None
    result = command('handoff-ubft', 'validator', 'last-signed-uc', '--execution', RPC,
                     '--root-rpc', ROOT, '--epoch', epoch, output=True)
    certified = json.loads(result.stdout)
    if not certified or certified['rootEpoch'] != epoch:
        return None
    # a stored --shard-epoch the chain has passed can never be elected; the authority has one lifetime
    return {'rootEpoch': epoch, 'shardEpoch': max(network['shardEpoch'] or 0, certified['shardEpoch'] + 1)}


def recovery_scope():
    """The scope a recovering identity's fresh authority starts at: the root epoch the local root runs now (it is a member or a
    follower: its root key is unchanged) and the successor of the certified shard epoch, the epoch whose configuration names the new
    EVM node once the next election installs it (the join path)."""
    view = root_status()
    if not view:
        return None
    epoch = view['activeEpoch']
    result = command('handoff-ubft', 'validator', 'last-signed-uc', '--execution', RPC,
                     '--root-rpc', ROOT, '--epoch', epoch, output=True)
    certified = json.loads(result.stdout)
    if not certified or certified['rootEpoch'] != epoch:
        return None
    return {'rootEpoch': epoch, 'shardEpoch': certified['shardEpoch'] + 1}


def stamp_authority(d):
    """Record the authority's signing key fingerprint in its directory; a changed fingerprint is a new lifetime, refused."""
    status = authority_status(d)
    observed = status['signingKeyFingerprint']
    stamp = d/'fingerprint'
    if stamp.exists() and stamp.read_text() != observed:
        raise ValueError(f'Authority identity changed. {AUTHORITY_LOST}')
    write(stamp, observed.encode())
    return status


def ensure_authority_node_info(d):
    """Keep an existing node-info file only when the live authority still serves it."""
    saved = d/'node-info.json'
    if not saved.exists():
        authority('node-info', '--out', saved, home=d)
        return
    with tempfile.TemporaryDirectory(prefix='.node-info-', dir=d) as temp:
        observed = Path(temp)/'node-info.json'
        authority('node-info', '--out', observed, home=d)
        if read(saved) != read(observed):
            raise ValueError(f'The saved node info in {d} differs from the live authority. {AUTHORITY_LOST}')


def configure_authority(k):
    """validator init --force selecting slot k's authority; the identity id is kept."""
    d = auth_dir(k)
    ensure_authority_node_info(d)
    n = read(HOME/'network.json')
    cfg = read(CONFIG) if CONFIG.exists() else {}
    ident = ['--id', cfg['id']] if cfg.get('id') else []
    manifest = read(RELEASE/'manifest.json')
    transport = []
    if utb_protocol.derived(utb_protocol.generation_rule(
            manifest.get('utb') or {})):
        transport = ['--evm-transport-keys', f'{evm_name(k)}/keys.json']
    ubft('validator', 'init', '--force', '--rpc', RPC, '--local-rpc', EXECUTION, '--shard-rpc', SHARD,
         '--chain-id', manifest['chain_id'], '--ports', ','.join(map(str, n['ports'])), *ident, *transport,
         '--evm-authority-socket', f'{d.name}/operator.sock', '--evm-authority-credential', f'{d.name}/operator.cred',
         '--evm-authority-node-info', f'{d.name}/node-info.json')


def link_authority(*, limit=60, refresh_offer=None, progress=None, usual=None, hint=''):
    d = auth_dir()

    def linked():
        try:
            return authority_status(d)
        except (OSError, ValueError, subprocess.SubprocessError):
            if refresh_offer is not None:
                refresh_offer()
            return None

    wait_for('the long-lived authority container' + hint, linked, limit=limit, progress=progress, usual=usual)
    stamp_authority(d)
    if not read(CONFIG).get('evmAuthority'):
        configure_authority(slot())


class SlotChanged(Exception):
    """`recover` switched the node slot: the node process restarts every service on the new slot."""


class RetiredCheckpointAuthority(Exception):
    """An excluded checkpoint validator must reopen its root as a fenced reader."""


class ReturnedCheckpointAuthority(Exception):
    """An excluded checkpoint validator was elected again with its key: the node restarts as a voter."""


def ureth_command(n, k):
    """The execution client of slot k: its own data directory, key, listeners and JWT, then the release's chain-bound vector
    (ureth-flags.txt: the certified --unicity.* flags, the builder's gas limit and the persistence threshold the genesis ureths run with,
    #1321) unchanged, and the proof window the generation's ureths run (PROOF_WINDOW)."""
    return [BINARIES['unicity-reth'], 'node', '--chain', RELEASE/'genesis.json', '--datadir', ureth_dir(k),
            '--p2p-secret-key', HOME/'ureth-key/p2p-secret', '--disable-discovery', '--addr', '127.0.0.1', '--port', n['ports'][2],
            '--ipcdisable', '--http', '--http.addr', '127.0.0.1', '--http.port', 18552, '--http.api', 'eth,net,debug',
            # the generation's bounded retention (#1321): the same proof window and the same pruning distances as the genesis ureths, never the
            # old --unicity.archive-state-proofs, which kept state forever and refuses to run with any pruning
            '--rpc.eth-proof-window', str(PROOF_WINDOW), '--prune.account-history.distance', str(PROOF_WINDOW),
            '--prune.storage-history.distance', str(PROOF_WINDOW),
            '--authrpc.addr', '127.0.0.1', '--authrpc.port', 18553,
            '--authrpc.jwtsecret', HOME/'jwt/jwt.hex', '--log.file.max-files', 0,
            *(RELEASE/'ureth-flags.txt').read_text().split()]


def vr_recovery_after():
    """The generation's T_ack (`--vr-recovery-after`), the one value generate.py also put on every compose root: the release manifest's
    `vr_recovery_after`. A release without it predates the flag: none is passed (the automation stays at the binary's default behaviour)."""
    value = read(RELEASE/'manifest.json').get('vr_recovery_after')
    if value is None:
        return []
    if type(value) is not int or not 0 <= value <= 10**9:
        raise ValueError('invalid vr_recovery_after in the release manifest')
    return ['--vr-recovery-after', value]


def root_command(n, pins, k, *, evidence_journal=True, evidence_budget=1 << 30):
    d = auth_dir(k)
    utb = [*UTB, '--utb-genesis-id', pins['utb_genesis_id'], *utb_protocol.flag(pins.get('utb_protocol_config_id'))]
    evidence = []
    if evidence_journal:
        evidence = ['--evidence-journal', HOME/'root/evidence.db', '--evidence-journal-budget-bytes', str(evidence_budget),
                    '--metrics', 'prometheus']
    return [BINARIES['ubft'], 'root-node', 'run', '--home', HOME/'root', *evidence, *p2p(n, 'root', 0), '--bootnodes', ','.join(peers('root')),
            '--rpc-server-address', '127.0.0.1:26852', '--trust-base', RELEASE/'trust-base.json',
            '--shard-conf', RELEASE/'full-shard-conf.json', '--shard-conf', RELEASE/'aggregator-conf.json',
            '--profile-3', '--q3-lane', '--b1-registry', '--genesis-identities', RELEASE/'genesis-identities.json',
            '--vr-deployment', RELEASE/'vr-deployment.json', '--pos-evm-rpc', EXECUTION, '--vr-shard-rpc', SHARD, *vr_recovery_after(), *utb]


def shard_command(n, pins, k, *, checkpoint_voter=False):
    """The shard node of slot k: `run` once the slot's activation journal exists, before that a staging-only `restore` from the
    verified seed pin into the slot's own (empty) home, as a joiner starts."""
    d, evm = auth_dir(k), evm_dir(k)
    certified = checkpoint_start().exists()
    roots, shards = peers('root'), peers('shard')
    conf = RELEASE/'full-shard-conf.json'
    params = (read(conf).get('partitionParams') or {}) if conf.is_file() else {}
    manifest = read(RELEASE/'manifest.json')
    interval = manifest.get('evm_block', {}).get('interval_ms', 10000)
    if type(interval) is not int or not 0 <= interval <= 60000:
        raise ValueError('invalid EVM block interval in the release manifest')
    args = ['--home', evm, *p2p(n, 'shard', 1), '--bootnodes', ','.join(roots + shards),
            '--rpc-server-address', '127.0.0.1:29352', '--trust-base', RELEASE/'trust-base.json',
            '--full-shard-conf', RELEASE/'full-shard-conf.json', '--executor', 'engine-api',
            '--genesis', RELEASE/'genesis.json', '--b1-profile', RELEASE/'b1-profile.json',
            '--engine-url', ENGINE, '--eth-url', EXECUTION, '--jwt-secret', HOME/'jwt/jwt.hex',
            '--engine-fee-collector', (RELEASE/'fee-collector.txt').read_text().strip(),
            '--execution-journal', evm/'execution-journal.db', '--archive-store', evm/'archive',
            '--archive-prune', '--archive-replica', shards[0].rsplit('/',1)[1],
            '--archive-replica', shards[1].rsplit('/',1)[1], '--trust-history-profile-2', '--q3-lane',
            '--journal-candidates', 4096, '--journal-observations', 8192, '--journal-bytes', 134217728,
            *([] if certified and not checkpoint_voter else
              ['--signing-authority-socket', d/'client.sock', '--signing-authority-credential', d/'client.cred']),
            *([] if manifest.get('timing') else ['--target-block-interval', f'{interval}ms']), *UTB, '--utb-genesis-id', pins['utb_genesis_id'],
            *utb_protocol.flag(pins.get('utb_protocol_config_id'))]
    if params.get('validator_quality_profile'):
        args += ['--quality-genesis-identities', RELEASE/'genesis-identities.json']
    if 'min_certified_block_interval' in params:
        flag = command('handoff-ubft', 'shard-conf', 'certified-block-interval-flag', conf, output=True).stdout.strip()
        if flag:
            args.append(flag)
    if certified:
        if checkpoint_voter:
            return ['handoff-ubft', 'shard-node', 'run', *args, '--checkpoint-voter', '--checkpoint-duty-rpc', CHECKPOINT_DUTY,
                    '--follow-source', ','.join(shards)]
        pin = read(checkpoint_start())['pin']
        return ['handoff-ubft', 'shard-node', 'restore', *args, '--certified-base', '--follow-source', ','.join(shards),
                '--checkpoint-seed', HOME/'checkpoint-seed',
                '--tip-uc', HOME/'seed-pin.uc.cbor', '--tip-tr', HOME/'seed-pin.tr.cbor', '--trust-body-id', pin['bodyId']]
    if active_file(k).exists():
        return [BINARIES['ubft'], 'shard-node', 'run', *args]
    return [BINARIES['ubft'], 'shard-node', 'restore', *args, '--tip-uc', HOME/'seed-pin.uc.cbor', '--tip-tr', HOME/'seed-pin.tr.cbor',
            '--trust-body-id', read(HOME/'bootstrap.json')['body']]


def run(a, pins):
    try:
        with lock('.node.lock'):
            node(a, pins)
    except SlotChanged:
        # every child has stopped and the lock is released (its descriptor is close-on-exec): start over on the new slot
        print('validator: the node slot changed; restarting the node services on the recovered authority', flush=True)
        os.execv(sys.executable, [sys.executable, *sys.argv])
    except RetiredCheckpointAuthority:
        # Use the same retired-reader startup as a documented node-container
        # restart, preserving the bound signing store and surviving authority.
        # A claim may have the transaction lock or an RPC in flight; its logs
        # and transaction recovery journal survive the short service outage.
        print('validator: checkpoint authority retired; restarting the node as a fenced reader', flush=True)
        os.execv(sys.executable, [sys.executable, *sys.argv])
    except ReturnedCheckpointAuthority:
        print('validator: elected again with the same key; restarting the node as a voter', flush=True)
        os.execv(sys.executable, [sys.executable, *sys.argv])


def follow(a, pins):
    init(a, pins)
    run(a, pins)


def checkpoint_status():
    with urllib.request.urlopen(SHARD + '/api/v1/operator/status', timeout=2) as response:
        status = json.load(response)
    if status.get('startedFrom') != 'certified-base' or not status.get('restoreBase'):
        raise ValueError('the shard node has not installed its certified base yet')
    return status


def nearby_certified_tip(network, tip, local):
    for source in dict.fromkeys([network['rpc'], *network.get('freshnessRpc', [])]):
        try:
            peer = rpc(source, 'eth_getBlockByNumber', ['finalized', False], timeout=1)
            if not peer:
                continue
            height = int(peer['number'], 16)
            if abs(height - tip['height']) > CHECKPOINT_HEAD_LAG:
                continue
            if height < tip['height']:
                earlier = rpc(EXECUTION, 'eth_getBlockByNumber', [hex(height), False], timeout=1)
                matched = earlier and earlier['hash'].lower() == peer['hash'].lower()
            elif height > tip['height']:
                earlier = rpc(source, 'eth_getBlockByNumber', [local['number'], False], timeout=1)
                matched = earlier and earlier['hash'].lower() == tip['hash'].lower()
            else:
                matched = peer['hash'].lower() == tip['hash'].lower()
            if matched:
                return True
        except (OSError, ValueError, TypeError, KeyError):
            continue
    return False


def checkpoint_scope(network):
    status = checkpoint_status()
    pin = read(checkpoint_start())['pin']
    base = status['restoreBase']
    if (base['height'], base['hash'].lower(), base['stateRoot'].lower()) != (
            pin['height'], pin['blockHash'].lower(), pin['stateRoot'].lower()):
        raise ValueError('the installed execution base differs from the verified checkpoint pin')
    with urllib.request.urlopen(SHARD + '/api/v1/health', timeout=2) as response:
        health = json.load(response)
    binding = health.get('binding') or {}
    history = binding.get('history') or []
    tip = status.get('certifiedTip') or {}
    epoch = status['currentRootEpoch']
    if (status.get('utbEpoch') != epoch or not history or history[-1]['epoch'] != epoch or not binding.get('shardConfHash')
            or type(binding.get('shardEpoch')) is not int or not status.get('certifiedTipVerified')
            or not health.get('executorOk') or health.get('executionRecovery') != 'ready'):
        return None
    local = rpc(EXECUTION, 'eth_getBlockByNumber', ['finalized', False], timeout=1)
    if not local or (int(local['number'], 16), local['hash'].lower(), local['stateRoot'].lower()) != (
            tip['height'], tip['hash'].lower(), tip['stateRoot'].lower()):
        return None
    latest = rpc(EXECUTION, 'eth_getBlockByNumber', ['latest', False], timeout=1)
    if not latest or not 0 <= int(latest['number'], 16) - tip['height'] <= CHECKPOINT_HEAD_LAG:
        return None
    if int(latest['number'], 16) == tip['height'] and latest['hash'].lower() != tip['hash'].lower():
        return None
    if not nearby_certified_tip(network, tip, local):
        return None
    return {'rootEpoch': epoch, 'shardEpoch': binding['shardEpoch'], 'shardConfHash': binding['shardConfHash'],
            'nodeId': binding['nodeId'], 'member': binding['member'], 'sigKey': binding.get('sigKey'),
            'tipRootEpoch': tip.get('rootEpoch'), 'inputShardEpoch': tip.get('inputShardEpoch'),
            'authorityClient': status.get('authority')}


def checkpoint_scope_or_none(network):
    try:
        return checkpoint_scope(network)
    except (OSError, ValueError, KeyError):
        return None


def checkpoint_initial_scope(network):
    scope = checkpoint_scope(network)
    if not scope or scope['tipRootEpoch'] != scope['rootEpoch'] or scope['inputShardEpoch'] != scope['shardEpoch']:
        return None
    return {'rootEpoch': scope['rootEpoch'], 'shardEpoch': scope['shardEpoch'] + 1}


def refresh_checkpoint_offer(network):
    scope = checkpoint_initial_scope(network)
    offer = HOME/'authority-scope.json'
    if scope and scope != read(offer):
        write(offer, json.dumps(scope).encode())


def require_checkpoint_signer_history(*, check_live=True):
    d = auth_dir()
    cfg = read(CONFIG)
    established = cfg.get('id') or cfg.get('evmAuthority') or active_file().exists()
    binding = HOME/'checkpoint-root-signing-id'
    signing_id = binding.read_text().strip() if binding.is_file() else None
    if established or signing_id is not None:
        root = HOME/'root'
        stores = (root/'rootchain.db', root/'rootchain.db.signing')
        if (not signing_id or not re.fullmatch(r'[0-9a-f]{64}', signing_id)
                or any(not store.is_file() or not store.stat().st_size for store in stores)):
            raise ValueError('checkpoint voting requires the original bound root signing store')
        command('handoff-ubft', 'root-node', 'check-retained-signing', '--home', root,
                '--signing-store-id', signing_id, timeout=12)
    if established and (not (d/'lifetime').is_file() or not (d/'fingerprint').is_file()):
        raise ValueError('checkpoint voting requires the existing identity’s surviving authority')
    if check_live and (established or (d/'fingerprint').exists()):
        # A returning identity cannot create a new authority or use a cached readiness record.
        status = authority_status(d)
        if (d/'fingerprint').read_text() != status['signingKeyFingerprint']:
            raise ValueError(f'Authority identity changed. {AUTHORITY_LOST}')
        if (status['faulted'] or status['keyLost'] or (status['sessionIssued'] and not status['generation'])
                or status['hasReservation'] != (status['reservedRound'] > 0)
                or (active_file().exists() and not status['enrollmentComplete'])):
            raise ValueError('the surviving authority has lost or inconsistent signing history')
    return signing_id


def checkpoint_duty_status(network, *, require_client=True):
    scope = checkpoint_scope(network)
    if not scope:
        return None
    d = auth_dir()
    authority_state = authority_status(d)
    if (authority_state['faulted'] or authority_state['keyLost'] or authority_state['retired']
            or (d/'fingerprint').read_text() != authority_state['signingKeyFingerprint']
            or read(d/'node-info.json')['nodeId'] != scope['nodeId']
            or authority_state.get('nodeId') != scope['nodeId']
            or authority_state['rootEpoch'] != scope['rootEpoch']):
        return None
    if scope['member']:
        key = scope.pop('sigKey')
        if (not key or hashlib.sha256(bytes.fromhex(key)).hexdigest() != authority_state['signingKeyFingerprint']
                or not authority_state['enrollmentComplete'] or authority_state.get('shardConfHash') != scope['shardConfHash']
                or not authority_state['sessionIssued']
                or not authority_state['generation']):
            return None
        client = scope.get('authorityClient') or {}
        if require_client and (not client.get('reachable') or not client.get('sessionIssued')
                or (client.get('rootEpoch'), client.get('shardEpoch'), client.get('generation')) !=
                (scope['rootEpoch'], scope['shardEpoch'], authority_state['generation'])):
            return None
    elif authority_state['enrollmentComplete'] or authority_state['sessionIssued']:
        return None
    if authority_state['shardEpoch'] != scope['shardEpoch'] + (not scope['member']):
        return None
    scope.pop('authorityClient', None)
    return {**scope, 'authorityGeneration': authority_state['generation'], 'sessionIssued': authority_state['sessionIssued'],
            'authorityFingerprint': authority_state['signingKeyFingerprint']}


def sync_checkpoint_authority(network):
    """Use the follower's installed proofs to move a pending scope or resume an established authority."""
    scope = checkpoint_scope(network)
    if not scope:
        return None
    with lock('.checkpoint-scope.lock'):
        status = authority_status()
        if (auth_dir()/'fingerprint').read_text() != status['signingKeyFingerprint']:
            raise ValueError(f'Authority identity changed. {AUTHORITY_LOST}')
        if status['faulted'] or status['keyLost']:
            raise ValueError('the surviving checkpoint authority cannot resume its signing scope')
        target = scope['rootEpoch']
        if status['retired'] and status['lineageEpoch'] >= target:
            return status
        epoch = max(2, status['lineageEpoch'] + 1)
        if not status['enrollmentComplete'] and epoch <= target:
            # Inspect the next installed activation, not the current committee. The first
            # assignment seating this authority must supply its enrollment before that proof.
            conf = rpc(SHARD + '/api/v1/checkpoint-installed-conf', '', {'epoch': epoch}, evm=False, timeout=5)
            if not names_node(conf, read(auth_dir()/'node-info.json')):
                refresh_join_scope(status, epoch, root=SHARD)
                return None
            if conf['epoch'] != status['shardEpoch'] or not read(CONFIG).get('id'):
                raise ValueError('the first installed assignment does not match the checkpoint authority’s enrollment target')
            with tempfile.TemporaryDirectory(prefix='.checkpoint-enroll-', dir=HOME) as temp:
                file = Path(temp)/'installed-shard.json'
                write(file, json.dumps(conf).encode())
                authority('complete-enrollment', '--shard-conf', file, timeout=30)
            status = authority_status()
        active = active_file()
        if status['enrollmentComplete'] and (status['rootEpoch'] < target or not status['sessionIssued'] or
                not active.exists() or read(active)['rootEpoch'] < target):
            advance(target, root=SHARD, retired_ok=True)
            status = authority_status()
        return status


def follow_progress(network, started, previous):
    now = time.monotonic()
    try:
        local = rpc(EXECUTION, 'eth_getBlockByNumber', ['finalized', False])
        public = rpc(network['rpc'], 'eth_getBlockByNumber', ['finalized', False])
        height, target = int(local['number'], 16), int(public['number'], 16)
    except (OSError, ValueError, TypeError, KeyError) as error:
        print(f'checkpoint catch-up elapsed {now - started:.0f} s, head comparison unavailable ({error})', flush=True)
        return previous
    gap = max(0, target - height)
    eta = 'measuring'
    if height == target and local['hash'].lower() == public['hash'].lower():
        eta = 'caught up'
    elif gap == 0:
        eta = 'heads differ'
    elif previous:
        old_time, old_gap = previous
        closing = (old_gap - gap) / (now - old_time)
        eta = f'{gap / closing:.0f} s' if closing > 0 else 'measuring'
    print(f'checkpoint catch-up finalized {height}/{target}, elapsed {now - started:.0f} s, ETA {eta}', flush=True)
    return now, gap


def serve_checkpoint_follower(network, procs, *, refresh_root=None):
    class Health(BaseHTTPRequestHandler):
        def do_GET(self):
            try:
                ready = checkpoint_status().get('followOnly') and all(p.poll() is None for p in procs.values())
            except (OSError, ValueError):
                ready = False
            self.send_response(200 if ready else 503)
            self.end_headers()
            self.wfile.write(b'{"ready":true,"followOnly":true}\n' if ready else b'{"ready":false}\n')

    started = time.monotonic()
    next_report = started
    previous = None
    with HTTPServer(('127.0.0.1', 29452), Health) as health:
        health.timeout = 1
        while True:
            if refresh_root is not None:
                refresh_root()
            for name, process in procs.items():
                # The refresh callback owns root supervision and recovery. A
                # second poll could observe an install failure before it can
                # reopen the fenced reader.
                if name == 'root' and refresh_root is not None:
                    continue
                if process.poll() is not None:
                    raise RuntimeError(f'{name} exited with status {process.returncode}')
            if time.monotonic() >= next_report:
                previous = follow_progress(network, started, previous)
                next_report = time.monotonic() + (60 if previous and previous[1] == 0 else 10)
            health.handle_request()


def live_checkpoint_duty():
    request = urllib.request.Request(SHARD + '/api/v1/checkpoint-duty', headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(request, timeout=5) as response:
        return json.load(response)


def serve_checkpoint_duty(network, server):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != '/checkpoint-duty':
                self.send_error(404)
                return
            try:
                status = checkpoint_duty_status(network)
            except (OSError, ValueError, subprocess.SubprocessError, KeyError):
                status = None
            self.send_response(200 if status else 503)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps(status or {}).encode())

    duty = server(('127.0.0.1', 29453), Handler)
    worker = threading.Thread(target=duty.serve_forever, daemon=True)
    worker.start()
    return duty, worker


def node(a, pins):
    certified = checkpoint_start().exists()
    checkpoint_voter = certified and CONFIG.exists() and getattr(a, 'action', '') != 'follow'
    if certified:
        state = read(checkpoint_start())
        check_checkpoint_release(state, pins)
        if 'pin' not in state or not (HOME/'network.json').exists():
            raise ValueError('checkpoint initialization is incomplete; repeat the same init or follow command')
        if not getattr(a, 'checkpoint_pin_checked', False):
            check_pin_age(a, state['pin'])
    n = read(HOME/'network.json')
    bootstrap(a, pins)
    if checkpoint_voter:
        signing_id = require_checkpoint_signer_history(check_live=False)
    k = slot()
    procs = {}
    retirement = threading.Event() if checkpoint_voter else None

    def start(name, args):
        procs[name] = subprocess.Popen([str(x) for x in args], cwd=HOME, stdin=subprocess.DEVNULL)

    def stop(name):
        p = procs.pop(name)
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(12)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()

    def shutdown(*_):
        raise SystemExit(0)

    def waiting(description, read_value, limit, values=None):
        """A wait on the node's own services: it lasts while they work and ends when one exits. `values` (the block height) counts as
        progress only where the wait is about catching up."""
        return wait_for(description, read_value, limit, progress=Progress(procs, values))

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    try:
        if certified and not checkpoint_voter:
            start('ureth', ureth_command(n, k))
            waiting('execution', lambda: rpc(EXECUTION, 'eth_chainId', []), 50)
            start('shard', shard_command(n, pins, k))
            return serve_checkpoint_follower(n, procs)
        private_rpc = ['--allow-private-http'] if pins.get('private_rehearsal') else []
        start('rpc', ['python3', '/opt/validator/validator_rpc.py', '--upstream', n['rpc'], '--listen-port', 18485,
                      *private_rpc])
        start('ureth', ureth_command(n, k))
        waiting('execution', lambda: rpc(EXECUTION, 'eth_chainId', []), 50)
        if checkpoint_voter:
            start('shard', shard_command(n, pins, k))
            started, shown = time.monotonic(), [None, 0.0]

            def caught_up():
                scope = checkpoint_scope_or_none(n)
                if not scope and time.monotonic() >= shown[1]:
                    shown[0] = follow_progress(n, started, shown[0])   # finalized/public head and ETA
                    shown[1] = time.monotonic() + REPORT
                return scope

            ready = waiting('the verified checkpoint to reach the certified head', caught_up, 3600, values=local_height)
        root_args = root_command(n, pins, k, evidence_journal=getattr(a, 'evidence_journal', True),
                                 evidence_budget=getattr(a, 'evidence_journal_budget_bytes', 1 << 30))
        if checkpoint_voter:
            root_args[0] = 'handoff-ubft'
            root_args += ['--checkpoint-pair']
            if signing_id:
                root_args += ['--retained-signing-store', signing_id]

        def serve_retired():
            if not signing_id:
                raise ValueError('the retired checkpoint reader needs the original root store')
            observed = waiting('the installed departure history', lambda: checkpoint_scope(n), 120)
            reader_args = [*root_args, '--checkpoint-stop-reader']
            hinted_install = observed['rootEpoch']
            next_check = time.monotonic() + 30
            install_deadline = time.monotonic() + 120

            def install(args):
                """Start the root on an install and watch it: a slow one is not restarted while it works."""
                start('root', args)
                watch = Progress({'root': procs['root']})
                watch.window = 120
                watch.idle()
                return watch

            watch = install([*reader_args, '--install-handoff-epoch', hinted_install])

            def refresh_reader():
                nonlocal hinted_install, next_check, install_deadline, watch
                now = time.monotonic()
                root_exit = procs['root'].poll()
                idle = watch.idle() if hinted_install is not None else 0
                if hinted_install is not None and (root_exit is not None or (now >= install_deadline and idle >= watch.window)):
                    print(f'validator: retired reader install for epoch {hinted_install} failed; reopening the fenced reader', flush=True)
                    stop('root')
                    start('root', reader_args)
                    hinted_install = None
                    next_check = now + 60
                    return
                if root_exit is not None:
                    raise RuntimeError(f'root exited with status {root_exit}')
                if now < next_check:
                    return
                next_check = now + 30
                try:
                    view = root_status()
                    if not view or not view.get('follower', False):
                        return
                    if hinted_install is not None:
                        if view['activeEpoch'] < hinted_install:
                            return
                        hinted_install = None
                    scope = checkpoint_scope(n)
                    if scope and scope.get('member'):
                        # The authority decides from the same installed proofs whether this is its own key's return.
                        try:
                            synced = sync_checkpoint_authority(n)
                        except RuntimeError as error:
                            print(f'validator: elected, but the authority did not follow: {error}', flush=True)
                            return
                        if synced and not synced['retired']:
                            raise ReturnedCheckpointAuthority()
                        return
                    if not scope or scope.get('member') is not False or scope['rootEpoch'] <= view['activeEpoch']:
                        return
                except (OSError, ValueError, subprocess.SubprocessError):
                    return
                # The retired authority is fenced until it is elected again. Install
                # the follower shard's verified newer epoch in the same root store,
                # keeping execution, the shard follower and operator RPC up for
                # the maturity wait and claim.
                hinted_install = scope['rootEpoch']
                install_deadline = now + 120
                print(f'validator: catching up the fenced reader to epoch {hinted_install}', flush=True)
                stop('root')
                watch = install([*reader_args, '--install-handoff-epoch', hinted_install])

            return serve_checkpoint_follower(n, procs, refresh_root=refresh_reader)

        def start_admitted_root(args):
            if checkpoint_voter:
                if require_checkpoint_signer_history() != signing_id:
                    raise ValueError('the root signing-store identity changed before admission')
                def read_admission():
                    if retirement.is_set():
                        raise RetiredCheckpointAuthority()
                    try:
                        return live_checkpoint_duty()
                    except (OSError, ValueError):
                        synced = sync_checkpoint_authority(n)
                        # The supervisor may already have stopped the root. The
                        # participant cannot query that root to report exclusion,
                        # but sync verifies the authority's retirement against the
                        # installed checkpoint history. Confirm the same epoch
                        # and identity independently through the operator RPC.
                        if synced and synced.get('retired') and retirement_membership(synced['lineageEpoch'], execution=RPC) is False:
                            retirement.set()
                            raise RetiredCheckpointAuthority()
                        return None

                admitted = waiting('the admitted shard and surviving authority', read_admission, 120)
                print(f"Certified checkpoint ready at root epoch {admitted['rootEpoch']}, installed shard epoch {admitted['shardEpoch']}", flush=True)
                if retirement.is_set():
                    raise RetiredCheckpointAuthority()
            start('root', args)

        d = auth_dir(k)
        if not (d/'fingerprint').exists():
            epoch = ready['rootEpoch'] if checkpoint_voter else n['rootEpoch']
            if epoch is None:
                # The registry supplies a hint. The root verifies the activation from its pinned history.
                epoch = waiting('the current registry epoch', registry_root_epoch, 60)
            install = ['--install-handoff-epoch', epoch] if epoch > 1 else []
            start('root', [*root_args, *install])
            def initial_scope():
                if checkpoint_voter:
                    return checkpoint_initial_scope(n)
                view = root_status()
                if view and view['activeEpoch'] > epoch:
                    # the scope is read at `epoch` only, so it can no longer come; the next start reads the current epoch
                    stored = ''
                    if n['rootEpoch'] is not None:
                        # a stored --root-epoch would be read again by every later start
                        write(HOME/'network.json', json.dumps({**n, 'rootEpoch': None}).encode())
                        stored = ' (the stored --root-epoch is dropped)'
                    raise RuntimeError(f'the local root is at epoch {view["activeEpoch"]}, past the epoch {epoch} this first start '
                                       f'began with{stored}; starting over')
                return provision_scope(n, epoch)

            scope = waiting('the locally verified initial root and shard scope', initial_scope, 3600 if checkpoint_voter else 300)
            if checkpoint_voter and not signing_id:
                def first_use_store():
                    status = root_status()
                    if status and status.get('follower'):
                        current = status.get('signingStoreId', '')
                        if re.fullmatch(r'[0-9a-f]{64}', current):
                            return current
                    return None

                signing_id = waiting('the first-use follower’s bound signing store', first_use_store, 120)
                write(HOME/'checkpoint-root-signing-id', signing_id.encode())
                root_args += ['--retained-signing-store', signing_id]
            write(HOME/'authority-scope.json', json.dumps(scope).encode())
            # once the authority's lifetime has started, a lost one must not be started again
            hint = '' if (d/'lifetime').exists() else ' (start the authority container if it is not running)'
            if checkpoint_voter:
                link_authority(limit=None, refresh_offer=lambda: refresh_checkpoint_offer(n), progress=Progress(procs), usual=3600,
                               hint=hint)
            else:
                link_authority(limit=None, progress=Progress(procs), usual=60, hint=hint)
            stop('root')
        else:
            if checkpoint_voter:
                wait_for('the surviving checkpoint authority', authority_status, progress=Progress(procs), usual=3600)
                require_checkpoint_signer_history()
            try:
                link_authority()
            except RuntimeError:
                # a fail-stop authority that is gone: keep the root, execution and RPC up so that `recover` can run
                if checkpoint_voter or not (d/'lifetime').exists():
                    raise
                print(f'validator: the authority in {d} does not answer. {AUTHORITY_LOST}', flush=True)
        def shard():
            args = shard_command(n, pins, k, checkpoint_voter=True) if checkpoint_voter else shard_command(n, pins, k)
            start('shard', args)

        if checkpoint_voter:
            def prepare_shard():
                synced = sync_checkpoint_authority(n)
                if not synced:
                    return None
                return synced if synced['retired'] else checkpoint_duty_status(n, require_client=False)

            prepared = waiting('checkpoint readiness before starting validator duties', prepare_shard, 3600)
            if prepared.get('retired'):
                return serve_retired()
            stop('shard')
            duty, duty_worker = serve_checkpoint_duty(n, ThreadingHTTPServer)
            shard()

        root_args += ['--vr-evm-authority-socket', d/'pop.sock', '--vr-evm-authority-credential', d/'pop.cred']
        start_admitted_root(root_args)
        active = active_file(k)
        if not checkpoint_voter:
            shard()
        enrolled = active.read_bytes() if active.exists() else None
        next_root_check = 0.0
        hinted_install = None

        class Health(BaseHTTPRequestHandler):
            def do_GET(self):
                try:
                    ready = bool(root_status()) and all(p.poll() is None for p in procs.values())
                except (OSError, ValueError):
                    ready = False
                self.send_response(200 if ready else 503)
                self.end_headers()
                self.wfile.write(b'{"ready":true}\n' if ready else b'{"ready":false}\n')

        with HTTPServer(('127.0.0.1', 29452), Health) as health:
            health.timeout = 1
            halted = threading.Event()
            participant = threading.Thread(target=participate, args=(halted,), kwargs={'retirement': retirement}, daemon=True)
            participant.start()
            while True:
                if slot() != k:
                    raise SlotChanged()
                if retirement is not None and retirement.is_set():
                    raise RetiredCheckpointAuthority()
                if active.exists() and active.read_bytes() != enrolled:
                    if not checkpoint_voter:
                        stop('shard')
                        shard()
                    enrolled = active.read_bytes()
                now = time.monotonic()
                for name, proc in procs.items():
                    status = proc.poll()
                    if status is None:
                        continue
                    if name != 'root' or hinted_install is None:
                        raise RuntimeError(f'{name} exited with status {status}')
                    # The hint did not make the proof available. Keep the shard, execution and
                    # RPC running, and reopen the same root database without a requested epoch.
                    print(f'validator: root install for epoch {hinted_install} failed; restarting the follower', flush=True)
                    start_admitted_root(root_args)
                    hinted_install = None
                    next_root_check = now + 60
                if now >= next_root_check:
                    next_root_check = now + 30
                    target = None
                    try:
                        if hinted_install is not None:
                            view = root_status()
                            if view and view['activeEpoch'] >= hinted_install:
                                hinted_install = None
                        else:
                            target = follower_root_catchup_epoch(enrolled is not None)
                    except (OSError, ValueError, subprocess.SubprocessError):
                        pass
                    if target is not None and (enrolled is not None or not active.exists()):
                        # Request one verified installation from peers on the current database.
                        print(f'validator: catching up the follower root to epoch {target}', flush=True)
                        stop('root')
                        start_admitted_root([*root_args, '--install-handoff-epoch', target])
                        hinted_install = target
                health.handle_request()
    finally:
        if 'duty' in locals():
            duty.shutdown()
            duty.server_close()
            duty_worker.join(timeout=3)
        if 'halted' in locals():
            halted.set()
        for name in reversed(list(procs)):
            stop(name)


def local_status(*extra):
    return command('handoff-ubft', 'validator', 'status', '--custody', read(RELEASE/'deployment.json')['custody'],
                   '--json', *extra, output=True, check=False, timeout=25, poll=True)


def governed_generation_status():
    """The local release's pinned generation and build identities for operator status."""
    raw = (RELEASE/'manifest.json').read_bytes()
    manifest = json.loads(raw)
    utb = manifest.get('utb') or {}
    if utb_protocol.generation_rule(utb) != utb_protocol.GOVERNED_GENESIS:
        return None
    profile = (read(RELEASE/'full-shard-conf.json').get('partitionParams') or {}).get('validator_quality_profile')
    if profile not in ('1', '2'):
        raise ValueError('governed release has no valid quality profile')
    deployment = read(RELEASE/'deployment.json')
    return {'generation': manifest.get('generation'), 'manifestSha256': hashlib.sha256(raw).hexdigest(),
            'profile': int(profile), 'protocolConfigId': utb['protocol_config_id'],
            'genesisHash': manifest.get('genesis_hash'), 'utbGenesisId': utb.get('genesis_id'),
            'sources': (manifest.get('artifacts') or {}).get('sources'),
            'configSha256': manifest.get('config_sha256'),
            'contractCodeHashes': {k: v for k, v in deployment.items() if k.endswith(('CodeHash', 'CodeHashes'))}}


def append_root_and_governed_observations(report, generation):
    try:
        report['rootProgress'] = root_status()
    except (OSError, ValueError, subprocess.SubprocessError):
        report['rootProgress'] = None
    if generation is None:
        return
    report['generation'] = generation
    try:
        with urllib.request.urlopen(ROOT + '/api/v1/roundInfo', timeout=2) as response:
            root = json.load(response)
        report['rootCommitted'] = {'round': int(root['roundNumber']), 'epoch': int(root['epochNumber'])}
    except (OSError, ValueError, KeyError, TypeError):
        report['rootCommitted'] = None
    try:
        with urllib.request.urlopen(SHARD + '/api/v1/health', timeout=2) as response:
            health = json.load(response)
        report['shardProgress'] = {k: health.get(k) for k in ('lastUCRound', 'lastUCRootRound', 'lastSubmittedRound', 'voting', 'nonVotingReason')}
        report['qualityPair'] = health.get('qualityPair')
    except (OSError, ValueError):
        report['shardProgress'] = None
        report['qualityPair'] = None


def show_status(a, _pins):
    generation = governed_generation_status()
    quality_args = ['--quality-profile', generation['profile']] if generation else []
    if checkpoint_start().exists() and (not CONFIG.exists() or checkpoint_status().get('followOnly')):
        report = checkpoint_status()
        if generation:
            try:
                chain = ubft('validator', 'status', '--rpc', RPC, '--sample', 0, '--no-keys', '--json', *quality_args,
                             output=True, check=False, timeout=20, poll=True)
                chain = json.loads(chain.stdout) if chain.stdout else {}
                report['quality'], report['nextStep'] = chain.get('quality'), chain.get('nextStep')
            except (OSError, ValueError, subprocess.SubprocessError):
                report['quality'] = None
        container_step(report, a.operator_builds)
        append_root_and_governed_observations(report, generation)
        print(json.dumps(report, indent=2))
        return 0
    result = local_status('--root-rpc', ROOT, *quality_args)
    report = json.loads(result.stdout)
    try:
        info = authority_status()
    except (OSError, ValueError, subprocess.SubprocessError):
        info = None   # a lost authority: the report still shows the chain state and the recovery
    report['seat'] = (report.get('committee') or []).index(report['id']) + 1 if report.get('member') else None
    report['authorityDirectory'] = auth_dir().name
    report['shardHome'] = evm_dir().name
    rec = recovery()
    report['recovery'] = {'phase':rec['phase'], 'from':auth_name(rec['old']), 'to':auth_name(rec['new'])} if rec else None
    report['authorityFingerprint'] = info['signingKeyFingerprint'] if info else None
    report['lastSignedCertificationRound'] = info['reservedRound'] if info and info['responseRetained'] else None
    try:
        with urllib.request.urlopen(SHARD + '/api/v1/operator/status', timeout=5) as response:
            report['certifiedTip'] = json.load(response).get('certifiedTip')
    except (OSError, ValueError):
        report['certifiedTip'] = None
    report['lastSignedUC'] = None
    if report.get('member') and report.get('rootNodeId'):
        observed = command('handoff-ubft', 'validator', 'last-signed-uc', '--execution', EXECUTION,
                           '--root-rpc', ROOT, '--signer', report['rootNodeId'], output=True, check=False, poll=True)
        if observed.returncode == 0:
            report['lastSignedUC'] = json.loads(observed.stdout)
    container_step(report, a.operator_builds)
    append_root_and_governed_observations(report, generation)
    print(json.dumps(report, indent=2))
    return result.returncode


def container_step(report, operator_builds):
    if operator_builds:
        report['operatorBuildsSha256'] = operator_builds
    if report.get('nextStep'):
        report['nextStep'] = report['nextStep'].replace('ubft validator apply', 'ubft-validator join --yes')


def journal(path, phase, **data):
    write(path, json.dumps({'phase':phase, **data}).encode())


def retirement_membership(epoch, *, execution, member=None):
    """The known identity's membership at the authority's verified retirement epoch."""
    try:
        args = ['--id', member] if member is not None else []
        result = local_status('--rpc', execution, '--sample', 0, *args)
        report = json.loads(result.stdout)
        if (isinstance(report, dict) and report.get('rootEpoch') == epoch and report.get('identity') == 'found'
                and isinstance(report.get('member'), bool)):
            return report['member']
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return None


def participate(halted, *, execution=RPC, root=ROOT, member=None, retirement=None):
    deployment = read(RELEASE/'deployment.json')
    manifest = RELEASE/'manifest.json' if member is None else HOME/'deployment-manifest.json'
    expected_genesis = read(manifest)['genesis_hash']
    said = {}

    def once(key, text, *, error=False):
        # the loop polls every 5 s: a state that does not change is reported once
        if text and said.get(key) != text:
            said[key] = text
            print(text, file=sys.stderr if error else None, flush=True)

    def report_retirement(epoch):
        if said.get('retired_epoch') == epoch:
            return
        remaining_member = retirement_membership(epoch, execution=execution, member=member)
        if remaining_member is not None:
            said['retired_epoch'] = epoch
            if remaining_member is False:
                once('retired', f'authority handoff: the verified activation of root epoch {epoch} retired this '
                     'authority: the identity left the committee and signs nothing more; `status` says when it can return')
                if retirement is not None:
                    retirement.set()
                return
            once('retired', f'ERROR: authority handoff: the verified activation of root epoch {epoch} unexpectedly '
                 'retired this authority while its identity remains in the committee; check this validator immediately',
                 error=True)
            return
        once('retired', f'ERROR: authority handoff: the verified activation of root epoch {epoch} retired this authority; '
             'could not confirm the identity left the committee', error=True)

    while not halted.wait(5):
        try:
            journal_path = HOME/'join.json'
            if member is None and not recovering() and (not journal_path.exists() or
                                   read(journal_path)['phase'] not in ('electing', 'activation', 'activated')):
                continue
            if rpc(execution, 'eth_getBlockByNumber', ['0x0', False])['hash'] != expected_genesis:
                raise ValueError('the election source is on a different execution genesis')
            block = rpc(execution, 'eth_getBlockByNumber', ['finalized', False])
            result = rpc(execution, 'eth_call', [{'to':deployment['election'], 'data':'0x5552dcb8'},
                                           {'blockHash':block['hash'], 'requireCanonical':True}])
            if re.fullmatch(r'0x[0-9a-f]{64}', result) and int(result, 16):
                local = ['--proof-member', member] if member is not None else []
                try:
                    with lock('.tx.lock'):
                        # #1316: pos-publish sends nothing for an identity that requested retirement or was excluded ("no election
                        # transactions"); #1323: it finalizes and publishes a ready result in the finalizer order (the lowest frozen
                        # identity at once, the others only after a delay that grows with their rank)
                        done = command('handoff-ubft', 'validator', 'pos-publish', '--participate', '--result', result, *local,
                                       output=True, check=False)
                except BlockingIOError:
                    # #1323: `exit --claim` (or `exit`, `recover`) holds the lock; its own transaction goes first
                    done = None
                    once('publish', 'authority handoff: a claim, exit or recover run holds the transaction lock; '
                         'the election transactions wait for it')
                if done is not None:
                    text = (done.stdout + done.stderr).strip()
                    if done.returncode:
                        raise RuntimeError(text or f'pos-publish exited with status {done.returncode}')
                    # a state that does not change (the gate, a finalizer turn not yet due) is reported once
                    once('publish', text)
            view = rpc(root + '/api/v1/q3/status', '', {}, evm=False)
            if view.get('switch') and view['switch']['phase'] not in ('running', 'following'):
                continue
            active = active_file()
            # while `recover` runs, the old authority is gone and the fresh one is enrolled and advanced by recover itself
            if view['activeEpoch'] > 1 and (member is not None or (active.exists() and not recovering())):
                old = authority_status()
                if old.get('retired') and old.get('lineageEpoch', 0) >= view['activeEpoch']:
                    # #1316: a retired authority has nothing to advance until the next epoch.
                    report_retirement(old['lineageEpoch'])
                elif (old['rootEpoch'] < view['activeEpoch'] or not old['sessionIssued'] or
                        not active.exists() or read(active)['rootEpoch'] < view['activeEpoch']):
                    retired_epoch = advance(view['activeEpoch'], root=root, member=member, retired_ok=True)
                    if retired_epoch is not None:
                        report_retirement(retired_epoch)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            print(f'authority handoff: {error}', flush=True)


def advance(target, *, root=ROOT, member=None, retired_ok=False):
    if member is None and checkpoint_start().exists():
        def current_checkpoint():
            scope = checkpoint_scope(read(HOME/'network.json'))
            return scope if scope and scope['rootEpoch'] == target else None

        if root == SHARD:
            if not current_checkpoint():
                # The caller can resample the installed scope if another activation just landed.
                raise BlockingIOError('the checkpoint scope moved while preparing the authority activation')
        else:
            wait_for('the admitted checkpoint at the authority’s target activation', current_checkpoint, limit=120)
    with lock('.advance.lock'), tempfile.TemporaryDirectory(prefix='.activation-', dir=HOME) as temp:
        proofs = []
        for epoch in range(2, target + 1):
            path = Path(temp)/f'activation-{epoch}.cbor'
            ubft('q3', 'proof-envelope', '--root-rpc', root, '--epoch', epoch, '--out', path)
            proofs.extend(['--proof', path])
        d = auth_dir()
        advanced = json.loads(authority('advance-with-proof', '--client-socket', d/'client.sock',
                              '--out', d/'client.cred', *proofs, home=d, output=True).stdout)
        if advanced['retired'] and retired_ok:
            return advanced['lineageEpoch']  # participate() checks and reports whether the departure was expected
        if advanced['rootEpoch'] != target or advanced['retired']:
            raise ValueError('verified activation did not admit this authority')
        journal(active_file(), 'activated', rootEpoch=target, shardEpoch=advanced['shardEpoch'],
                id=read(CONFIG)['id'] if member is None else member)


def incumbent(a, _pins):
    if not a.member_id:
        raise ValueError('incumbent participation requires this authority’s --member-id')
    with lock('.node.lock'):
        participate(threading.Event(), execution='http://127.0.0.1:8545',
                    root='http://127.0.0.1:8002', member=a.member_id)


def bond_terms():
    """Vote unit, minimum and voting limit in whole UCT for a new stake."""
    plan_path = RELEASE/'vr-input.json'
    plan = read(plan_path) if plan_path.exists() else {}
    path = RELEASE/'deployment.json'
    deployment = read(path) if path.exists() else {}
    if deployment and (plan.get('qualityProfile') or deployment.get('qualityProfile')):
        # qualityPolicy() is the registry's current policy. Custody and ElectionPolicy keep genesis values.
        raw = rpc(RPC, 'eth_call', [{'to': deployment['registry'], 'data': '0x42e822d4'}, 'latest'])
        if not isinstance(raw, str) or not re.fullmatch(r'0x[0-9a-fA-F]+', raw) or len(raw) != 2 + 38 * 64:
            raise ValueError('invalid quality policy from the registry')
        words = bytes.fromhex(raw[2:])
        amounts = [int.from_bytes(words[i*32:(i+1)*32], 'big') for i in (18, 19, 20)]
        if not 0 < amounts[0] <= amounts[1] <= amounts[2] or any(v % 10**18 for v in amounts):
            raise ValueError('invalid stake values in the registry quality policy')
        return tuple(v // 10**18 for v in amounts)
    pos = plan.get('pos')
    if not pos:
        return BOND_UNIT, BOND_UNIT, None
    ceiling = int(pos['maxVotingStake']) // 10**18 if pos.get('maxVotingStake') else None
    return int(pos['bondUnit']) // 10**18, int(pos.get('minBond') or pos['bondUnit']) // 10**18, ceiling


def join(a, pins):
    if not a.yes:
        raise ValueError('confirm the bond and gas payment with join --yes')
    with lock('.join.lock'):
        certified = checkpoint_start().exists()
        cfg = read(CONFIG)
        if not cfg.get('evmAuthority'):
            raise ValueError('start the authority and node containers before joining')
        active = active_file()
        given = getattr(a, 'bond', None)
        if active.exists():
            if given:
                raise ValueError('--bond is for a new identity: this one keeps the stake it has')
            found = local_status().stdout
            if found and json.loads(found).get('nextStep'):
                come_back(a, certified)
            if (HOME/RETURNING).exists():
                wait_return(certified)
            show_status(a, pins)
            return 0
        progress = HOME/'join.json'
        saved = read(progress) if progress.exists() else {'phase': 'waiting-funding'}
        phase, recorded = saved['phase'], saved.get('bond')
        if phase == 'waiting-funding':
            unit, minimum, ceiling = bond_terms()
            given = given or recorded or (minimum if ceiling else None)
        if given and phase == 'waiting-funding':
            if given < minimum or given % unit:
                raise ValueError(f'--bond is at least {minimum} UCT in steps of {unit} UCT')
            if ceiling and given > ceiling:
                print(f'Note: stake above {ceiling} UCT is accepted but does not count for voting.', flush=True)
        if not progress.exists():
            journal(progress, 'waiting-funding')
        # From 'applying' on the chosen bond may already be on-chain.
        if given and phase != 'waiting-funding' and given != (recorded or BOND_UNIT):
            raise ValueError(f'this join already bonds {recorded or BOND_UNIT} UCT: --bond can no longer change it')
        bond = given or recorded
        chosen = {'bond': bond} if bond else {}
        if chosen and phase in ('waiting-funding', 'applying'):
            journal(progress, phase, **chosen)

        if certified and phase in ('waiting-funding', 'applying'):
            wait_for('the admitted checkpoint validator', ready_checkpoint, limit=360)
        if phase == 'waiting-funding':
            def funded():
                if certified and not ready_checkpoint():
                    return False
                value = rpc(RPC, 'eth_getBalance', [cfg['payee'], 'latest'])
                return int(value, 16) >= ((bond or BOND_UNIT) + 1) * 10**18 or read(CONFIG).get('id')
            wait_for('funding', funded)
        if phase in ('waiting-funding', 'applying'):
            if certified:
                wait_for('live checkpoint eligibility after funding', ready_checkpoint, limit=360)
            _, minimum, _ = bond_terms()
            if (bond or BOND_UNIT) < minimum:
                raise ValueError(f'planned bond of {bond or BOND_UNIT} UCT is below the current minimum of {minimum} UCT. '
                                 'Join stopped before applying.')
            if phase == 'waiting-funding':
                journal(progress, 'applying', **chosen)
            # #1323: one run. VR assigns the identity id at registration; apply pins the authority's PoS policy to it right before the
            # delegation possession, and admits the delegation before the first bond (the bond puts the identity in the election's live
            # index). Before, a bonded identity without its delegation was passed over by an election reserved between two runs, and that
            # election's handoff moved the shard epoch this authority was started for. A resumed run pins the same policy again (a no-op).
            command(*apply_command(), *(['--bond', bond * 10**18] if bond else []), timeout=900)
            journal(progress, 'electing', id=read(CONFIG)['id'], **chosen)
        ident = read(CONFIG)['id']
        info = read(auth_dir()/'node-info.json')
        conf = auth_dir()/'activated-shard.json'

        def elected():
            if certified:
                status = sync_checkpoint_authority(read(HOME/'network.json'))
                if status and not status['retired'] and active.exists() and live_checkpoint_duty():
                    return read(active)['rootEpoch']
                return None
            view = root_status()
            if not view:
                return None
            status = authority_status()
            target, shard = view['activeEpoch'], status['shardEpoch']
            if (target < status['rootEpoch'] or
                    (target == status['rootEpoch'] and not status['enrollmentComplete'])):
                return None
            done = ubft('q3', 'shard-conf', '--root-rpc', ROOT, '--epoch', shard, '--out', conf,
                        output=True, check=False, timeout=30)
            if done.returncode == 0 and names_node(read(conf), info):
                if not view.get('follower', False):
                    return target
                return None
            if not status['enrollmentComplete']:
                refresh_join_scope(status, target)
            return None

        target = wait_for('activated root epoch naming this authority', elected)
        journal(progress, 'activation', id=ident, rootEpoch=target, **chosen)
        if not certified:
            if not authority_status()['enrollmentComplete']:
                authority('complete-enrollment', '--shard-conf', conf)
            advance(target)
        journal(progress, 'activated', id=ident, rootEpoch=target, **chosen)
        wait_for('committee membership', lambda: json.loads(local_status().stdout).get('member'))
        show_status(a, pins)
        return 0


def ready_checkpoint():
    """Whether this checkpoint volume can vote: its authority has the current scope, the shard node admits duty and the root node runs on the
    signing store bound to this volume."""
    if not sync_checkpoint_authority(read(HOME/'network.json')) or not live_checkpoint_duty():
        return False
    binding = HOME/'checkpoint-root-signing-id'
    root = root_status()
    return root and binding.is_file() and root.get('signingStoreId') == binding.read_text().strip()


def apply_command():
    template = auth_dir()/'pos-policy-template.json'
    write(template, json.dumps(pos_policy_template()).encode())
    return ['handoff-ubft', 'validator', 'apply', '--pin-pos-policy', template, '--root-rpc', ROOT]


RETURNING = 'returning'     # a return was started, and the validator does not sign yet: a stopped join goes on waiting


def come_back(a, certified):
    """Apply again with the same identity and keys after a removal or a pause (#1741)."""
    options = [*(['--resume-paused'] if getattr(a, 'resume_paused', False) else []), *(['--follower-until-elected'] if certified else [])]
    with lock('.tx.lock', wait=True, waiting="validator: waiting for the node's election transaction to finish before applying"):
        # before anything is sent, and kept when apply fails: its transactions can be mined all the same, and then no next step is left to
        # tell the next join of the return
        write(HOME/RETURNING, b'')
        if command(*apply_command(), *options, check=False, timeout=900).returncode:
            raise RuntimeError('the validator did not apply again; the reason is above')


def wait_return(certified):
    """Wait until the validator signs again. The node does the rest itself: it advances the authority through the activation that names it
    again, and a checkpoint volume restarts as a voter."""
    print('validator: waiting for the election. You can stop this command: the node goes on by itself.', flush=True)

    def signs():
        status = authority_status()
        if status['retired'] or not status['sessionIssued'] or not json.loads(local_status().stdout)['member']:
            return False
        root = root_status()
        if not root or root.get('follower') or root['activeEpoch'] != status['rootEpoch']:
            return False
        return ready_checkpoint() if certified else True
    wait_for('election with the same authority', signs)
    (HOME/RETURNING).unlink(missing_ok=True)


def pos_policy_template():
    """Read the release's P85 pin template for validator apply and recover."""
    return {'network':read(RELEASE/'vr-deployment.json')['networkWord'],
            'chainId':read(RELEASE/'manifest.json')['chain_id'], 'election':read(RELEASE/'deployment.json')['election']}


def names_node(conf, info):
    """Whether a shard configuration names this EVM node with this authority's key."""
    return recovery_election.names_node(conf, info)


def refresh_join_scope(status, target, *, root=ROOT):
    """Verify the next activation in the authority's lineage, without opening a signing session."""
    epoch = max(2, status['lineageEpoch'] + 1)
    if epoch > target:
        return
    with tempfile.TemporaryDirectory(prefix='.join-scope-', dir=HOME) as temp:
        proof = Path(temp)/f'activation-{epoch}.cbor'
        ubft('q3', 'proof-envelope', '--root-rpc', root, '--epoch', epoch, '--out', proof, timeout=30)
        done = authority('advance-with-proof', '--scope-only', '--proof', proof, binary='handoff-ubft',
                         output=True, check=False, timeout=30)
        if done.returncode:
            text = (done.stdout + done.stderr).strip()
            if 'signing-enrollment-incomplete' in text:
                raise RuntimeError('This authority started with a fixed shard scope. Stop the authority container (keep the volume), '
                                   'then run `ubft-validator recover --yes` and follow the steps it prints.')
            if root == SHARD:
                # The authority's own proof follower can be processing the same activation.
                raise subprocess.CalledProcessError(done.returncode, 'advance pending checkpoint scope', stderr=text)
            raise RuntimeError(text or f'the authority refused the activation proof for root epoch {epoch}')
        observed = json.loads(done.stdout)
        if observed['shardEpoch'] > status['shardEpoch']:
            print(f"validator: shard epoch {status['shardEpoch']} activated without this node; "
                  f"waiting for shard epoch {observed['shardEpoch']} with the same authority", flush=True)


def next_slot():
    """A slot no directory or journal of this volume has used: above every existing one, so a marked slot is never reused."""
    used = [1, slot()]
    for path in HOME.iterdir():
        found = re.fullmatch(r'(?:authority|evm|ureth|seed|shard-active)-([1-9][0-9]{0,3})(?:\.json)?', path.name)
        if found:
            used.append(int(found[1]))
    return max(used) + 1


def recovery_blocking_result(ident, fresh_key=None, *, confirmed=False):
    deployment = read(RELEASE/'deployment.json')
    return recovery_election.blocking_result(lambda method, params: rpc(RPC, method, params),
                                             lambda *args: command('cast', 'calldata', *args, output=True).stdout.strip(),
                                             deployment['election'], ident, fresh_key,
                                             custody=deployment['custody'] if confirmed else None)


def recovery_status(message):
    print(message, flush=True)


def checked_recovery_view(scope, info, conf, *, check_registry=False):
    """Read the running root and check the fixed shard scope after a boundary."""
    view = root_status()
    if not view:
        return None
    if check_registry:
        observed = registry_root_epoch()
        if not observed or observed > view['activeEpoch']:
            return None
    if view['activeEpoch'] > scope['rootEpoch']:
        done = ubft('q3', 'shard-conf', '--root-rpc', ROOT, '--epoch', scope['shardEpoch'], '--out', conf,
                    output=True, check=False, timeout=30)
        if done.returncode:
            return None
        installed = read(conf)
        if installed.get('epoch') != scope['shardEpoch']:
            return None
        check_activated_conf(installed, info)
    return view


def refuse_waiting_period():
    """A validator removed for poor service is elected at the earliest after its waiting period. A fresh authority is started for the next
    shard epoch only, which the elections until then would use up, so none is prepared before (#1741)."""
    report = json.loads(local_status().stdout or '{}')
    offer = (report.get('quality') or {}).get('identityOffer') or {}
    if offer.get('removals') and (report['progress'] < int(offer['eligibleProgress']) or report['ucTime'] < int(offer['eligibleTime'])):
        raise ValueError(f'the identity was removed for poor service and can apply again from root progress {offer["eligibleProgress"]} and '
                         f'certified time {offer["eligibleTime"]} (now {report["progress"]} and {report["ucTime"]}). Nothing was prepared or '
                         'sent: run recover again after that')


def prepare_recovery(a, pins, cfg):
    """Check the fail-stop evidence of the current slot's authority, then prepare a fresh slot: a new shard node key in an empty
    shard home (its UTB entry store loaded from the verified seed), and the scope its fresh authority starts at."""
    k = slot()
    old = auth_dir(k)
    marker = old/'lifetime'
    if not marker.exists() or not marker.read_text().startswith('fail-stop'):
        raise ValueError(f'recover needs the lost authority’s fail-stop marker in {old}: an unreachable authority alone is not '
                         'evidence of key loss')
    if not authority_lost(old):
        raise ValueError(f'the authority in {old} still answers and holds its key: this is not an authority loss '
                         '(change keys with `ubft validator rotate`)')
    refuse_waiting_period()
    recovery_election.wait_clear(lambda: recovery_blocking_result(cfg['id']), wait_for, recovery_status)
    n = next_slot()
    evm = evm_dir(n)
    ubft('shard-node', 'init', '--home', evm, '--generate')
    utb = ['--utb-genesis-id', pins['utb_genesis_id']]
    (HOME/f'seed-{n}').mkdir(mode=0o700)
    ubft('seed', 'import', '--dir', RELEASE/'seed', *utb, '--full-shard-conf', RELEASE/'full-shard-conf.json',
         '--home', HOME/f'seed-{n}', '--source', a.release_url + '/seed', *UTB, '--shard-utb-db', f'{evm.name}/shard-utb-entries.db')
    scope = wait_for('the local root’s epoch and the certified shard epoch', recovery_scope, limit=300)
    if a.shard_epoch:
        scope['shardEpoch'] = a.shard_epoch
    journal(HOME/RECOVERY, 'authority', id=cfg['id'], old=k, new=n, scope=scope)
    return read(HOME/RECOVERY)


def recover(a, pins):
    """#1286: move a bonded identity whose authority is lost to a fresh EVM node identity, then join with it at the next boundary."""
    if not a.yes:
        raise ValueError('confirm the delegation and binding transactions with recover --yes')
    with lock('.join.lock'):
        cfg = read(CONFIG)
        if not cfg.get('evmAuthority') or not cfg.get('id'):
            raise ValueError('recover is for a registered and bonded identity whose authority was lost (no identity in the config)')
        rec = recovery()
        if rec and rec['phase'] == 'activated' and rec['new'] == slot() and not authority_lost(auth_dir(rec['new'])):
            return observe_recovery(a, pins)
        fresh = rec is None or rec['phase'] not in RECOVERING or (
            (auth_dir(rec['new'])/'lifetime').exists() and authority_lost(auth_dir(rec['new'])))
        if fresh:
            if rec is not None and rec['phase'] in RECOVERING:
                print(f'validator: the fresh authority {auth_name(rec["new"])} of the pending recovery is lost too; preparing another slot')
            rec = prepare_recovery(a, pins, cfg)
            print(f'Prepared {auth_name(rec["new"])} and {evm_name(rec["new"])} (scope: root epoch {rec["scope"]["rootEpoch"]}, '
                  f'shard epoch {rec["scope"]["shardEpoch"]}). The old {auth_name(rec["old"])} and its marker are kept.')
            print('Next: start a new authority container on this volume (`docker run -d --restart=no ... authority`), '
                  'then run `ubft-validator recover --yes` again.')
            return 0
        old, new, ident, scope = rec['old'], rec['new'], rec['id'], rec['scope']
        d = auth_dir(new)
        conf = d/'activated-shard.json'
        if rec['phase'] == 'authority':
            wait_for(f'the fresh authority in {d} (start the authority container)', lambda: authority_status(d), limit=300)
            stamp_authority(d)
            ensure_authority_node_info(d)
            journal(HOME/RECOVERY, 'transactions', **{k: rec[k] for k in ('id', 'old', 'new', 'scope')})
        if read(HOME/RECOVERY)['phase'] == 'transactions':
            # #1222: recover pins the fresh authority to the identity after VR's binding names its key, then signs the delegation. The
            # template is (re)written here, so a journal that reached this phase under an older container (which pinned first) resumes too
            write(d/'pos-policy-template.json', json.dumps(pos_policy_template()).encode())
            def rotate():
                with lock('.tx.lock', wait=True):
                    return command('handoff-ubft', 'validator', 'recover', '--old-authority-home', auth_name(old),
                                   '--new-evm-authority-socket', f'{d.name}/operator.sock',
                                   '--new-evm-authority-credential', f'{d.name}/operator.cred', '--new-evm-node-info', f'{d.name}/node-info.json',
                                   '--pin-pos-policy', d/'pos-policy-template.json', '--wait', '10m', timeout=1800, output=True, check=False)
            fresh_key = read(d/'node-info.json')['sigKey']
            done = recovery_election.recover_when_clear(lambda: recovery_blocking_result(ident, fresh_key), rotate, wait_for, recovery_status)
            if done.stdout:
                print(done.stdout, end='', flush=True)
            if done.returncode:
                raise RuntimeError(done.stderr.strip() or f'validator recover exited with status {done.returncode}')
            journal(HOME/RECOVERY, 'linking', **{k: rec[k] for k in ('id', 'old', 'new', 'scope')})
        if read(HOME/RECOVERY)['phase'] == 'linking':
            # The old key can still be frozen by an election that opened while the transactions confirmed.
            # Leave the confirmed transactions journalled and wait with the transaction lock free.
            info = read(d/'node-info.json')
            recovery_election.wait_clear(lambda: recovery_blocking_result(ident, info['sigKey'], confirmed=True), wait_for, recovery_status)
            wait_for('the installed root to verify the fixed recovery shard scope',
                     lambda: checked_recovery_view(scope, info, conf, check_registry=True), limit=300)
            configure_authority(new)
            write(HOME/SLOT, f'{new}\n'.encode())   # the node process restarts its services on the fresh slot
            journal(HOME/RECOVERY, 'electing', **{k: rec[k] for k in ('id', 'old', 'new', 'scope')})
        if read(HOME/RECOVERY)['phase'] == 'electing':
            info = read(d/'node-info.json')
            target = wait_for('the root epoch whose committee names the new EVM node',
                              lambda: active_member_epoch(checked_recovery_view(scope, info, conf), scope['rootEpoch']),
                              limit=recovery_election.WAIT_SECONDS)
            journal(HOME/RECOVERY, 'activation', target=target, **{k: rec[k] for k in ('id', 'old', 'new', 'scope')})
        target = read(HOME/RECOVERY)['target']
        ubft('q3', 'shard-conf', '--root-rpc', ROOT, '--epoch', scope['shardEpoch'], '--out', conf)
        check_activated_conf(read(conf), read(d/'node-info.json'))
        if not authority_status(d)['enrollmentComplete']:
            authority('complete-enrollment', '--shard-conf', conf, home=d)
        advance(target)
        journal(HOME/RECOVERY, 'activated', target=target, **{k: rec[k] for k in ('id', 'old', 'new', 'scope')})
        return observe_recovery(a, pins)


def observe_recovery(a, pins):
    wait_for('committee membership after recovery activated', lambda: json.loads(local_status().stdout).get('member'),
             limit=recovery_election.WAIT_SECONDS)
    show_status(a, pins)
    return 0


def check_activated_conf(conf, info):
    """The activated shard configuration must name the fresh EVM node with the fresh authority's key; otherwise the boundary was another
    election's (the scope is fixed for an authority's lifetime) and a further fresh authority is needed."""
    try:
        recovery_election.require_scope_member(conf, info)
    except recovery_election.ScopeConsumed as error:
        raise recovery_election.ScopeConsumed(f'{error} Stop the fresh authority container (keep its volume), then run '
                                              '`ubft-validator recover --yes` again to prepare another slot.') from error


STOP_CONTAINERS = ('This identity has left and the next committee no longer needs its node: its node and authority containers can be stopped now '
                   '(`docker stop <node> <authority>`). Keep the volume while you still want its keys and logs.')


def check_stop():
    """Say that the containers can be stopped, when the next committee has installed and serves the package it installed from (#1493).

    The answer is derived: `--trust-base` is the trust base this validator was installed with, and the tool verifies every later epoch's trust
    base from it, rung by rung (#1505). Without it the tool refuses rather than reading the certificate's trust from our own root endpoint."""
    binary = 'handoff-ubft' if checkpoint_start().exists() else BINARIES['ubft']
    if command(binary, 'validator', 'exit', '--check-stop', '--root-rpc', ROOT, '--execution', EXECUTION,
               '--trust-base', RELEASE/'trust-base.json', check=False).returncode != 0:
        raise RuntimeError('keep the node and authority containers running, and repeat `ubft-validator exit --check-stop` later')
    print(STOP_CONTAINERS, flush=True)


def leave(a, _pins):
    if a.check_stop:
        if a.claim:
            raise ValueError('exit --claim runs the check of exit --check-stop itself')
        return check_stop()
    if not a.yes:
        raise ValueError('confirm retirement with exit --yes, or claim after maturity with exit --claim --yes')
    action = 'claim' if a.claim else 'exit'
    (HOME/RETURNING).unlink(missing_ok=True)
    logs = HOME/'exit-logs'
    logs.mkdir(mode=0o700, exist_ok=True)
    stamp = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())
    path = logs/f'{action}-{stamp}-{os.getpid()}.log'
    # #1316: wait for the node's election participation to finish a transaction instead of failing on its lock (the first claim attempt
    # after maturity on the public testnet met the exited node's own election transactions); each attempt keeps its own log
    with lock('.join.lock'), lock('.tx.lock', wait=True,
                                  waiting=f'validator: waiting for the node\'s election transaction to finish before the {action}'):
        rc = stream([BINARIES['ubft'], 'validator', action], path, timeout=LEAVE_TIMEOUT)
    if rc != 0:
        raise RuntimeError(f'ubft validator {action} ' + ('timed out' if rc == 'timeout' else f'exited with status {rc}') +
                           f'; its output is in {path}')
    if a.claim:
        print('The bond is claimed.', flush=True)
        check_stop()


LEAVE_TIMEOUT = 1800


def stream(args, path, timeout):
    """Run args, printing each output line as it comes and appending it to the log at path (#1323: a claim can wait for maturity
    steps for many minutes); the log ends with rc=<status>, rc=timeout or rc=interrupted. Returns the status, or 'timeout'."""
    with open(path, 'w', encoding='utf-8') as log:
        proc = subprocess.Popen([str(x) for x in args], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, cwd=HOME, bufsize=1)
        expired = threading.Event()

        def kill():
            expired.set()
            proc.kill()
        timer = threading.Timer(timeout, kill)
        timer.start()
        rc = 'interrupted'
        try:
            for line in proc.stdout:
                print(line, end='', flush=True)
                log.write(line)
                log.flush()
            status = proc.wait()
            rc = 'timeout' if expired.is_set() else status
            return rc
        finally:
            timer.cancel()
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            proc.stdout.close()
            log.write(f'rc={rc}\n')
            log.flush()
            os.fsync(log.fileno())


def main():
    os.umask(0o077)
    os.environ['UBFT_HOME'] = str(HOME)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=['follow', 'init', 'authority', 'run', 'join', 'status', 'exit', 'incumbent', 'recover'])
    p.add_argument('--utb-genesis-id', help='UTB genesis EntryID from the authenticated release announcement')
    p.add_argument('--seed-url', help='static checkpoint catalog URL (follow defaults to the release URL plus /checkpoints)')
    p.add_argument('--freshness-rpc', action='append', help='additional HTTPS finalized-head source for checkpoint readiness')
    p.add_argument('--new-checkpoint', action='store_true', help='replace the selected snapshot before execution import completes')
    p.add_argument('--evidence-journal-budget-bytes', type=int, default=1 << 30,
                   help='encoded vote budget per root (default 1073741824 bytes)')
    p.add_argument('--evidence-journal', action=argparse.BooleanOptionalAction, default=True,
                   help='with run or follow: record votes in root/evidence.db (1 GiB encoded, default on)')
    p.add_argument('--full-replay', action='store_true', help='use the full replay startup path and its surviving signing authority')
    p.add_argument('--max-pin-age', type=int, metavar='DAYS', help='refuse a checkpoint without independent pin confirmation within DAYS')
    p.add_argument('--max-snapshot-age', type=int, metavar='HOURS', help='refuse snapshots certified more than HOURS ago')
    p.add_argument('--max-checkpoint-bytes', type=int, help='maximum bytes in the downloaded checkpoint (default 64 GiB)')
    p.add_argument('--ports', type=int, nargs=3, default=(27652, 29252, 31452))
    p.add_argument('--announce-addresses', help='a reachable IPv4 multiaddress prefix, e.g. /ip4/192.0.2.10')
    p.add_argument('--root-epoch', type=int, help='override the initial root epoch hint')
    p.add_argument('--shard-epoch', type=int, help='override the successor shard epoch hint')
    p.add_argument('--yes', action='store_true')
    p.add_argument('--bond', type=int, metavar='UCT', help=f'with join: the stake of a new identity, at least the minimum and in steps of the vote unit (default the current minimum on governed networks, otherwise {BOND_UNIT})')
    p.add_argument('--resume-paused', action='store_true', help='with join: apply again although this identity was paused on purpose')
    p.add_argument('--claim', action='store_true')
    p.add_argument('--check-stop', action='store_true', help='with exit: only check that the containers can be stopped')
    p.add_argument('--member-id', type=int)
    a = p.parse_args()
    if not 0 < a.evidence_journal_budget_bytes < 1 << 64:
        p.error('--evidence-journal-budget-bytes must be a positive uint64')
    pins = read(LOCK)
    if a.utb_genesis_id and a.utb_genesis_id.lower() != pins['utb_genesis_id'].lower():
        p.error('--utb-genesis-id differs from the authenticated image pin')
    if (a.action == 'follow' or a.seed_url or a.new_checkpoint) and not a.utb_genesis_id:
        p.error('supply the independently obtained --utb-genesis-id')
    if a.seed_url and (a.full_replay or a.action not in ('init', 'follow')):
        p.error('--seed-url selects checkpoint startup during init or follow')
    if a.new_checkpoint and (a.full_replay or a.action not in ('init', 'follow')):
        p.error('--new-checkpoint selects a snapshot during init or follow')
    if (a.bond is not None or a.resume_paused) and a.action != 'join':
        p.error('--bond and --resume-paused go with join')
    if a.bond is not None and a.bond <= 0:
        p.error('--bond is a positive number of UCT')
    if a.max_pin_age is not None and a.max_pin_age <= 0:
        p.error('--max-pin-age requires a positive number of days')
    if a.max_snapshot_age is not None and a.max_snapshot_age <= 0:
        p.error('--max-snapshot-age requires a positive number of hours')
    if a.max_checkpoint_bytes is not None and not 0 < a.max_checkpoint_bytes <= 64 << 30:
        p.error('--max-checkpoint-bytes requires a positive byte limit of at most 64 GiB')
    if checkpoint_start().exists() and a.full_replay:
        p.error('full replay requires a fresh volume; this volume has a certified checkpoint selection')
    if checkpoint_start().exists() and not CONFIG.exists() and a.action not in ('follow', 'init', 'run', 'status'):
        p.error('run init on the checkpoint volume before requesting validator duties')
    if checkpoint_start().exists() and a.action == 'recover':
        p.error('checkpoint startup needs the surviving signing authority; authority loss uses a fresh replay slot')
    a.release_url, a.rpc_url = (pins[k] for k in ('release_url', 'rpc_url'))
    for url in a.freshness_rpc or ():
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != 'https' or not parsed.hostname or parsed.username is not None or parsed.fragment:
            p.error('--freshness-rpc must be an HTTPS URL without user information or a fragment')
    if a.announce_addresses:
        prefix, kind, address = a.announce_addresses.split('/')
        if prefix or kind != 'ip4':
            p.error('--announce-addresses requires an IPv4 multiaddress prefix')
        ipaddress.IPv4Address(address)
    if len(set(a.ports)) != 3 or any(not 1024 <= port <= 65535 for port in a.ports):
        p.error('choose three distinct unprivileged P2P ports')
    if HOME.stat().st_mode & 0o077:
        p.error('/data must be private (0700)')
    try:
        if a.action in ('init', 'follow', 'run', 'authority'):
            check_cpu()
        a.operator_builds = check_binaries(pins=pins)
        for name, sha in a.operator_builds.items():
            print(f'validator: using operator build of {name} (packaged checksum overridden), SHA-256 {sha}', file=sys.stderr)
        fn = {'follow':follow, 'init':init, 'authority':authority_process, 'run':run, 'join':join, 'status':show_status, 'exit':leave,
              'incumbent':incumbent, 'recover':recover}
        raise SystemExit(fn[a.action](a, pins) or 0)
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        p.exit(1, f'validator: {error}\n')


if __name__ == '__main__':
    main()
