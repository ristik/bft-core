#!/usr/bin/env python3
"""Watch a generated testnet through its existing loopback metrics and read-only RPCs."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
import fcntl
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import time

sys.dont_write_bytecode = True

from handoff_ops import load_compose
from operator_rpc import address_of, check_bind


# Run inside the existing metrics container. Literal IPv4 addresses are
# checked before exec. HTTPConnection follows neither redirects nor proxies.
PROBE = r'''
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection, HTTPException
import json
import signal
import sys

signal.alarm(10)
root, shard, election = sys.argv[1:]
requests = (
    ('root_metrics', root, '/api/v1/metrics'),
    ('round_info', root, '/api/v1/roundInfo'),
    ('shard_metrics', shard, '/api/v1/metrics'),
    ('health', shard, '/api/v1/health'),
    ('journal', shard, '/api/v1/operator/status'),
)

def fetch(request):
    name, address, path = request
    host, port = address.split(':')
    conn = HTTPConnection(host, int(port), timeout=6)
    try:
        conn.request('GET', path)
        response = conn.getresponse()
        if response.status != 200:
            return name, {'error': f'HTTP {response.status}'}
        body = response.read((2 << 20) + 1)
        if len(body) > 2 << 20:
            return name, {'error': 'response too large'}
        data = body.decode() if name.endswith('_metrics') else json.loads(body)
        return name, {'data': data}
    except (OSError, HTTPException, ValueError) as err:
        return name, {'error': type(err).__name__}
    finally:
        conn.close()

def rotation():
    # Read the local execution only. Pin the two calls to the same block.
    conn = HTTPConnection('127.0.0.1', 8545, timeout=4)
    def rpc(method, params):
        conn.request('POST', '/', json.dumps({'jsonrpc':'2.0', 'id':1, 'method':method, 'params':params}),
                     {'Content-Type':'application/json'})
        response = conn.getresponse()
        body = response.read(4096)
        if response.status != 200:
            raise ValueError(f'HTTP {response.status}')
        return json.loads(body)['result']
    try:
        block = rpc('eth_getBlockByNumber', ['finalized', False])
        at = {'blockHash': block['hash'], 'requireCanonical': True}
        opened = rpc('eth_call', [{'to':election, 'data':'0x5552dcb8'}, at])
        # ElectionPolicy sets attemptTime from the seal registry's UC clock when it reserves this result.
        attempt = rpc('eth_call', [{'to':election, 'data':'0xa28f2873'}, at])
        return {'data': {'block': int(block['number'], 16), 'open_result': opened, 'attempt_at': int(attempt, 16)}}
    except (OSError, HTTPException, ValueError, KeyError, TypeError) as err:
        return {'error': type(err).__name__}
    finally:
        conn.close()

with ThreadPoolExecutor(max_workers=len(requests)) as pool:
    election_read = pool.submit(rotation) if election else None
    result = dict(pool.map(fetch, requests))
    if election_read is not None:
        result['rotation'] = election_read.result()
    print(json.dumps(result))
'''

METRIC_LINE = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{.*\})?\s+(\S+)(?:\s+\S+)?$')
ROOT_METRICS = {
    'unicity_root_round', 'unicity_root_committed_round', 'unicity_root_epoch',
    'unicity_root_committee_seat', 'unicity_root_vote_weight', 'unicity_root_quorum_threshold',
    'unicity_root_member', 'unicity_root_committee_size', 'ab_frontier_fault_total',
}
SHARD_METRICS = {
    'unicity_evm_finalized_number', 'unicity_evm_head_number', 'unicity_evm_unreachable',
    'ab_shardnode_certification_last_timestamp_seconds', 'ab_shardnode_execution_recovery_stops_total',
}
EVM_METRICS = {'finalized': 'unicity_evm_finalized_number', 'head': 'unicity_evm_head_number'}
EXIT_CODES = {'ok': 0, 'degraded': 1, 'stalled': 2}
MAX_PODS = 32
SHARD_CONFIGS = ('full-shard-conf.json', 'aggregator-conf.json')
CONFIG_ERRORS = (OSError, ValueError, KeyError, TypeError, AttributeError)
PROBE_ERRORS = (*CONFIG_ERRORS, IndexError, subprocess.SubprocessError)
STATUS_ERRORS = (*CONFIG_ERRORS, OverflowError)


def loopback_address(service):
    address = address_of(service['entrypoint'])
    host, sep, port = address.partition(':')
    check_bind(host)
    if not sep or not port.isascii() or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError('invalid port in a loopback operator address')
    return address


def collect(directory, generation, validator_count, election=''):
    compose = load_compose(directory)
    if compose['name'] != generation:
        raise ValueError('manifest generation differs from the Compose project')
    services = compose['services']
    ids = sorted(int(name[3:]) for name in services if re.fullmatch(r'pod[1-9][0-9]*', name))
    if len(ids) > MAX_PODS or not set(range(1, validator_count + 1)).issubset(ids):
        raise ValueError('unexpected validator pod roster in Compose')
    command = ['docker', '--host', 'unix:///var/run/docker.sock']
    env = dict(os.environ)
    env.pop('DOCKER_CONTEXT', None)
    env.pop('DOCKER_HOST', None)
    # Discover the existing Compose containers without having Docker resolve
    # generation files or load Compose includes under the watcher's privileges.
    running = subprocess.run([*command, 'ps', '--no-trunc', '--filter', f'label=com.docker.compose.project={generation}',
                              '--format', '{{.ID}} {{.Label "com.docker.compose.service"}}'],
                             capture_output=True, text=True, timeout=15, env=env, check=True)
    containers = {}
    for line in running.stdout.splitlines():
        container, _, service = line.partition(' ')
        if re.fullmatch(r'[0-9a-f]{64}', container):
            containers.setdefault(service, []).append(container)

    def probe(i):
        metrics = f'metrics{i}'
        root, shard = f'root{i}', f'shard{i}'
        try:
            for service in (metrics, root, shard):
                if services[service].get('network_mode') != f'service:pod{i}':
                    raise ValueError('unexpected validator namespace')
            addresses = [loopback_address(services[name]) for name in (root, shard)]
            matches = containers.get(metrics, [])
            if len(matches) != 1:
                return str(i), {'error': f'expected one running {metrics} container, found {len(matches)}'}
            result = subprocess.run([*command, 'exec', matches[0], 'python3', '-B', '-c', PROBE, *addresses, election],
                                    capture_output=True, timeout=15, env=env, check=True)
            reply = json.loads(result.stdout)
            return str(i), reply if isinstance(reply, dict) else {'error': 'invalid probe reply'}
        except PROBE_ERRORS as error:
            return str(i), {'error': type(error).__name__}

    with ThreadPoolExecutor(max_workers=len(ids)) as pool:
        return dict(pool.map(probe, ids))


def as_object(value):
    return value if isinstance(value, dict) else {}


def data(pod, name, default):
    value = as_object(pod.get(name)).get('data')
    return value if isinstance(value, type(default)) else default


def parse_metrics(text, names):
    values = {}
    for line in text.splitlines():
        match = METRIC_LINE.fullmatch(line)
        if match and match[1] in names:
            try:
                value = float(match[2])
            except ValueError:
                continue
            if math.isfinite(value) and value >= 0:
                values[match[1]] = value
    return values


def counter(value):
    """A nonnegative integer from Prometheus or the JSON operator API."""
    if type(value) is int and value >= 0:
        return value
    if isinstance(value, float) and math.isfinite(value) and value >= 0 and value.is_integer():
        return int(value)
    if isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 20:
        return int(value)
    return None


def shard_key(row):
    partition = counter(row.get('partitionId'))
    shard = row.get('shardId')
    if partition is not None and isinstance(shard, str) and re.fullmatch(r'(?:0x)?[0-9a-fA-F]{2,64}', shard):
        return f'{partition}/{shard.lower().removeprefix("0x")}'
    return None


def expected_shards(directory):
    shards = set()
    for name in SHARD_CONFIGS:
        config = json.loads((directory / 'network' / name).read_text())
        key = shard_key(as_object(config))
        if key is None or key in shards:
            raise ValueError(f'{name} has a missing, invalid or duplicate shard identity')
        shards.add(key)
    return shards


def round_info(pod):
    response = as_object(pod.get('round_info'))
    info = response.get('data')
    if not isinstance(info, dict):
        cause = response.get('error') or pod.get('error')
        return {}, f'roundInfo unavailable ({cause})' if cause else 'roundInfo missing or invalid'
    rows = info.get('partitionShards')
    if not isinstance(rows, list) or not rows:
        return {}, 'roundInfo has an invalid or empty partitionShards list'
    tips = {}
    error = None
    for value in rows:
        row = as_object(value)
        key = shard_key(row)
        epoch, round_number = counter(row.get('epochNumber')), counter(row.get('roundNumber'))
        if key is None or key in tips or epoch is None or round_number is None:
            error = 'roundInfo contains an invalid or duplicate shard row'
        else:
            tips[key] = [epoch, round_number]
    return tips, error


class Checks:
    def __init__(self, previous, now, stall_seconds):
        self.previous = previous.get('checks', {})
        self.now = now
        self.stall_seconds = stall_seconds
        self.results = {}

    def set(self, name, state, reason, value=None, *, progress_at=None, retain=False):
        previous = self.previous.get(name, {})
        last_good = previous.get('last_good')
        if (state == 'ok' and not retain) or progress_at is not None:
            last_good = {'at': self.now if progress_at is None else progress_at, 'value': value}
        self.results[name] = {
            'state': state, 'reason': reason, 'value': value, 'last_good': last_good,
            'first_failure_at': None if state == 'ok' else previous.get('first_failure_at') or self.now,
        }
        return state

    def progress(self, name, value, *, idle=False, timestamp=None):
        if value is None:
            return self.set(name, 'degraded', 'reading unavailable')
        last = self.previous.get(name, {}).get('last_good')
        if last is not None and value < last['value']:
            state = 'stalled' if self.now - last['at'] >= self.stall_seconds else 'degraded'
            return self.set(name, state, 'coordinate regressed', value)
        if idle:
            return self.set(name, 'ok', 'no certified backlog', value)
        advanced = last is None or value > last['value']
        when = self.now if advanced else last['at']
        if timestamp is not None:
            when = min(when, timestamp)
        state = 'stalled' if self.now - when >= self.stall_seconds else 'ok'
        reason = 'no advance within the stall window' if state == 'stalled' else 'within the stall window'
        if advanced or when != last['at']:
            return self.set(name, state, reason, value, progress_at=when)
        return self.set(name, state, reason, value, retain=True)

    def summary(self, previous):
        overall = max((c['state'] for c in self.results.values()), key=EXIT_CODES.__getitem__)
        return {'state': overall, 'observed_at': self.now,
                'first_failure_at': None if overall == 'ok' else previous.get('first_failure_at') or self.now,
                'checks': self.results}


def rotation_check(checks, snapshot, epoch, cadence):
    name = 'vr.rotation'
    candidates = [data(as_object(pod), 'rotation', {}) for pod in snapshot.values()]
    seen = max((row for row in candidates if counter(row.get('block')) is not None
                and re.fullmatch(r'0x[0-9a-f]{64}', str(row.get('open_result')))),
               key=lambda row: counter(row['block']), default=None)
    if epoch is None or seen is None:
        checks.set(name, 'degraded', 'rotation state unavailable')
        return
    result = seen['open_result']
    opened = int(result, 16) != 0
    reserved_at = counter(seen.get('attempt_at')) if opened else None
    if opened and not reserved_at:
        checks.set(name, 'degraded', 'certified reservation time unavailable')
        return
    age = max(0, checks.now - reserved_at) if opened else 0
    overdue = opened and age >= 3 * cadence
    checks.set(name, 'stalled' if overdue else 'ok',
               'rotation overdue' if overdue else ('open election within the rotation window' if opened else 'no open election'),
               {'epoch': epoch, 'open_result': result if opened else None, 'reserved_at': reserved_at,
                'age_seconds': age, 'budget_seconds': 3 * cadence})


def evaluate(snapshot, previous, now, validator_count, stall_seconds, height_gap, capacity_percent, expected,
             *, shard_config_error=None, collection_error=None, rotation_cadence=None, weighted=False):
    checks = Checks(previous, now, stall_seconds)
    if collection_error:
        for name in checks.previous.keys() | {f'shard.{key}.uc' for key in expected}:
            checks.set(name, 'degraded', 'sample unavailable')
        checks.set('watcher.collection', 'degraded', collection_error)
    if shard_config_error:
        checks.set('watcher.shard_config', 'degraded', shard_config_error)
    if collection_error:
        return checks.summary(previous)

    roots = {}
    weights = {}
    heights = {kind: {} for kind in EVM_METRICS}
    shard_tips = {}
    certified_at = {}

    for i, reply in snapshot.items():
        pod = as_object(reply)
        root = parse_metrics(data(pod, 'root_metrics', ''), ROOT_METRICS)
        epoch = counter(root.get('unicity_root_epoch'))
        size = counter(root.get('unicity_root_committee_size'))
        member = root.get('unicity_root_member')
        if epoch and size and member in (0, 1):
            roots[i] = (epoch, size, bool(member))
            if member:
                weights[i] = tuple(counter(root.get('unicity_root_' + field))
                                   for field in ('committee_seat', 'vote_weight', 'quorum_threshold'))
        else:
            checks.set(f'root.{i}.metrics', 'degraded', 'root metrics unavailable')
        for name, metric in (('round', 'unicity_root_round'), ('commit', 'unicity_root_committed_round')):
            check = f'root.{i}.{name}'
            if member == 1 or (i not in roots and check in checks.previous):
                value = counter(root.get(metric))
                checks.progress(check, [epoch, value] if epoch and value is not None else None)
        if root.get('ab_frontier_fault_total', 0) > 0:
            checks.set(f'root.{i}.frontier_fault', 'stalled', 'root frontier refusal is latched')

        metrics = parse_metrics(data(pod, 'shard_metrics', ''), SHARD_METRICS)
        for kind, metric in EVM_METRICS.items():
            height = counter(metrics.get(metric))
            if height is not None and metrics.get('unicity_evm_unreachable', 0) == 0:
                heights[kind][i] = height
        evm_key = f'evm.{i}.height'
        last = checks.previous.get(evm_key, {}).get('last_good')
        # Once a validator reports finality, a vanished gauge is an unavailable
        # reading. A speculative head cannot clear a finalized-height stall.
        kind = 'finalized' if i in heights['finalized'] or (last and last['value'][0] == 'finalized') else 'head'
        coord = [kind, heights[kind][i]] if i in heights[kind] else None
        if last is not None and coord is not None and last['value'][0] != kind:
            checks.set(evm_key, 'ok', 'finalized height is now available', coord)
        else:
            checks.progress(evm_key, coord)

        health = data(pod, 'health', {})
        stopped = (health.get('executionRecovery') == 'stopped' or
                   metrics.get('ab_shardnode_execution_recovery_stops_total', 0) > 0)
        if stopped:
            detail = str(health.get('executionRecoveryDetail', '')).lower()
            reason = 'execution journal stopped (untrusted)' if 'damaged or untrusted' in detail else 'execution recovery stopped'
            checks.set(f'journal.{i}.refusal', 'stalled', reason)
        else:
            valid_health = (counter(health.get('lastUCRound')) is not None and
                            (health.get('binding') is None or isinstance(health['binding'], dict)))
            checks.set(f'journal.{i}.refusal', 'ok' if valid_health else 'degraded',
                       'shard health available' if valid_health else 'shard health unavailable or invalid')

        status = data(pod, 'journal', {})
        archive = as_object(status.get('archive'))
        pct = counter(archive.get('journalPercent'))
        if pct is None:
            checks.set(f'journal.{i}.capacity', 'degraded', 'journal usage unavailable')
        else:
            state = 'stalled' if pct >= 100 else 'degraded' if pct >= capacity_percent else 'ok'
            checks.set(f'journal.{i}.capacity', state, 'highest fill across journal limits (percent)', pct)
        pin = status.get('pruneFrontier')
        if pin is None:
            pin = status.get('restoreBase')
        frontier = 0 if pin is None else counter(as_object(pin).get('height'))
        backlog = counter(archive.get('uncoveredBlocks'))
        checks.progress(f'journal.{i}.frontier', [frontier] if frontier is not None and backlog is not None else None,
                        idle=backlog == 0)

        # The roots' committed input records cover both EVM and non-EVM shards.
        tips, error = round_info(pod)
        missing = sorted(expected - tips.keys())
        if error is None and missing:
            error = 'roundInfo missing configured shards'
        checks.set(f'root.{i}.round_info', 'degraded' if error else 'ok', error or 'roundInfo available',
                   {'missing_shards': missing})
        for key, tip in tips.items():
            shard_tips[key] = max(shard_tips.get(key, [0, 0]), tip)
        binding = as_object(health.get('binding'))
        # Health uses ShardID.String() (empty bits for the entire partition).
        # roundInfo encodes the same shard as hex with a terminator bit.
        if binding.get('shardId') == '':
            binding = dict(binding, shardId='80')
        key = shard_key(binding)
        when = metrics.get('ab_shardnode_certification_last_timestamp_seconds')
        shard_epoch, round_number = counter(binding.get('shardEpoch')), counter(health.get('lastUCRound'))
        if key and shard_epoch is not None and round_number is not None and when and when <= now:
            pin = (key, shard_epoch, round_number)
            certified_at[pin] = max(when, certified_at.get(pin, 0))

    height_kind = 'finalized' if len(heights['finalized']) >= 2 else 'head'
    comparable = heights[height_kind]
    if len(comparable) >= 2:
        gap = max(comparable.values()) - min(comparable.values())
        checks.set('evm.divergence', 'degraded' if gap > height_gap else 'ok',
                   'block-height spread across validators', {'source': height_kind, 'gap': gap, 'heights': comparable})
    else:
        checks.set('evm.divergence', 'degraded', 'fewer than two comparable validator heights')

    epoch, size = max(((r[0], r[1]) for r in roots.values()), default=(None, validator_count))
    members = [i for i, r in roots.items() if r == (epoch, size, True)]
    weighted = weighted or any(any(v is not None for v in row) for row in weights.values())
    if weighted:
        thresholds = {weights[i][2] for i in members if weights[i][2]}
        quorum = next(iter(thresholds)) if len(thresholds) == 1 else None
        votes, seats = {}, set()
        for i in members:
            seat, weight, threshold = weights[i]
            if not (seat and seat <= size and weight and threshold):
                checks.set(f'root.{i}.metrics', 'degraded', 'missing or invalid installed root votes')
                continue
            if seat in seats:
                quorum = None
            seats.add(seat)
            votes[i] = weight
        if any(r[0] == epoch and r[1] != size for r in roots.values()):
            quorum = None
    else:
        # Archived unit-vote nodes predate the installed committee metrics.
        quorum = 2 * size // 3 + 1
        votes = dict.fromkeys(members, 1)
    reachable = sum(votes.values())
    progressing = sum(weight for i, weight in votes.items()
                      if all(checks.results[f'root.{i}.{name}']['state'] == 'ok' for name in ('round', 'commit')))
    if quorum is None:
        state, reason = 'degraded', 'missing or inconsistent installed committee votes'
    elif reachable < quorum:
        state, reason = 'stalled', 'reachable votes below quorum'
    elif progressing < quorum:
        state, reason = 'stalled', 'progressing votes below quorum'
    else:
        state, reason = 'ok', 'root quorum reachable and progressing'
    checks.set('root.quorum', state, reason,
               {'epoch': epoch, 'committee_size': size, 'quorum': quorum,
                'reachable': reachable, 'progressing': progressing})
    if rotation_cadence:
        rotation_check(checks, snapshot, epoch if quorum and reachable >= quorum else None, rotation_cadence)

    previous_shards = {name[6:-3] for name in checks.previous if name.startswith('shard.') and name.endswith('.uc')}
    for key in sorted(expected | shard_tips.keys() | previous_shards):
        name = f'shard.{key}.uc'
        tip = shard_tips.get(key)
        if tip is None:
            checks.set(name, 'degraded', 'no committed coordinate for this shard')
            continue
        checks.progress(name, tip, timestamp=certified_at.get((key, *tip)))
        last = checks.results[name]['last_good']
        checks.results[name]['age_seconds'] = max(0, now - last['at'])
    if not expected and not shard_tips and not previous_shards:
        checks.set('shard.uc', 'degraded', 'no committed shard coordinates available')

    return checks.summary(previous)


def check_directory(fd):
    entry = os.fstat(fd)
    if entry.st_uid != os.geteuid() or entry.st_mode & 0o022:
        raise ValueError('evidence directory must be owned by the watcher and writable only by its owner')


@contextmanager
def evidence_directory(path, generation, *, create):
    """Pin every directory by fd and refuse symlinks before any output is opened."""
    path = path.absolute()
    if '..' in path.parts:
        raise ValueError('evidence directory must not contain ..')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(path.anchor, flags)
    try:
        for part in path.parts[1:]:
            if os.geteuid() == 0:
                check_directory(fd)
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        check_directory(fd)
        if create:
            with suppress(FileExistsError):
                os.mkdir(generation, mode=0o700, dir_fd=fd)
        child = os.open(generation, flags, dir_fd=fd)
        try:
            check_directory(child)
            yield child
        finally:
            os.close(child)
    finally:
        os.close(fd)


def evidence_file(directory, name, flags, mode):
    fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, mode=0o600, dir_fd=directory)
    try:
        entry = os.fstat(fd)
        if (not stat.S_ISREG(entry.st_mode) or entry.st_nlink != 1 or
                entry.st_uid != os.geteuid() or entry.st_mode & 0o022):
            raise ValueError(f'unsafe evidence file: {name}')
        return os.fdopen(fd, mode, encoding='utf-8')
    except BaseException:
        os.close(fd)
        raise


def read_status(directory, identity):
    with evidence_file(directory, 'status.json', os.O_RDONLY, 'r') as file:
        status = json.load(file)
    if not isinstance(status, dict) or any(status.get(k) != v for k, v in identity.items()):
        raise ValueError('status belongs to a different generation identity')
    observed = status.get('observed_at')
    if type(observed) not in (int, float) or not math.isfinite(observed):
        raise ValueError('status has an invalid observed_at')
    if status.get('state') not in EXIT_CODES or not isinstance(status.get('checks'), dict):
        raise ValueError('invalid status state or checks')
    return status


def report_status(directory, identity, max_age):
    status = read_status(directory, identity)
    if not 0 <= time.time() - status['observed_at'] <= max_age:
        raise ValueError(f'status timestamp is in the future or older than {max_age} seconds')
    print(json.dumps(status, sort_keys=True))
    return EXIT_CODES[status['state']]


def publish(directory, status):
    line = json.dumps(status, sort_keys=True) + '\n'
    with evidence_file(directory, 'samples.jsonl', os.O_WRONLY | os.O_APPEND | os.O_CREAT, 'a') as log:
        log.write(line)
    name = f'.status-{secrets.token_hex(12)}'
    temp = evidence_file(directory, name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 'w')
    try:
        with temp:
            temp.write(line)
        os.replace(name, 'status.json', src_dir_fd=directory, dst_dir_fd=directory)
    finally:
        with suppress(FileNotFoundError):
            os.unlink(name, dir_fd=directory)
    # ALERT HOOK (owner approval required): an alert consumer can read status.json here.


def sample(directory, generation, validator_count, previous, args, election='', cadence=None, weighted=False):
    expected, shard_config_error = set(), None
    try:
        expected = expected_shards(directory)
    except CONFIG_ERRORS as error:
        shard_config_error = f'shard configuration unavailable or invalid ({error})'
    snapshot, collection_error = {}, None
    try:
        snapshot = collect(directory, generation, validator_count, election)
    except PROBE_ERRORS as error:
        collection_error = f'generation collection failed ({error})'
    return evaluate(snapshot, previous, time.time(), validator_count, args.stall_seconds,
                    args.max_height_gap, args.capacity_percent, expected,
                    shard_config_error=shard_config_error, collection_error=collection_error, rotation_cadence=cadence, weighted=weighted)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('generation', type=Path, help='generated directory or its manifest.json')
    parser.add_argument('--interval', type=int, choices=range(30, 61), default=45, metavar='30-60')
    parser.add_argument('--stall-seconds', type=int, default=300, help='elapsed window for no-progress and UC checks')
    parser.add_argument('--max-height-gap', type=int, default=5, help='largest tolerated height difference in blocks')
    parser.add_argument('--capacity-percent', type=int, default=75, help='warn when any journal limit reaches this percentage')
    parser.add_argument('--evidence-dir', type=Path, help='existing evidence parent (required when running as root)')
    parser.add_argument('--max-age-seconds', type=int, default=120, help='maximum age of a --status sample')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--once', action='store_true', help='take one sample and exit 0 ok, 1 degraded or 2 stalled')
    mode.add_argument('--status', action='store_true', help='print the last sample if fresh, without sampling or writing')
    args = parser.parse_args()
    if (args.stall_seconds <= 0 or args.max_age_seconds <= 0 or args.max_height_gap < 0 or
            not 1 <= args.capacity_percent <= 100):
        parser.error('require positive time limits, nonnegative height gap and capacity percent in 1..100')
    try:
        evidence = args.evidence_dir
        if os.geteuid() == 0 and (evidence is None or not evidence.is_absolute()):
            raise ValueError('root requires an explicit absolute --evidence-dir with trusted directories')
        if evidence is None:
            evidence = Path.home() / 'evidence/liveness'
        source = args.generation.resolve()
        manifest = json.loads((source / 'manifest.json' if source.is_dir() else source).read_text())
        directory = source if source.is_dir() else source.parent
        generation = manifest['generation']
        genesis_hash = manifest['genesis_hash']
        validator_count = manifest['validators']
        weighted = 'quorum_profile' in as_object(manifest.get('utb'))
        pos = as_object(manifest.get('pos'))
        election, cadence = '', None
        if pos.get('profile') == 'vr-pos16':
            election, cadence = pos.get('election'), counter(pos.get('cadence_seconds'))
            if not isinstance(election, str) or not re.fullmatch(r'0x[0-9a-fA-F]{40}', election) or not cadence:
                raise ValueError('VR-PoS manifest has invalid election or cadence')
        if (not re.fullmatch(r'[a-z0-9][a-z0-9_-]*', generation) or
                not re.fullmatch(r'0x[0-9a-fA-F]{64}', genesis_hash) or
                type(validator_count) is not int or not 1 <= validator_count <= MAX_PODS):
            raise ValueError('manifest has an invalid generation identity or validator count')
        identity = {'generation': generation, 'genesis_hash': genesis_hash.lower()}
        with evidence_directory(evidence, generation, create=not args.status) as out:
            if args.status:
                return report_status(out, identity, args.max_age_seconds)
            with evidence_file(out, '.watch.lock', os.O_RDWR | os.O_CREAT, 'r+') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                previous = {}
                with suppress(FileNotFoundError):
                    previous = read_status(out, identity)
                while True:
                    started = time.monotonic()
                    previous = dict(identity, **sample(directory, generation, validator_count, previous, args, election, cadence, weighted))
                    publish(out, previous)
                    if args.once:
                        return EXIT_CODES[previous['state']]
                    time.sleep(max(0, args.interval - (time.monotonic() - started)))
    except STATUS_ERRORS as error:
        print(f'liveness_watch: {error}', file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        return 0


if __name__ == '__main__':
    sys.exit(main())
