#!/usr/bin/env python3
"""Watch a generated testnet through its existing loopback metrics and read-only RPCs."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import fcntl
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

from handoff_ops import compose_files, load_compose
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
root, shard = sys.argv[1:]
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

with ThreadPoolExecutor(max_workers=len(requests)) as pool:
    print(json.dumps(dict(pool.map(fetch, requests))))
'''

METRIC_LINE = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{.*\})?\s+(\S+)(?:\s+\S+)?$')
ROOT_METRICS = {
    'unicity_root_round', 'unicity_root_committed_round', 'unicity_root_epoch',
    'unicity_root_member', 'unicity_root_committee_size', 'ab_frontier_fault_total',
}
SHARD_METRICS = {
    'unicity_evm_finalized_number', 'unicity_evm_head_number', 'unicity_evm_unreachable',
    'ab_shardnode_certification_last_timestamp_seconds', 'ab_shardnode_execution_recovery_stops_total',
}
EVM_METRICS = {'finalized': 'unicity_evm_finalized_number', 'head': 'unicity_evm_head_number'}
EXIT_CODES = {'ok': 0, 'degraded': 1, 'stalled': 2}
MAX_PODS = 32


def loopback_address(service):
    address = address_of(service['entrypoint'])
    host, sep, port = address.partition(':')
    check_bind(host)
    if not sep or not port.isascii() or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError('invalid port in a loopback operator address')
    return address


def collect(directory, generation, validator_count):
    compose = load_compose(directory)
    if compose['name'] != generation:
        raise ValueError('manifest generation differs from the Compose project')
    services = compose['services']
    ids = sorted(int(name[3:]) for name in services if re.fullmatch(r'pod[1-9][0-9]*', name))
    if len(ids) > MAX_PODS or not set(range(1, validator_count + 1)).issubset(ids):
        raise ValueError('unexpected validator pod roster in Compose')
    command = ['docker', '--host', 'unix:///var/run/docker.sock', 'compose',
               '-p', generation, *compose_files(directory), 'exec', '-T', '--interactive=false']
    env = dict(os.environ)
    env.pop('DOCKER_CONTEXT', None)
    env.pop('DOCKER_HOST', None)

    def probe(i):
        metrics = f'metrics{i}'
        root, shard = f'root{i}', f'shard{i}'
        try:
            for service in (metrics, root, shard):
                if services[service].get('network_mode') != f'service:pod{i}':
                    raise ValueError('unexpected validator namespace')
            addresses = [loopback_address(services[name]) for name in (root, shard)]
            result = subprocess.run([*command, metrics, 'python3', '-c', PROBE, *addresses],
                                    capture_output=True, timeout=15, env=env, check=True)
            return str(i), json.loads(result.stdout)
        except (OSError, IndexError, ValueError, KeyError, subprocess.SubprocessError) as error:
            return str(i), {'error': type(error).__name__}

    with ThreadPoolExecutor(max_workers=len(ids)) as pool:
        return dict(pool.map(probe, ids))


def data(pod, name, default):
    value = pod.get(name, {}).get('data')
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


def evaluate(snapshot, previous, now, validator_count, stall_seconds, height_gap, capacity_percent):
    checks = Checks(previous, now, stall_seconds)
    roots = {}
    heights = {kind: {} for kind in EVM_METRICS}
    shard_tips = {}
    certified_at = {}

    for i, pod in snapshot.items():
        root = parse_metrics(data(pod, 'root_metrics', ''), ROOT_METRICS)
        epoch = counter(root.get('unicity_root_epoch'))
        size = counter(root.get('unicity_root_committee_size'))
        member = root.get('unicity_root_member')
        if epoch and size and member in (0, 1):
            roots[i] = (epoch, size, bool(member))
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
            state = 'ok' if health else 'degraded'
            checks.set(f'journal.{i}.refusal', state, 'shard health available' if health else 'shard health unavailable')

        status = data(pod, 'journal', {})
        archive = status.get('archive') or {}
        pct = counter(archive.get('journalPercent'))
        if pct is None:
            checks.set(f'journal.{i}.capacity', 'degraded', 'journal usage unavailable')
        else:
            state = 'stalled' if pct >= 100 else 'degraded' if pct >= capacity_percent else 'ok'
            checks.set(f'journal.{i}.capacity', state, 'highest fill across journal limits (percent)', pct)
        frontier = counter((status.get('pruneFrontier') or status.get('restoreBase') or {}).get('height'))
        backlog = counter(archive.get('uncoveredBlocks'))
        checks.progress(f'journal.{i}.frontier',
                        [frontier if frontier is not None else 0] if backlog is not None else None,
                        idle=backlog == 0)

        # The roots' committed input records cover both EVM and non-EVM shards.
        for row in data(pod, 'round_info', {}).get('partitionShards', []):
            key = shard_key(row)
            shard_epoch, round_number = counter(row.get('epochNumber')), counter(row.get('roundNumber'))
            if key and shard_epoch is not None and round_number is not None:
                shard_tips[key] = max(shard_tips.get(key, [0, 0]), [shard_epoch, round_number])
        binding = health.get('binding') or {}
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
    quorum = 2 * size // 3 + 1
    members = [i for i, r in roots.items() if r == (epoch, size, True)]
    progressing = sum(all(checks.results[f'root.{i}.{name}']['state'] == 'ok' for name in ('round', 'commit')) for i in members)
    reason = 'root quorum reachable and progressing'
    if len(members) < quorum:
        reason = 'fewer than quorum committee roots reachable'
    elif progressing < quorum:
        reason = 'fewer than quorum committee roots progressing'
    checks.set('root.quorum', 'ok' if progressing >= quorum else 'stalled', reason,
               {'epoch': epoch, 'committee_size': size, 'quorum': quorum,
                'reachable': len(members), 'progressing': progressing})

    shard_checks = {f'shard.{key}.uc': (key, tip) for key, tip in shard_tips.items()}
    for name in checks.previous:
        if name.startswith('shard.') and name.endswith('.uc') and name not in shard_checks:
            checks.progress(name, None)
    for name, (key, tip) in shard_checks.items():
        checks.progress(name, tip, timestamp=certified_at.get((key, *tip)))
        last = checks.results[name]['last_good']
        checks.results[name]['age_seconds'] = max(0, now - last['at'])
    if not shard_tips:
        checks.set('shard.uc', 'degraded', 'no committed shard coordinates available')

    overall = max((c['state'] for c in checks.results.values()), key=EXIT_CODES.__getitem__)
    return {'state': overall, 'observed_at': now,
            'first_failure_at': None if overall == 'ok' else previous.get('first_failure_at') or now,
            'checks': checks.results}


def publish(directory, status):
    line = json.dumps(status, sort_keys=True) + '\n'
    with (directory / 'samples.jsonl').open('a') as log:
        log.write(line)
    with tempfile.NamedTemporaryFile(mode='w', dir=directory, delete=False) as temp:
        try:
            temp.write(line)
            temp.close()
            os.replace(temp.name, directory / 'status.json')
        finally:
            Path(temp.name).unlink(missing_ok=True)
    # ALERT HOOK (owner approval required): an alert consumer can read status.json here.


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('generation', type=Path, help='generated directory or its manifest.json')
    parser.add_argument('--interval', type=int, choices=range(30, 61), default=45, metavar='30-60')
    parser.add_argument('--stall-seconds', type=int, default=300, help='elapsed window for no-progress and UC checks')
    parser.add_argument('--max-height-gap', type=int, default=5, help='largest tolerated height difference in blocks')
    parser.add_argument('--capacity-percent', type=int, default=75, help='warn when any journal limit reaches this percentage')
    parser.add_argument('--evidence-dir', type=Path, default=Path.home() / 'evidence/liveness', help='parent of the per-generation evidence directory')
    parser.add_argument('--once', action='store_true', help='take one sample and exit 0 ok, 1 degraded or 2 stalled')
    args = parser.parse_args()
    if args.stall_seconds <= 0 or args.max_height_gap < 0 or not 1 <= args.capacity_percent <= 100:
        parser.error('require positive stall time, nonnegative height gap and capacity percent in 1..100')
    try:
        source = args.generation.resolve()
        manifest = json.loads((source / 'manifest.json' if source.is_dir() else source).read_text())
        directory = source if source.is_dir() else source.parent
        generation = manifest['generation']
        genesis_hash = manifest['genesis_hash']
        validator_count = manifest['validators']
        if (not re.fullmatch(r'[a-z0-9][a-z0-9_-]*', generation) or
                not re.fullmatch(r'0x[0-9a-fA-F]{64}', genesis_hash) or
                type(validator_count) is not int or not 1 <= validator_count <= MAX_PODS):
            raise ValueError('manifest has an invalid generation identity or validator count')
        identity = {'generation': generation, 'genesis_hash': genesis_hash.lower()}
        out = args.evidence_dir / generation
        out.mkdir(parents=True, exist_ok=True)
        with (out / '.watch.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            status_path = out / 'status.json'
            previous = json.loads(status_path.read_text()) if status_path.is_file() else {}
            if previous and any(previous.get(k) != v for k, v in identity.items()):
                raise ValueError('existing evidence belongs to a different generation identity')
            while True:
                started = time.monotonic()
                snapshot = collect(directory, generation, validator_count)
                previous = dict(identity, **evaluate(snapshot, previous, time.time(), validator_count,
                                                     args.stall_seconds, args.max_height_gap, args.capacity_percent))
                publish(out, previous)
                if args.once:
                    return EXIT_CODES[previous['state']]
                time.sleep(max(0, args.interval - (time.monotonic() - started)))
    except (OSError, KeyError, ValueError, TypeError) as error:
        print(f'liveness_watch: {error}', file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        return 0


if __name__ == '__main__':
    sys.exit(main())
