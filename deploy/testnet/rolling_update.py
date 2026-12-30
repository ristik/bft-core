#!/usr/bin/env python3
"""Roll the four local validators of a VR generation, one group at a time."""
import argparse
import fcntl
import json
import os
import signal
import tempfile
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.request

import compose_guard
import docker_guard


PINS = compose_guard.load(Path(__file__).with_name('pins.json'))
IMAGE = re.compile(r'sha256:[0-9a-f]{64}')
SNAPSHOT = ('snapshot-shard', 'snapshot-publisher')
KEEP = ('authority', 'pod', 'ureth', 'snapshot-pod', 'snapshot-execution', 'snapshot-observer')
PROBE = """
import json, urllib.request as u
def get(port, path, body=None):
    req = u.Request(f'http://127.0.0.1:{port}/{path}', body, {'Content-Type':'application/json'})
    return json.load(u.urlopen(req, timeout=3))
status = get(8002,'api/v1/q3/status',b'{}')
qc = get(8002,'api/v1/q3/signers',b'{}')
shard = get(9101,'api/v1/operator/status')
block = get(8545,'',b'{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["finalized",false]}')['result']
print(json.dumps([status,qc,shard,block]))
"""


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_image(image, manifest, rollback=False):
    pin = manifest['checkpoint_voting_generation']
    require(pin == manifest['utb']['genesis_id'], 'generation voting pin mismatch')
    info = json.loads(subprocess.check_output(
        ['docker', 'run', '--rm', '--network', 'none', '--pull', 'never', '--entrypoint', 'ubft',
         image, 'build-info', '--json'], text=True, timeout=30))
    require(info['checkpointVotingGenerations'] == [pin], 'wrong checkpoint voting generation')
    old = rollback and image == manifest['artifacts']['images']['node']
    expected = manifest['artifacts']['sources'] if old else PINS
    require(info['revision'] == expected['bft'] and not info['modified'], 'wrong node revision')
    if not old:
        revision = subprocess.check_output(
            ['docker', 'image', 'inspect', '--format', '{{index .Config.Labels "org.unicity.aggregator-go.revision"}}',
             image], text=True, timeout=10).strip()
        require(revision == expected['aggregator-go'], 'wrong aggregator revision')
    print('verified', image, info['revision'], pin, flush=True)


def remaining_weight(signers, target, threshold):
    return sum(weight for node, weight in signers.items() if node != target) >= threshold


class RolloutInterrupted(Exception):
    """Keep the stop distinct from an interrupted system call that subprocess may retry."""


def stop(signum, frame):
    raise RolloutInterrupted(signal.Signals(signum).name)


def plan(services, node, rpc, guard):
    groups = {'aggregator': ['aggregator']}
    for i in range(1, 5):
        groups[f'validator{i}'] = [f'{role}{i}' for role in ('root', 'shard', 'participant')]
    if rpc:
        groups['rpc'] = ['rpc'] + [f'{role}{i}' for i in range(1, 5) for role in ('evm-rpc', 'metrics')]
    if guard:
        groups['relay'] = ['relay']
        groups['faucet'] = ['faucet']
    if any(s in services for s in SNAPSHOT):
        groups['snapshot'] = list(SNAPSHOT)
    return {name: {s: rpc if name == 'rpc' else guard if name in ('relay', 'faucet') else node
                   for s in group} for name, group in groups.items()}


def request(url, method, params):
    data = json.dumps(dict(jsonrpc='2.0', id=1, method=method, params=params)).encode()
    req = urllib.request.Request(url, data, {'Content-Type': 'application/json', 'X-Forwarded-For': '127.0.0.1'})
    return json.load(urllib.request.urlopen(req, timeout=5))['result']


class Rollout:
    def __init__(self, args):
        self.args = args
        self.gen = args.generation.resolve()
        self.project = compose_guard.project_of(self.gen, public=args.public, require_root=args.public)
        self.manifest = compose_guard.load(self.gen / 'manifest.json')
        require(self.manifest['generation'] == self.project and self.manifest['validators'] == 4,
                'expected the matching four-validator manifest')
        self.services = compose_guard.load(self.gen / 'compose.yaml')['services']
        self.files = []
        snapshot = self.gen / compose_guard.SNAPSHOT
        if snapshot.exists():
            self.files.append(snapshot)
            self.services.update(compose_guard.load(snapshot)['services'])
        self.overlay = self.gen / compose_guard.ROLLING
        self.snapshot_overlay = self.gen / compose_guard.SNAPSHOT_ROLLING
        self.images = {}
        for path in (self.overlay, self.snapshot_overlay):
            if path.exists():
                entries = compose_guard.load(path)['services']
                require(all((s in SNAPSHOT) == (path == self.snapshot_overlay) for s in entries),
                        'wrong rolling override scope')
                self.images.update(entries)
        self.groups = plan(self.services, args.node, args.rpc, args.guard)
        mutable = {s for group in plan(self.services, args.node, args.node, args.node).values() for s in group}
        require(all(s in mutable and set(v) == {'image'} and IMAGE.fullmatch(v['image'])
                    for s, v in self.images.items()), 'invalid rolling override')
        self.ids = {r['validator']: r['node_id'] for r in self.manifest['root_signing_keys']}
        require(set(self.ids) == {1, 2, 3, 4} and len(set(self.ids.values())) == 4, 'expected four distinct roots')
        port = self.services['rpc']['ports'][0].split(':')
        require(port[0] == '127.0.0.1' and port[2] == '8545', 'expected loopback gateway')
        self.url = 'http://127.0.0.1:' + str(int(port[1]))
        self.rollback = None
        self.changed = {}
        self.starting = False
        self.snapshot = snapshot.exists()

    def dc(self, *args, timeout=15):
        return compose_guard.output(self.gen, *args, public=self.args.public, extra_files=self.files,
                                    timeout=timeout, stderr=subprocess.STDOUT)

    def running(self, exclude=()):
        rows = [json.loads(line) for line in self.dc('ps', '--all', '--no-trunc', '--format', 'json').splitlines()]
        live = {r['Service']: r for r in rows}
        expected = set(self.services)
        if self.args.skip_signer:
            expected.discard('signer')
        require(set(live) - set(exclude) == expected - set(exclude), 'missing or unexpected services')
        pending = False
        for s, row in live.items():
            if s in exclude:
                continue
            require(row['State'] == 'running', f'{s} stopped')
            if self.starting and s in self.changed and row['Health'] == 'starting':
                pending = True
            else:
                require(row['Health'] in ('', 'healthy'), f'{s} unhealthy')
            expected = self.images.get(s, self.services[s])['image']
            require(expected == row['Image'], f'{s} image mismatch')
        return None if pending else {s: row['ID'] for s, row in live.items()}

    def signed(self, service, message, since):
        logs = self.dc('logs', '--no-log-prefix', '--since', str(since), '--tail', '500', service)
        for line in reversed(logs.splitlines()):
            if message in line and json.loads(line).get('message') == message:
                return True
        return False

    def sample(self, exclude=()):
        heights, rounds, epochs = {}, {}, set()
        signers = {}
        thresholds = set()
        for i in self.ids:
            if f'root{i}' in exclude:
                continue
            try:
                status, qc, shard, block = json.loads(self.dc('exec', '-T', f'root{i}', 'python3', '-c', PROBE))
            except subprocess.CalledProcessError:
                if self.starting and f'root{i}' in self.changed:
                    return None
                raise
            epoch = status['activeEpoch']
            require(not any(status.get(k) for k in ('follower', 'signingFault', 'signingHolds', 'staged')),
                    f'root{i} unavailable or changing epoch')
            require(status.get('switch', {}).get('phase', 'running') == 'running', f'root{i} switching')
            if self.starting and f'root{i}' in self.changed and not shard.get('certifiedTipVerified'):
                return None
            require(qc['quorum'] and qc['epoch'] == epoch, f'root{i} missing current quorum')
            thresholds.add(qc['threshold'])
            for signer in qc['signers']:
                node, weight = signer['nodeId'], signer['weight']
                require(signers.setdefault(node, weight) == weight, 'inconsistent voting weights')
            require(not shard['archive']['frozen'] and
                    shard['archive']['replicasHealthy'] >= shard['archive']['copiesRequired'],
                    f'shard{i} archive unhealthy')
            require(shard['certifiedTipVerified'] and not shard['followOnly'] and shard['currentRootEpoch'] == epoch,
                    f'shard{i} missing verified tip')
            heights[i] = int(block['number'], 16)
            rounds[i] = qc['round']
            epochs.add(epoch)
        require(len(epochs) == len(thresholds) == 1, 'validator epochs or thresholds differ')
        if max(heights.values()) - min(heights.values()) > 1 or max(rounds.values()) - min(rounds.values()) > 4:
            if self.starting:
                return None
            raise ValueError('validators out of sync')
        agg = 0
        if 'rpc' not in exclude:
            try:
                chain = request(self.url, 'eth_chainId', [])
                require(int(chain, 16) == self.manifest['chain_id'], 'wrong gateway')
                if 'aggregator' not in exclude:
                    agg = int(request(self.url + '/aggregator', 'get_block_height', {})['blockNumber'])
            except (urllib.error.URLError, TimeoutError, KeyError) as error:
                if isinstance(error, urllib.error.HTTPError) and error.code not in (502, 503, 504):
                    raise
                if self.starting and {'rpc', 'aggregator'}.intersection(self.changed):
                    return None
                raise
        return heights, rounds, agg, signers, thresholds.pop(), epochs.pop()

    def check_boundary(self):
        # The election needs both progress and certified time. Require the time margin alone.
        def view(address, selector):
            result = request(self.url, 'eth_call', [{'to': address, 'data': selector}, 'latest'])
            require(len(result) in (66, 130), 'invalid election response')
            return int(result[-64:], 16)

        election = self.manifest['pos']['election']
        seal = compose_guard.load(self.gen / 'network/vr-deployment.json')['sealRegistry']
        require(view(election, '0x5552dcb8') == 0, 'election open')
        require(view(election, '0xcda43b3a') - view(seal, '0x88fe2650') > 480,
                'less than eight minutes to the certified time threshold')

    def check_snapshot(self, height):
        probe = """import json,urllib.request as u
s=json.load(u.urlopen('http://127.0.0.1:29352/api/v1/operator/status',timeout=3))
print(json.dumps([s.get('certifiedTipVerified'),(s.get('certifiedTip') or {}).get('height',0)]))"""
        try:
            verified, tip = json.loads(self.dc('exec', '-T', 'snapshot-shard', 'python3', '-c', probe))
        except subprocess.CalledProcessError:
            if self.starting and 'snapshot-shard' in self.changed:
                return False
            raise
        if self.starting and 'snapshot-shard' in self.changed and (not verified or tip < height - 2):
            return False
        require(verified and tip >= height - 2, 'snapshot replica behind or unverified')
        return True

    def gate(self, before=None, since=None, exclude=()):
        start = time.time()
        since = since or int(start) - 30
        baseline = before
        self.starting = before is not None
        expected = {v for i, v in self.ids.items() if f'root{i}' not in exclude}
        seen = {}
        target = next((v for i, v in self.ids.items() if f'root{i}' in self.changed), None)
        while True:
            require(time.time() - start < self.args.timeout, 'participation or finality timed out')
            live = self.running(exclude)
            if live is None:
                time.sleep(1)
                continue
            if before:
                require(all(live[s] == self.live[s] for s in live if s not in self.changed),
                        'another container changed during the step')
            self.live = live
            current = self.sample(exclude)
            if current is None:
                time.sleep(1)
                continue
            if self.snapshot and 'snapshot-shard' not in exclude:
                if not self.check_snapshot(min(current[0].values())):
                    time.sleep(1)
                    continue
            self.starting = False
            if baseline is None:
                baseline = current
            require(current[5] == baseline[5] or self.args.rollback, 'epoch changed during step')
            if not before or min(current[1].values()) > max(baseline[1].values()):
                seen.update(current[3])
            advanced = all(value > current_before.get(i, min(current_before.values()))
                           for values, current_before in zip(current[:2], baseline[:2])
                           for i, value in values.items())
            if (advanced and (current[2] > baseline[2] or not current[2] and not baseline[2])
                    and expected <= seen.keys()
                    and all(self.signed(f'root{i}', 'signed vote', since) and
                            self.signed(f'shard{i}', 'certification request signed', since)
                            for i in self.ids if f'root{i}' not in exclude)):
                if not before and not self.args.rollback:
                    if target:
                        require(remaining_weight(seen, target, current[4]), 'insufficient remaining voting weight')
                    self.check_boundary()
                print('healthy', min(current[0].values()), min(current[1].values()), current[2], flush=True)
                return current
            time.sleep(1)

    def write_override(self, name, targets):
        path = self.snapshot_overlay if name == 'snapshot' else self.overlay
        self.images.update({s: {'image': image} for s, image in targets.items()})
        entries = {s: v for s, v in self.images.items() if (s in SNAPSHOT) == (name == 'snapshot')}
        with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, prefix='rolling-', delete=False) as out:
            json.dump({'services': entries}, out, indent=2)
            out.flush()
            os.fsync(out.fileno())
        Path(out.name).replace(path)

    def clear_incomplete(self, targets):
        # A cancelled Compose client can leave both the exited original and a created replacement.
        rows = self.dc('ps', '--all', '--no-trunc', '--format', 'json', *targets)
        for line in rows.splitlines():
            row = json.loads(line)
            if row['Service'] in targets and row['State'] in ('created', 'exited', 'dead'):
                require(row['Project'] == self.project and re.fullmatch(r'[0-9a-f]{64}', row['ID']),
                        'unexpected container in recovery')
                # Public opt-in is checked against the Compose name, not the opaque ID.
                name = row['Name'] if self.args.public else row['ID']
                docker_guard.remove('container', name, owner=self.project, label=docker_guard.COMPOSE_OWNER_LABEL,
                                    public=self.args.public, force=False, timeout=30)

    def change(self, name, targets):
        self.changed = targets
        old = {self.images.get(s, self.services[s])['image'] for s in targets}
        require(len(old) == 1, f'{name} has mixed starting images')
        previous = old.pop()
        if self.args.rollback:
            previous = next(iter(targets.values()))
        if previous == next(iter(targets.values())) and not self.args.rollback:
            self.gate()
            print('already current', name)
            return
        subprocess.run(['docker', 'image', 'inspect', '--format', '{{.Id}}', next(iter(targets.values()))],
                       stdout=subprocess.DEVNULL, check=True, timeout=10)
        before = self.gate(exclude=targets if self.args.rollback else ())
        print('BEGIN', name, time.time(), flush=True)
        option = {'rpc': '--rpc', 'relay': '--guard', 'faucet': '--guard'}.get(name)
        restore = [option, previous] if option else []
        node = self.args.node if option else previous
        command = ['python3', '-B', str(Path(__file__).resolve()), str(self.gen), node,
                   '--only', name, '--apply', '--rollback', *restore]
        if self.args.public:
            command.append('--public')
        if self.args.skip_signer:
            command.append('--skip-signer')
        if self.args.allow_no_tmux:
            command.append('--allow-no-tmux')
        self.rollback = 'sudo -n env TMUX="$TMUX" STY="$STY" ' + shlex.join(command)
        print('Recovery command:', self.rollback, flush=True)
        self.write_override(name, targets)
        if self.args.rollback:
            self.clear_incomplete(targets)
        since = int(time.time())
        try:
            self.dc('up', '-d', '--no-deps', '--force-recreate', '--pull', 'never', *targets, timeout=120)
        except (RolloutInterrupted, subprocess.SubprocessError):
            self.clear_incomplete(targets)
            raise
        self.gate(before, since)
        print('END', name, time.time(), flush=True)
        self.rollback = None

    def run(self):
        require(not self.args.only or self.args.only in self.groups, 'unknown step')
        groups = {name: targets for name, targets in self.groups.items()
                  if not self.args.only or name == self.args.only}
        for name, targets in groups.items():
            require(set(targets) <= self.services.keys(), f'missing services for {name}')
        check_image(self.args.node, self.manifest, self.args.rollback)
        for image in (self.args.rpc, self.args.guard):
            if image:
                subprocess.run(['docker', 'image', 'inspect', '--format', '{{.Id}}', image],
                               stdout=subprocess.DEVNULL, check=True, timeout=10)
        for name, targets in groups.items():
            print(name, *targets, next(iter(targets.values())), flush=True)
            if self.args.apply:
                self.change(name, targets)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('generation', type=Path)
    parser.add_argument('node', help='immutable local node image ID')
    parser.add_argument('--rpc')
    parser.add_argument('--guard')
    parser.add_argument('--only')
    parser.add_argument('--rollback', action='store_true', help='recover one failed group after checking the others')
    parser.add_argument('--timeout', type=int, default=240)
    parser.add_argument('--skip-signer', action='store_true', help='private generation with faucet signer disabled')
    parser.add_argument('--public', action='store_true')
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--allow-no-tmux', action='store_true', help='override the surviving terminal check')
    args = parser.parse_args(argv)
    if args.apply and not (os.environ.get('TMUX') or os.environ.get('STY') or args.allow_no_tmux):
        parser.error('run in tmux or screen, or explicitly pass --allow-no-tmux')
    if args.rollback and not args.only:
        parser.error('--rollback requires --only')
    if args.skip_signer and args.public:
        parser.error('public rollout requires a healthy signer')
    for image in (args.node, args.rpc, args.guard):
        if image and not IMAGE.fullmatch(image):
            parser.error('expected a sha256 image ID')
    rollout = None
    for sig in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, stop)
    try:
        if args.apply:
            gen = args.generation.resolve()
            compose_guard.project_of(gen, public=args.public, require_root=args.public)
            with (gen / 'compose.yaml').open() as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                rollout = Rollout(args)
                rollout.run()
        else:
            print('Dry run. Keep authorities, pod holders and execution clients running.')
            Rollout(args).run()
    except (OSError, ValueError, TypeError, IndexError, KeyError, subprocess.SubprocessError,
            compose_guard.Refused, docker_guard.Refused, docker_guard.DockerError, RolloutInterrupted) as exc:
        print('STOP', exc, file=sys.stderr)
        if rollout and rollout.rollback:
            if 'participation or finality timed out' in str(exc):
                print('Allow a slow node to catch up, then retry the forward command before rolling back.',
                      file=sys.stderr)
            print('Recovery command:', rollout.rollback, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
