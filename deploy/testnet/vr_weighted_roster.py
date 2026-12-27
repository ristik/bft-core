"""Private #1511 rehearsal from four unit seats to six units and one two-unit lot, which an eighth validator then replaces."""

import json
import re
import subprocess

import checkpoint_live_gate
import handoff_ops
import joiner
import utb_protocol
import vr_genesis
import vr_late_joiner
import vr_recover
from vr_contracts import SEAL_REGISTRY, VR_REGISTRY
from vr_exactk import RECORD_ACK, decode_record
from vr_exactk_member import UNIT_WEI, enroll_joiner, root_threshold


def require_private(r):
    pos = r.manifest.get('pos') or {}
    if (not vr_genesis.weighted_rehearsal_name(r.gen.name) or handoff_ops.compose_project(r.gen) != r.gen.name
            or pos.get('profile') != 'vr-pos16' or tuple(pos.get('committee_limits', ())) != vr_genesis.WEIGHTED_REHEARSAL_LIMITS
            or utb_protocol.generation_rule(r.manifest.get('utb') or {}) != utb_protocol.GOVERNED_GENESIS):
        raise RuntimeError('weighted rehearsal needs a dedicated private standing-consent package with target seven')
    gateway = checkpoint_live_gate.require_private_gateway(r.gen, r)
    if int(gateway.rsplit(':', 1)[1]) - checkpoint_live_gate.PUBLIC_GATEWAY_PORT not in vr_genesis.WEIGHTED_REHEARSAL_OFFSETS:
        raise RuntimeError('weighted rehearsal needs private lane slot 1 or 3')
    if r.ubft is None:
        raise RuntimeError('weighted rehearsal needs the pinned --ubft to prepare each joiner')


# The third newcomer's stake is worth 20 votes beside six members with 10. It enters with 10: its votes count as risk, and with the smallest
# member's they must stay within the fault allowance (20 + 10 of 80 exceed 26). A later election raises it to 14 and no further: a pair of it
# and another member was within the allowance (20 of 70), so it must stay within (24 of 74 fits 24, 25 of 75 doesn't). See Limits.feasible.
ENTRY_VOTES, FINAL_VOTES = (10, 10, 10), 14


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


def assert_weights(r, seats, frozen, trust, conf):
    expected = {m['ident']: m['weight'] for m in seats}
    r.expect(len(expected) == len(seats) == len(frozen) and {m['stakingId']: m['weight'] for m in frozen} == expected,
             'the certified election froze the expected identities and weights')
    for roster, field, nodes in ((trust['rootNodes'], 'root', 'root'), (conf['validators'], 'evm', 'shard')):
        weights = {m['nodeId']: m['stake'] for m in roster}
        r.expect(len(weights) == len(roster) == len(seats) and weights == {m[field]: m['weight'] for m in seats},
                 f'the installed {nodes} weights match the certified election')


def acknowledged_roster(r, deployment, call, first_index, h_round, boundary):
    count = int(call(SEAL_REGISTRY, 'recordCount()'), 16)
    for index in range(first_index, count):
        ack = decode_record(call(SEAL_REGISTRY, 'recordAt(uint64)', str(index)))
        if ack['kind'] == RECORD_ACK and len(ack['data']) == 4 and (
                int(ack['data'][1], 16), int(ack['data'][3], 16)) == (h_round, boundary):
            break
    else:
        return None

    result = ack['data'][0]
    registry = call(VR_REGISTRY, 'lastAcked()')
    custody = call(deployment['custody'], 'lastAckedAssignment()')
    domain = r.cast_run('keccak', 'unicity.p85.primary-assignment')
    r.expect(registry == result, 'VR lastAcked matches the primary Ack for this handoff')
    r.expect(custody == r.cast_run('keccak', domain + result[2:]), 'custody acknowledged the primary Ack assignment')
    encoded = call(deployment['election'], 'frozenMembers(bytes32)', result)
    members = frozen_members(r.cast_run('abi-decode', 'frozenMembers(bytes32)((uint64,uint64,uint64,uint64,bytes32)[])', encoded))
    return ack, custody, members


class DepartureError(RuntimeError):
    pass


class DepartureWatch:
    # Inspect only lifetime metadata for this generation's exact container IDs.
    INSPECT = ('{"id":{{json .Id}},"project":{{json (index .Config.Labels "com.docker.compose.project")}},'
               '"service":{{json (index .Config.Labels "com.docker.compose.service")}},'
               '"running":{{json .State.Running}},"paused":{{json .State.Paused}},"restarting":{{json .State.Restarting}},'
               '"startedAt":{{json .State.StartedAt}},"finishedAt":{{json .State.FinishedAt}},"restarts":{{json .RestartCount}}}')

    def __init__(self, rec, index, evidence, *, parts=joiner.PARTS):
        self.rec = rec
        self.services = tuple(f'{part}{index}' for part in parts)
        self.evidence = evidence
        self.original = None

    def snapshot(self):
        ids = self.rec.dc('ps', '-a', '-q', *self.services, timeout=15).stdout.split()
        if len(set(ids)) != len(ids) or len(ids) != len(self.services):
            raise DepartureError(f'expected one container for each departing service: {self.services}, got {ids}')
        observed = subprocess.run(['docker', 'inspect', '--type', 'container', '--format', self.INSPECT, *ids],
                                  capture_output=True, text=True, check=True, timeout=15)
        return [json.loads(row) for row in observed.stdout.splitlines()]

    def check(self, phase):
        rows = None
        failure = None
        try:
            rows = self.snapshot()
            by_service = {row['service']: row for row in rows}
            if len(rows) != len(self.services) or by_service.keys() != set(self.services):
                raise DepartureError('departing service status is incomplete')
            for service, row in by_service.items():
                if row['project'] != self.rec.gen.name or not row['running'] or row['paused'] or row['restarting']:
                    raise DepartureError(f'departing service {service} is not running in {self.rec.gen.name}')
                if not row['startedAt']:
                    raise DepartureError(f'departing service {service} has no start time')
                if self.original is not None and row != self.original[service]:
                    raise DepartureError(f'departing service {service} was stopped, restarted or replaced')
            if self.original is None:
                self.original = by_service
        except (DepartureError, OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as error:
            failure = str(error)
            raise DepartureError(f'{phase}: {failure}') from error
        finally:
            with self.evidence.open('a') as log:
                log.write(json.dumps({'at': vr_recover.utc(), 'phase': phase, 'services': rows, 'error': failure}) + '\n')

    def wait(self, r, label, probe, seconds):
        def watched():
            try:
                self.check(label)
            except DepartureError as error:
                # The general rehearsal wait treats transient probe errors as "not yet".
                return error
            return probe()

        value = r.wait(label, watched, seconds, every=5)
        if isinstance(value, DepartureError):
            raise value
        return value

    def stopped(self):
        rows = self.snapshot()
        by_service = {row['service']: row for row in rows}
        if len(rows) != len(self.services) or by_service.keys() != set(self.services):
            raise DepartureError('departing service status is incomplete after stop')
        for service, row in by_service.items():
            if row['project'] != self.rec.gen.name or row['running'] or row['paused'] or row['restarting']:
                raise DepartureError(f'departing service {service} is not stopped in {self.rec.gen.name}')
            if any(row[key] != self.original[service][key] for key in ('id', 'startedAt', 'restarts')):
                raise DepartureError(f'departing service {service} was restarted or replaced')
        return by_service


class Rehearsal:
    def __init__(self, r):
        self.r = r
        self.rec = vr_recover.Recovery(r, 1)
        self.rec.since = vr_recover.utc()
        self.ev = r.evidence / 'weighted-roster'
        self.ev.mkdir(parents=True, exist_ok=True)
        self.budget = max(1200, 3 * r.manifest['pos']['cadence_seconds'] + 300)
        self.joiners = []
        self.seats = []
        plan = vr_genesis.genesis_plan(r.gen)
        weights = vr_genesis.genesis_weights(plan)
        for i in r.members():
            ident, _, root, evm = vr_recover.genesis_identity(r.gen, i)
            self.seats.append({'ident': ident, 'root': root, 'evm': evm, 'weight': weights[root]})

    def active(self):
        view = self.rec.root_view(1)
        if not view.get('switch') or view['switch']['phase'] in ('running', 'following'):
            return view['activeEpoch']
        return None

    def shard_config(self, epoch):
        data = self.rec.fetch('root1', 'q3', 'shard-conf', '--root-rpc', self.rec.root_rpc, '--epoch', str(epoch - 1))
        return json.loads(data)

    def poll_roster(self, label, node, want_member, departure=None):
        r, rec = self.r, self.rec
        advanced = set()

        def probe():
            epoch = self.active()
            if not epoch or epoch < 2:
                return None
            conf = self.shard_config(epoch)
            included = {m['nodeId'] for m in conf['validators']}
            # Previously seated joiners have manual authority scopes. Advance them at each new boundary.
            for m in self.joiners:
                j, auth = m['index'], m['auth']
                if m['evm'] not in included or (j, epoch) in advanced:
                    continue
                if rec.auth_status(j)['rootEpoch'] < epoch:
                    vr_late_joiner.advance_joiner(rec, j, auth, epoch, 1)
                advanced.add((j, epoch))
            if (node['evm'] in included) != want_member:
                if want_member and rec.auth_status(node['index'])['rootEpoch'] < epoch:
                    j, auth = node['index'], node['auth']
                    if rec.root_view(j)['activeEpoch'] < epoch:
                        vr_late_joiner.install_joiner_root(rec, j, self.r.gen / handoff_ops.JOINER_OVERRIDE, epoch)
                    vr_late_joiner.advance_joiner(rec, j, auth, epoch, 1, scope_only=True)
                return None
            return epoch, conf

        if departure is not None:
            return departure.wait(r, label, probe, self.budget)
        return r.wait(label, probe, self.budget, every=5)

    def poll_votes(self, node, epoch, votes):
        """Wait for a later epoch in which a seated validator has `votes` votes."""
        def raised():
            now, conf = self.poll_roster('the installed roster', node, True)
            return (now, conf) if now > epoch and {v['nodeId']: v['stake'] for v in conf['validators']}[node['evm']] == votes else None

        return self.r.wait(f'a later election gives validator {node["index"]} {votes} votes', raised, self.budget, every=5)

    def certified_roster(self, label, epoch, conf):
        r, rec = self.r, self.rec
        activation = rec.activation_record(1, epoch)
        parent, record = vr_recover.certified_handoff(activation, epoch)
        h_round, boundary = record['OrderedRound'], record['ActivationRound']
        r.expect(0 < h_round < boundary == activation['activationRound'], 'the certified H names the successor boundary')
        frozen = r.wait('the certified Freeze parent is queryable', lambda: r.ureth(1, 'eth_getBlockByHash', [parent, False]), 180)
        ack = r.wait('the direct acknowledgement child is certified',
                     lambda: rec.acknowledgement(1, epoch, conf['epoch'], frozen), 600, every=3)
        vr_recover.assert_ack_child(r.expect, ack['block'], frozen)
        height = int(ack['block']['number'], 16)

        def call_at(block_hash, address, signature, *args):
            data = r.cast_run('calldata', signature, *args)
            return r.ureth(1, 'eth_call', [{'to': address, 'data': data}, {'blockHash': block_hash, 'requireCanonical': True}])

        first_index = int(r.wait('the Freeze parent exposes its registry record count',
                                 lambda: call_at(parent, SEAL_REGISTRY, 'recordCount()'), 180), 16)

        def snapshot():
            uc = rec.verified_uc(1, epoch)
            if not uc or int(rec.block(uc['blockHash'])['number'], 16) <= height:
                return None

            def at(address, signature, *args):
                return call_at(uc['blockHash'], address, signature, *args)

            observed = acknowledged_roster(r, rec.deployment, at, first_index, h_round, boundary)
            return (uc, *observed) if observed is not None else None

        uc, primary_ack, assignment, members = r.wait('a later certified shard block exposes the primary Ack and assignment for this handoff',
                                                      snapshot, 300, every=3)
        trust = json.loads(rec.fetch('root1', 'q3', 'trust-base', '--root-rpc', rec.root_rpc, '--epoch', str(epoch)))
        assert_weights(r, self.seats, members, trust, conf)

        def signers():
            code, data = rec.transport.post(1, '/api/v1/q3/signers', b'{}')
            if code == 200:
                qc = json.loads(data)
                if qc.get('epoch') == epoch and qc['round'] > activation['activationRound']:
                    return qc

        qc = r.wait('a committed successor root certificate', signers, 180)
        weights = {m['root']: m['weight'] for m in self.seats}
        names = {m['nodeId'] for m in qc['signers']}
        threshold = root_threshold(sum(weights.values()))
        r.expect(names <= weights.keys() and len(names) == len(qc['signers']) and qc['threshold'] == threshold and qc['quorum']
                 and qc['signedTotal'] == sum(weights[n] for n in names) >= threshold,
                 'the successor certificate reaches the installed root quorum by weight')
        evidence = {'activation': activation, 'qc': qc, 'shard': conf, 'ack': ack, 'certifiedState': uc,
                    'primaryAck': primary_ack, 'result': primary_ack['data'][0], 'assignment': assignment, 'members': members, 'rootTrust': trust}
        (self.ev / f'{label}.json').write_text(json.dumps(evidence, indent=2) + '\n')
        return evidence

    def seat(self, n, bond, votes, leaver=None, departure=None):
        """Validator n joins and is elected with `votes` votes, in the place of `leaver` if given. Returns the root epoch."""
        r, rec = self.r, self.rec
        member = enroll_joiner(r, rec, self.ev, f'seat-{n}', bond=bond, shard_config=self.shard_config)
        lots = r.view_text(rec.deployment['custody'], 'generationLots(uint64,uint64)(uint256[])', str(member['ident']), '1')
        r.expect(lots.startswith('[') and lots.endswith(']') and lots[1:-1].strip().isdigit(), 'the joiner has exactly one bond lot', lots)
        epoch, conf = self.poll_roster(f'the standing election seats validator {n}', member, True, departure)
        if leaver:
            r.expect(leaver['evm'] not in {v['nodeId'] for v in conf['validators']}, 'the same election excludes the retiring validator')
            self.joiners.remove(leaver)
            self.seats = [m for m in self.seats if m['ident'] != leaver['ident']]
        auth = member['auth']
        (auth / 'activated-shard.json').write_text(json.dumps(conf))
        vr_recover.chown(auth)
        completed = rec.exec(f'authority{n}', 'ubft', 'signing-authority', 'complete-enrollment', *vr_recover.OPERATOR,
                             '--shard-conf', '/authority/activated-shard.json', check=False)
        if completed.returncode:
            r.keep_redacted(self.ev / f'seat-{n}-enrollment.log', completed.stdout + completed.stderr)
            r.keep_redacted(self.ev / f'authority{n}-failure.log', rec.logs(f'authority{n}'))
            completed.check_returncode()
        vr_late_joiner.advance_joiner(rec, n, auth, epoch, 1)
        self.joiners.append(member)
        self.seats.append({**member, 'weight': votes})
        self.certified_roster(f'seated-{n}', epoch, conf)
        return epoch

    def run(self):
        r, rec = self.r, self.rec
        # The first joiner enrolls in the genesis epoch: an election that changes nothing starts no new epoch.
        for n, weight in enumerate((1, 1, 2), 5):
            epoch = self.seat(n, weight * UNIT_WEI, ENTRY_VOTES[n - 5])

        heavy = self.joiners[-1]
        epoch, conf = self.poll_votes(heavy, epoch, FINAL_VOTES)
        self.seats[-1]['weight'] = FINAL_VOTES
        self.certified_roster('raised-7', epoch, conf)
        signed = r.wait('the two-unit validator signs a verified certificate of its new epoch',
                        lambda: rec.verified_uc(1, epoch, signer=heavy['root']), 300, every=3)
        (self.ev / 'two-unit-signature.json').write_text(json.dumps(signed, indent=2) + '\n')
        mounts = [(heavy['auth'], '/home/authority'), (heavy['val'] / 'evm', '/home/evm-node:ro'), (r.gen / 'network', '/network:ro')]
        rec.dc('up', '-d', '--no-deps', f'metrics{heavy["index"]}')
        departure = DepartureWatch(rec, heavy['index'], self.ev / 'departing-services.jsonl')
        departure.check('before retirement request')
        retired = rec.cli(1, heavy['home'], 'validator', 'exit', mounts=mounts)
        departure.check('after retirement request')
        r.keep_redacted(self.ev / 'retire.log', retired.stdout + retired.stderr)
        r.expect('retirement requested' in retired.stdout, 'the two-unit validator requested retirement')
        # Six members can't follow seven: a pair of the others fits the fault allowance now (20 of 74 votes), but not then (20 of 60). The exit
        # waits for a replacement.
        self.seat(8, UNIT_WEI, 10, leaver=heavy, departure=departure)

        def can_stop():
            done = rec.cli(heavy['index'], heavy['home'], 'validator', 'exit', '--check-stop', '--root-rpc', rec.root_rpc,
                           '--execution', 'http://127.0.0.1:8545', '--trust-base', '/network/trust-base.json', mounts=mounts, check=False)
            r.keep_redacted(self.ev / 'check-stop.log', done.stdout + done.stderr)
            return done.returncode == 0 and 'can be stopped' in done.stdout

        departure.wait(r, 'before checking whether the weighted leaver can safely stop', can_stop, 600)
        departure.check('after successful check-stop')
        self.verify_after_stop(heavy, departure)

    def verify_after_stop(self, heavy, departure):
        r, rec = self.r, self.rec
        stop = rec.dc('stop', *departure.services, timeout=180)
        r.keep_redacted(self.ev / 'leaver-stop.log', stop.stdout + stop.stderr)
        stopped = departure.stopped()

        def certified_head():
            epoch = self.active()
            uc = rec.verified_uc(1, epoch) if epoch else None
            if not uc:
                return None
            code, data = rec.transport.post(1, '/api/v1/q3/signers', b'{}')
            qc = json.loads(data) if code == 200 else None
            if not qc or qc['epoch'] != uc['rootEpoch']:
                return None
            return {'uc': uc, 'height': int(rec.block(uc['blockHash'])['number'], 16), 'qc': qc}

        # Sample only once all services have stopped. Progress during Compose's shutdown does not count.
        baseline = r.wait('a certified head after the leaver stopped', certified_head, 120)

        def progressed():
            head = certified_head()
            if (head and head['height'] >= baseline['height'] + 10
                    and head['qc']['round'] > baseline['qc']['round'] + 10):
                return head

        later = r.wait('the network certifies new blocks after the leaver stopped', progressed, 300, every=5)
        r.expect(departure.stopped() == stopped, 'the leaver services stayed stopped during the progress check')
        qc = later['qc']
        r.expect(heavy['root'] not in {s['nodeId'] for s in qc['signers']} and qc['quorum']
                 and qc['signedTotal'] >= qc['threshold'],
                 'root certificates after the stop reach quorum without the leaver')
        (self.ev / 'leaver-stopped.json').write_text(json.dumps({
            'leaverRoot': heavy['root'], 'leaverEvm': heavy['evm'], 'stoppedServices': list(stopped.values()),
            'afterStopBaseline': baseline, 'after': later,
        }, indent=2) + '\n')


def run(r):
    require_private(r)
    rehearsal = Rehearsal(r)
    try:
        rehearsal.run()
    except Exception:
        for service in r.services():
            if service.startswith(('root', 'shard', 'participant')):
                try:
                    r.keep_redacted(rehearsal.ev / f'{service}-failure.log', rehearsal.rec.logs(service))
                    if service.startswith('root') and service[4:].isdigit():
                        current = rehearsal.rec.root_view(int(service[4:]))
                        (rehearsal.ev / f'{service}-status.json').write_text(json.dumps(current, indent=2) + '\n')
                except Exception as error:
                    r.say(f'  could not collect {service}: {error}')
        raise
