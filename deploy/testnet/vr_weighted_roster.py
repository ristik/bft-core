"""Private #1511 rehearsal from four unit seats to six units and one two-unit lot."""

import json

import checkpoint_live_gate
import handoff_drive
import handoff_ops
import utb_protocol
import vr_genesis
import vr_late_joiner
import vr_recover
from vr_exactk_member import UNIT_WEI, enroll_joiner, root_threshold


def require_private(r):
    pos = r.manifest.get('pos') or {}
    if (not r.gen.name.startswith('tn-cp-live-1511-') or handoff_ops.compose_project(r.gen) != r.gen.name
            or pos.get('profile') != 'vr-pos16' or tuple(pos.get('committee_limits', ())) != vr_genesis.WEIGHTED_REHEARSAL_LIMITS
            or utb_protocol.generation_rule(r.manifest.get('utb') or {}) != utb_protocol.SUCCESSOR_DERIVATION):
        raise RuntimeError('weighted rehearsal needs a dedicated private standing-consent package with target seven')
    gateway = checkpoint_live_gate.require_private_gateway(r.gen, r)
    if int(gateway.rsplit(':', 1)[1]) not in (9545, 11545):
        raise RuntimeError('weighted rehearsal needs private lane slot 1 or 3')
    if r.ubft is None:
        raise RuntimeError('weighted rehearsal needs the pinned --ubft to prepare each joiner')


def assert_weights(r, seats, frozen, trust, conf):
    expected = {m['ident']: m['weight'] for m in seats}
    r.expect(len(expected) == len(seats) == len(frozen) and {m['stakingId']: m['weight'] for m in frozen} == expected,
             'the certified election froze the expected identities and weights')
    for roster, field, nodes in ((trust['rootNodes'], 'root', 'root'), (conf['validators'], 'evm', 'shard')):
        weights = {m['nodeId']: m['stake'] for m in roster}
        r.expect(len(weights) == len(roster) == len(seats) and weights == {m[field]: m['weight'] for m in seats},
                 f'the installed {nodes} weights match the certified election')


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
        for i in r.members():
            ident, _, root, evm = vr_recover.genesis_identity(r.gen, i)
            self.seats.append({'ident': ident, 'root': root, 'evm': evm, 'weight': 1})

    def active(self):
        view = self.rec.root_view(1)
        if not view.get('switch') or view['switch']['phase'] in ('running', 'following'):
            return view['activeEpoch']
        return None

    def shard_config(self, epoch):
        data = self.rec.fetch('root1', 'q3', 'shard-conf', '--root-rpc', self.rec.root_rpc, '--epoch', str(epoch - 1))
        return json.loads(data)

    def poll_roster(self, label, node, want_member):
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

        return r.wait(label, probe, self.budget, every=5)

    def certified_roster(self, label, epoch, conf):
        r, rec = self.r, self.rec
        activation = rec.activation_record(1, epoch)
        parent = vr_recover.certified_freeze_parent(activation, epoch)
        frozen = r.wait('the certified Freeze parent is queryable', lambda: r.ureth(1, 'eth_getBlockByHash', [parent, False]), 180)
        ack = r.wait('the direct acknowledgement child is certified',
                     lambda: rec.acknowledgement(1, epoch, conf['epoch'], frozen), 600, every=3)
        vr_recover.assert_ack_child(r.expect, ack['block'], frozen)
        height = int(ack['block']['number'], 16)
        encoded_roster = 'frozenMembers(bytes32)((uint64,uint64,uint64,uint64,bytes32)[])'

        def snapshot():
            uc = rec.verified_uc(1, epoch)
            if not uc or int(rec.block(uc['blockHash'])['number'], 16) <= height:
                return None

            def at(address, signature, *args):
                data = r.cast_run('calldata', signature.split(')(')[0] + ')', *args)
                raw = r.ureth(1, 'eth_call', [{'to': address, 'data': data}, {'blockHash': uc['blockHash'], 'requireCanonical': True}])
                return r.cast_run('abi-decode', signature, raw)

            rid = at(rec.deployment['registry'], 'lastAcked()(bytes32)')
            members = handoff_drive.frozen_members(at(rec.deployment['election'], encoded_roster, rid))
            assignment = at(rec.deployment['custody'], 'lastAckedAssignment()(bytes32)')
            return uc, rid, assignment, members

        uc, rid, assignment, members = r.wait('a later certified shard block exposes the acknowledged election and custody assignment', snapshot, 300, every=3)
        domain = r.cast_run('keccak', 'unicity.p85.primary-assignment')
        r.expect(assignment == r.cast_run('keccak', domain + rid[2:]), 'VR and custody acknowledged the same result')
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
                    'result': rid, 'assignment': assignment, 'members': members, 'rootTrust': trust}
        (self.ev / f'{label}.json').write_text(json.dumps(evidence, indent=2) + '\n')

    def run(self):
        r, rec = self.r, self.rec
        r.wait('the genesis roster completes its first certified epoch change', lambda: rec.verified_uc(1, 2), self.budget)
        for n, weight in enumerate((1, 1, 2), 5):
            member = enroll_joiner(r, rec, self.ev, f'seat-{n}', bond=weight * UNIT_WEI)
            lots = r.view_text(rec.deployment['custody'], 'generationLots(uint64,uint64)(uint256[])', str(member['ident']), '1')
            r.expect(lots.startswith('[') and lots.endswith(']') and lots[1:-1].strip().isdigit(), 'the joiner has exactly one bond lot', lots)
            epoch, conf = self.poll_roster(f'the standing election seats validator {n}', member, True)
            auth = member['auth']
            (auth / 'activated-shard.json').write_text(json.dumps(conf))
            vr_recover.chown(auth)
            rec.exec(f'authority{n}', 'ubft', 'signing-authority', 'complete-enrollment', *vr_recover.OPERATOR,
                     '--shard-conf', '/authority/activated-shard.json')
            vr_late_joiner.advance_joiner(rec, n, auth, epoch, 1)
            self.joiners.append(member)
            self.seats.append({**member, 'weight': weight})
            self.certified_roster(f'seated-{n}', epoch, conf)

        heavy = self.joiners[-1]
        signed = r.wait('the two-unit validator signs a verified certificate of its new epoch',
                        lambda: rec.verified_uc(1, epoch, signer=heavy['root']), 300, every=3)
        (self.ev / 'two-unit-signature.json').write_text(json.dumps(signed, indent=2) + '\n')
        mounts = [(heavy['auth'], '/home/authority'), (heavy['val'] / 'evm', '/home/evm-node:ro'), (r.gen / 'network', '/network:ro')]
        retired = rec.cli(1, heavy['home'], 'validator', 'exit', mounts=mounts)
        r.keep_redacted(self.ev / 'retire.log', retired.stdout + retired.stderr)
        r.expect('retirement requested' in retired.stdout, 'the two-unit validator requested retirement')
        epoch, conf = self.poll_roster('the elected successor excludes the retiring validator', heavy, False)
        self.seats.pop()
        self.certified_roster('retired-7', epoch, conf)

        def can_stop():
            done = rec.cli(heavy['index'], heavy['home'], 'validator', 'exit', '--check-stop', '--root-rpc', rec.root_rpc,
                           '--execution', 'http://127.0.0.1:8545', '--trust-base', '/network/trust-base.json', mounts=mounts, check=False)
            r.keep_redacted(self.ev / 'check-stop.log', done.stdout + done.stderr)
            return done.returncode == 0 and 'can be stopped' in done.stdout

        r.wait('the weighted leaver verifies it can safely stop while its services are still up', can_stop, 600, every=5)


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
