"""Governed elections on disposable test generations."""

import json
import secrets

import checkpoint_live_gate
import handoff_ops
import utb_protocol
import vr_genesis
import vr_recover
from vr_weighted_roster import DepartureWatch, assert_weights

CADENCE = {'rounds': 600, 'ucSeconds': 1200}
# IQuality.lastAssessment's first two results. Classes and departures are in
# the predecessor assignment's staking-ID order, never directory order.
ASSESSMENT = ('lastAssessment()(bool,(uint64,bytes32,bytes32,(uint64,uint64),uint32,bytes32,bytes32,bytes32,'
              'uint8,uint8,uint8,(uint16,uint16,uint16,uint16,uint16,uint16,uint16),uint8[]))')
POOR_SERVICE = 4


def require_profile(r):
    pos = r.manifest.get('pos') or {}
    if (r.gen.name != 'tn-rehearsal-pos' or handoff_ops.compose_project(r.gen) != r.gen.name
            or r.n != 5 or pos.get('profile') != 'vr-pos16'
            or (pos.get('cadence_rounds'), pos.get('cadence_seconds')) != (600, 1200)
            or utb_protocol.generation_rule(r.manifest.get('utb') or {}) != utb_protocol.GOVERNED_GENESIS):
        raise ValueError('governed removal requires tn-rehearsal-pos with five voters, governed genesis and test clocks')
    checkpoint_live_gate.require_private_gateway(r.gen, r)


def bridge_rotation(r):
    """Give each bridge election real work. An unchanged healthy roster returns NoChange."""
    if (r.gen.name != 'tn-bridge-pos' or handoff_ops.compose_project(r.gen) != r.gen.name
            or r.n != 4 or r.chain_id != 31337 or r.target not in (2, 3)
            or (r.manifest.get('pos') or {}).get('profile') != 'vr-pos16'
            or utb_protocol.generation_rule(r.manifest.get('utb') or {}) != utb_protocol.GOVERNED_GENESIS):
        raise ValueError('payee rotation requires the disposable governed bridge rehearsal')
    r.check_compose_protocol()
    before = r.wait('the participant sees the acknowledged committee',
                    lambda: q if (q := quality(r))['acknowledged'] and q['caughtUp'] else None, 180)
    r.expect(before['profile'] == 1 and before['rootEpoch'] == r.target - 1,
             'the previous bridge epoch is installed and acknowledged')
    # Use a different genesis owner each time so each fixture still has its original binding.
    member = r.target - 1
    result = vr_recover.Recovery(r, member).rotate_genesis_payee(member, '0x' + secrets.token_hex(20))
    r.keep_redacted(r.evh() / 'rotate-payee.log', result.stdout + result.stderr)


def quality(r):
    # The automatic participant already has a pinned validator configuration.
    report = json.loads(r.exec_in('participant1', 'ubft', 'validator', 'status', '--home', '/participant',
                                  '--no-keys', '--quality-profile', '1', '--sample', '0s', '--json', timeout=45))
    if not report.get('quality'):
        raise ValueError(f"missing governed registry status: {report.get('unknown')}")
    return report['quality']


def check_removal(r, before, after, victim, ack, assessment):
    a = after['lastAssessment']
    ids = [seat['id'] for seat in before['seats']]
    index = ids.index(victim)
    r.expect(a['assignmentId'] == before['assignmentId'] and a['assignmentDigest'] == before['assignmentDigest']
             and a['evaluatedSeats'] == len(ids) and a['samples'] > 0,
             'the assessment covers the original voting assignment')
    r.expect(a['evaluatedAt']['progress'] >= int(before['dueProgress']) and a['evaluatedAt']['ucTime'] >= int(before['dueTime']),
             'both certified election clocks reached their thresholds')
    r.expect(a['mode'] == 'EmergencyRepair' and a['resultId'] == ack == assessment[1] and int(ack, 16) != 0,
             'the certified registry acknowledged this emergency repair', str(a))
    classes, departures = assessment[-2:]
    poor, silent = classes[1], classes[3]
    r.expect(poor & (1 << index) and silent == 1 << index
             and departures == [POOR_SERVICE if member == victim else 0 for member in ids],
             f'only silent identity {victim} departed for poor service', f'classes={classes}, departures={departures}')


def run(r):
    require_profile(r)
    rec = vr_recover.Recovery(r, 1)
    directory = r.evh()
    weights = vr_genesis.genesis_weights(vr_genesis.genesis_plan(r.gen))
    seats = []
    for i in r.members():
        ident, _, root, evm = vr_recover.genesis_identity(r.gen, i)
        seats.append(dict(ident=ident, root=root, evm=evm, weight=weights[root]))
    victim = seats.pop()  # last directory, which need not hold the largest staking ID
    before = r.wait('the participant reads acknowledged governed genesis',
                    lambda: q if (q := quality(r))['acknowledged'] and q['caughtUp'] else None, 180)
    r.expect(before['profile'] == 1 and before['regular'] == CADENCE and before['emergencyMinimum'] == CADENCE
             and before['operational'] and before['rootEpoch'] == 1 and not before['lastAssessment']
             and {s['id']: s['weight'] for s in before['seats']} == {s['ident']: s['weight'] for s in seats + [victim]}
             and len({s['weight'] for s in seats + [victim]}) == 1,
             'five equal genesis voters before the first test-profile assessment', str(before))
    signed = r.wait(f"root5 ({victim['root']}) signs a verified genesis-epoch certificate",
                    lambda: rec.verified_uc(1, 1, signer=victim['root']), 180)
    departure = DepartureWatch(rec, 5, directory / 'outage.jsonl', parts=('participant', 'root', 'shard', 'ureth'))
    departure.check('before silence')
    r.say(f"  stopping validator5 identity {victim['ident']} after signed root round {signed['rootRound']}")
    rec.dc('stop', *departure.services, timeout=180)
    stopped = departure.stopped()

    def successor():
        q = quality(r)
        a = q['lastAssessment'] or {}
        r.say(f"  epoch {q['rootEpoch']}, clocks {q['now']}, due {q['dueProgress']}/{q['dueTime']}, "
              f"mode {a.get('mode')}, reason {a.get('reason')}, acknowledged {q['acknowledged']}")
        (directory / 'quality.json').write_text(json.dumps(q, indent=2))
        if q['rootEpoch'] > 1 and q['acknowledged'] and q['caughtUp']:
            return q

    after = r.wait('a natural removal and acknowledgement (see quality.json for clocks and assessment)',
                   successor, 2700, every=20)
    r.expect(after['rootEpoch'] == 2 and after['shardEpoch'] == before['shardEpoch'] + 1 and after['lastAssessment'],
             'the first handoff advanced both epochs with a service assessment')
    trust = json.loads(rec.fetch('root1', 'q3', 'trust-base', '--root-rpc', rec.root_rpc, '--epoch', '2'))
    conf = json.loads(rec.fetch('root1', 'q3', 'shard-conf', '--root-rpc', rec.root_rpc, '--epoch', str(after['shardEpoch'])))
    assert_weights(r, seats, [{'stakingId': s['id'], 'weight': s['weight']} for s in after['seats']], trust, conf)

    def head():
        uc = rec.verified_uc(1, 2)
        if not uc or uc['shardEpoch'] != after['shardEpoch']:
            return None
        code, data = rec.transport.post(1, '/api/v1/q3/signers', b'{}')
        qc = json.loads(data) if code == 200 else None
        if qc and qc['epoch'] == 2 and qc['quorum']:
            block = r.ureth(1, 'eth_getBlockByHash', [uc['blockHash'], False])
            return dict(height=int(block['number'], 16), uc=uc, qc=qc)

    baseline = r.wait('a certified EVM block and committed root quorum after removal', head, 180)

    def progressed():
        current = head()
        if (current and current['height'] >= baseline['height'] + 5
                and current['qc']['round'] > baseline['qc']['round']
                and current['uc']['rootRound'] > baseline['uc']['rootRound']):
            return current

    later = r.wait('five more certified EVM blocks and advancing root rounds with validator5 offline', progressed, 300)

    def read(signature):
        data = r.cast_run('calldata', signature)
        return r.ureth(1, 'eth_call', [{'to': r.manifest['pos']['registry'], 'data': data},
                                       {'blockHash': later['uc']['blockHash'], 'requireCanonical': True}])

    ack = read('lastAcked()')
    decoded = json.loads(r.cast_run('abi-decode', ASSESSMENT, read('lastAssessment()'), '--json'))
    exists, assessment = decoded['data'] if isinstance(decoded, dict) else decoded
    r.expect(exists, 'the certified block carries the service assessment')
    check_removal(r, before, after, victim['ident'], ack, assessment)
    r.expect(departure.stopped() == stopped, 'the silent services stayed stopped through certified progress')
    (directory / 'removal.json').write_text(json.dumps(dict(victim=victim, signed=signed, before=before, after=after,
        assessment=assessment, ack=ack, baseline=baseline, later=later), indent=2))
