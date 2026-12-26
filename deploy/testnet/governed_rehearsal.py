"""Governed elections on disposable test generations."""

import json
import secrets

import checkpoint_live_gate
import handoff_drive
import handoff_ops
import utb_protocol
import vr_genesis
import vr_recover
from vr_weighted_roster import DepartureWatch, assert_weights

CADENCE = {'rounds': 600, 'ucSeconds': 1200}
RAISE_CADENCE = {'rounds': 300, 'ucSeconds': 600}   # the private bridge profile's clocks: one routine election is all the raise needs
# IQuality.lastAssessment's first two results. Classes and departures are in
# the predecessor assignment's staking-ID order, never directory order.
ASSESSMENT = ('lastAssessment()(bool,(uint64,bytes32,bytes32,(uint64,uint64),uint32,bytes32,bytes32,bytes32,'
              'uint8,uint8,uint8,(uint16,uint16,uint16,uint16,uint16,uint16,uint16),uint8[]))')
POOR_SERVICE = 4


def require_profile(r, cadence=CADENCE):
    pos = r.manifest.get('pos') or {}
    if (r.gen.name != 'tn-rehearsal-pos' or handoff_ops.compose_project(r.gen) != r.gen.name
            or r.n != 5 or pos.get('profile') != 'vr-pos16'
            or (pos.get('cadence_rounds'), pos.get('cadence_seconds')) != (cadence['rounds'], cadence['ucSeconds'])
            or utb_protocol.generation_rule(r.manifest.get('utb') or {}) != utb_protocol.GOVERNED_GENESIS):
        raise ValueError('governed removal and raise require tn-rehearsal-pos with five voters, governed genesis and their test clocks')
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


def election_work(r, member, log):
    """Give the next election something to do: an election that changes nothing publishes no result. Genesis member `member` gets a new payee; every
    member, key and lot stays. Use another member each time, so that each still has its original binding."""
    r.wait('the participant sees the acknowledged committee', lambda: (q := quality(r))['acknowledged'] and q['caughtUp'] or None, 180)
    done = vr_recover.Recovery(r, member).rotate_genesis_payee(member, '0x' + secrets.token_hex(20))
    r.keep_redacted(log, done.stdout + done.stderr)
    r.say(f'  member {member} has a new payee: the next election has a result')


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


def raise_stake(r):
    """One seated validator raises its stake with `ubft validator top-up`; the next routine election gives it the weight. Five seats are needed:
    with four, a quarter of the total is one equal share, so no weight can rise alone."""
    require_profile(r, RAISE_CADENCE)
    rec = vr_recover.Recovery(r, 1)
    directory = r.evh()
    plan = vr_genesis.genesis_plan(r.gen)
    weights, unit = vr_genesis.genesis_weights(plan), int(plan['pos']['bondUnit'])
    principals = {i['rootNodeID']: int(i['principal']) for i in plan['identities']}
    seats = []
    for i in r.members():
        ident, _, root, evm = vr_recover.genesis_identity(r.gen, i)
        seats.append(dict(ident=ident, root=root, evm=evm, weight=weights[root]))
    raiser = seats[0]   # validator1
    old, amount = principals[raiser['root']], unit   # one more vote unit
    new, old_weight = old + amount, raiser['weight']
    before = r.wait('the participant reads acknowledged governed genesis',
                    lambda: q if (q := quality(r))['acknowledged'] and q['caughtUp'] else None, 180)
    r.expect(before['profile'] == 1 and before['regular'] == RAISE_CADENCE and before['rootEpoch'] == 1
             and {s['id']: s['weight'] for s in before['seats']} == {s['ident']: s['weight'] for s in seats}
             and len({s['weight'] for s in seats}) == 1,
             'five equal genesis voters before the raise', str(before))

    home = rec.home(1, 'stake-operator')
    auth = vr_recover.authority_dir(r.gen, rec.compose, 1)

    def status(label):
        report = rec.status(1, home, auth)
        (directory / f'status-{label}.json').write_text(json.dumps(report, indent=1) + '\n')
        return report

    def installed(report):
        seat = report['stake'].get('installed') or {}
        return seat.get('principal'), seat.get('weight')

    first = status('before')
    r.expect(first['stake']['live'] == str(old) and installed(first) == (str(old), old_weight),
             'validator status shows the genesis stake live and installed', str(first['stake']))
    mounts = [(auth, '/home/authority:ro')]
    command = ('validator', 'top-up', '--amount', str(amount), '--expected-principal', str(old))
    preview = rec.cli(1, home, *command, '--dry-run', mounts=mounts)
    r.keep_redacted(directory / 'top-up-preview.log', preview.stdout + preview.stderr)
    sent = rec.cli(1, home, *command, mounts=mounts)
    r.keep_redacted(directory / 'top-up.log', sent.stdout + sent.stderr)
    r.expect('dry run: nothing sent' in preview.stdout and 'sent: 0x' in sent.stdout, 'the operator previewed and sent the top-up', sent.stdout[-300:])
    paid = status('paid')
    r.expect(paid['stake']['live'] == str(new) and paid['stake']['reservedKnown'] and installed(paid) == (str(old), old_weight),
             'the raised stake is live at once and the installed weight is unchanged', str(paid['stake']))

    reserved, early = [], []   # wait() swallows what a probe raises, so the probe records and the stage judges after it
    genesis = {s['id']: s['weight'] for s in before['seats']}

    def boundary():
        report = status('waiting')
        stake, q = report['stake'], report['quality']
        principal, weight = installed(report)
        r.say(f"  epoch {q['rootEpoch']}, installed {principal} weight {weight}, reserved {stake.get('reserved')}: {stake['reason']}")
        weights_now = {s['id']: s['weight'] for s in q['seats']}
        if q['rootEpoch'] == before['rootEpoch'] and ((principal, weight) != (str(old), old_weight) or weights_now != genesis):
            early.append(dict(stake=stake, weights=weights_now))
        if principal == str(new) and q['acknowledged'] and q['caughtUp']:
            return report
        seat = stake.get('reserved')
        if seat and seat['principal'] == str(new) and weight == old_weight:
            if not reserved:
                (directory / 'status-reserved.json').write_text(json.dumps(report, indent=1) + '\n')
            reserved.append(seat)

    after = r.wait('the next election installs the raised stake', boundary, 3 * RAISE_CADENCE['ucSeconds'], every=5)
    r.expect(not early, 'no effective weight changed before the epoch boundary', str(early[:1]))
    r.expect(reserved and reserved[0]['weight'] == old_weight + 1,
             'validator status showed the reserved stake and weight while the old weight was still installed', str(reserved[:1]))
    q = after['quality']
    raiser['weight'] = old_weight + 1
    r.expect(installed(after) == (str(new), raiser['weight']) and after['stake']['live'] == str(new)
             and q['rootEpoch'] == before['rootEpoch'] + 1, 'validator status shows the raised stake installed', str(after['stake']))
    result = q['lastAssessment']['resultId']
    encoded = r.ureth(1, 'eth_call', [{'to': rec.deployment['election'],
                                       'data': r.cast_run('calldata', 'frozenMembers(bytes32)', result)}, 'latest'])
    frozen = handoff_drive.frozen_members(r.cast_run('abi-decode', 'frozenMembers(bytes32)((uint64,uint64,uint64,uint64,bytes32)[])', encoded))
    trust = json.loads(rec.fetch('root1', 'q3', 'trust-base', '--root-rpc', rec.root_rpc, '--epoch', str(q['rootEpoch'])))
    conf = json.loads(rec.fetch('root1', 'q3', 'shard-conf', '--root-rpc', rec.root_rpc, '--epoch', str(q['shardEpoch'])))
    assert_weights(r, seats, frozen, trust, conf)
    (directory / 'raise.json').write_text(json.dumps(dict(raiser=raiser, amount=str(amount), before=before, after=after,
        result=result, frozen=frozen, trust=trust, shard=conf), indent=2) + '\n')
