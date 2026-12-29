"""Governed elections on disposable test generations."""

import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path
import secrets
import sys
from fractions import Fraction
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from core.continuity.testdata import validator_quality_reference as reference
from scripts import rewards_check

import checkpoint_live_gate
import governed_join
import handoff_ops
import pos_owner
import utb_protocol
import vr_genesis
import vr_recover
from vr_contracts import SEAL_REGISTRY, VR_REGISTRY
from vr_weighted_roster import DepartureWatch, assert_weights, frozen_members

CADENCE = {'rounds': 600, 'ucSeconds': 1200}
RAISE_CADENCE = {'rounds': 300, 'ucSeconds': 600}   # the private bridge profile's clocks: one routine election is all the raise needs
# IQuality.lastAssessment's first three results. Classes and departures are in
# the predecessor assignment's staking-ID order, never directory order.
ASSESSMENT = ('lastAssessment()(bool,(uint64,bytes32,bytes32,(uint64,uint64),uint32,bytes32,bytes32,bytes32,'
              'uint8,uint8,uint8,(uint16,uint16,uint16,uint16,uint16,uint16,uint16),uint8[]),'
              '(bytes32,bytes32,bytes32,uint64,uint8,uint64,uint64,uint64,bytes32,uint8,uint16,uint64,uint16,'
              '(uint16,uint16,uint16,uint16,uint16,uint8,uint8,uint32,uint8,uint8)[]))')
POOR_SERVICE = 4


def require_profile(r, cadence=CADENCE, validators=5):
    pos = r.manifest.get('pos') or {}
    name = r.gen.name
    if (not re.fullmatch(r'tn-(?:rehearsal-pos|regen13-rehearsal-pos-[0-9]+)', name)
            or handoff_ops.compose_project(r.gen) != name
            or r.n != validators or pos.get('profile') != 'vr-pos16'
            or (pos.get('cadence_rounds'), pos.get('cadence_seconds')) != (cadence['rounds'], cadence['ucSeconds'])
            or utb_protocol.generation_rule(r.manifest.get('utb') or {}) != utb_protocol.GOVERNED_GENESIS):
        raise ValueError(f'the governed stage requires a private rehearsal with {validators} voters, governed genesis and its test clocks')
    checkpoint_live_gate.require_private_gateway(r.gen, r)


def require_bridge(r):
    private = r.gen.name == f'tn-regen13-bridge-pos-{r.chain_id}'
    if (not (private or (r.gen.name == 'tn-bridge-pos' and r.chain_id == 31337))
            or handoff_ops.compose_project(r.gen) != r.gen.name or r.n != 4
            or (r.manifest.get('pos') or {}).get('profile') != 'vr-pos16'
            or utb_protocol.generation_rule(r.manifest.get('utb') or {}) != utb_protocol.GOVERNED_GENESIS):
        raise ValueError('requires the disposable governed bridge rehearsal')
    if private:
        checkpoint_live_gate.require_private_gateway(r.gen, r)
    r.check_compose_protocol()


def bridge_rotation(r):
    """Give each bridge election real work. An unchanged healthy roster returns NoChange."""
    require_bridge(r)
    r.expect(r.target in (2, 3), 'the bridge rotates into epoch 2 or 3')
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
    payee = '0x' + secrets.token_hex(20)
    done = vr_recover.Recovery(r, member).rotate_genesis_payee(member, payee)
    r.keep_redacted(log, done.stdout + done.stderr)
    r.say(f'  member {member} has a new payee: the next election has a result')
    return payee


def quality(r):
    # The automatic participant already has a pinned validator configuration.
    report = json.loads(r.exec_in('participant1', 'ubft', 'validator', 'status', '--home', '/participant',
                                  '--no-keys', '--quality-profile', '1', '--sample', '0s', '--json', timeout=45))
    if not report.get('quality'):
        raise ValueError(f"missing governed registry status: {report.get('unknown')}")
    return report['quality']


def stake_result(r, status, expected):
    """Read the policy and departures from the acknowledged election itself."""
    from vr_exactk import words
    result = status['lastAssessment']['resultId']
    data = r.cast_run('calldata', 'qualityOutput(bytes32)', result)
    raw = words(r.ureth(1, 'eth_call', [{'to': VR_REGISTRY, 'data': data}, 'latest']))
    # (exists, offset, QualityResult). PolicySpec starts at word 12 of the result.
    body = raw[2:]
    r.expect(raw[:2] == [1, 64] and body[3] == int(result, 16) and body[2] == 1,
             'the acknowledged routine result is available', result)
    policy = body[12:50]
    r.expect(policy[18:21] == [value * 10**18 for value in (10, *expected)],
             f'the election used minimum {expected[0]} and voting limit {expected[1]} UCT')
    offset = body[60] // 32
    return dict(result=result, policy=expected, departures=body[offset+1:offset+1+body[offset]], status=status)


def check_stake_elections(r, before, carrying, following):
    """The first election binds the change. The second applies it to the roster."""
    old = before['seats']
    low = next(i for i, seat in enumerate(old) if int(seat['principal']) == 100 * 10**18)
    r.expect(carrying['status']['seats'] == old and carrying['departures'] == [0] * 8,
             'the carrying election keeps all eight seats and votes')
    departures = [0] * 8
    departures[low] = 2  # BondIneligible
    remaining = [dict(seat, rawWeight=15, weight=15) for i, seat in enumerate(old) if i != low]
    r.expect(following['departures'] == departures and following['status']['seats'] == remaining,
             'the member below the minimum leaves and the seven remaining members have 15 votes each')


def stake_elections(r, home, queue):
    before = quality(r)
    r.expect(sorted(int(s['principal']) for s in before['seats']) == [100 * 10**18] + [200 * 10**18] * 7,
             'one member has 100 UCT and seven have 200 UCT')
    change = queue('stake-values', '--min-bond', 120, '--voting-limit', 150)
    finished = r.foundation_tool(home, 'finish', change)
    match = re.search(rf'verified {change} .* at root epoch (\d+)', finished)
    r.expect(match is not None, 'the stake change is active and both registry values are verified')
    epoch = int(match[1])

    def acknowledged(target):
        def probe():
            q = quality(r)
            return q if q['rootEpoch'] >= target and q['acknowledged'] and q['caughtUp'] else None
        q = r.wait(f'acknowledged election at epoch {target}', probe, 3 * CADENCE['ucSeconds'])
        r.expect(q['rootEpoch'] == target, 'the expected election was observed')
        return q

    carrying = stake_result(r, acknowledged(epoch), (100, 200))
    following = stake_result(r, acknowledged(epoch + 1), (120, 150))
    check_stake_elections(r, before, carrying, following)
    (r.evidence / 'stake-values.json').write_text(json.dumps(dict(change=change, before=before,
        carrying=carrying, following=following), indent=2) + '\n')


def check_decision(r, before, after, assessment, evidence, *, payee_only=False):
    """Replay the certified service rows in the predecessor's staking-ID order."""
    ids = [s['id'] for s in before['seats']]
    old = tuple(reference.Seat(s['id'], int(s.get('principal', vr_genesis.POS_BOND_UNIT)), s['weight'])
                for s in before['seats'])
    samples, collectors, counted, rows = evidence[-4:]
    r.expect(evidence[8] == before['assignmentDigest'] and evidence[9] == len(ids) == len(rows)
             and samples == after['lastAssessment']['samples'] and not counted,
             'the certified evidence covers the original roster without a counted override')
    stats = {i: reference.Row(row[0], Fraction(*row[1:3]), Fraction(*row[3:5]), *row[5:])
             for i, row in zip(ids, rows, strict=True)}
    params = reference.Parameters(bond_unit=vr_genesis.QUALITY_VOTE_UNIT, min_bond=vr_genesis.POS_BOND_UNIT,
                                  max_voting_stake=vr_genesis.QUALITY_MAX_VOTING_STAKE)
    classes = reference.classify(old, reference.Evidence(samples, collectors, stats), params)
    masks = assessment[-2]
    for mask, group in zip(masks, (classes.healthy, classes.poor, classes.unmeasured, classes.silent)):
        r.expect(mask == sum(1 << j for j, i in enumerate(ids) if i in group), 'independent service class agrees')
    r.expect(all(classes.poor_duties[i] == sum((mask >> j) & 1 for mask in masks[4:])
                 for j, i in enumerate(ids)), 'independent poor duty counts agree')
    # A payee change leaves the root and EVM authorities intact. The policy
    # records a retained seat and applies the new payee separately in custody.
    decision = reference.select(old, classes, (), params)
    mode = reference.Mode.ROUTINE if payee_only else reference.Mode.REPAIR
    r.expect(decision.mode == mode and {s.identity: s.weight for s in decision.seats}
             == {s['id']: s['weight'] for s in after['seats']}, 'independent election roster and weights agree')
    if payee_only:
        r.expect(not decision.departures and assessment[-1] == [0] * len(ids)
                 and before['seats'] == after['seats'], 'the routine decision retains every authority and stake')
        return
    r.expect(decision.departures == tuple((i, 'service') for i, why in zip(ids, assessment[-1]) if why == POOR_SERVICE),
             'independent service departures agree')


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


def publish_with_retry(r, rec, home, args, mounts):
    """Only the execution exporter's persistence refusal can clear as the replica advances."""
    deadline = time.monotonic() + 300
    while (remaining := deadline - time.monotonic()) > 0:
        result = rec.cli(1, home, *args, '--timeout', f'{remaining:.3f}s', mounts=mounts, check=False)
        if result.returncode == 0:
            return
        output = result.stdout + '\n' + result.stderr
        if not re.search(r'(?m)^Error: (?:no persisted finality|block \d+ is not persisted and finalized'
                         r'(?: \(tip \d+, finalized \d+\))?)$', output):
            raise RuntimeError(f'checkpoint publication failed: {r.scrub(output.strip()[-600:])}')
        r.say('  checkpoint block not yet persisted, retrying publication')
        time.sleep(min(5, max(0, deadline - time.monotonic())))
    raise RuntimeError('checkpoint publication still waiting for persisted finality after 300 s')


def publish_after_removal(r, rec, height):
    """Publish from the surviving replica, using its root's journal over loopback."""
    network = r.gen / 'network'
    utb = r.manifest['utb']
    protocol = utb_protocol.generation_pin(network, utb)
    replica = r.gen / 'validator1'
    status, history = r.utb_page(f'from={r.utb_genesis_epoch()}&maxEntries=64')
    r.expect(status == 200 and history, 'the aggregator serves the signed history after removal')
    with tempfile.TemporaryDirectory(dir=replica) as tmp:
        home = Path(tmp)
        os.chown(home, 10001, 10001)
        (home / 'history.cbor').write_bytes(history)
        (home / 'history.cbor').chmod(0o644)
        args = ['seed', 'publish', '--activation-rpc', rec.root_rpc,
                '--utb-genesis-id', utb['genesis_id'], *utb_protocol.flag(protocol),
                '--utb-bundle', '/home/history.cbor', '--trust-base', '/network/trust-base.json',
                '--full-shard-conf', '/network/full-shard-conf.json', '--chain', '/network/genesis.json',
                '--archive', '/archive', '--eth-rpc', 'http://127.0.0.1:8545', '--datadir', '/execution',
                '--lag-blocks', '70', '--out', '/home/catalog', '--max-checkpoint-bytes', str(1 << 30)]
        mounts = [(network, '/network:ro'), (replica / 'archive', '/archive:ro'), (replica / 'ureth', '/execution')]
        publish_with_retry(r, rec, home, args, mounts)
        catalog = home / 'catalog'
        digest = json.loads((catalog / 'index.json').read_text())['checkpoints'][0]
        manifest = json.loads((catalog / digest / 'manifest.json').read_text())
        r.expect(manifest['checkpoint']['rootEpoch'] == 2 and manifest['executionCheckpoint']['height'] >= height
                 and (catalog / 'activations/activation-2.cbor').is_file(),
                 'the publisher fetched the new activation and certified a block after removal')
        (r.evh() / 'checkpoint.json').write_text(json.dumps(manifest, indent=2))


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
    publish = '--activation-rpc' in rec.exec('root1', 'ubft', 'seed', 'publish', '--help').stdout
    # Wait for the checkpoint margin alongside the existing quorum progress check.
    # The engine can trail by 64 blocks. A 70-block lag leaves the target inside epoch 2.
    target = baseline['height'] + 80

    def progressed():
        if publish:
            block = r.ureth(1, 'eth_getBlockByNumber', ['finalized', False])
            finalized = int(block['number'], 16) if block else 0
            r.say(f'  checkpoint progress after removal: finalized block {finalized}, need {target}')
            if finalized < target:
                return None
        current = head()
        if (current and current['height'] >= baseline['height'] + 5
                and current['qc']['round'] > baseline['qc']['round']
                and current['uc']['rootRound'] > baseline['uc']['rootRound']):
            return current

    later = r.wait('certified EVM progress and advancing root rounds with validator5 offline',
                   progressed, 600 if publish else 300, every=10 if publish else 3)

    def read(address, signature):
        data = r.cast_run('calldata', signature)
        return r.ureth(1, 'eth_call', [{'to': address, 'data': data},
                                       {'blockHash': later['uc']['blockHash'], 'requireCanonical': True}])

    ack = read(VR_REGISTRY, 'lastAcked()')
    decoded = json.loads(r.cast_run('abi-decode', ASSESSMENT, read(VR_REGISTRY, 'lastAssessment()'), '--json'))
    exists, assessment, evidence = decoded['data'] if isinstance(decoded, dict) else decoded
    r.expect(exists, 'the certified block carries the service assessment')
    check_removal(r, before, after, victim['ident'], ack, assessment)
    check_decision(r, before, after, assessment, evidence)
    r.expect(departure.stopped() == stopped, 'the silent services stayed stopped through certified progress')
    (directory / 'removal.json').write_text(json.dumps(dict(victim=victim, signed=signed, before=before, after=after,
        assessment=assessment, evidence=evidence, ack=ack, baseline=baseline, later=later), indent=2))
    if publish:
        publish_after_removal(r, rec, baseline['height'])
    else:
        r.say('The pinned package predates Q3 publisher support. Use rehearse-head to check publication.')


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
        # A catch-up rate sample can take longer than the reservation itself.
        report = rec.status(1, home, auth, sample='0s')
        (directory / f'status-{label}.json').write_text(json.dumps(report, indent=1) + '\n')
        return report

    def installed(report):
        seat = report['stake'].get('installed') or {}
        return seat.get('principal'), seat.get('weight')

    first = status('before')
    r.expect(first['stake']['live'] == str(old) and installed(first) == (str(old), old_weight),
             'validator status shows the genesis stake live and installed', str(first['stake']))
    payee = vr_recover.genesis_identity(r.gen, 1)[1]
    empty = int(plan['pos'].get('rewardFunding', vr_genesis.POS_REWARD_FUNDING)) == 0
    if not empty:
        fund_rewards(rec, home, payee)
    mounts = [(auth, '/home/authority:ro')]
    command = ('validator', 'top-up', '--amount', str(amount), '--expected-principal', str(old))
    preview = rec.cli(1, home, *command, '--dry-run', mounts=mounts)
    r.keep_redacted(directory / 'top-up-preview.log', preview.stdout + preview.stderr)
    # The authority replaces the credential atomically at the boundary.
    client = auth / 'client/client.cred'
    r.wait('the genesis signing session is ready', client.is_file, 90)
    old_session = client.with_name('client.cred.epoch1')
    os.link(client, old_session)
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

    after = r.wait('the next election installs the raised stake', boundary, 3 * RAISE_CADENCE['ucSeconds'], every=1)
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
    frozen = frozen_members(r.cast_run('abi-decode', 'frozenMembers(bytes32)((uint64,uint64,uint64,uint64,bytes32)[])', encoded))
    trust = json.loads(rec.fetch('root1', 'q3', 'trust-base', '--root-rpc', rec.root_rpc, '--epoch', str(q['rootEpoch'])))
    conf = json.loads(rec.fetch('root1', 'q3', 'shard-conf', '--root-rpc', rec.root_rpc, '--epoch', str(q['shardEpoch'])))
    assert_weights(r, seats, frozen, trust, conf)
    (directory / 'raise.json').write_text(json.dumps(dict(raiser=raiser, amount=str(amount), before=before, after=after,
        result=result, frozen=frozen, trust=trust, shard=conf), indent=2) + '\n')

    if empty:
        # Observe the reservation first. Settlement imports two records per
        # step before closing an interval. Leave the next interval for the refill.
        pool = rec.deployment['rewardPool']
        count = r.view(SEAL_REGISTRY, 'recordCount()(uint64)')[0]
        r.wait('custody has applied the handoff', lambda: r.view(rec.deployment['custody'],
               'recordCursor()(uint64)')[0] >= count, 120)
        output = reward(rec, home, 'settle', '--max-steps', str((count + 1) // 2 + 1))
        closed = r.relayer_receipt(output, 'close')
        r.expect(r.view(pool, 'available()(uint256)', block=closed['blockNumber'])[0] == 0,
                 'the first interval closed with no funds')
        # Cover the remaining intervals through the restart, including the
        # short interval ending at the handoff and the following grid points.
        fund_rewards(rec, home, payee, amount=10 * vr_genesis.POS_REWARD_RATE, settle=False)

    restart(rec, trust, q['shardEpoch'], old_session)
    receipt = claim_rewards(rec, home, payee, three_intervals=empty)
    if not empty:
        replay_rewards(rec, receipt, int(plan['pos']['rewardFunding']))
    pos_owner.retire(rec)
    check_empty_store(rec, trust, q['shardEpoch'])


def restart(rec, trust, shard, old_session):
    r = rec.r
    r.expect(r.target == 2, 'the restart checks run at epoch 2')
    r.vr_wait_epoch()
    r.pod_restart(rotated=True)
    r.vr_wait_epoch()
    custody = rec.deployment['custody']
    r.wait('custody applied the root records after restart',
           lambda: r.view(custody, 'recordCursor()(uint64)')[0] == r.view(SEAL_REGISTRY, 'recordCount()(uint64)')[0], 180)
    fence(rec, shard, old_session)

    # Recreate the container from the generation's Compose file, keeping its store.
    rec.dc('up', '-d', '--no-deps', '--force-recreate', 'root2')
    cid = rec.dc('ps', '-q', 'root2').stdout.strip()
    entry = json.loads(subprocess.check_output(['docker', 'inspect', '--format', '{{json .Config.Entrypoint}}', cid],
                                               timeout=30))
    r.expect('--install-handoff-epoch' not in entry, 'the recreated root starts without the install flag')
    try:
        r.wait('the recreated root serves epoch 2', lambda: rec.verified_uc(2, 2), 240)
    except Exception:
        r.keep_redacted(r.evh() / 'recreate-root.log', r.compose(
            'logs', '--no-color', '--tail', '120', 'root2', check=False))
        raise
    governed_join.check_vote(rec, 2, trust, rec.transport.root_node_id(2), 3, r.evh(), 'recreated-vote.json')
    r.vr_wait_epoch()
    r.wait('custody caught up after recreation',
           lambda: r.view(custody, 'recordCursor()(uint64)')[0] == r.view(SEAL_REGISTRY, 'recordCount()(uint64)')[0], 180)


def check_empty_store(rec, trust, shard, epoch=2):
    """End the disposable run with root2 fenced. Never start the old store again."""
    r = rec.r
    voter = rec.transport.root_node_id(2)
    r.expect(not rec.root_view(2).get('signingFault'), 'root2 starts this check without a signing conflict')
    root = r.gen / 'validator2/root'
    saved = root.with_name(f'root-epoch{epoch}')
    r.expect(not saved.exists() and not root.is_symlink(), 'a single empty-store trial')
    rec.dc('stop', 'root2')
    root.rename(saved)
    root.mkdir(mode=0o700)
    os.chown(root, 10001, 10001)
    for name in ('keys.json', 'node-info.json'):
        (saved / name).rename(root / name)
    rec.dc('up', '-d', '--no-deps', '--force-recreate', 'root2')
    r.expect(rec.transport.root_node_id(2) == voter, 'the empty store uses the same root identity')
    try:
        fault = r.wait('the empty store conflicts with a certificate signed by root2',
                       lambda: rec.root_view(2).get('signingFault'), 180)
        r.expect(fault['id'] and not fault.get('cleared') and fault['round'] > 0,
                 'root2 reports an uncleared signing conflict')

        def head():
            uc = rec.verified_uc(1, epoch)
            code, data = rec.transport.post(1, '/api/v1/q3/signers', b'{}')
            if uc and uc['shardEpoch'] == shard and code == 200:
                return dict(uc=uc, height=int(rec.block(uc['blockHash'])['number'], 16), qc=json.loads(data))

        before = r.wait('a certified head after the fault', head, 90)

        def advanced():
            now = head()
            if (now and now['height'] > before['height'] and now['uc']['rootRound'] > before['uc']['rootRound']
                    and now['qc']['round'] > before['qc']['round']
                    and governed_join.quorum_without(now['qc'], trust, voter)):
                return now

        after = r.wait('a later certified block and a new root quorum without root2', advanced, 180)
        r.expect(rec.root_view(2).get('signingFault') == fault, 'the same conflict still fences root2')
        (r.evh() / 'empty-store.json').write_text(json.dumps(dict(voter=voter, fault=fault, before=before, after=after), indent=2))
    except Exception:
        r.keep_redacted(r.evh() / 'empty-store.log', r.compose(
            'logs', '--no-color', '--tail', '120', 'root2', check=False))
        raise


def fence(rec, shard, old_session):
    r = rec.r
    before = rec.auth_status(1)
    scope = ('authorityId', 'rootEpoch', 'shardEpoch', 'generation', 'shardConfHash', 'signingKeyFingerprint')
    r.expect((before['rootEpoch'], before['shardEpoch']) == (2, shard), 'the authority serves the installed epochs')
    command = ('ubft', 'signing-authority')
    refused = rec.exec('authority1', *command, 'advance-epoch', *vr_recover.OPERATOR,
                       '--trust-base', '/network/trust-base.json', '--shard-conf', '/network/full-shard-conf.json', check=False)
    r.expect(refused.returncode and 'signing-advance-recovery-only' in refused.stderr, 'the authority refuses rollback')
    proof = rec.fetch('root1', 'q3', 'proof-envelope', '--root-rpc', rec.root_rpc, '--epoch', '2')
    with tempfile.TemporaryDirectory(dir=old_session.parent.parent) as tmp:
        work = Path(tmp)
        work.chmod(0o755)
        (work / 'proof').write_bytes(proof)
        (work / 'proof').chmod(0o644)
        replay = json.loads(rec.exec('authority1', *command, 'advance-with-proof', *vr_recover.OPERATOR,
                                     '--proof', f'/authority/{work.name}/proof', '--out', '/authority/client/client.cred',
                                     '--client-socket', '/authority/client/client.sock').stdout)
    step, = replay['steps']
    r.expect(step['Replay'] and not step['Advanced'] and not replay['sessionIssued'], 'replaying the proof issues no session')
    after = rec.auth_status(1)
    r.expect(all(before[k] == after[k] for k in scope), 'rollback and replay preserve the authority scope')

    client = old_session.with_name('client.cred')
    current = old_session.with_name('client.cred.epoch2')
    r.expect(not current.exists() and not client.samefile(old_session), 'the authority replaced its session')
    rec.dc('stop', 'shard1')
    client.rename(current)
    try:
        old_session.rename(client)
        since = r.utc_stamp()
        rec.dc('start', 'shard1')
        r.wait('the shard reports the old session fenced',
               lambda: 'signing-session-fenced' in r.compose('logs', '--since', since, 'shard1'), 90)
    finally:
        rec.dc('stop', 'shard1')
        current.replace(client)
        rec.dc('start', 'shard1')
    rec.wait_for_signed_round(1, 2, shard, rec.auth_status(1), 'the restored session signs a new round')
    receipt = json.loads(r.send_via_gateway('0x' + '55' * 20))
    r.expect(receipt['status'] == '0x1', 'the gateway mines a payment after the session is restored')
    r.wait_receipt_block(receipt)


def reward(rec, home, action, *args):
    # The relayer accepts only the custody, registry, election and pool pins.
    deployment = rec.deployment
    pins = {k: deployment[k] for k in ('networkWord', 'custody', 'custodyCodeHash', 'registry', 'registryCodeHash',
                                      'election', 'electionCodeHash', 'rewardPool', 'rewardPoolCodeHash')}
    pins['chainId'] = str(deployment['chainId'])
    (home / 'rewards.json').write_text(json.dumps(pins))
    done = rec.cli(1, home, 'pos-relayer', 'tx', 'reward', action, *args, '--eth-rpc', 'http://127.0.0.1:8545',
                   '--sender-key', '/home/operator/owner.key', '--pos-deployment', '/home/rewards.json')
    rec.r.say(done.stderr.strip())
    return done.stderr


def fund_rewards(rec, home, payee, *, amount=10 ** 15, settle=True):
    r, pool = rec.r, rec.deployment['rewardPool']
    r.expect(len(r.call('eth_getCode', [pool, 'latest'])) > 100, 'the reward pool has code')
    r.wait_receipt_block(r.funder_send(payee, max(10 ** 18, amount)))
    before = r.balance(pool, validator=1)
    output = reward(rec, home, 'fund', '--value-wei', str(amount))
    receipt = r.relayer_receipt(output, 'fund')
    r.expect_receipt_balance(pool, receipt, before + amount, 'the reward pool received the exact funding')
    pos_owner.expect_reverts(r, 'InsufficientCredit()', payee, pool, 'claim(uint256,address)', 1, pos_owner.DEAD,
                             receipt=receipt)
    if not settle:
        return
    output = reward(rec, home, 'settle', '--max-steps', '4')
    r.expect('reward pool idle after' in output, 'the genesis settlement reaches idle')
    r.expect(r.balance(pool, validator=1) == before + amount, 'settlement leaves the pool balance intact')


def claim_rewards(rec, home, payee, *, three_intervals=False):
    r, pool = rec.r, rec.deployment['rewardPool']
    output = reward(rec, home, 'settle', '--max-steps', '64')
    r.expect('reward pool idle after' in output, 'settlement reaches idle after the election')
    receipt = r.relayer_receipt(output, 'advance', 'close')
    if three_intervals:
        return claim_after_three(rec, home, payee, receipt)
    block = receipt['blockNumber']
    credit = r.view(pool, 'credits(address)(uint256)', payee, block=block)[0]
    before = r.balance(pool, validator=1)
    recipient = pos_owner.DEAD
    r.expect(credit >= 2 and before >= r.view(pool, 'accounted()(uint256)', block=block)[0],
             'the settled pool covers its obligations and the payee can split the credit', str(credit))
    r.expect(r.balance(recipient, validator=1) == 0, 'the recipient starts empty')
    paid = 0
    for amount in (credit // 2, credit - credit // 2):
        output = reward(rec, home, 'claim', '--amount-wei', str(amount), '--to', recipient)
        receipt = r.relayer_receipt(output, 'claim')
        paid += amount
        r.expect_receipt_balance(recipient, receipt, paid, 'the recipient received the exact claim')
        r.expect_receipt_balance(pool, receipt, before - paid, 'the pool paid the exact claim')
        remaining = r.view(pool, 'credits(address)(uint256)', payee, block=receipt['blockNumber'])[0]
        r.expect(remaining == credit - paid, 'the payee credit fell by the exact claim')
        pos_owner.expect_reverts(r, 'InsufficientCredit()', payee, pool, 'claim(uint256,address)', remaining + 1,
                                 recipient, receipt=receipt)
    pos_owner.expect_reverts(r, 'InsufficientCredit()', pos_owner.STRANGER, pool, 'claim(uint256,address)', 1,
                             recipient, receipt=receipt)
    r.expect(r.balance(recipient, validator=1) == credit and r.balance(pool, validator=1) == before - credit,
             'the refused claims moved nothing')
    return receipt


def check_intervals(events):
    """The first three closes must be consecutive, with a refill between the first two."""
    closes = [i for i, ev in enumerate(events) if ev['kind'] == 'close']
    if len(closes) < 3:
        raise ValueError('fewer than three closed intervals')
    first, second, third = closes[:3]
    a, b, c = (events[i] for i in (first, second, third))
    if a['budget'] != 0 or a['rate'] <= 0 or any(e['kind'] == 'fund' for e in events[:first]):
        raise ValueError('the first interval must run dry')
    if not any(e['kind'] == 'fund' and e['amount'] > 0 for e in events[first + 1:second]):
        raise ValueError('missing refill before the next interval')
    if a['end'] != b['start'] or b['end'] != c['start'] or min(b['distributed'], c['distributed']) <= 0:
        raise ValueError('the next two consecutive intervals must pay')
    if any(e['kind'] == 'claim' for e in events[:third + 1]):
        raise ValueError('a claim preceded the third close')


def check_books(events, state, balance, initial_funding=0):
    funding = initial_funding + sum(e['amount'] for e in events if e['kind'] == 'fund')
    paid = sum(e['amount'] for e in events if e['kind'] == 'claim')
    outstanding = sum(state['credits'].values())
    if (outstanding != state['totalCredits'] or balance != funding - paid
            or state['available'] != funding - paid - outstanding):
        raise ValueError('pool balance, available funds and outstanding credits do not reconcile')
    return dict(funding=funding, paid=paid, outstanding=outstanding, balance=balance)


def claim_after_three(rec, home, payee, receipt):
    r, pool = rec.r, rec.deployment['rewardPool']
    recipient = pos_owner.DEAD
    payee = payee.lower()
    before = replay_rewards(rec, receipt, 0, label='before-claim')
    # Grid points are 1,000 certified seconds apart, and the third close can
    # need two of them. Only the relayer decides when a close is due.
    # Keep the claim behind the third close.
    deadline = time.monotonic() + 2100
    while before['state']['stats']['intervals'] < 3 and time.monotonic() < deadline:
        time.sleep(10)
        output = reward(rec, home, 'settle', '--max-steps', '64')
        r.expect('reward pool idle after' in output, 'settlement reached idle')
        if 'close:' in output:
            receipt = r.relayer_receipt(output, 'close')
            before = replay_rewards(rec, receipt, 0, label='before-claim')
    check_intervals(before['events'])
    credit = before['state']['credits'][payee]
    r.expect(credit > 0 and r.balance(recipient, validator=1) == 0, 'the payee has credit and the recipient is empty')
    output = reward(rec, home, 'claim', '--amount-wei', str(credit), '--to', recipient)
    receipt = r.relayer_receipt(output, 'claim')
    r.expect_receipt_balance(recipient, receipt, credit, 'the recipient received the entire replayed credit')
    r.expect_receipt_balance(pool, receipt, before['books']['balance'] - credit, 'the pool paid exactly the credit')
    after = replay_rewards(rec, receipt, 0)
    claims = [e for e in after['events'] if e['kind'] == 'claim']
    r.expect(len(claims) == 1 and claims[0]['payee'] == payee and claims[0]['amount'] == credit
             and after['state']['credits'][payee] == 0, 'the only claim consumed the replayed credit', str(credit))
    check_repeat_claim(r, payee, pool, credit, recipient, receipt, after['books']['balance'])
    pos_owner.expect_reverts(r, 'InsufficientCredit()', pos_owner.STRANGER, pool, 'claim(uint256,address)', 1,
                             recipient, receipt=receipt)
    return receipt


def check_repeat_claim(r, payee, pool, credit, recipient, receipt, balance):
    pos_owner.expect_reverts(r, 'InsufficientCredit()', payee, pool, 'claim(uint256,address)', credit,
                             recipient, receipt=receipt, what='the identical claim is refused')
    r.expect(r.balance(recipient, validator=1) == credit and r.balance(pool, validator=1) == balance
             and r.view(pool, 'credits(address)(uint256)', payee)[0] == 0,
             'the refused claim moved nothing')


def replay_rewards(rec, receipt, funding, *, label='replay', stops=None):
    """Run the existing event replay against one canonical execution block."""
    r, d = rec.r, rec.deployment
    r.wait_receipt_block(receipt)
    block = receipt['blockNumber']
    at = {'blockHash': receipt['blockHash'], 'requireCanonical': True}

    class Chain:
        def raw(self, address, signature, *args):
            data = r.cast_run('calldata', signature, *map(str, args))
            params = [{'to': address, 'data': data}, at]
            if signature == 'excludedFrom(uint64)':
                reply = r.inner_reply('http://ureth1:8545', 'eth_call', params)
                error = reply.get('error', {})
                if error.get('message') == 'execution reverted' and error.get('data') in (None, '0x'):
                    return []
                return rewards_check.words(reply['result'])
            return rewards_check.words(r.ureth(1, 'eth_call', params))

    args = SimpleNamespace(block=int(block, 16), cast=r.cast, pool=d['rewardPool'], custody=d['custody'],
                           registry=SEAL_REGISTRY, policy=d['policy'], genesis_assignment=r.manifest['pos']['genesis_assignment'],
                           genesis_time=r.manifest['genesis_uc_time'],
                           initial_funding=funding, min_paid=1, require_exhaustion=funding == 0,
                           require_refill=funding == 0)
    logs = r.ureth(1, 'eth_getLogs', [{'address': args.pool, 'fromBlock': '0x0', 'toBlock': block}])
    state = rewards_check.replay_check(args, Chain(), logs, compact=True, stops=stops)
    result = dict(block=block, state=state)
    if funding == 0 or stops:
        events = rewards_check.fetch_events(args, None, logs)
        balance = int(r.ureth(1, 'eth_getBalance', [args.pool, at]), 16)
        result.update(events=events, books=check_books(events, state, balance, funding))
        r.say(f"  reward events {events}, books {result['books']}")
    (r.evh() / f'reward-{label}.json').write_text(json.dumps(result, indent=2))
    r.say(f"  reward events, balances and credits agree with replay: {state['stats']}")
    return result
