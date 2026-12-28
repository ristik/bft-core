"""Follow the recovered committee through the next ordinary handover."""

import json
import re

import governed_rehearsal as governed
import vr_weighted_roster
from scripts import rewards_check
from vr_contracts import VR_REGISTRY
from vr_exactk import ZERO


def history(run, bundle, epoch):
    """Only use EntryIDs from a bundle verified offline against the generation pin."""
    pin = run.r.manifest['utb']['genesis_id']
    ok, first, tip, tip_id, report = run.r.utb_verify(bundle, pin)
    if not ok or (first, tip) != (1, epoch):
        raise ValueError(f'expected signed epochs 1 through {epoch}: {report}')
    listing = run.run_helper('split', '--bundle', bundle, '--out', run.ev / f'entries-{epoch}')
    entries = [(int(n), entry) for n, entry in re.findall(
        r'^entry epoch=(\d+) .* entryId=(0x[0-9a-f]{64}) ', listing, re.M)]
    if ([n for n, _ in entries] != list(range(1, epoch + 1))
            or entries[0][1] != pin or entries[-1][1] != tip_id):
        raise ValueError('the split epochs and EntryIDs disagree with the verified history')
    return entries


def check_extension(previous, current):
    if current[:-1] != previous or len(current) != len(previous) + 1:
        raise ValueError('the handover changed the signed recovery history')


def payment(run, label, epoch, shard):
    r, rec = run.r, run.rec
    receipt = rec.transfer()
    tx = receipt['transactionHash']
    r.expect(receipt['status'] == '0x1', f'{label} payment succeeded', tx)
    uc = r.wait(f'{label} payment certified', lambda: rec.verified_uc(
        1, epoch, block_hash=receipt['blockHash']), 120)
    r.expect((uc['rootEpoch'], uc['shardEpoch'], uc['blockHash'].lower()) ==
             (epoch, shard, receipt['blockHash'].lower()), f'{label} payment certified in the expected epochs', tx)
    run.mark(label)
    return dict(tx=tx, uc=uc)


def check_installation(r, seats, frozen, epoch, shard, boundary, nodes):
    r.expect(set(nodes) == set(r.members()), 'every validator reported its installation')
    for i, node in nodes.items():
        trust, conf, uc = node['trust'], node['conf'], node['uc']
        r.expect((node['active'], trust['epoch'], conf['epoch'], uc['rootEpoch'], uc['shardEpoch'])
                 == (epoch, epoch, shard, epoch, shard), f'root and shard {i} installed the successor')
        vr_weighted_roster.assert_weights(r, seats, frozen, trust, conf)
        r.expect(node['vote'] > boundary and uc['rootRound'] > boundary
                 and uc['signer'] == seats[i - 1]['root'],
                 f'root {i} voted and signed a verified certificate after activation', str(node['vote']))


def installations(run, roster, proof, epoch, shard):
    r, rec = run.r, run.rec
    boundary = proof['activation']['activationRound']
    nodes = {}

    def live(i):
        view = rec.root_view(i)
        if view['activeEpoch'] != epoch or (view.get('switch') or {}).get('phase', 'running') != 'running':
            return
        vote = run.vote(i)
        if vote and vote > boundary:
            uc = rec.verified_uc(i, epoch, signer=rec.transport.root_node_id(i))
            if uc and uc['rootRound'] > boundary and uc['shardEpoch'] == shard:
                return dict(active=view['activeEpoch'], uc=uc, vote=vote)

    for i in run.members:
        nodes[i] = r.wait(f'root and shard {i} sign in the successor', lambda: live(i), 180)
        for key, command, number in (('trust', 'trust-base', epoch), ('conf', 'shard-conf', shard)):
            nodes[i][key] = json.loads(rec.fetch(f'root{i}', 'q3', command, '--root-rpc',
                                               rec.root_rpc, '--epoch', str(number)))
    check_installation(r, roster.seats, proof['members'], epoch, shard, boundary, nodes)
    return nodes


def check_election(r, before, after, result, assessment, evidence):
    a = after['lastAssessment']
    r.expect((after['rootEpoch'], after['shardEpoch']) ==
             (before['rootEpoch'] + 1, before['shardEpoch'] + 1)
             and a['mode'] == 'Routine' and a['resultId'] == result == assessment[1]
             and a['assignmentId'] == before['assignmentId'] and a['assignmentDigest'] == before['assignmentDigest']
             and (a['rootEpoch'], a['shardEpoch']) == (before['rootEpoch'], before['shardEpoch'])
             and a['evaluatedAt']['progress'] >= int(before['dueProgress'])
             and a['evaluatedAt']['ucTime'] >= int(before['dueTime']),
             'the first ordinary assessment of the recovered assignment reached both clocks and was acknowledged')
    governed.check_decision(r, before, after, assessment, evidence, payee_only=True)


def check_payees(r, old, new, requested):
    # Recovery restores K and leaves the first nomination staged for the next election.
    r.expect(requested.keys() <= old.keys() and all(old[i] != value for i, value in requested.items())
             and new == old | requested, 'the successor installs exactly the staged payees',
             f'previous={old}, requested={requested}, installed={new}')


def follow_up(run, shard):
    r, rec, ev = run.r, run.rec, run.ev
    previous = history(run, ev / 'utb-history.cbor', 3)
    before = r.wait('the participant sees the recovered assignment', lambda: q if (
        (q := governed.quality(r))['acknowledged'] and q['caughtUp'] and q['rootEpoch'] == 3) else None, 180)
    custody = run.custody_state()
    r.expect(before['shardEpoch'] == shard and custody['openOutput'] == ZERO,
             'the recovered assignment is installed before the ordinary election')
    payments = [payment(run, 'before-election', 3, shard)]

    # Keep the ordinary handover at the ordering boundary until the second payment certifies.
    for marker in run.markers:
        marker.touch(exist_ok=False)
        run.created.append(marker)
    run.mark('second-handoff-hold-set')
    payee = governed.election_work(r, 1, ev / 'second-payee.log')
    run.held_successor(1, run.transport, run.election_wait, since=run.times['second-handoff-hold-set'])
    result = run.word(VR_REGISTRY, 'openOutput()').lower()
    r.expect(result != ZERO, 'the ordinary election has a staged result')
    payments.append(payment(run, 'during-handover', 3, shard))
    for marker in run.created:
        marker.unlink()
    run.created.clear()
    run.mark('second-handoff-released')

    after = r.wait('the ordinary successor is acknowledged', lambda: q if (
        (q := governed.quality(r))['acknowledged'] and q['caughtUp'] and q['rootEpoch'] == 4) else None,
        420, every=3)
    roster = vr_weighted_roster.Rehearsal(r)
    proof = roster.certified_roster('second-handover', 4, roster.shard_config(4))
    at = {'blockHash': proof['certifiedState']['blockHash'], 'requireCanonical': True}

    def read(address, signature, *args):
        data = r.cast_run('calldata', signature, *args)
        return r.ureth(1, 'eth_call', [{'to': address, 'data': data}, at])

    decoded = json.loads(r.cast_run('abi-decode', governed.ASSESSMENT, read(VR_REGISTRY, 'lastAssessment()'), '--json'))
    exists, assessment, evidence = decoded['data'] if isinstance(decoded, dict) else decoded
    r.expect(exists and proof['result'] == result, 'the certified block carries the staged assessment and Ack')
    check_election(r, before, after, result, assessment, evidence)

    def payees(assignment):
        result = {}
        for index in range(len(run.members)):
            seat = read(rec.deployment['custody'], 'assignmentSeat(bytes32,uint256)', assignment, str(index))
            words = rewards_check.words(seat)
            result[words[0]] = rewards_check.addr_of(words[6])
        return result

    requested = {run.idents[max(run.members)]: run.first_payee, run.idents[1]: payee}
    old_payees = payees(custody['lastAckedAssignment'])
    new_payees = payees(proof['assignment'])
    check_payees(r, old_payees, new_payees, requested)
    nodes = installations(run, roster, proof, 4, shard + 1)
    payments.append(payment(run, 'after-handover', 4, shard + 1))
    bundle = ev / 'utb-history-4.cbor'

    def extended():
        status, body = r.utb_page('from=1&maxEntries=64')
        if status == 200 and body:
            bundle.write_bytes(body)
            return history(run, bundle, 4)

    current = r.wait('the signed history reaches the successor', extended, 300)
    check_extension(previous, current)
    r.say(f'  signed history through epoch 4: {current}')
    (ev / 'second-handover.json').write_text(json.dumps(dict(
        before=before, after=after, assessment=assessment, evidence=evidence, nodes=nodes,
        payments=payments, previous=previous, current=current, oldPayees=old_payees,
        requestedPayees=requested, newPayees=new_payees), indent=2))
    return proof['rootTrust'], shard + 1
