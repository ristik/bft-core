"""Two consecutive admissions on the governed four-validator rehearsal."""
import json
import re

import checkpoint_live_gate
import handoff_ops
import utb_protocol
import vr_genesis
import vr_late_joiner
import vr_weighted_roster
from vr_contracts import VR_REGISTRY
from vr_exactk import word_hex, words
from vr_exactk_member import UNIT_WEI, root_threshold
from vr_recover import certified_freeze_parent


def require_profile(r):
    pos = r.manifest.get('pos') or {}
    if (not re.fullmatch(r'tn-(?:rehearsal-pos|regen13-rehearsal-pos-[0-9]+)', r.gen.name)
            or handoff_ops.compose_project(r.gen) != r.gen.name
            or r.n != 4 or pos.get('profile') != 'vr-pos16' or not r.ubft or not r.manual_vr_publication
            or (pos.get('cadence_rounds'), pos.get('cadence_seconds')) != (300, 600)
            or utb_protocol.generation_rule(r.manifest.get('utb') or {}) != utb_protocol.GOVERNED_GENESIS):
        raise ValueError('governed join requires the private four-validator rehearsal with manual publication')
    checkpoint_live_gate.require_private_gateway(r.gen, r)


def quorum_without(qc, trust, absent):
    """Recompute the committed quorum from the installed weights."""
    weights = {row['nodeId']: row['stake'] for row in trust['rootNodes']}
    signed = {row['nodeId']: row['weight'] for row in qc['signers']}
    threshold = trust['quorumThreshold']
    total = sum(signed.values())
    return (len(weights) == len(trust['rootNodes']) and len(signed) == len(qc['signers'])
            and qc['epoch'] == trust['epoch'] and qc['quorum']
            and absent in weights and absent not in signed
            and all(weights.get(node) == weight for node, weight in signed.items())
            and threshold == root_threshold(sum(weights.values())) == qc['threshold']
            and total == qc['signedTotal'] and threshold <= total)


def decisive_vote(qc, trust, voter, stopped):
    """The same committed QC would fall short without the tested voter."""
    if not quorum_without(qc, trust, stopped):
        return False
    return any(s['nodeId'] == voter and qc['signedTotal'] - s['weight'] < qc['threshold']
               for s in qc['signers'])


def check_vote(rec, epoch, trust, voter, index, directory, filename):
    r = rec.r
    stopped = rec.transport.root_node_id(index)
    outage = vr_weighted_roster.DepartureWatch(rec, index, directory / 'outage.jsonl', parts=('root',))
    outage.check(f'before stopping root{index}')
    rec.dc('stop', f'root{index}')
    try:
        offline = outage.stopped()

        def head(signer=None):
            uc = rec.verified_uc(1, epoch, signer=signer)
            code, data = rec.transport.post(1, '/api/v1/q3/signers', b'{}')
            if uc and code == 200 and uc['shardEpoch'] == epoch - 1:
                return dict(uc=uc, height=int(rec.block(uc['blockHash'])['number'], 16), qc=json.loads(data))

        before = r.wait(f'a certified head after root{index} stopped', head, 90)

        def advanced():
            now = head(voter)
            if (now and now['height'] > before['height'] and now['uc']['rootRound'] > before['uc']['rootRound']
                    and now['qc']['round'] > before['qc']['round'] and decisive_vote(now['qc'], trust, voter, stopped)):
                return now

        after = r.wait('a new certified block and a committed quorum that needs the tested root', advanced, 180)
        r.expect(outage.stopped() == offline, f'root{index} stayed stopped throughout the check')
    finally:
        rec.dc('start', f'root{index}')

    def caught_up():
        uc = rec.verified_uc(index, epoch, signer=stopped)
        if uc and uc['rootRound'] > after['uc']['rootRound'] and uc['shardEpoch'] == epoch - 1:
            return uc

    resumed = r.wait(f'root{index} catches up and signs a newer verified certificate', caught_up, 180)
    (directory / filename).write_text(json.dumps(dict(before=before, after=after, resumed=resumed,
                                                    voter=voter, stopped=stopped), indent=2))


def frozen_candidate(r, parent, predecessor):
    """Read the actual published result and its incumbent assignment at the certified Freeze parent."""
    at = {'blockHash': parent, 'requireCanonical': True}

    def call(data):
        return r.ureth(1, 'eth_call', [{'to': VR_REGISTRY, 'data': data}, at])

    assignment = r.cast_run('calldata', 'qualityAssignment()')
    before = call(assignment)
    r.expect(words(before)[1] == predecessor, 'the freeze parent still has the preceding root epoch')
    result = call(r.cast_run('calldata', 'openOutput()'))
    raw = words(call(r.cast_run('calldata', 'qualityOutput(bytes32)', result)))
    # qualityOutput returns (exists, result). Drop the flag and rebase the tuple
    # for checkLimits. The primary roster is the second of the three dynamic tails.
    r.expect(raw[:2] == [1, 64], 'the published quality output is available at the freeze parent')
    body = raw[2:]
    def limits(candidate):
        data = '0xf14627f2' + ''.join(word_hex(w)[2:] for w in [32, *candidate])
        return r.inner_reply('http://ureth1:8545', 'eth_call', [{'to': VR_REGISTRY, 'data': data}, at])

    r.expect(limits(body).get('result') == word_hex(1), 'the published candidate passes the registry limits')
    return body, limits, lambda: call(assignment) == before


def two_replacements(body):
    """Keep the original policy, weights and exact recovery. Change the last two primary seats only."""
    departures, primary, recovery = (offset // 32 for offset in body[60:63])
    if any(body[i] != 4 for i in (departures, primary, recovery)):
        raise ValueError('expected four incumbent seats and four departures')
    seats = [primary + 1 + 11 * i for i in range(4)]
    if (any(body[departures + 1:departures + 5]) or len({body[i + 2] for i in seats}) != 1
            or any(body[i] != body[recovery + 1 + 11 * j] for j, i in enumerate(seats))):
        raise ValueError('expected a retained equal-weight committee')
    trial = body.copy()
    for j, i in enumerate(seats[2:], 2):
        trial[departures + 1 + j] = 3  # GovernanceRemoval
        trial[i] = body[seats[-1]] + j - 1
        # The limits predicate uses the identity and the two node/key pairs.
        # These are distinct synthetic bindings for a read-only candidate.
        trial[i+4:i+8] = [value ^ (1 << 255) for value in body[i+4:i+8]]
    return trial


def bridge_refusal(r):
    import governed_rehearsal
    import vr_recover
    governed_rehearsal.require_bridge(r)
    rec = vr_recover.Recovery(r, 1)
    epoch = 2
    parent, _ = certified_freeze_parent(rec.activation_record(1, epoch), epoch)

    def state():
        roots = [r.root_epoch(i, rec.transport) for i in r.members()]
        assignment = r.view_text(VR_REGISTRY, 'lastAcked()(bytes32)')
        return roots, assignment

    before = state()
    r.expect(before[0] == [epoch] * 4, 'all four roots are in the bridge epoch', str(before[0]))
    body, limits, unchanged = frozen_candidate(r, parent, epoch - 1)
    trial = two_replacements(body)
    result = limits(trial)
    r.expect(result.get('result') == word_hex(0), 'two of four replacements refused by checkLimits', str(result))
    after = state()
    r.expect(unchanged() and before == after, 'the assignment and every root epoch stayed unchanged')
    (r.evidence / 'two-replacements.json').write_text(json.dumps({
        'parent': parent, 'before': before, 'after': after, 'distance': '16/16', 'limit': '1/2',
        'control': [word_hex(w) for w in body], 'trial': [word_hex(w) for w in trial], 'accepted': False,
    }, indent=2))


def check_excess(r, parent, predecessor, member, votes):
    """Try the full award against the same installed assignment as the actual second bid."""
    body, limits, unchanged = frozen_candidate(r, parent, predecessor)
    first = body[61] // 32
    seats = [first + 1 + 11 * i for i in range(body[first])]
    entrant, = [i for i in seats if body[i] == member['ident']]
    full = body[entrant + 10] // vr_genesis.QUALITY_VOTE_UNIT
    r.expect(body[entrant + 2:entrant + 4] == [votes, votes] and full == 2 * votes,
             'the second bid was awarded half its backed votes')

    # Twenty votes exceed the quarter cap, so load() rejects the snapshot
    # before the service margin is tested. Fifteen fits the cap but fails that margin.
    body[entrant + 2:entrant + 4] = [full, full]
    error = limits(body).get('error', {})
    r.expect(error.get('data') == r.cast_run('sig', 'InvalidSnapshot()'),
             'the registry rejects the full award as an invalid snapshot', str(error))
    body[entrant + 2:entrant + 4] = [15, 15]
    r.expect(limits(body).get('result') == word_hex(0), 'the registry refuses the fifteen-vote award')
    r.expect(unchanged(), 'the refusal left the assignment unchanged')


class GovernedJoin(vr_weighted_roster.Rehearsal):
    def poll_roster(self, label, node, want_member, departure=None):
        # seat() has enrolled the bidder. Replace the automatic participants with
        # the same operator calls, including the first joiner on the second ballot.
        r, rec = self.r, self.rec
        epoch = self.active()
        r.expect(epoch == node['index'] - 4, 'the bidder enrolled before the next handoff', str(epoch))
        extra = {m['index']: (m['ident'], m['home'], m['auth']) for m in [*self.joiners, node]}
        outputs = {}
        target = rec.participate_until(epoch, extra=extra, pods={i: 1 for i in extra}, seconds=960, outputs=outputs)
        (self.ev / f'publication-{target}.json').write_text(json.dumps(outputs, indent=2))
        r.expect(target == epoch + 1, 'the next election activates exactly one successor', str(target))
        j = node['index']
        if rec.root_view(j)['activeEpoch'] < target:
            vr_late_joiner.install_joiner_root(rec, j, r.gen / handoff_ops.JOINER_OVERRIDE, target)
        r.wait(f'joining root {j} installed epoch {target}', lambda: rec.root_view(j)['activeEpoch'] == target, 180)
        return super().poll_roster(label, node, want_member, departure)

    def admit(self, index, bond):
        r, rec = self.r, self.rec
        unit = vr_genesis.genesis_plan(r.gen)['pos']['bondUnit']
        votes = UNIT_WEI // int(unit)
        # The governed policy tries 200, 150 and 100 UCT. With five incumbents
        # the first two awards fail the service margin for a new seat.
        epoch = self.seat(index, bond, votes)
        member = self.joiners[-1]
        r.expect(member['index'] == index and epoch == index - 3, 'the expected joiner took the next seat')
        if index == 6:
            parent = certified_freeze_parent(rec.activation_record(1, epoch), epoch)
            check_excess(r, parent, epoch - 1, member, votes)
        status = r.wait('the installed stake is visible to the operator',
                        lambda: (s if (s := rec.status(1, member['home'], member['auth'])).get('member') else None), 120)
        stake = status['stake']
        r.expect(stake['live'] == str(bond) and stake['installed']['weight'] == votes,
                 'the full bond backs the awarded votes', str(stake))
        weights = [m['weight'] for m in self.seats]
        r.expect(4 * max(weights) <= sum(weights), 'every installed weight is at most one quarter of the total')
        rec.wait_for_signed_round(index, epoch, epoch - 1, rec.auth_status(index), 'the new shard validator signs')
        r.wait('all seated roots certify in the successor epoch',
               lambda: all(r.root_epoch(i, rec.transport) == epoch for i in range(1, index + 1)), 180)
        (self.ev / f'stake-{index}.json').write_text(json.dumps(stake, indent=2))
        return epoch

    def run(self):
        self.r.expect(self.active() == 1 and len(self.seats) == 4, 'four genesis voters before the first election')
        epoch = self.admit(5, UNIT_WEI)
        trust = json.loads((self.ev / 'seated-5.json').read_text())['rootTrust']
        check_vote(self.rec, epoch, trust, self.joiners[0]['root'], 2, self.ev, 'joiner-vote.json')
        self.admit(6, 2 * UNIT_WEI)


def run(r):
    require_profile(r)
    GovernedJoin(r).run()
