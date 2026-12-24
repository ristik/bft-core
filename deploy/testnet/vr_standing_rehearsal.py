"""The #1509 silent-successor and post-Abort cases on revision-4 VR/P85."""
import base64
import json

import handoff_ops
import utb_protocol
from vr_recover import Recovery, assert_ack_child, certified_freeze_parent

REGISTRY = '0xff00000000000000000000000000000000000003'
ZERO = '0x' + '00' * 32
PROFILE = utb_protocol.PROFILES[utb_protocol.GOVERNED_GENESIS]


def run(r, *, abort=False):
    """Use a fresh private rehearsal generation for each case."""
    network = r.gen / 'network'
    manifest = json.loads((network / utb_protocol.MANIFEST).read_text())['derived']
    r.expect((r.manifest.get('pos') or {}).get('profile') == 'vr-pos16'
             and manifest.get('protocolRevision') == 4 and manifest.get('quorumProfile') == PROFILE,
             f'the generation pins --vr-pos with {PROFILE}')
    recovery = Recovery(r, 1)
    transport = recovery.transport
    trust = r.previous_trust_base()
    weights, threshold = handoff_ops.incumbent_quorum(transport, transport.entities, trust)
    election_wait = 600 + (r.manifest.get('pos') or {}).get('cadence_seconds', 0)
    silent = max(weights)
    live = {i: weight for i, weight in weights.items() if i != silent}
    observer = min(live)
    root_epoch = json.loads(trust.read_text())['epoch']
    r.expect(sum(live.values()) >= threshold, 'the remaining weight meets the full incumbent quorum')
    r.expect(all(r.root_epoch(i, transport) == root_epoch for i in weights),
             'the rehearsal starts before the first handoff')
    old = r.wait('a verified incumbent shard certificate',
                 lambda: recovery.verified_uc(observer, epoch=root_epoch), 90)

    def word(address, signature):
        data = r.cast_run('calldata', signature)
        return r.ureth(observer, 'eth_call', [{'to': address, 'data': data}, 'latest'])

    r.expect(word(REGISTRY, 'openOutput()') == ZERO, 'no election has started before the minority stops')
    previous_result = word(REGISTRY, 'lastAcked()')
    context = handoff_ops.abort_context(transport, observer) if abort else None
    markers = [r.gen / f'validator{i}/root/vr-freeze.hold' for i in live] if abort else []
    r.expect(all(not marker.exists() for marker in markers), 'the rehearsal freeze markers are absent')
    created = []
    service = f'root{silent}'
    try:
        for marker in markers:
            marker.touch(exist_ok=False)
            created.append(marker)
        r.compose('stop', service)
        r.expect(r.q3_status(silent, transport) is None, 'the silent successor has stopped answering')
        retry = None
        if abort:
            retry = aborted_attempt(r, transport, observer, context, root_epoch, live, threshold, word, election_wait)
            for marker in created:
                marker.unlink()
            created.clear()

        target = root_epoch + 1
        activation = r.wait(f'the verified activation of epoch {target}',
                            lambda: recovery.activation_record(observer, target), election_wait)
        if retry:
            r.expect(activation['v3BodyId'].removeprefix('0x') == retry[1].removeprefix('0x'),
                     'the verified activation installs the retried body')
        silent_id = transport.root_node_id(silent)
        r.expect(silent_id not in {signer['nodeId'] for signer in activation['commit']['signers']},
                 'the verified activation quorum excludes the silent root')
        parent = certified_freeze_parent(activation, target)
        frozen = r.wait('the certified Freeze parent is served',
                        lambda: r.ureth(observer, 'eth_getBlockByHash', [parent, False]), 180)
        ack = r.wait('the direct acknowledgement child is certified with the minority still silent',
                     lambda: recovery.acknowledgement(observer, target, old['shardEpoch'] + 1, frozen), 300)
        assert_ack_child(r.expect, ack['block'], frozen)
        new_trust = json.loads(recovery.fetch(f'root{observer}', 'q3', 'trust-base', '--root-rpc',
                                             recovery.root_rpc, '--epoch', str(target)))
        roots = {m['nodeId'] for m in new_trust['rootNodes']}
        r.expect(roots == {transport.root_node_id(i) for i in weights},
                 'the new trust base keeps the full roster, including the silent successor')
        result = r.wait('VR acknowledges the result',
                        lambda: (rid := word(REGISTRY, 'lastAcked()')) and rid != previous_result and rid, 90)
        if retry:
            r.expect(result == retry[0], 'acknowledgement resolves the same result that was retried')
        assignment_domain = r.cast_run('keccak', 'unicity.p85.primary-assignment')
        assignment_id = r.cast_run('keccak', assignment_domain + result[2:])
        r.wait('custody acknowledges the same result',
               lambda: word(recovery.deployment['custody'], 'lastAckedAssignment()') == assignment_id, 90)
        r.expect(r.q3_status(silent, transport) is None, 'the successor stayed silent through acknowledgement')
        (r.evh() / 'standing-ack.json').write_text(json.dumps({
            'result': result, 'assignment': assignment_id, 'silentRoot': silent,
            'activation': activation, 'acknowledgement': ack,
        }, indent=2) + '\n')
    finally:
        for marker in created:
            marker.unlink(missing_ok=True)
        r.compose('start', service)


def aborted_attempt(r, transport, observer, context, epoch, weights, threshold, word, election_wait):
    def prepared(after=-1):
        staged = (r.q3_status(observer, transport) or {}).get('staged') or {}
        if staged.get('attempt') is None or staged['attempt'] <= after:
            return None
        target = {'network': context['network'], 'oldEpoch': epoch, 'attempt': staged['attempt'],
                  'predecessorBodyId': context['predecessor'], 'nextBodyId': staged['bodyId']}
        wire = target | {key: base64.b64encode(bytes.fromhex(target[key].removeprefix('0x'))).decode()
                         for key in ('predecessorBodyId', 'nextBodyId')}
        status, body = transport.post(observer, '/api/v1/handoff/abort/status', json.dumps(wire).encode())
        return target if status == 200 and json.loads(body)['state'] == 'pending' else None

    first = r.wait('the root certifies Prepare with the vrdev Freeze hold', prepared, election_wait)
    result = word(REGISTRY, 'openOutput()')
    r.expect(result and result != ZERO, 'Prepare froze a published result')
    before_abort = int(r.ureth(observer, 'eth_blockNumber'), 16)
    flags = ['--network', str(first['network']), '--old-epoch', str(epoch), '--attempt', str(first['attempt']),
             '--predecessor-body-id', '0x' + first['predecessorBodyId'].removeprefix('0x'),
             '--next-body-id', '0x' + first['nextBodyId'].removeprefix('0x'), '--timeout', '90s']
    output = []
    record, _ = handoff_ops.run_abort(r.gen, flags, weights, threshold, output.append)
    r.keep_redacted(r.evh() / 'standing-abort.log', '\n'.join(output) + '\n')
    r.expect(record, 'an incumbent quorum confirms the same Abort record')
    r.wait('the EVM advances again after Abort',
           lambda: int(r.ureth(observer, 'eth_blockNumber'), 16) > before_abort, 90, every=1)
    second = r.wait('a newer attempt certifies Prepare',
                    lambda: prepared(first['attempt']), 240, every=1)
    r.expect(second['nextBodyId'] != first['nextBodyId'] and word(REGISTRY, 'openOutput()') == result,
             'the newer Prepare binds a new body over the same standing-consent result')
    (r.evh() / 'standing-abort.json').write_text(json.dumps({
        'record': record, 'aborted': first, 'retried': second, 'result': result,
    }, indent=2) + '\n')
    return result, second['nextBodyId']
