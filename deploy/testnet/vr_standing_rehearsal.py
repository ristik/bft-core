"""The silent-successor case (#1509) on a chain with a validator registry."""
import json

import handoff_ops
import utb_protocol
from vr_recover import Recovery, assert_ack_child, certified_freeze_parent

REGISTRY = '0xff00000000000000000000000000000000000003'
ZERO = '0x' + '00' * 32
PROFILE = utb_protocol.PROFILES[utb_protocol.GOVERNED_GENESIS]


def run(r):
    """Use a fresh private rehearsal generation."""
    network = r.gen / 'network'
    manifest = json.loads((network / utb_protocol.MANIFEST).read_text())['derived']
    r.expect((r.manifest.get('pos') or {}).get('profile') == 'vr-pos16'
             and manifest.get('protocolRevision') == utb_protocol.TUPLES[utb_protocol.GOVERNED_GENESIS][0] and manifest.get('quorumProfile') == PROFILE,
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
    service = f'root{silent}'
    try:
        r.compose('stop', service)
        r.expect(r.q3_status(silent, transport) is None, 'the silent successor has stopped answering')

        target = root_epoch + 1
        activation = r.wait(f'the verified activation of epoch {target}',
                            lambda: recovery.activation_record(observer, target), election_wait)
        silent_id = transport.root_node_id(silent)
        r.expect(silent_id not in {signer['nodeId'] for signer in activation['commit']['signers']},
                 'the verified activation quorum excludes the silent root')
        parent = certified_freeze_parent(activation, target)
        frozen = r.wait('the certified frozen parent is served',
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
        r.compose('start', service)
