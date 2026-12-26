import concurrent.futures
from contextlib import redirect_stdout
import hashlib
import io
import re
import http.client
import http.server
import shutil
import sys
import json
import os
import subprocess
from pathlib import Path
import tempfile
import unittest.mock
import threading
import time
import unittest
from unittest.mock import Mock, patch

import docker_guard
import gateway
import operator_rpc
import generate
import vr_genesis
import utb_protocol
import pos
import metrics_relay
import handoff_ops
import handoff
import observe
import joiner
import pos_join
import root_keys
import pos_sample
import pos_crash


def utb_manifest(revision, codec, genesis_entry, profile=None, network=3, root='0x' + '12' * 32):
    """A UTB manifest fixture whose protocolConfigId is the identity of the tuple it names (utb_protocol.manifest_pin checks the two together)."""
    pin = utb_protocol.config_id(revision, network, root, 2, codec, profile)
    derived = {'protocolRevision': revision, 'voteCodec': codec, 'signingScheme': 2, 'protocolConfigId': pin, 'utbGenesisEntryId': genesis_entry,
               'rootGenesisId': root}
    if profile:
        derived['quorumProfile'] = profile
    return pin, {'inputs': {'networkId': network}, 'derived': derived}


def strip_follow(svc):
    """The joiner's shard service without its --follow-source pair (the one flag a joiner has and a genesis validator has not), and that pair's value."""
    import copy as _copy
    svc=_copy.deepcopy(svc); entry=svc['entrypoint']
    if '--follow-source' not in entry: return svc,None
    at=entry.index('--follow-source'); value=entry[at+1]; del entry[at:at+2]
    return svc,value

class FakeRelay:
    chain_id = 70

    def __init__(self): self.calls=[]; self.max_bytes=[]; self.too_large=False
    def call(self, method, params, max_bytes=None):
        self.calls.append((method,params)); self.max_bytes.append(max_bytes)
        if self.too_large: raise gateway.ResponseTooLarge('over')
        return {'jsonrpc':'2.0','id':1,'result':'0x1'}

class LaneKeysAreNotInherited(unittest.TestCase):
    def test_the_plan_key_variables_never_reach_the_deployment_environment(self):
        with patch.dict(os.environ, {'P85_PLAN_OWNER_KEYS': '/x', 'P85_PLAN_WITHDRAWAL_KEYS': '/y', 'P85_PLAN_KEEP': '1', 'P85_CHAIN_ID': '7'}):
            env = pos.clean_environ()
        self.assertNotIn('P85_PLAN_OWNER_KEYS', env)
        self.assertNotIn('P85_PLAN_WITHDRAWAL_KEYS', env)
        self.assertEqual((env['P85_PLAN_KEEP'], env['P85_CHAIN_ID']), ('1', '7'))

    def test_the_plan_subprocess_gets_the_cleaned_environment(self):
        with tempfile.TemporaryDirectory() as tmp:
            genesis=pos.Genesis(Path(tmp)/'work','ubft',tmp,generate.REPO,'tn-x',1,(1,2))
            tb,conf=Path(tmp)/'tb.json',Path(tmp)/'conf.json'
            tb.write_text(json.dumps({'rootNodes':[{'nodeId':'r1','sigKey':'k1'},{'nodeId':'r2','sigKey':'k2'}]}))
            conf.write_text(json.dumps({'validators':[{'nodeId':'e1','sigKey':'q1'},{'nodeId':'e2','sigKey':'q2'}]}))
            seen=[]
            real=subprocess.check_output
            def spy(cmd,**kw):
                seen.append(kw.get('env'))
                return real(cmd,**kw)
            with patch.dict(os.environ,{'P85_PLAN_OWNER_KEYS':'/x','P85_PLAN_PAYEE_KEYS':'/y','P85_CAST':'cast'}), patch.object(pos.subprocess,'check_output',spy):
                genesis.plan(tb,conf)
            self.assertEqual(len(seen),1)
            self.assertIsNotNone(seen[0],'the plan script inherited os.environ (no env= given)')
            self.assertFalse([k for k in seen[0] if k.startswith('P85_PLAN_') and k.endswith('KEYS')])
            self.assertEqual(seen[0].get('P85_CAST'),'cast')


class PortOffset(unittest.TestCase):
    """--port-offset (the lane slot scheme, scripts/lib/lane-slot.sh): host-published ports shift together, the default is 8545/8088/9090."""
    def test_published_ports(self):
        self.assertEqual(generate.HOST_PORTS,{'rpc':8545,'faucet':8088,'prometheus':9090})
        self.assertEqual(generate.check_port_offset(0),0); self.assertEqual(generate.check_port_offset(1000),1000)
    def test_refuses_bad_offsets(self):
        for bad in (-1,20001,60000):
            with self.assertRaises(SystemExit): generate.check_port_offset(bad)


class ChurnBudget(unittest.TestCase):
    def test_the_generated_evm_configuration_commits_the_testnet_churn_budget(self):
        params=dict(item.split('=',1) for item in generate.evm_partition_params(1337).split(','))
        self.assertEqual(params,{'proof_type':'exec','chain_id':'1337','continuity_max_distance':'1/2'})
        num,den=params['continuity_max_distance'].split('/')
        self.assertEqual((int(num),int(den)),(1,2))
    def test_the_generator_passes_exactly_those_params_to_shard_conf_generate(self):
        source=(generate.HERE/'generate.py').read_text()
        self.assertEqual(source.count("evm_partition_params(a.chain_id)"),1)
        self.assertNotIn("f'proof_type=exec,chain_id=",source.split('def main')[1])

class BlockInterval(unittest.TestCase):
    """bft-core#1167: the package paces the EVM shard to one block every 10 s by default, with a T2 that covers it; a fast package (the lanes) is the earlier one."""
    images={k:'sha256:'+'a'*64 for k in ['node','rpc','guard','signer']}
    def topo(self,n,**kw):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'tn-fixture';out.mkdir()
            return generate.topology(out,n,{'root':['r%d'%i for i in range(n)],'evm':['e%d'%i for i in range(n)]},self.images,'captcha',**kw)
    def test_the_default_is_ten_seconds_and_t2_covers_it(self):
        self.assertEqual(generate.BLOCK_INTERVAL_MS,10000)
        self.assertEqual(generate.t2_for_block_interval(10000),20000)
        self.assertGreaterEqual(generate.t2_for_block_interval(10000),generate.min_t2_ms(10000))
        self.assertEqual(generate.t2_for_block_interval(0),5000,'without an interval the T2 is the one every lane runs')
        for ms in (1,500,1000,2000,3000,5000,7000,10000,30000,60000):
            t2=generate.t2_for_block_interval(ms)
            # the rule shard-node run enforces (shardnode.CheckBlockInterval): T2 >= interval + min(T2/2, 5 s) + one root round
            self.assertGreaterEqual(t2,ms+min(t2//2,generate.FOLLOWER_AWAIT_CAP_MS)+generate.ROOT_BLOCK_RATE_MS,ms)
        with self.assertRaises(ValueError): generate.t2_for_block_interval(-1)
    def test_every_shard_node_carries_the_interval(self):
        cfg=self.topo(4,block_interval_ms=10000)
        for i in range(1,5):
            shard=cfg['services']['shard%d'%i]['entrypoint']
            self.assertEqual(shard[shard.index('--target-block-interval')+1],'10000ms')
        for name,svc in cfg['services'].items():
            if not name.startswith('shard'): self.assertNotIn('--target-block-interval',svc['entrypoint'],name)
    def test_a_fast_package_has_no_interval_flag(self):
        self.assertEqual(self.topo(4,block_interval_ms=0),self.topo(4),'0 is exactly the package without pacing')
        self.assertFalse(any('--target-block-interval' in svc['entrypoint'] for svc in self.topo(4)['services'].values()))
    def test_a_joiner_entity_gets_the_interval(self):
        four=self.topo(4,block_interval_ms=10000,require_certified_block_interval=True)
        flag='--require-certified-block-interval-v1'
        self.assertIn(flag,four['services']['shard1']['entrypoint'])
        self.assertNotIn(flag,self.topo(4)['services']['shard1']['entrypoint'])
        got=joiner.joiner_services(four,5,'r4','e4')
        shard=got['shard5']['entrypoint']
        self.assertEqual(shard[shard.index('--target-block-interval')+1],'10000ms')
        self.assertIn(flag,shard)
class ElectionParticipants(unittest.TestCase):
    def test_only_the_disposable_bridge_changes_one_payee_per_handoff(self):
        import governed_rehearsal as stage
        import rehearse
        r = object.__new__(rehearse.Rehearsal)
        r.n, r.chain_id, r.target = 4, 31337, 2
        r.manifest = {'pos': {'profile': 'vr-pos16'}, 'utb': {'protocol_revision': 5,
                      'protocol_config_id': 'pin', 'quorum_profile': 'D3-checkpoint-quality-v1'}}
        r.say, r.keep_redacted, r.check_compose_protocol = Mock(), Mock(), Mock()
        r.evh = Mock(return_value=Path('fixture'))
        status = {'profile': 1, 'rootEpoch': 1, 'acknowledged': True, 'caughtUp': True}
        with patch.object(handoff_ops, 'compose_project', return_value='tn-bridge-pos'), \
                patch.object(stage, 'quality', return_value=status), patch.object(stage.vr_recover, 'Recovery') as rec:
            rotate = rec.return_value.rotate_genesis_payee
            rotate.return_value = subprocess.CompletedProcess([], 0, 'rotated', '')
            r.gen = Path('/srv/tn-public')
            with self.assertRaisesRegex(ValueError, 'disposable'):
                r.vr_bridge_rotate()
            r.gen = Path('/srv/tn-bridge-pos')
            status['profile'] = 2
            with self.assertRaisesRegex(rehearse.Failure, 'previous bridge epoch'):
                r.vr_bridge_rotate()
            rotate.assert_not_called()
            status['profile'] = 1
            r.vr_bridge_rotate()
            r.target = 3
            with self.assertRaisesRegex(rehearse.Failure, 'previous bridge epoch'):
                r.vr_bridge_rotate()
            status['rootEpoch'] = 2
            r.vr_bridge_rotate()
            self.assertEqual([call.args[0] for call in rotate.call_args_list], [1, 2])

    def test_governed_payee_change_mounts_the_transport_file_read_only(self):
        import vr_recover
        with tempfile.TemporaryDirectory() as tmp:
            gen = Path(tmp)
            home = gen / 'operator'
            home.mkdir()
            (home / 'validator.json').write_text('{"id": 3}')
            rec = object.__new__(vr_recover.Recovery)
            rec.gen, rec.home, rec.cli = gen, Mock(return_value=home), Mock()
            rec.rotate_genesis_payee(2, 'payee')
            self.assertEqual(json.loads((home / 'validator.json').read_text()),
                             {'id': 3, 'evmTransportKeys': 'evm-node/keys.json'})
            rec.cli.assert_called_once_with(2, home, 'validator', 'rotate', '--new-payee', 'payee', '--wait', '90s',
                mounts=[(gen/'validator2/auth', '/home/authority:ro'), (gen/'validator2/evm/keys.json', '/home/evm-node/keys.json:ro')])

    def test_bridge_rehearsal_waits_for_every_root_and_refuses_a_missed_epoch(self):
        import rehearse
        r = object.__new__(rehearse.Rehearsal)
        r.manifest = {'pos': {'profile': 'vr-pos16', 'cadence_seconds': 600}}
        r.n, r.target, r.gen = 4, 2, Path('fixture')
        r.say = Mock()
        with patch.object(handoff_ops, 'DockerTransport'), patch.object(rehearse.time, 'sleep') as sleep:
            r.root_epoch = Mock(side_effect=[1, 2, None, 2, 2, 2, 2, 2])
            r.vr_wait_epoch()
            sleep.assert_called_once()
            r.root_epoch = Mock(side_effect=[2, 2, 3, 2])
            with self.assertRaisesRegex(rehearse.Failure, 'epoch 2'):
                r.vr_wait_epoch()

    def test_vr_pos_starts_one_isolated_participant_per_validator(self):
        images = {name: 'sha256:' + 'a' * 64 for name in ('node', 'rpc', 'guard', 'signer')}
        ids = {'root': [f'r{i}' for i in range(4)], 'evm': [f'e{i}' for i in range(4)]}
        services = generate.topology(Path('tn-fixture'), 4, ids, images, 'captcha', vr_pos=True)['services']
        self.assertEqual({name for name in services if name.startswith('participant')}, {f'participant{i}' for i in range(1, 5)})
        for i in range(1, 5):
            participant = services[f'participant{i}']
            self.assertEqual(participant['network_mode'], f'service:pod{i}')
            self.assertEqual(participant['restart'], 'unless-stopped')
            self.assertEqual(participant['volumes'], [f'./validator{i}/participant:/participant',
                             f'./validator{i}/auth:/participant/authority:ro', './manifest.json:/generation.json:ro', './network:/network:ro'])
            self.assertEqual(set(participant['depends_on']), {f'{role}{i}' for role in ('root', 'authority', 'ureth')})
        poa = generate.topology(Path('tn-fixture'), 4, ids, images, 'captcha')['services']
        self.assertFalse(any(name.startswith('participant') for name in poa))

    def test_a_revision_5_authority_pins_its_standing_policy_at_start(self):
        images = {name: 'sha256:' + 'a' * 64 for name in ('node', 'rpc', 'guard', 'signer')}
        ids = {'root': [f'r{i}' for i in range(4)], 'evm': [f'e{i}' for i in range(4)]}
        for standing in (False, True):
            services = generate.topology(Path('tn-fixture'), 4, ids, images, 'captcha', vr_pos=True, vr_standing=standing)['services']
            for i in range(1, 5):
                entry = services[f'authority{i}']['entrypoint']
                if standing:
                    self.assertEqual(entry[entry.index('--registration-policy') + 1], '/authority/registration-policy.json')
                else:
                    self.assertNotIn('--registration-policy', entry)

    def test_the_shard_container_sees_only_the_authority_client_endpoint(self):
        # #1554 review: the operator socket and credential authorize registrations and standing consent; the shard node must not reach them
        images = {name: 'sha256:' + 'a' * 64 for name in ('node', 'rpc', 'guard', 'signer')}
        ids = {'root': [f'r{i}' for i in range(4)], 'evm': [f'e{i}' for i in range(4)]}
        for vr_pos in (False, True):
            services = generate.topology(Path('tn-fixture'), 4, ids, images, 'captcha', vr_pos=vr_pos, vr_standing=vr_pos)['services']
            for i in range(1, 5):
                shard, authority = services[f'shard{i}'], services[f'authority{i}']
                into = {m.split(':')[1]: m for m in shard['volumes']}
                # the client directory is the shard's own (writable: it withdraws its note there), and in VR mode it leaves the note that it can
                # vote in the possession-proof directory, the one the root reads (cli shardReplayedPaths: "pop" beside "client")
                self.assertEqual(into.get('/authority/client'), f'./validator{i}/auth/client:/authority/client')
                if vr_pos:
                    self.assertEqual(into.get('/authority/pop'), f'./validator{i}/auth/pop:/authority/pop')
                    root_pop = {m.split(':')[1]: m.split(':')[0] for m in services[f'root{i}']['volumes']}['/pop']
                    self.assertEqual(root_pop, into['/authority/pop'].split(':')[0], 'the root reads the note where the shard writes it')
                else:
                    self.assertNotIn('/authority/pop', into)
                self.assertFalse([m for m in shard['volumes'] if m.endswith(':ro') and m.split(':')[1].startswith('/authority')],
                                 'the shard node can write its note')
                self.assertNotIn('/authority', into, 'the authority directory itself is not mounted in the shard container')
                self.assertEqual({m.split(':')[0] for m in shard['volumes'] if m.split(':')[1].startswith('/authority')},
                                 {f'./validator{i}/auth/client'} | ({f'./validator{i}/auth/pop'} if vr_pos else set()))
                entry = shard['entrypoint']
                self.assertEqual(entry[entry.index('--signing-authority-socket') + 1], '/authority/client/client.sock')
                self.assertEqual(entry[entry.index('--signing-authority-credential') + 1], '/authority/client/client.cred')
                self.assertFalse([a for a in entry if 'operator' in a])
                # the authority keeps its operator endpoint and credential outside the directory the shard mounts
                auth_entry = authority['entrypoint']
                for flag in ('--operator-socket', '--operator-credential'):
                    self.assertFalse(auth_entry[auth_entry.index(flag) + 1].startswith('/authority/client/'), flag)
                self.assertEqual(auth_entry[auth_entry.index('--client-socket') + 1], '/authority/client/client.sock')
                if vr_pos:
                    self.assertFalse(auth_entry[auth_entry.index('--pop-socket') + 1].startswith('/authority/client/'))

    def test_the_standing_policy_is_the_shape_the_authority_reads(self):
        # cli/ubft/cmd/validator_authority.go registrationPolicyFile (strict JSON: an unknown or misspelled key is refused there)
        requests = {'offers': [{'id': 2, 'owner': '0x' + 'aa' * 20, 'custodyGeneration': 1, 'version': 1, 'nonce': 0, 'action': 1,
                                'rootNodeID': 'r2', 'rootKey': '0x02' + '11' * 32, 'evmNodeID': 'e2', 'evmKey': '0x03' + '22' * 32,
                                'payee': '0x' + 'bb' * 20, 'digest': '0x' + '33' * 32},
                               {'id': 3, 'owner': '0x' + 'cc' * 20, 'custodyGeneration': 1, 'version': 1, 'nonce': 0, 'action': 1,
                                'rootNodeID': 'r3', 'rootKey': '0x02' + '44' * 32, 'evmNodeID': 'e3', 'evmKey': '0x03' + '55' * 32,
                                'payee': '0x' + 'dd' * 20, 'digest': '0x' + '66' * 32}]}
        mine = vr_genesis.standing_authorizations(requests, 'e3')
        self.assertEqual(mine, [{'action': 'enroll', 'owner': '0x' + 'cc' * 20, 'id': 3, 'custodyGeneration': 1, 'version': 1, 'nonce': 0,
                                 'rootNodeId': 'r3', 'rootKey': '0x02' + '44' * 32, 'payee': '0x' + 'dd' * 20}])
        policy = vr_genesis.standing_policy('tn-x', 77, 3, '0x' + '77' * 32, '0x' + 'c1' * 20, '0x' + 'e1' * 20, mine)
        self.assertEqual(set(policy), {'network', 'chainId', 'registry', 'authorized', 'standing'})
        self.assertEqual(policy['network'], vr_genesis.dev_network_word('tn-x'))
        self.assertEqual((policy['chainId'], policy['registry'], policy['authorized']), (77, vr_genesis.VR, []))
        self.assertEqual(policy['standing'], {'rootNetwork': 3, 'rootGenesis': '0x' + '77' * 32, 'custody': '0x' + 'c1' * 20,
                                              'election': '0x' + 'e1' * 20, 'authorized': mine})
        self.assertEqual(vr_genesis.standing_authorizations(requests, 'e9'), [])

    def test_funders_are_distinct_and_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for i in (1, 2):
                (root / f'validator{i}').mkdir()
            keys = [{'address': f'0x{i:040x}', 'privateKey': f'0x{i:064x}'} for i in (1, 2)]
            alloc = generate.participant_alloc(root, 2, iter(keys).__next__)
            for i, key in enumerate(keys, 1):
                self.assertEqual(alloc[key['address']]['balance'], str(generate.PARTICIPANT_GAS_WEI))
                account = root / f'validator{i}/participant/operator/payer.key'
                self.assertEqual(account.stat().st_mode & 0o777, 0o600)
                self.assertEqual(account.read_text().strip(), key['privateKey'])


class B1Layout(unittest.TestCase):
    def test_the_package_is_on_the_single_b1_layout(self):
        source=(generate.HERE/'generate.py').read_text()
        self.assertNotIn('registry-layout',source)
        self.assertEqual(source.count("'--b1-profile'"),3)   # the genesis, the PoS profile's reconciling genesis, and the shard nodes: one profile is the source of all
        self.assertEqual(generate.ureth_flags_of('x\nureth flags: --unicity.a 1 --unicity.b 0xab\ny\n'),['--unicity.a','1','--unicity.b','0xab'])
        for bad in ('', 'ureth flags:\n', 'ureth flags: --a\nureth flags: --b\n'):
            with self.assertRaises(ValueError): generate.ureth_flags_of(bad)
    def test_the_genesis_carries_the_profile_gas_limit_and_the_funding(self):
        g=generate.funded_base_genesis(1337,60000000,{'ab':{'balance':'0x1'}},'cd'*32)
        self.assertEqual((g['config']['chainId'],int(g['gasLimit'],16),g['alloc'],g['extraData']),(1337,60000000,{'ab':{'balance':'0x1'}},'0x'+'cd'*32))
    def test_the_workflow_builds_the_pinned_source_and_the_verifier(self):
        workflow=(generate.REPO/'.github/workflows/testnet-package.yml').read_text()
        # the pinned checkouts come from pins.json itself (a pin bump is one file, #1075): no SHA is repeated in the workflow
        self.assertIn("json.load(open('deploy/testnet/pins.json'))",workflow)
        self.assertIsNone(re.search(r'ref: [0-9a-f]{40}',workflow))
        for out,path in (('bft','pinned-bft'),('aggregator_go','pinned-aggregator-go'),('vr_contracts','pinned-contracts')):
            self.assertRegex(workflow,r'ref: \$\{\{ steps\.pins\.outputs\.%s \}\}\s+path: %s'%(out,path))
        self.assertIn('./scripts/b1genesis',workflow)
        self.assertIn('--pos-contracts pinned-contracts',workflow)
        self.assertIn('--governed-genesis --quality-profile 1', workflow)
        self.assertNotIn('--successor-derivation', workflow)
        self.assertNotIn('vr-hook-pos16-independent.json', workflow)
        self.assertIn('--vr-fresh-measurement deploy/testnet/measurements/vr-hook-pos16-standing-independent.json', workflow)
    def test_every_pins_workflow_builds_dnb_tool_from_the_node_pin(self):
        # #1075: the bridge image's dnb-tool comes from the same bft checkout as the nodes (an older one cannot read their archive layout)
        for name in ('testnet-bridge.yml','testnet-bridge-pos.yml'):
            workflow=(generate.REPO/'.github/workflows'/name).read_text()
            for line in workflow.splitlines():
                if 'build-bridge-image.py' in line and 'run:' in line:
                    self.assertIn('--bft-source pinned-bft',line,name)
        source=(Path(__file__).parent/'bridge/build-bridge-image.py').read_text()
        self.assertIn("NODE_PINS['bft'] if name == 'bft'",source)
        self.assertNotIn("rev-parse', '--show-toplevel'",source)   # not the package's own checkout any more
    def test_the_tools_refuse_a_bridge_image_built_for_another_bft(self):
        import importlib.util
        spec=importlib.util.spec_from_file_location('deploy_bridge',Path(__file__).parent/'bridge/deploy_bridge.py'); ov=importlib.util.module_from_spec(spec); spec.loader.exec_module(ov)
        image='sha256:'+'a'*64
        self.assertEqual(ov.bridge_image({'sources':{'bft':'f'*40},'images':{'bridge':image}},{'bft':'f'*40}),image)
        for record in ({'sources':{'bft':'e'*40},'images':{'bridge':image}},{'images':{'bridge':image}},{'sources':{'bft':'f'*40},'images':{'bridge':'tnops-bridge:verified'}}):
            with self.assertRaises(SystemExit) as e: ov.bridge_image(record,{'bft':'f'*40})
            self.assertRegex(str(e.exception),'bridge image|dnb-tool was built')
    def test_the_pinned_ubft_must_accept_every_generated_flag(self):
        import ubft_flags
        compose={'services':{'root1':{'entrypoint':['ubft','root-node','run','--home','/state','--address=/ip4/0.0.0.0/tcp/8000']},
                             'shard1':{'entrypoint':['ubft','shard-node','run','--archive-public-reads','--follow-source','/dns4/x']},
                             'rpc':{'entrypoint':['python3','-u','gateway.py','--not-ubft']},
                             'auth':{'entrypoint':['/usr/local/bin/ubft','signing-authority','run','--socket','/a']}}}
        self.assertEqual(ubft_flags.invocations(compose),{('root-node','run'):{'--home','--address'},('shard-node','run'):{'--archive-public-reads','--follow-source'},
                                                          ('signing-authority','run'):{'--socket'}})
        # a stand-in for cobra: `ubft <path> <flags> --help` parses every flag first and fails on an unknown one, hidden flags included
        known={('root-node','run'):{'--home','--address'},('shard-node','run'):{'--follow-source'},('signing-authority','run'):{'--socket'}}
        def runner(cmd,**kw):
            words=cmd[1:-1]; path=tuple(w for w in words if not w.startswith('-') and words.index(w)<2)
            bad=[w.split('=',1)[0] for w in words if w.startswith('--') and w.split('=',1)[0] not in known[path]]
            return subprocess.CompletedProcess(cmd,1 if bad else 0,'' if bad else 'Usage: ...','Error: unknown flag: '+bad[0] if bad else '')
        self.assertEqual(ubft_flags.check('/x/ubft',[compose,compose],runner=runner),['ubft shard-node run: Error: unknown flag: --archive-public-reads'])   # an older ubft; said once
        known[('shard-node','run')].add('--archive-public-reads')
        self.assertEqual(ubft_flags.check('/x/ubft',[compose],runner=runner),[])
        self.assertIn('flags_ok(generation)',(Path(__file__).parent/'validate-generation.py').read_text())   # CI runs it on every generation it makes
    def test_the_topology_follows_the_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'tn-fixture';out.mkdir()
            images={k:'sha256:'+'a'*64 for k in ['node','rpc','guard','signer']}
            cfg=generate.topology(out,3,{'root':['r%d'%i for i in range(3)],'evm':['e%d'%i for i in range(3)]},images,'captcha',['--unicity.network-id','3'],123456)
            for i in (1,2,3):
                svc=cfg['services']
                # #1321: the profile's vector, then the fee collector, the builder's gas limit and the persistence threshold (vr_genesis.ureth_runtime_flags)
                self.assertEqual(svc['ureth%d'%i]['entrypoint'][-5:],['--unicity.network-id','3','--unicity.fee-collector='+generate.FEE,
                                 '--builder.gaslimit=123456','--engine.persistence-threshold=64'])
                shard=svc['shard%d'%i]['entrypoint']
                self.assertEqual(shard[shard.index('--b1-profile')+1],'/network/b1-profile.json')
                self.assertIn('--q3-lane',shard);self.assertNotIn('--registry-layout',shard)
                root=svc['root%d'%i]['entrypoint']
                self.assertIn('--q3-lane',root);self.assertIn('--b1-registry',root);self.assertEqual(root[root.index('--genesis-identities')+1],'/network/genesis-identities.json')

class ImageTags(unittest.TestCase):
    """bft-core#1092: images are tagged per pin and per ID, a tag is never moved, and nothing the package records or runs names an image by a tag."""
    ID='sha256:'+'ab'*32; OTHER='sha256:'+'cd'*32
    def test_mutable_images_are_found(self):
        import imagetag
        compose={'services':{'a':{'image':self.ID},'b':{'image':'mongo:7.0.45@sha256:'+'1'*64},'c':{'image':'tnops-node:verified'},
                             'd':{'image':'prom/prometheus:v3.2.1'},'e':{'entrypoint':['x']}}}
        self.assertEqual(imagetag.mutable_images(compose),['c','d'])
        self.assertEqual(imagetag.immutable_tag('node','92ed0ce8c1ab',self.ID),'tnops-node:92ed0ce8c1ab-'+'ab'*6)
    def test_generate_refuses_a_compose_with_a_tag(self):
        with self.assertRaises(SystemExit) as e: generate.immutable({'services':{'rpc':{'image':'tnops-rpc:verified'},'root1':{'image':self.ID}}})
        self.assertIn('rpc',str(e.exception))
        ok={'services':{'root1':{'image':self.ID}}}
        self.assertIs(generate.immutable(ok),ok)
        source=(Path(__file__).parent/'generate.py').read_text()
        self.assertEqual(source.count("=immutable(topology("),2,'every compose.yaml the generator writes is checked')
        self.assertIn("write(out/'compose.yaml',boot)",source); self.assertIn("write(out/'compose.yaml',final)",source)
    def test_build_tags_by_id_and_never_moves_a_tag(self):
        import imagetag
        calls=[]; present={}; resolves={}
        def run(cmd,check=False,capture_output=False,text=False,**kw):
            calls.append(cmd)
            if cmd[:2]==['docker','build']:
                Path(cmd[cmd.index('--iidfile')+1]).write_text(self.ID+'\n')
            if cmd[:3]==['docker','image','inspect']:
                ref=cmd[-1]
                if ref.startswith('sha256:'):   # the iidfile's ID resolves to itself (or, for a manifest digest, to the config ID)
                    return subprocess.CompletedProcess(cmd,0,resolves.get(ref,ref)+'\n','')
                return subprocess.CompletedProcess(cmd,0 if ref in present else 1,present.get(ref,''),'')
            if cmd[:2]==['docker','tag']:
                present[cmd[3]]=cmd[2]
            return subprocess.CompletedProcess(cmd,0,'','')
        with patch.object(imagetag.subprocess,'run',run):
            image,tag=imagetag.build('node','92ed0ce8c1ab','ctx')
            self.assertEqual((image,tag),(self.ID,'tnops-node:92ed0ce8c1ab-'+'ab'*6))
            self.assertNotIn('-t',[w for c in calls if c[:2]==['docker','build'] for w in c],'no mutable tag at build time')
            self.assertEqual(present,{tag:self.ID,'tnops-node:verified':self.ID})
            present[tag]=self.OTHER   # the same tag on another image: refused, never moved
            with self.assertRaises(SystemExit): imagetag.build('node','92ed0ce8c1ab','ctx')
            present.clear(); resolves[self.ID]=self.OTHER   # a containerd manifest digest in the iidfile: it is not the local image's ID
            with self.assertRaises(SystemExit) as e: imagetag.build('node','92ed0ce8c1ab','ctx')
            self.assertIn('not a local image ID',str(e.exception))
            self.assertEqual(present,{},'nothing tagged')
        for bad in ('sha256:abc','registry/x@sha256:'+'1'*64,'tnops-node:verified'):
            with self.assertRaises(SystemExit): imagetag.immutable_tag('node','92ed0ce8c1ab',bad)
    def test_nothing_runs_an_image_through_a_tag(self):
        here=Path(__file__).parent
        for name in ('build-images.py','bridge/build-bridge-image.py','bridge/deploy_bridge.py','bridge/nb2/deploy_nb2.py','bridge/nb2/rehearse_nb2.py','bridge/sdk_clients.py','generate.py'):
            source=(here/name).read_text()
            self.assertNotIn(':verified',source,name)
            self.assertNotRegex(source,r"\bTAG\b",name)
        self.assertIn("'tags': tags",(here/'build-images.py').read_text())
        self.assertIn("'tags': {'bridge': tag}",(here/'bridge/build-bridge-image.py').read_text())
    def deploy_bridge(self):
        import importlib.util
        sys.path.insert(0,str(Path(__file__).parent/'bridge'))
        spec=importlib.util.spec_from_file_location('deploy_bridge',Path(__file__).parent/'bridge/deploy_bridge.py'); db=importlib.util.module_from_spec(spec); spec.loader.exec_module(db)
        return db
    def test_the_bridge_tools_run_by_the_recorded_id(self):
        db=self.deploy_bridge()
        inspect=lambda rc: (lambda cmd,**kw: subprocess.CompletedProcess(cmd,rc,'',''))
        with tempfile.TemporaryDirectory() as tmp:
            art=Path(tmp)/'artifacts'; art.mkdir()
            (Path(tmp)/'pins.json').write_text(json.dumps({'bft':'f'*40}))
            # a record without 'tags' (written before #1092) still resolves by its ID
            (art/'bridge-images.json').write_text(json.dumps({'sources':{'bft':'f'*40},'images':{'bridge':self.OTHER}}))
            new=Path(tmp)/'tn-new'; (new/'bridge').mkdir(parents=True)
            old=Path(tmp)/'tn-old'; (old/'bridge').mkdir(parents=True)
            (old/'bridge/bridge-image.json').write_text(json.dumps({'image':self.ID}))
            with patch.object(db,'ARTIFACTS',art), patch.object(db.subprocess,'run',inspect(0)):
                self.assertEqual(db.image(new),self.OTHER,'a generation being deployed takes the current record')
                self.assertEqual(db.image(old),self.ID,'an older generation keeps its own image although a newer one is current')
                db.record_image(new,self.OTHER); db.record_image(new,self.ID)   # written once, at the deploy
                self.assertEqual(json.loads((new/'bridge/bridge-image.json').read_text()),{'image':self.OTHER})
                (old/'bridge/bridge-image.json').write_text(json.dumps({'image':'tnops-bridge:verified'}))
                with self.assertRaises(SystemExit): db.image(old)
            with patch.object(db,'ARTIFACTS',art), patch.object(db.subprocess,'run',inspect(1)):
                with self.assertRaises(SystemExit) as e: db.image(new)
                self.assertIn('not in the local image store',str(e.exception))
        self.assertIn('image(gen), *args]',(Path(__file__).parent/'bridge/deploy_bridge.py').read_text())
        self.assertIn('record_image(gen, ',(Path(__file__).parent/'bridge/nb2/deploy_nb2.py').read_text())


class UtbProfile(unittest.TestCase):
    """P1 live UTB source: every root, shard node and the aggregator get the signed-history profile with the SAME pin,
    which is passed as its own argument next to the mounted genesis entry; without a pin the package is exactly the one without the profile."""
    PIN='0x'+'ab'*32
    images={k:'sha256:'+'a'*64 for k in ['node','rpc','guard','signer']}
    def topo(self,n,pin,**kwargs):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'tn-fixture';out.mkdir()
            return generate.topology(out,n,{'root':['r%d'%i for i in range(n)],'evm':['e%d'%i for i in range(n)]},self.images,'captcha',(),30000000,False,'127.0.0.1',pin,**kwargs)
    def flags(self,entry):
        at=entry.index('--utb-genesis')
        return entry[at:at+6]
    def test_every_root_and_shard_node_carries_the_pin_and_its_own_store(self):
        cfg=self.topo(4,self.PIN)
        for i in (1,2,3,4):
            for part in ('root','shard'):
                entry=cfg['services']['%s%d'%(part,i)]['entrypoint']
                self.assertEqual(self.flags(entry),['--utb-genesis','/network/utb-genesis.cbor','--utb-genesis-id',self.PIN,'--utb-entries-db','/state/utb-entries.db'],part+str(i))
                state=[m for m in cfg['services']['%s%d'%(part,i)]['volumes'] if m.endswith(':/state')]
                self.assertEqual(len(state),1,'the store lives on the entity\'s persistent volume')
                self.assertNotIn(':ro',state[0])
    def boot(self,n,pin):
        """the compose main() starts the authorities from (only the arguments known before the genesis: no ureth flags, no PoS)"""
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'tn-fixture';out.mkdir()
            return generate.topology(out,n,{'root':['r%d'%i for i in range(n)],'evm':['e%d'%i for i in range(n)]},self.images,'captcha',utb=pin)
    def test_every_authority_is_pinned_to_the_utb_lineage(self):
        for i in (1,2,3,4):
            entry=self.topo(4,self.PIN)['services']['authority%d'%i]['entrypoint']
            self.assertEqual(entry[entry.index('--lineage-genesis-trust-base')+1],'/network/trust-base.json')
            self.assertIn('--lineage-utb-genesis',entry,'bft-core#1091: a UTB chain\'s authority verifies the first activation only with the UTB genesis')
            plain=self.topo(4,None)['services']['authority%d'%i]['entrypoint']
            self.assertNotIn('--lineage-utb-genesis',plain)

    def test_final_handoff_pin_reaches_every_role_and_rejects_mixed_compose(self):
        from copy import deepcopy
        pin = '0x' + 'ef' * 32
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'tn-fixture'
            ids = {'root': ['r1', 'r2'], 'evm': ['s1', 's2']}
            compose = generate.topology(path, 2, ids, self.images, 'captcha', utb=self.PIN, utb_protocol_pin=pin)
        utb_protocol.check_compose(compose, pin, 2)
        for service, flag in (('root1', utb_protocol.NODE_FLAG), ('shard2', utb_protocol.NODE_FLAG),
                              ('authority2', utb_protocol.AUTHORITY_FLAG)):
            mixed = deepcopy(compose)
            entry = mixed['services'][service]['entrypoint']
            index = entry.index(flag)
            self.assertEqual(entry[index + 1], pin)
            for args in ([], [flag, self.PIN], [flag, pin, flag + '=' + pin]):
                candidate = deepcopy(mixed)
                candidate['services'][service]['entrypoint'][index:index+2] = args
                with self.assertRaisesRegex(ValueError, service + ': mixed or missing'):
                    utb_protocol.check_compose(candidate, pin, 2)
        with self.assertRaisesRegex(ValueError, 'mixed or missing'):
            utb_protocol.check_compose(compose, None, 2)

    def test_final_handoff_pin_must_match_the_manifest_and_its_genesis(self):
        pin, doc = utb_manifest(3, 4, self.PIN)
        with tempfile.TemporaryDirectory() as tmp:
            network = Path(tmp)
            manifest = network / utb_protocol.MANIFEST
            manifest.write_text(json.dumps(doc))
            meta = {'genesis_id': self.PIN, 'protocol_config_id': pin}
            self.assertEqual(utb_protocol.generation_pin(network, meta), pin)
            # a label and an identity of different tuples: the retired consent-only identity under the amended label (#1572)
            retired, _ = utb_manifest(5, 4, self.PIN, 'D3-checkpoint-consent-v1')
            amended, amended_doc = utb_manifest(5, 4, self.PIN, utb_protocol.PROFILES[utb_protocol.SUCCESSOR_DERIVATION])
            r4 = {'genesis_id': self.PIN, 'protocol_config_id': amended, 'protocol_revision': 5}
            manifest.write_text(json.dumps(amended_doc))
            self.assertEqual(utb_protocol.generation_pin(network, r4), amended)
            amended_doc['derived']['protocolConfigId'] = retired
            manifest.write_text(json.dumps(amended_doc))
            with self.assertRaisesRegex(ValueError, 'not the identity of the tuple it names'):
                utb_protocol.generation_pin(network, {**r4, 'protocol_config_id': retired})
            manifest.write_text(json.dumps(doc))
            with self.assertRaisesRegex(ValueError, 'this genesis'):
                utb_protocol.generation_pin(network, {**meta, 'genesis_id': pin})
            with self.assertRaisesRegex(ValueError, 'requires a protocol config pin'):
                utb_protocol.generation_pin(network, {'genesis_id': self.PIN})
            manifest.unlink()
            with self.assertRaisesRegex(ValueError, 'differs from its UTB manifest'):
                utb_protocol.generation_pin(network, meta)

    def test_governed_genesis_pin_requires_its_profile_and_reaches_the_shard(self):
        profile = utb_protocol.PROFILES[utb_protocol.GOVERNED_GENESIS]
        pin, doc = utb_manifest(5, 4, self.PIN, profile)
        meta = {'genesis_id': self.PIN, 'protocol_config_id': pin,
                'protocol_revision': 5, 'quorum_profile': profile}
        with tempfile.TemporaryDirectory() as tmp:
            network = Path(tmp)
            (network / utb_protocol.MANIFEST).write_text(json.dumps(doc))
            self.assertEqual(utb_protocol.generation_pin(network, meta), pin)
            with self.assertRaises(ValueError):
                utb_protocol.generation_pin(network, {k: v for k, v in meta.items() if k != 'quorum_profile'})
        compose = self.topo(5, self.PIN, utb_protocol_pin=pin, governed_genesis=True)
        for i in range(1, 6):
            args = compose['services'][f'shard{i}']['entrypoint']
            self.assertEqual(args[args.index('--quality-genesis-identities') + 1], '/network/genesis-identities.json')
            self.assertIn(pin, args)

    def test_refuse_unpinned_utb_and_retired_codec(self):
        with tempfile.TemporaryDirectory() as tmp:
            network = Path(tmp)
            path = network / utb_protocol.MANIFEST
            with self.assertRaises(ValueError):
                utb_protocol.generation_pin(network, {'genesis_id': self.PIN})
            pin, doc = utb_manifest(3, 3, self.PIN)
            path.write_text(json.dumps(doc))
            with self.assertRaisesRegex(ValueError, 'tuple'):
                utb_protocol.generation_pin(network, {'genesis_id': self.PIN, 'protocol_config_id': pin})

    def test_fresh_generation_requires_the_new_order_and_pins_finality(self):
        from unittest.mock import patch
        self.assertIsNone(utb_protocol.fresh_rule(False, None, offline=False))
        with patch.object(utb_protocol, 'CODEC4_ORDER', 'obsolete-policy'):
            with self.assertRaisesRegex(ValueError, 'root-reputation-v3'):
                utb_protocol.fresh_rule(True, None, offline=False)
            self.assertEqual(utb_protocol.FINAL_HANDOFF, utb_protocol.fresh_rule(True, None, offline=True))
        with patch.object(utb_protocol, 'CODEC4_ORDER', 'root-reputation-v3'):
            self.assertEqual(utb_protocol.FINAL_HANDOFF, utb_protocol.fresh_rule(True, None, offline=False))
            self.assertEqual(utb_protocol.SUCCESSOR_DERIVATION, utb_protocol.fresh_rule(True, utb_protocol.SUCCESSOR_DERIVATION, offline=False))

    def test_binary_with_matching_flags_but_stale_policy_is_refused(self):
        with patch.object(subprocess, 'check_output', return_value='  --final-handoff-endorsement\n'):
            with self.assertRaisesRegex(ValueError, 'root-reputation-v3 package pin'):
                utb_protocol.require_binary('ubft', utb_protocol.FINAL_HANDOFF)

    def test_a_binary_of_another_protocol_revision_is_refused_for_a_registry_network(self):
        rule = utb_protocol.GOVERNED_GENESIS
        flags = ' x\n'.join(('', f'  {rule}', f'  {utb_protocol.NODE_FLAG}', f'  {utb_protocol.AUTHORITY_FLAG}', '  --check-stop', '  root-reputation-v3', ''))
        with patch.object(subprocess, 'check_output', return_value=flags + 'protocol revision 4'):
            with self.assertRaisesRegex(ValueError, 'not of protocol revision 5'):
                utb_protocol.require_binary('ubft', rule)
        with patch.object(subprocess, 'check_output', return_value=flags + 'protocol revision 5'):
            utb_protocol.require_binary('ubft', rule)

    def test_offline_ceremony_requires_the_exact_pre_table_pin_and_diagnostic(self):
        from bridge import ci_generation as ci
        with patch.object(utb_protocol, 'require_binary') as check:
            self.assertEqual('pinned-bft', ci.ceremony_source('next'))
            with self.assertRaises(SystemExit):
                ci.ceremony_source(ci.PRE_TABLE_PIN)
            check.side_effect = ValueError(ci.REFUSAL.removeprefix('generate.py: error: '))
            self.assertEqual('.', ci.ceremony_source(ci.PRE_TABLE_PIN))
            with self.assertRaises(ValueError):
                ci.ceremony_source('next')
            check.side_effect = ValueError('other failure')
            with self.assertRaises(ValueError):
                ci.ceremony_source(ci.PRE_TABLE_PIN)

    def test_bridge_generation_only_skips_on_the_exact_old_pin_refusal(self):
        from bridge import ci_generation
        message = 'usage: generate.py [-h]\n    [--utb]\n' + ci_generation.REFUSAL + '\n'
        command = ['python3', 'deploy/testnet/generate.py', '--utb']
        with patch.object(subprocess, 'run') as run, patch('sys.stderr', io.StringIO()), redirect_stdout(io.StringIO()) as log:
            run.return_value = subprocess.CompletedProcess(command, 2, '', message)
            self.assertFalse(ci_generation.generate(None, command))
            self.assertIn('::notice::', log.getvalue())
            for code, error in ((0, ''), (1, message), (2, ''), (2, message.rstrip() + ' extra'), (2, 'other error\n' + message)):
                run.return_value = subprocess.CompletedProcess(command, code, '', error)
                with self.assertRaises(SystemExit):
                    ci_generation.generate(None, command)
            with self.assertRaises(SystemExit):
                ci_generation.generate('unknown', command)
            run.return_value = subprocess.CompletedProcess(command, 0)
            self.assertTrue(ci_generation.generate('root-reputation-v3', command))
            run.assert_called_with(command, check=True)
            run.side_effect = subprocess.CalledProcessError(2, command, stderr=message)
            with self.assertRaises(subprocess.CalledProcessError):
                ci_generation.generate('root-reputation-v3', command)

    def test_package_validation_requires_the_default_utb_manifest_and_its_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            network = Path(tmp)
            path = network / utb_protocol.MANIFEST
            pin, doc = utb_manifest(3, 4, self.PIN)
            utb = {'genesis_id': self.PIN, 'protocol_config_id': pin}
            path.write_text(json.dumps(doc))
            digest = {path.name: hashlib.sha256(path.read_bytes()).hexdigest()}
            self.assertEqual(utb_protocol.generation_pin(network, utb, config_sha256=digest), pin)
            with self.assertRaisesRegex(ValueError, 'differs from config_sha256'):
                utb_protocol.generation_pin(network, utb, config_sha256={})
            path.write_text(path.read_text() + '\n')
            with self.assertRaisesRegex(ValueError, 'differs from config_sha256'):
                utb_protocol.generation_pin(network, utb, config_sha256=digest)
            path.unlink()
            with self.assertRaisesRegex(ValueError, 'utb-manifest.json is missing'):
                utb_protocol.generation_pin(network, utb, config_sha256=digest)
            self.assertIsNone(utb_protocol.generation_pin(network, None, config_sha256={}))

    def test_a_revision_4_generation_is_refused(self):
        for utb in ({'protocol_revision': 4, 'protocol_config_id': 'x'}, {'protocol_revision': 4, 'protocol_config_id': 'x', 'quorum_profile': 'D3-checkpoint-quality-v1'}):
            with self.assertRaisesRegex(ValueError, 'unsupported'):
                utb_protocol.generation_rule(utb)

    def test_revision5_rehearsal_refuses_a_mixed_pin_before_compose(self):
        import rehearse

        pin, doc = utb_manifest(5, 4, self.PIN, 'D3-checkpoint-consent-v2')
        utb = {'genesis_id': self.PIN, 'protocol_config_id': pin, 'protocol_revision': 5}
        derived = doc['derived']
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'tn-fixture'
            network = path/'network'
            network.mkdir(parents=True)
            ids = {'root': ['r1', 'r2'], 'evm': ['s1', 's2']}
            compose = generate.topology(path, 2, ids, self.images, 'captcha', utb=self.PIN, utb_protocol_pin=pin)
            manifest = network/utb_protocol.MANIFEST
            manifest.write_text(json.dumps(doc))
            self.assertEqual(utb_protocol.generation_pin(network, utb), pin)
            utb_protocol.check_compose(compose, pin, 2)

            r = rehearse.Rehearsal.__new__(rehearse.Rehearsal)
            r.gen, r.manifest, r.n = path, {'utb': utb}, 2
            with patch.object(r, 'compose') as launch:
                # The ordinary tuple is internally consistent, but would skip the installed quality gate.
                report = network / 'deployment.json'
                report.write_text('{"qualityProfile": 1}')
                with self.assertRaisesRegex(ValueError, 'require governed genesis'):
                    r.up()
                launch.assert_not_called()
                report.unlink()
                for key, wrong in [('protocolRevision', 3), ('voteCodec', 3), ('signingScheme', 1), ('quorumProfile', 'D3'), ('quorumProfile', None)]:
                    with self.subTest(field=key, value=wrong):
                        manifest.write_text(json.dumps({**doc, 'derived': {**derived, key: wrong}}))
                        with self.assertRaisesRegex(ValueError, 'differs from the selected tuple'):
                            r.up()
                manifest.write_text(json.dumps(doc))
                entry = compose['services']['authority2']['entrypoint']
                index = entry.index(utb_protocol.AUTHORITY_FLAG) + 1
                entry[index] = self.PIN
                (path/'compose.yaml').write_text(json.dumps(compose))
                with self.assertRaisesRegex(ValueError, 'authority2: mixed or missing'):
                    r.up()
                entry[index] = pin
                compose['services']['root1']['command'] = [utb_protocol.NODE_FLAG, self.PIN]
                (path/'compose.yaml').write_text(json.dumps(compose))
                with self.assertRaisesRegex(ValueError, 'root1: .*command override'):
                    r.up()
                del compose['services']['root1']['command']
                (path/'compose.yaml').write_text(json.dumps(compose))
                old_entry = list(entry)
                old_entry[index] = self.PIN
                (path/'compose.recover.json').write_text(json.dumps({'services': {'authority2': {'entrypoint': old_entry}}}))
                with self.assertRaisesRegex(ValueError, 'authority2: mixed or missing'):
                    r.up()
                (path/'compose.recover.json').unlink()
                manifest.write_text(json.dumps({'inputs': {'trustBaseFile': 'trust-base.json', 'networkId': 3},
                    'derived': {**derived, 'utbGenesisFile': 'utb-genesis.cbor'}}))
                r.ubft = path/'ubft'
                native = [str(r.ubft), 'trust-base', 'utb-manifest', '--check', str(manifest)]
                with patch.object(utb_protocol.subprocess, 'run', side_effect=subprocess.CalledProcessError(1, native)) as verify:
                    with self.assertRaises(subprocess.CalledProcessError):
                        r.up()
                    verify.assert_called_once_with(native, check=True, stdin=subprocess.DEVNULL, timeout=30)
                launch.assert_not_called()

    def test_revision5_install_validates_a_reused_override_before_the_first_stop(self):
        import rehearse

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'tn-fixture'
            work = path / 'network' / 'handoff'
            work.mkdir(parents=True)
            (work / 'v3-body-id.txt').write_text('ab' * 32)
            pin, doc = utb_manifest(5, 4, self.PIN, 'D3-checkpoint-consent-v2')
            manifest = {'utb': {'genesis_id': self.PIN, 'protocol_config_id': pin, 'protocol_revision': 5}}
            (path / 'network' / utb_protocol.MANIFEST).write_text(json.dumps(doc))
            ids = {'root': ['r1', 'r2'], 'evm': ['s1', 's2']}
            compose = generate.topology(path, 2, ids, self.images, 'captcha', utb=self.PIN, utb_protocol_pin=pin)
            (path / 'compose.yaml').write_text(json.dumps(compose))
            stale = path / 'compose.install-epoch-2.json'
            install = handoff.install_override(compose, 2)
            entry = install['services']['root2']['entrypoint']
            entry[entry.index(utb_protocol.NODE_FLAG) + 1] = self.PIN
            stale.write_text(json.dumps(install))
            for name, spec in json.loads(stale.read_text())['services'].items():
                compose['services'][name].update(spec)

            r = rehearse.Rehearsal.__new__(rehearse.Rehearsal)
            r.gen, r.manifest, r.n, r.target, r.joiners = path, manifest, 2, 2, set()
            r.say = lambda _: None
            with patch.object(r, 'switched_roots', return_value=set()), patch.object(r, 'root_epoch', return_value=1), \
                    patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, stdout=json.dumps(compose))) as launch:
                with self.assertRaisesRegex(ValueError, 'root2: mixed or missing'):
                    r.pos_install()
            # one validation before the first stop, through compose_guard: the project is pinned from the generation's file, the caller's
            # COMPOSE_* variables are cleared, and the call is bounded
            launch.assert_called_once()
            self.assertEqual(launch.call_args.args[0], ['docker', 'compose', '-p', compose['name'], '-f', str((path / 'compose.yaml').resolve()),
                                                        '-f', str(stale.resolve()), 'config', '--format', 'json'])
            self.assertEqual((launch.call_args.kwargs['timeout'], launch.call_args.kwargs['check']), (600, True))
            self.assertFalse({'COMPOSE_PROJECT_NAME', 'COMPOSE_FILE', 'COMPOSE_PROFILES'} & set(launch.call_args.kwargs['env']))

    def test_revision5_refuses_standalone_pos_before_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'tn-standalone'
            result = subprocess.run([sys.executable, '-B', generate.__file__,
                                     '--out', str(out), '--pos', '--successor-derivation',
                                     '--captcha-sitekey', 'fixture', '--captcha-secret-file', str(out / 'secret')],
                                    capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn('revision 5 requires --vr-pos for standing consent', result.stderr)
            self.assertFalse(out.exists())

    def test_reset_retains_revision5_and_refuses_an_older_binary_before_teardown(self):
        import os

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            old = base/'tn-old'
            network = old/'network'
            network.mkdir(parents=True)
            pin, doc = utb_manifest(5, 4, self.PIN, 'D3-checkpoint-consent-v2')
            old_utb = {'genesis_id': self.PIN, 'protocol_config_id': pin, 'protocol_revision': 5}
            (old/'manifest.json').write_text(json.dumps({'genesis_hash': '0x1', 'utb': old_utb}))
            (old/'compose.yaml').write_text('{}')
            (network/utb_protocol.MANIFEST).write_text(json.dumps(doc))
            ubft = base/'ubft'
            ubft.write_text('#!/bin/sh\nprintf "  --final-handoff-endorsement  legacy\n"\n')
            ubft.chmod(0o755)
            docker = base/'docker'
            docker.write_text('#!/bin/sh\ntouch "$(dirname "$0")/docker-called"\nexit 1\n')
            docker.chmod(0o755)
            def reset(*flags):
                return subprocess.run([sys.executable, '-B', str(Path(generate.__file__).with_name('reset.py')),
                    '--old', str(old), '--lose-all-assets', '--', '--out', str(base/'tn-new'), '--ubft', str(ubft), *flags],
                    env={**os.environ, 'PATH': str(base) + os.pathsep + os.environ['PATH']},
                    text=True, capture_output=True, timeout=15)

            invalid = reset('--vr-pos')
            self.assertEqual(invalid.returncode, 2, invalid.stderr)
            self.assertIn(utb_protocol.QUALITY_REQUIRED, invalid.stderr)
            self.assertFalse((base/'docker-called').exists())
            old_binary = reset()
            self.assertEqual(old_binary.returncode, 2, old_binary.stderr)
            self.assertIn('lacks trust-base utb-manifest --successor-derivation', old_binary.stderr)
            ubft.write_text('#!/bin/sh\ncat <<EOF\n  --governed-genesis  root-reputation-v3 protocol revision 5\n  --successor-derivation\n  --utb-protocol-config-id\n'
                            '  --lineage-protocol-config-id\n  --check-stop\nEOF\n')
            go = base/'go'
            go.write_text('#!/bin/sh\nprintf "\\tvcs.revision=unpublished\\n\\tvcs.modified=false\\n"\n')
            go.chmod(0o755)
            wrong_build = reset()
            self.assertEqual(wrong_build.returncode, 2, wrong_build.stderr)
            self.assertIn('ubft must be built from clean pinned BFT source', wrong_build.stderr)
            self.assertFalse((base/'docker-called').exists())
            self.assertTrue(old.is_dir())
    def test_the_authorities_are_started_with_the_entrypoints_of_the_final_compose(self):
        # bft-core#1091: the authorities were started from a first compose written without the UTB pin and never recreated
        generate.check_authorities_unchanged(self.boot(4,self.PIN),self.topo(4,self.PIN),4)
        with self.assertRaisesRegex(RuntimeError,'never recreated'):
            generate.check_authorities_unchanged(self.boot(4,None),self.topo(4,self.PIN),4)
        # astra on #1090: the whole service, not only its arguments
        import copy
        for field,change in (('image',lambda svc: svc.__setitem__('image','sha256:'+'b'*64)),
                             ('volumes',lambda svc: svc.__setitem__('volumes',[v.replace('./network:','./network-other:') for v in svc['volumes']])),
                             ('command',lambda svc: svc.__setitem__('command',['--extra'])),
                             ('environment',lambda svc: svc.__setitem__('environment',{'UBFT_LINEAGE_UTB_GENESIS':'false'})),
                             ('entrypoint',lambda svc: svc['entrypoint'].append('--recovery-unchecked-advance'))):
            final=copy.deepcopy(self.topo(4,self.PIN))
            change(final['services']['authority3'])
            with self.assertRaisesRegex(RuntimeError,r"authority3 .*\b"+field+r"\b",msg=field):
                generate.check_authorities_unchanged(self.boot(4,self.PIN),final,4)
    def test_the_rehearsal_reset_keeps_the_selected_utb_profile_and_variant(self):
        import rehearse
        class R: pass
        for manifest,want in (({},['--no-utb']),
                              ({'utb':{'aggregator':'upstream','protocol_config_id':self.PIN}},['--utb','--utb-aggregator','upstream','--final-handoff-endorsement']),
                              ({'utb':{'protocol_config_id':self.PIN,'protocol_revision': 5}},
                               ['--utb','--utb-aggregator','integration','--successor-derivation']),
                              ({'utb':{'protocol_config_id':self.PIN}},['--utb','--utb-aggregator','integration','--final-handoff-endorsement'])):
            r=R(); r.manifest=manifest
            self.assertEqual(rehearse.Rehearsal.reset_utb_args(r),want)
        self.assertIn('*self.reset_utb_args()',(Path(generate.__file__).with_name('rehearse.py')).read_text(),'the reset stage passes them to reset.py')
    def test_the_rehearsal_reset_supplies_its_own_inventory_or_is_disposable(self):
        import rehearse
        class R:
            def __init__(self, manifest, ev): self.manifest, self.ev, self.calls = manifest, ev, []
            def evh(self): return self.ev
            def expect(self, ok, what, detail=''):
                if not ok: raise AssertionError(what + ' ' + str(detail))
            def utb_history(self, label, pin, snapshot=None):
                self.calls.append((label, pin)); b = self.ev / 'h.cbor'; b.write_bytes(b'x'); return 5, '0x' + 'aa' * 32, b
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            self.assertEqual(rehearse.Rehearsal.reset_inventory_args(R({}, d), {'ubft': 'x'}), (['--disposable'], []), 'a --no-utb rehearsal is disposable')
            ubft = d / 'ubft'
            ubft.write_text('#!/bin/sh\nwhile [ $# -gt 0 ]; do [ "$1" = --keys-out ] && echo {} > "$2"; shift; done\n'); ubft.chmod(0o755)
            r = R({'utb': {'genesis_id': '0x' + 'ab' * 32}}, d)
            flags, gen = rehearse.Rehearsal.reset_inventory_args(r, {'ubft': str(ubft)})
            self.assertEqual(flags, [])
            self.assertEqual(gen, ['--prior-generation', str(d / 'utb-history-reset-inventory-keys.json')], 'a UTB generation supplies its own served history')
            self.assertEqual(r.calls, [('reset-inventory', '0x' + 'ab' * 32)])
        source = (Path(generate.__file__).with_name('rehearse.py')).read_text()
        self.assertIn("'--lose-all-assets', *reset_flags", source)
        self.assertIn("'--', '--out', str(new), *inventory", source)
    def test_image_records_must_match_the_aggregator_variant_before_a_reset_tears_anything_down(self):
        integration={'sources':dict(generate.PINS)}
        upstream={'sources':{**generate.PINS,'aggregator-go':generate.PINS['aggregator-go-upstream']}}
        self.assertIsNone(generate.image_sources_error(integration,'integration'))
        self.assertIsNone(generate.image_sources_error(upstream,'upstream'))
        self.assertIn('differ',generate.image_sources_error(integration,'upstream'))
        self.assertIn('differ',generate.image_sources_error(upstream,'integration'))
    def test_reset_py_refuses_wrong_images_or_variant_before_any_teardown(self):
        import tempfile, os, stat
        here=Path(generate.__file__).parent
        with tempfile.TemporaryDirectory() as d:
            d=Path(d); bin=d/'bin'; bin.mkdir(); spy=d/'docker-called'
            (bin/'docker').write_text('#!/bin/sh\necho "$@" >> %s\n'%spy); (bin/'docker').chmod(0o755)
            old=d/'tn-old'; old.mkdir(); (old/'manifest.json').write_text(json.dumps({'genesis_hash':'0x1'}))
            (old/'compose.yaml').write_text(json.dumps({'name':'tn-old','services':{}}))
            integration=d/'integration.json'; integration.write_text(json.dumps({'sources':dict(generate.PINS),'images':{}}))
            upstream=d/'upstream.json'; upstream.write_text(json.dumps({'sources':{**generate.PINS,'aggregator-go':generate.PINS['aggregator-go-upstream']},'images':{}}))
            def reset(*gen):
                return subprocess.run([sys.executable,str(here/'reset.py'),'--old',str(old),'--lose-all-assets','--','--out',str(d/'tn-new'),*gen],
                                      env={**os.environ,'PATH':str(bin)+os.pathsep+os.environ['PATH'],
                                           'CHECKPOINT_GENERATIONS_ROOT':str(d)},capture_output=True,text=True)
            for gen,why in ((('--no-utb','--images',str(upstream)),'legacy profile with upstream images'),
                            (('--utb','--utb-aggregator','upstream','--images',str(integration)),'upstream variant with integration images'),
                            (('--utb','--utb-aggregator','bogus','--images',str(integration)),'unknown variant'),
                            (('--no-utb','--utb-aggregator','upstream','--images',str(upstream)),'a variant without the profile')):
                done=reset(*gen)
                self.assertEqual(done.returncode,2,(why,done.stderr))
                self.assertFalse(spy.exists(),why+': docker must not be called')
                self.assertTrue(old.exists(),why+': the old generation stays')
            # #1297: the old generation's UTB history keys are required before the teardown; --first-generation is not a reset
            history=d/'old-utb-keys.json'; history.write_text(json.dumps({'format':root_keys.HISTORY_FORMAT,'epochs':[{'epoch':1,'keys':['0x02'+'11'*32]}]}))
            for gen,why in ((('--no-utb','--images',str(integration)),'no prior history'),
                            (('--no-utb','--images',str(integration),'--first-generation','--prior-generation',str(history)),'a reset is not a first generation')):
                done=reset(*gen)
                self.assertEqual(done.returncode,2,(why,done.stderr)); self.assertIn('--prior-generation',done.stderr,why)
                self.assertFalse(spy.exists(),why+': docker must not be called')
            # a disposable --no-utb generation (no pin anywhere) resets without a history; --disposable never applies to one with a pin
            def reset_disposable(*gen):
                return subprocess.run([sys.executable,str(here/'reset.py'),'--old',str(old),'--lose-all-assets','--disposable','--','--out',str(d/'tn-new'),*gen],
                                      env={**os.environ,'PATH':str(bin)+os.pathsep+os.environ['PATH']},capture_output=True,text=True)
            done=reset_disposable('--no-utb','--images',str(integration),'--prior-generation',str(history))
            self.assertEqual(done.returncode,2,done.stderr); self.assertIn('fresh inventory',done.stderr); self.assertFalse(spy.exists())
            disposable=d/'tn-disposable'; shutil.copytree(old,disposable)
            # a generation's project is its directory's name: the copy is its own generation, not the old one under another path
            (disposable/'compose.yaml').write_text(json.dumps({'name':'tn-disposable','services':{}}))
            done=subprocess.run([sys.executable,str(here/'reset.py'),'--old',str(disposable),'--lose-all-assets','--disposable','--','--out',str(d/'tn-new'),'--no-utb','--images',str(integration)],
                                env={**os.environ,'PATH':str(bin)+os.pathsep+os.environ['PATH'],
                                     'CHECKPOINT_GENERATIONS_ROOT':str(d)},capture_output=True,text=True)
            self.assertTrue(spy.exists(),'a disposable --no-utb generation reaches the teardown without a history'); spy.unlink()
            # astra r3: without a trusted root-genesis pin nothing binds the history to the old generation: refused before any teardown
            (old/'network/handoff').mkdir(parents=True)
            done=reset('--no-utb','--images',str(integration),'--prior-generation',str(history))
            self.assertEqual(done.returncode,2,done.stderr); self.assertIn('names no root-genesis pin',done.stderr)
            self.assertFalse(spy.exists(),'no pin: docker must not be called')
            # the manifest's utb.genesis_id is the pin when network/utb-genesis.id is absent: a foreign history is refused against it
            config, doc = utb_manifest(3, 4, '0x'+'ab'*32)
            (old/'network'/utb_protocol.MANIFEST).write_text(json.dumps(doc))
            (old/'manifest.json').write_text(json.dumps({'genesis_hash':'0x1','utb':{'genesis_id':'0x'+'ab'*32, 'protocol_config_id':config}}))
            foreign=d/'foreign.json'; foreign.write_text(json.dumps({'format':root_keys.HISTORY_FORMAT,'genesisId':'0x'+'cd'*32,'epochs':[{'epoch':1,'keys':['0x02'+'11'*32]}]}))
            done=reset('--no-utb','--images',str(integration),'--prior-generation',str(foreign))
            self.assertEqual(done.returncode,2,done.stderr); self.assertIn('complete one',done.stderr)
            self.assertFalse(spy.exists(),'a foreign history: docker must not be called')
            self.assertEqual(root_keys.generation_pin(old),'0x'+'ab'*32)
            done=reset_disposable('--no-utb','--images',str(integration))
            self.assertEqual(done.returncode,2,done.stderr); self.assertIn('only for a generation without a signed history',done.stderr)
            self.assertFalse(spy.exists(),'--disposable is refused for a generation with a pin')
            # review r2 P3-2: the history is bound to the generation it replaces: its own genesis, through its newest installed epoch
            (old/'network/utb-genesis.id').write_text('0x'+'ab'*32+'\n')
            (old/'network/handoff/trust-base-epoch3.json').write_text('{}')
            root_keys.write(old/'network',{root_keys.key_hash('0x03'+'99'*32)})
            def hist(name,gid,last):
                h=d/name; h.write_text(json.dumps({'format':root_keys.HISTORY_FORMAT,'genesisId':gid,'epochs':[{'epoch':e,'keys':['0x02'+'11'*32]} for e in range(1,last+1)]}))
                return h
            for h,why in ((hist('stale.json','0x'+'cd'*32,5),'another root genesis (a stale export)'),(hist('short.json','0x'+'ab'*32,2),'truncated before epoch 3')):
                done=reset('--no-utb','--images',str(integration),'--prior-generation',str(h))
                self.assertEqual(done.returncode,2,(why,done.stderr)); self.assertIn('complete one',done.stderr,why)
                self.assertFalse(spy.exists(),why+': docker must not be called')
            done=reset('--no-utb','--images',str(integration),'--prior-generation',str(hist('own.json','0x'+'ab'*32,3)))   # accepted by the preflight: it reaches the teardown (the spy) and fails later in generate
            self.assertTrue(spy.exists(),'a matching profile proceeds to the teardown')
            kept=old.with_suffix('.retired-root-keys.json')
            self.assertTrue(kept.is_file(),'the old generation\'s own retired list is kept beside it and passed on')
            self.assertEqual(root_keys.read_list(kept),{root_keys.key_hash('0x03'+'99'*32)})
    def test_the_signed_history_is_on_by_default_and_no_utb_is_the_escape_hatch(self):
        source=(Path(generate.__file__)).read_text()
        self.assertRegex(source,r"add_argument\('--utb',action=argparse\.BooleanOptionalAction,default=True",'--utb defaults on; argparse adds --no-utb')
        for wf in ('testnet-rehearsal.yml','testnet-bridge.yml','testnet-bridge-pos.yml'):
            text=(Path(generate.__file__).resolve().parents[2]/'.github/workflows'/wf).read_text()
            calls = re.findall(r"deploy/testnet/generate\.py[ \t]+.*?(?=\n\s*- name:|\n\s*\n|\Z)",text,re.S)
            self.assertTrue(calls, wf)
            for call in calls:
                if wf.startswith('testnet-bridge'):
                    self.assertIn('--governed-genesis --quality-profile 1', call)
                if '--governed-genesis' in call:
                    self.assertIn('--vr-pos --utb', call)
                    self.assertNotIn('--no-utb', call)
                elif '--pos ' in call:
                    self.assertIn('--no-utb', call, wf)
                else:
                    self.assertIn('--utb', call, wf)
                    self.assertNotIn('--no-utb', call, wf)
                    poa = text.split('  rehearse-poa:', 1)[1].split('  rehearse-pos:', 1)[0]
                    self.assertIn('--ubft pinned-bft/build/ubft', poa.split('deploy/testnet/rehearse.py', 1)[1])
    def test_the_aggregator_gets_the_pin_and_a_writable_store_of_its_own(self):
        agg=self.topo(4,self.PIN)['services']['aggregator']
        env=agg['environment']
        self.assertEqual((env['UTB_GENESIS_FILE'],env['UTB_GENESIS_ID'],env['UTB_ENTRIES_DB']),('/network/utb-genesis.cbor',self.PIN,'/utb/utb-entries.db'))
        self.assertIn('./aggregator-utb:/utb',agg['volumes'])
        self.assertIn('./aggregator:/state:ro',agg['volumes'],'the signing key mount stays read-only')
        self.assertNotIn('UTB_BUNDLE_FILE',env,'a fresh chain starts from the genesis entry, not from a bundle')
    def test_the_aggregator_persists_its_shard_configuration_checkpoint_on_a_writable_mount(self):
        for utb in (self.PIN, None):
            agg=self.topo(4,utb)['services']['aggregator']
            self.assertEqual(agg['environment']['BFT_SHARD_CONF_CHECKPOINT_FILE'],'/shardconf/shard-conf-checkpoint.json')
            self.assertIn('./aggregator-conf:/shardconf',agg['volumes'],'a mount that survives the container, writable: its /state is read-only')
    def test_the_upstream_facing_aggregator_gets_the_bundle_pin_and_network_and_no_bolt_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'tn-fixture';out.mkdir()
            roots,evms=['r%d'%i for i in range(4)],['e%d'%i for i in range(4)]
            cfg=generate.topology(out,4,{'root':roots,'evm':evms},self.images,'captcha',(),30000000,False,'127.0.0.1',self.PIN,'upstream',network_id=17)
        agg=cfg['services']['aggregator']
        env=agg['environment']
        self.assertEqual((env['UTB_BUNDLE_FILE'],env['UTB_GENESIS_ID'],env['UTB_EXPECTED_NETWORK']),('/network/utb-bundle.cbor',self.PIN,'17'))
        for name in ('UTB_GENESIS_FILE','UTB_ENTRIES_DB'):
            self.assertNotIn(name,env,'the two aggregators read the same names with different meaning: each gets only its own')
        self.assertNotIn('./aggregator-utb:/utb',agg['volumes'])
        self.assertIn('./aggregator:/state:ro',agg['volumes'])
        integration=self.topo(4,self.PIN,network_id=17)
        for name in cfg['services']:
            if name != 'aggregator': self.assertEqual(cfg['services'][name],integration['services'][name],name)
    def test_the_upstream_aggregator_history_lives_on_its_own_persistent_mongo_volume_and_the_bundle_is_read_only(self):
        """Static persistence check: the history (the durable tail of the upstream-facing aggregator) is in its MongoDB on a
        persistent volume of the package, the shipped bundle is only ever mounted read-only, and exactly one service reads UTB_BUNDLE_FILE."""
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'tn-fixture';out.mkdir()
            cfg=generate.topology(out,4,{'root':['r%d'%i for i in range(4)],'evm':['e%d'%i for i in range(4)]},self.images,'captcha',(),30000000,False,'127.0.0.1',self.PIN,'upstream')
        svc=cfg['services']
        self.assertIn('./mongo:/data/db',svc['mongo']['volumes'],'the tail survives a recreated aggregator')
        from urllib.parse import urlparse
        self.assertEqual(urlparse(svc['aggregator']['environment']['MONGODB_URI']).hostname,'mongo','the history is in the package\'s own mongo service')
        network=[m for m in svc['aggregator']['volumes'] if m.endswith(':/network:ro')]
        self.assertEqual(len(network),1,'the bundle comes from the read-only network mount')
        self.assertTrue(svc['aggregator']['environment']['UTB_BUNDLE_FILE'].startswith('/network/'),'the bundle is read from the read-only network mount, not from /state or anywhere writable')
        readers=[n for n,s in svc.items() if 'UTB_BUNDLE_FILE' in s.get('environment',{})]
        self.assertEqual(readers,['aggregator'],'one history owner per database: no other service reads the bundle as its history')
        self.assertNotIn('./aggregator-utb:/utb',svc['aggregator']['volumes'],'no second (bolt) history next to the Mongo one')
    def test_an_unknown_aggregator_variant_is_refused(self):
        with self.assertRaises(ValueError): generate.utb_aggregator_environment(self.PIN,'other')
    def test_the_upstream_aggregator_pin_is_a_full_commit_and_differs_from_the_integration_one(self):
        pins=json.loads((Path(__file__).parent/'pins.json').read_text())
        self.assertRegex(pins['aggregator-go-upstream'],r'^[0-9a-f]{40}$')
        self.assertNotEqual(pins['aggregator-go-upstream'],pins['aggregator-go'])
    def test_the_utb_stages_are_methods_outside_the_default_and_pos_lists(self):
        import rehearse
        for name,method in rehearse.UTB_STAGES:
            self.assertTrue(callable(getattr(rehearse.Rehearsal,method)),name)
            self.assertNotIn(name,[n for n,_ in rehearse.STAGES+rehearse.POS_STAGES],'the post-handoff check is opt-in')
    def utb_live_fixture(self,roots_epoch=3,served_tip=3,replay_tip=None,wrong_snapshot_answers_history=False,verifier_accepts_tampered=False,wrong_snapshot_answers_reserialised=False,genesis_epoch=None,first_epoch=1):
        """A Rehearsal whose gateway and offline verifier are fakes: the served history is a pure function of (tip, query). Returns (instance, calls)."""
        import rehearse
        ev=Path(tempfile.mkdtemp());calls=[]
        if genesis_epoch is not None:
            (ev/'network').mkdir();(ev/'network'/'trust-base.json').write_text(json.dumps({'epoch':genesis_epoch}))
        pin=self.PIN
        def tip_id(t): return '0x'+('%02x'%t)*32
        class Fake(rehearse.Rehearsal):
            def __init__(self): self.n,self.manifest,self.ubft,self.gen,self.evidence,self.joiners=4,{'utb':{'genesis_id':pin,'aggregator':'integration'}},'/bin/ubft',ev,ev,set()
            def say(self,*a): pass
            def evh(self): return ev
            def compose(self,*a,**k): return ''
            def root_epoch(self,i,t): return roots_epoch
            def wait(self,what,probe,seconds):
                r=probe()
                if not r: raise rehearse.Failure(what)
                return r
            def keep_redacted(self,path,text): path.write_text(text)
            def utb_page(self,query):
                calls.append(query)
                if 'snapshotEnd=' in query:
                    t=int(re.search(r'snapshotEnd=(\d+)',query).group(1));want=re.search(r'snapshotEntryId=(0x[0-9a-f]{64})',query).group(1)
                    if want!=tip_id(t) and wrong_snapshot_answers_reserialised: return 200,b'T%d:sum%d#x' % (t,t)   # the same history in other bytes
                    if want!=tip_id(t) and not wrong_snapshot_answers_history: return 409,b'conflict'
                    u=replay_tip if replay_tip is not None else t;return 200,b'T%d:sum%d' % (u,u)
                return 200,b'T%d:sum%d' % (served_tip,served_tip)
            def utb_verify(self,path,pin_):
                data=Path(path).read_bytes()
                m=re.fullmatch(rb'T(\d+):sum(\d+)(?:#x)?',data)
                if not m or m.group(1)!=m.group(2): return (verifier_accepts_tampered and data!=b'conflict'),(1 if verifier_accepts_tampered else None),(3 if verifier_accepts_tampered else None),('0x'+'ab'*32 if verifier_accepts_tampered else None),'bad'
                t=int(m.group(1));return True,first_epoch,t,tip_id(t),'ok'
        return Fake(),calls
    def run_utb_live(self,**kw):
        import rehearse
        fake,calls=self.utb_live_fixture(**kw)
        with patch('rehearse.handoff_ops.DockerTransport',lambda gen: None): fake.utb_live()
        return fake,calls
    def test_poa_verifies_the_served_genesis_against_the_generation_pin(self):
        import rehearse
        fake, calls = self.utb_live_fixture(roots_epoch=1, served_tip=1)
        fake.manifest['utb']['genesis_id'] = '0x' + '01' * 32
        with patch.object(fake, 'utb_verify', wraps=fake.utb_verify) as verify:
            fake.poa_history()
            self.assertEqual(calls, ['from=1&maxEntries=64'])
            self.assertEqual(verify.call_args.args[1], fake.manifest['utb']['genesis_id'])
        fake.manifest['utb']['genesis_id'] = self.PIN
        with self.assertRaisesRegex(rehearse.Failure, 'exactly the pinned genesis'):
            fake.poa_history()
        fake.ubft = None
        with self.assertRaisesRegex(rehearse.Failure, 'needs --ubft'):
            fake.poa_history()
    def test_utb_live_accepts_a_tip_ahead_of_the_roots_epoch_and_does_not_count_log_lines(self):
        fake,calls=self.run_utb_live(roots_epoch=3,served_tip=4)   # a finalized future entry: tip 4 while the roots certify at 3
        steps=json.loads((fake.evh()/'utb-live-steps.json').read_text())
        self.assertEqual((steps['rootsEpoch'],steps['tipEpoch']),(3,4))
        self.assertTrue(any('snapshotEnd=4' in c for c in calls),'the replay asks for exactly the first history')
    def test_utb_live_refuses_a_history_that_does_not_reach_the_roots_epoch(self):
        import rehearse
        with self.assertRaises(rehearse.Failure): self.run_utb_live(roots_epoch=3,served_tip=2)
    def test_utb_live_refuses_a_replay_that_answers_a_different_history(self):
        import rehearse
        with self.assertRaises(rehearse.Failure): self.run_utb_live(roots_epoch=3,served_tip=3,replay_tip=4)
    def test_utb_live_control_fails_when_a_wrong_snapshot_is_answered_with_the_held_history(self):
        import rehearse
        with self.assertRaises(rehearse.Failure): self.run_utb_live(wrong_snapshot_answers_history=True)
    def test_utb_live_control_fails_when_a_wrong_snapshot_is_answered_with_the_same_history_in_other_bytes(self):
        import rehearse
        with self.assertRaises(rehearse.Failure): self.run_utb_live(wrong_snapshot_answers_reserialised=True)
    def test_utb_live_follows_the_genesis_epoch_of_the_generation_not_a_constant_1(self):
        import rehearse
        fake,calls=self.run_utb_live(roots_epoch=6,served_tip=6,genesis_epoch=5,first_epoch=5)
        self.assertTrue(all(c.startswith('from=5&') for c in calls),calls)
        with self.assertRaises(rehearse.Failure): self.run_utb_live(roots_epoch=6,served_tip=6,genesis_epoch=5,first_epoch=1)
    def test_utb_live_control_fails_when_the_verifier_accepts_a_tampered_file(self):
        import rehearse
        with self.assertRaises(rehearse.Failure): self.run_utb_live(verifier_accepts_tampered=True)
    def test_the_offline_verifier_output_is_parsed_exactly(self):
        import rehearse
        m=rehearse.Rehearsal.UTB_VERIFIED.search('ok: epochs 1..3, tip 0x'+'cd'*32+'\n')
        self.assertEqual((m.group(1),m.group(2),m.group(3)),('1','3','0x'+'cd'*32))
        self.assertIsNone(rehearse.Rehearsal.UTB_VERIFIED.search('ok: epochs 1..3, tip 0xabc'))
    def test_without_a_pin_the_package_is_the_one_without_the_profile(self):
        plain,off=self.topo(4,None),self.topo(4,None)
        self.assertEqual(plain,off)
        for name,svc in plain['services'].items():
            self.assertFalse(any(str(x).startswith('--utb') for x in svc['entrypoint']),name)
        env=plain['services']['aggregator']['environment']
        self.assertFalse([k for k in env if k.startswith('UTB_')])
        self.assertNotIn('./aggregator-utb:/utb',plain['services']['aggregator']['volumes'])
    def test_a_malformed_pin_is_refused(self):
        for bad in ('ab'*32,'0x'+'AB'*32,'0x'+'ab'*31,'0x'):
            with self.assertRaises(ValueError,msg=bad): self.topo(4,bad)
    def test_a_joiner_entity_gets_the_profile_with_its_own_store(self):
        four=self.topo(4,self.PIN);five=self.topo(5,self.PIN)
        got=joiner.joiner_services(four,5,'r4','e4')
        got['shard5'],_=strip_follow(got['shard5'])
        for name in ('root5','shard5'):
            self.assertEqual(got[name],five['services'][name],name)
            self.assertEqual(self.flags(got[name]['entrypoint'])[3],self.PIN)
    def test_the_tool_derives_the_pin_the_package_passes(self):
        """With the real ubft binary (skipped without one): the pin generate.py reads from `trust-base utb-manifest` is the genesis EntryID of the same trust base, and the manifest checks out."""
        ubft=generate.REPO/'build/ubft'
        if not ubft.is_file(): self.skipTest('build/ubft is not built')
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            home=Path(tmp)
            ids=[]
            for i in (1,2,3):
                subprocess.run([str(ubft),'root-node','init','--home',str(home/('root%d'%i)),'--generate'],check=True,capture_output=True)
            subprocess.run([str(ubft),'trust-base','generate','--home',str(home),'--epoch','1','--epoch-start','1','--network-id','3']+sum((['--node-info',str(home/('root%d/node-info.json'%i))] for i in (1,2,3)),[]),check=True,capture_output=True)
            for i in (1,2,3): subprocess.run([str(ubft),'trust-base','sign','--home',str(home/('root%d'%i)),'--trust-base',str(home/'trust-base.json')],check=True,capture_output=True)
            text=subprocess.run([str(ubft),'trust-base','utb-manifest','--trust-base',str(home/'trust-base.json'),'--out-dir',str(home/'utb')],check=True,capture_output=True,text=True).stdout
            found=re.search(r'^utb genesis id +(0x[0-9a-f]{64})$',text,re.M)
            self.assertTrue(found,text)
            subprocess.run([str(ubft),'trust-base','utb-manifest','--check',str(home/'utb/utb-manifest.json')],check=True,capture_output=True)
            self.assertTrue((home/'utb/utb-genesis.cbor').is_file())
            self.assertEqual(generate.utb_node_flags(found.group(1))[3],found.group(1))


class ReadAfterReceipt(unittest.TestCase):
    def setUp(self):
        import rehearse
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        gen = Path(tmp.name) / 'generation'
        (gen / 'network').mkdir(parents=True)
        (gen / 'manifest.json').write_text(json.dumps(dict(validators=1, chain_id=1, genesis_hash='0x00',
                                                           funder_address='sender', pos=True)))
        self.r = rehearse.Rehearsal.__new__(rehearse.Rehearsal)
        self.r.adopt(gen)
        self.r.say = Mock()
        self.receipt = dict(status='0x1', blockNumber='0x8', blockHash='0xabc', transactionHash='0x123')

    def test_consecutive_funding_never_signs_again_with_the_mined_nonce(self):
        r = self.r
        r.raw_tx = Mock(return_value='raw')
        rpc = {'eth_getTransactionCount': iter(['0x0', '0x0', '0x0', '0x1']), 'eth_gasPrice': iter(['0x2', '0x2']),
               'eth_sendRawTransaction': iter(['tx1', 'tx2']),
               'eth_getTransactionReceipt': iter([self.receipt, dict(self.receipt, blockNumber='0x9')])}
        r.call = lambda method, params=(): next(rpc[method])
        with patch('rehearse.time.sleep'):
            r.funder_send('one', 5)
            r.funder_send('two', 6)
        self.assertEqual([c.args[1] for c in r.raw_tx.call_args_list], [0, 1])

    def test_stale_funder_nonce_times_out_without_signing(self):
        import rehearse
        r = self.r
        r._last_funding_nonce = 1
        r.call = Mock(return_value='0x1')
        r.raw_tx = Mock()
        with patch('rehearse.time.monotonic', side_effect=[0, 1, 120]), patch('rehearse.time.sleep'):
            with self.assertRaisesRegex(rehearse.Failure, 'funder nonce advanced: not within 120 s'):
                r.funder_send('owner', 5)
        r.raw_tx.assert_not_called()

    def test_backup_nonce_uses_the_verified_marker_block(self):
        r = self.r
        r.send_via_gateway = Mock(return_value=json.dumps(self.receipt))
        r.ureth = Mock(side_effect=[{'hash': '0xabc'}, '0x2'])
        r.services = Mock(side_effect=StopIteration('before stopping services'))
        with self.assertRaisesRegex(StopIteration, 'before stopping services'):
            r.backup_restore()
        self.assertEqual(r.ureth.call_args_list, [unittest.mock.call(1, 'eth_getBlockByNumber', ['0x8', False]),
                                                unittest.mock.call(1, 'eth_getTransactionCount', ['sender', '0x8'])])

    def test_election_bond_uses_the_validator_that_has_the_funding_block(self):
        import rehearse
        r = self.r
        r.evidence = r.gen
        (r.gen / 'network/pos-deployment.json').write_text(json.dumps(dict(custody='custody', election='election')))
        (r.gen / 'network/pos-plan.json').write_text(json.dumps(dict(identities=[dict(owner='owner', stakingId=2)])))
        r.view_text = Mock(side_effect=['0x' + '00' * 32, '0x1', '[(1)]'])
        r.view = Mock(return_value=[1])
        r.result_state = Mock(return_value=rehearse.RESULT_RESERVED)
        r.balance = Mock(return_value=0)
        r.funder_send = Mock(return_value=self.receipt)
        r.cast_run = Mock(side_effect=lambda cmd, *args: '0xdata' if cmd == 'calldata' else '0x12345678')
        r.rpc = Mock(side_effect=AssertionError('the gateway may serve stale state'))
        r.inner_reply = Mock(side_effect=[{'result': None}, {'result': {'hash': '0xabc'}}, {'error': {'data': '0x12345678'}}])
        with patch('rehearse.time.sleep'):
            r.pos_election()
        r.funder_send.assert_called_once_with('owner', 10 ** 18)
        block = unittest.mock.call('http://ureth1:8545', 'eth_getBlockByNumber', ['0x8', False])
        bond = {'from': 'owner', 'to': 'custody', 'value': '0x1', 'data': '0xdata'}
        self.assertEqual(r.inner_reply.call_args_list, [block, block, unittest.mock.call('http://ureth1:8545', 'eth_call', [bond, '0x8'])])


class Aggregator(unittest.TestCase):
    def test_height_reply_for_released_java_clients(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('validate_aggregator', generate.HERE/'validate-aggregator.py')
        probe = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(probe)
        probe.check_height({'result': {'blockNumber': '12'}})
        for result in ({'blockNumber': '12', 'commitments': {'count': '5', 'countedThroughBlock': '11'}},
                       {'blockNumber': '12', 'commitments': None}, {'blockNumber': '12', 'other': 1},
                       {}, {'blockNumber': 'unknown'}, None):
            with self.subTest(result=result), self.assertRaisesRegex(ValueError, 'get_block_height'):
                probe.check_height({'result': result})

    def test_live_validation_refuses_another_generation_before_a_request(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('validate_aggregator', generate.HERE/'validate-aggregator.py')
        probe = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(probe)
        with tempfile.TemporaryDirectory() as d:
            gen = Path(d) / 'tn-x'
            gen.mkdir()
            (gen / 'compose.yaml').write_text(json.dumps({'name': 'tn-x', 'services': {'rpc': {'ports': ['127.0.0.1:9545:8545']}}}))
            with patch.dict('os.environ', {}, clear=True), patch('urllib.request.urlopen', side_effect=AssertionError('a request was sent')):
                with self.assertRaisesRegex(RuntimeError, 'own gateway'):
                    probe.validate_live(gen, Path('/nonexistent/ubft'), 'http://127.0.0.1:8545', Path(d) / 'evidence')

    def test_the_workflows_build_the_pinned_aggregator_go(self):
        for name in ('testnet-package.yml','testnet-rehearsal.yml','testnet-bridge.yml'):
            workflow=(generate.REPO/'.github/workflows'/name).read_text()
            self.assertNotIn('rugregator',workflow,name)
            self.assertIn('repository: ristik/aggregator-go',workflow,name)
        self.assertIn('ref: ${{ steps.pins.outputs.aggregator_go }}',(generate.REPO/'.github/workflows/testnet-package.yml').read_text())   # read from pins.json (#1075)
        self.assertNotIn('rugregator',(generate.HERE/'build-images.py').read_text()+(generate.HERE/'Dockerfile.node').read_text())
    def test_the_aggregator_partition_asks_for_no_consistency_proof(self):
        # aggregator-go sends none; under proof_type=aggregator_rsmt_v1 the root would refuse every nonempty certification request
        source=(generate.HERE/'generate.py').read_text()
        self.assertNotIn('proof_type=aggregator_rsmt_v1',source)
        call=source[source.index("cli('shard-conf','generate','--home',home/'agg-conf'"):]
        call=call[:call.index('\n',call.index("node-info.json"))]
        self.assertNotIn('--partition-params',call)
        # aggregator-go refuses any other partition (api.AggregationPartitionID, a protocol constant)
        self.assertIn("'--partition-id','7'",call)

class GovernedRemoval(unittest.TestCase):
    def setUp(self):
        import governed_rehearsal as stage
        import rehearse
        self.stage = stage
        self.r = Mock()
        self.r.expect.side_effect = lambda ok, what, detail='': self.assertTrue(ok, what)
        self.r.n = 5
        self.r.manifest = {'pos': {'profile': 'vr-pos16', 'registry': 'vr', 'cadence_rounds': 600, 'cadence_seconds': 1200},
                           'utb': {'protocol_revision': 5, 'protocol_config_id': 'pin', 'quorum_profile': 'D3-checkpoint-quality-v1'}}
        self.r.gen = Path('/srv/tn-rehearsal-pos')
        self.assertTrue(callable(rehearse.Rehearsal.governed_removal))
        self.before = dict(acknowledged=True, caughtUp=True, operational=True, rootEpoch=1, shardEpoch=1,
                           assignmentId='old', assignmentDigest='digest', dueProgress='600', dueTime='1200',
                           seats=[dict(id=i, weight=10) for i in range(1, 6)], profile=1,
                           regular=stage.CADENCE, emergencyMinimum=stage.CADENCE, lastAssessment=None)
        self.result = dict(mode='EmergencyRepair', resultId='0xab', assignmentId='old', assignmentDigest='digest',
                           evaluatedSeats=5, samples=40, evaluatedAt=dict(progress=600, ucTime=1200))
        self.after = dict(self.before, rootEpoch=2, shardEpoch=2, lastAssessment=self.result,
                          seats=[s for s in self.before['seats'] if s['id'] != 2], now={})
        self.assessment = [1, '0xab', [29, 2, 0, 2, 2, 2, 2], [0, 4, 0, 0, 0]]

    def test_only_the_dedicated_private_profile_can_stop_services(self):
        with patch.object(handoff_ops, 'compose_project', return_value=self.r.gen.name), \
                patch.object(self.stage.checkpoint_live_gate, 'require_private_gateway') as guard:
            self.stage.require_profile(self.r)
            guard.assert_called_once_with(self.r.gen, self.r)
            self.r.manifest['pos']['cadence_seconds'] = 60
            with self.assertRaises(ValueError):
                self.stage.run(self.r)
            self.r.manifest['pos']['cadence_seconds'] = 1200
            self.r.gen = Path('/srv/tn-public')
            with self.assertRaises(ValueError):
                self.stage.run(self.r)

    def test_refuse_unrelated_early_or_voluntary_removal(self):
        for bad in (dict(mode='Hold'), dict(assignmentId='another'), dict(samples=0), dict(resultId='0xcd'),
                    dict(evaluatedAt=dict(progress=600, ucTime=1199)), dict(evaluatedAt=dict(progress=599, ucTime=1200))):
            with self.subTest(bad=bad), self.assertRaises(AssertionError):
                self.stage.check_removal(self.r, self.before, dict(self.after, lastAssessment=dict(self.result, **bad)),
                                         2, '0xab', self.assessment)
        for mask, reasons in ((16, [0, 4, 0, 0, 0]), (2, [0, 5, 0, 0, 0]), (2, [0, 4, 0, 0, 4])):
            with self.subTest(mask=mask, reasons=reasons), self.assertRaises(AssertionError):
                self.stage.check_removal(self.r, self.before, self.after, 2, '0xab', [1, '0xab', [29, 2, 0, mask], reasons])

    def test_signed_vote_then_silence_then_certified_progress(self):
        r = self.r
        r.members.return_value = range(1, 6)
        ids = [1, 5, 3, 4, 2]  # validator5 is second in the assessed roster
        identities = [(ident, '', f'root{i}', f'evm{i}') for i, ident in enumerate(ids, 1)]
        with tempfile.TemporaryDirectory() as work, patch.object(self.stage, 'require_profile'), \
                patch.object(self.stage.vr_recover, 'genesis_identity', side_effect=identities), \
                patch.object(self.stage.vr_recover, 'Recovery') as recovery, \
                patch.object(self.stage.DepartureWatch, 'snapshot') as snapshot:
            r.evh.return_value = Path(work)
            r.wait.side_effect = lambda label, probe, *a, **k: next(v for _ in range(5) if (v := probe()))
            r.exec_in.side_effect = [json.dumps({'quality': q}) for q in (self.before, self.after)]
            rec = recovery.return_value
            r.gen = Path(work) / 'tn-rehearsal-pos'   # its plan, as the generator states it: one 100 UCT bond each in its own vote unit
            (r.gen / 'network').mkdir(parents=True)
            (r.gen / 'network/vr-input.json').write_text(json.dumps({'pos': {'bondUnit': str(vr_genesis.QUALITY_VOTE_UNIT)},
                'identities': [dict(rootNodeID=f'root{i}', principal=str(vr_genesis.POS_BOND_UNIT)) for i in range(1, 6)]}))
            rec.gen = r.gen
            parts = ('participant5', 'root5', 'shard5', 'ureth5')
            rows = [dict(service=name, id=name, startedAt='start', restarts=0, project=r.gen.name,
                         paused=False, restarting=False, running=True) for name in parts]
            snapshot.side_effect = [rows] + [[dict(x, running=False) for x in rows]] * 2
            def roster(prefix):
                return [dict(nodeId=f'{prefix}{i}', stake=10) for i in range(1, 5)]
            rec.fetch.side_effect = [json.dumps({'rootNodes': roster('root')}), json.dumps({'validators': roster('evm')})]
            rec.verified_uc.side_effect = [dict(rootRound=3)] + [dict(rootRound=i, shardEpoch=2, blockHash=str(i)) for i in (10, 11, 12)]
            rec.transport.post.side_effect = [(200, json.dumps(dict(epoch=2, quorum=True, round=i))) for i in (10, 10, 12)]
            r.ureth.side_effect = [dict(number=hex(i)) for i in (10, 15, 16)] + ['0xab', 'encoded assessment']
            r.cast_run.side_effect = ['selector1', 'selector2', json.dumps(dict(data=[True, self.assessment]))]
            self.stage.run(r)
            rec.verified_uc.assert_any_call(1, 1, signer='root5')
            rec.dc.assert_called_once_with('stop', *parts, timeout=180)
            proof = json.loads((Path(work) / 'removal.json').read_text())
            self.assertEqual(16, proof['later']['height'])  # 15 had no root progress


class GovernedGenesisWeights(unittest.TestCase):
    def plan(self, *bonds, unit=None):
        return {'pos': {'bondUnit': str(unit or vr_genesis.QUALITY_VOTE_UNIT)},
                'identities': [dict(rootNodeID=f'root{i}', principal=str(n * vr_genesis.POS_BOND_UNIT)) for i, n in enumerate(bonds, 1)]}

    def test_weights_follow_the_vote_unit_and_the_stake(self):
        self.assertEqual({10}, set(vr_genesis.genesis_weights(self.plan(1, 1, 1, 1, 1)).values()))
        self.assertEqual({1}, set(vr_genesis.genesis_weights(self.plan(1, 1, 1, 1, 1, unit=vr_genesis.POS_BOND_UNIT)).values()))
        # the release's five seats (validate-generation.py), and a stake above the voting ceiling
        self.assertEqual([10, 10, 20, 20, 20], list(vr_genesis.genesis_weights(self.plan(1, 1, 2, 2, 20000)).values()))
        # no seat above a quarter of the total
        self.assertEqual([10, 10, 10, 10], list(vr_genesis.genesis_weights(self.plan(2, 1, 1, 1)).values()))


class GovernedRaise(unittest.TestCase):
    def test_the_raise_has_its_own_profile_with_the_clocks_the_stage_requires(self):
        import governed_rehearsal as stage
        import rehearse
        workflow = (generate.REPO / '.github/workflows/testnet-rehearsal.yml').read_text()
        self.assertTrue(callable(rehearse.Rehearsal.governed_raise))
        self.assertIn('["pos","governed","raise","join"]', workflow)
        self.assertIn('--stages up,governed-raise\n', workflow)
        for name, key in (('ROUNDS', 'rounds'), ('SECONDS_UC', 'ucSeconds')):
            self.assertIn(f"{name}: ${{{{ matrix.profile == 'governed' && '{stage.CADENCE[key]}' || '{stage.RAISE_CADENCE[key]}' }}}}", workflow)
        self.assertIn("VALIDATORS: ${{ matrix.profile == 'join' && '4' || '5' }}", workflow)
        self.assertIn('--stages up,identity,first-tx,governed-join,utb-live', workflow)
        self.assertIn(('governed-join', 'governed_join'), rehearse.VR_STAGES)


class GovernedRaiseBoundary(unittest.TestCase):
    def test_a_weight_that_changes_before_the_boundary_fails_the_stage(self):
        import governed_rehearsal as stage
        unit, bond = vr_genesis.QUALITY_VOTE_UNIT, vr_genesis.POS_BOND_UNIT
        plan = {'pos': {'bondUnit': str(unit)}, 'identities': [dict(rootNodeID=f'root{i}', principal=str(bond)) for i in range(1, 6)]}
        seats = [dict(id=i, weight=10) for i in range(1, 6)]
        q = dict(acknowledged=True, caughtUp=True, profile=1, regular=stage.RAISE_CADENCE, rootEpoch=1, seats=seats)

        def report(live, principal, weight, reserved=None, acknowledged=True):
            return {'quality': dict(q, acknowledged=acknowledged, seats=[dict(seats[0], weight=weight), *seats[1:]]),
                    'stake': dict(live=str(live), installed=dict(principal=str(principal), weight=weight), reserved=reserved,
                                  reservedKnown=True, reason='')}

        new = bond + unit
        held = dict(principal=str(new), weight=11)
        # the weight takes effect at the reservation instead of at the boundary, with the old or the new (unacknowledged) principal
        for principal, acknowledged in ((bond, True), (new, False)):
            with self.subTest(principal=principal), tempfile.TemporaryDirectory() as work:
                def wait(_what, probe, _seconds, every=1):
                    for _ in range(3):
                        try:
                            if value := probe():
                                return value
                        except Exception:   # as Rehearsal.wait: what a probe raises means "not yet"
                            pass
                    return report(new, new, 11)

                def expect(ok, what, detail=''):
                    self.assertTrue(ok, what)

                r = Mock(members=lambda: range(1, 6), evh=lambda: Path(work), wait=wait, expect=expect, gen=Path(work))
                rec = Mock()
                rec.status.side_effect = [report(bond, bond, 10), report(new, bond, 10), report(new, bond, 10, held),
                                          report(new, principal, 11, held, acknowledged), report(new, new, 11)]
                rec.cli.side_effect = [Mock(stdout='dry run: nothing sent', stderr=''), Mock(stdout='sent: 0x1', stderr='')]
                with patch.object(stage, 'require_profile'), patch.object(stage, 'quality', return_value=q), \
                     patch.object(stage.vr_genesis, 'genesis_plan', return_value=plan), \
                     patch.object(stage.vr_recover, 'Recovery', return_value=rec), patch.object(stage.vr_recover, 'authority_dir'), \
                     patch.object(stage.vr_recover, 'genesis_identity', side_effect=lambda _gen, i: (i, 'payee', f'root{i}', f'evm{i}')):
                    with self.assertRaisesRegex(AssertionError, 'before the epoch boundary'):
                        stage.raise_stake(r)


class RehearsalFinalLifecycle(unittest.TestCase):
    def test_main_checks_lifecycle_after_the_last_requested_stage(self):
        import rehearse
        import service_lifecycle as life
        from test_service_lifecycle import FakeRehearsal, container, state
        from dataclasses import replace

        with tempfile.TemporaryDirectory() as td:
            r = FakeRehearsal(td)
            r.manifest = {}
            r.identity = lambda: None
            r.lifecycle = life.Watch(r)
            agg, root = container('aggregator'), container('root1')
            healthy = state(agg, root)
            restarted = replace(agg, restarts=1, started='after')
            args = ['rehearse.py', '--generation', str(r.gen), '--evidence', td, '--stages', 'identity']
            # The requested stage and the start of the final stage are healthy.
            # Only the final finish() probe catches the restart.
            with patch.object(rehearse, 'Rehearsal', return_value=r), \
                    patch.object(sys, 'argv', args), \
                    patch.object(life.compose_guard, 'project_of', return_value='tn-test'), \
                    patch.object(life, 'snapshot', side_effect=[healthy, healthy, healthy, state(restarted, root)]), \
                    patch.object(life.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, 'last line', None)):
                self.assertEqual(rehearse.main(), 1)
            result = json.loads((Path(td) / 'result.json').read_text())
            self.assertEqual([(n, status) for n, status, _ in result['stages']], [('identity', 'PASS'), ('service-lifecycle', 'FAIL')])
            self.assertIn('aggregator', result['stages'][-1][2])
            snapshots = [json.loads(line) for line in (Path(td) / 'service-lifecycle.jsonl').read_text().splitlines()]
            self.assertEqual(snapshots[-1]['boundary'], 'end of rehearsal')


class ProofOfStake(unittest.TestCase):
    ID1='0x'+'11'*32
    ID2='0x'+'22'*32
    def test_vr_smoke_checks_genesis_size_instead_of_the_minimum(self):
        import rehearse
        with tempfile.TemporaryDirectory() as tmp:
            r = object.__new__(rehearse.Rehearsal)
            r.gen, r.n = Path(tmp), 8
            r.manifest = {'pos': {'profile': 'vr-pos16', 'committee_limits': [4, 8, 16], 'genesis_assignment': 'a'}}
            net = r.gen / 'network'
            net.mkdir()
            (net / 'pos-genesis-assignment.txt').write_text('a')
            (net / 'deployment.json').write_text(json.dumps({'registry': 'r', 'custody': 'c', 'election': 'e'}))
            r.say = Mock()
            r.call = Mock(return_value='0x' + 'ab' * 64)
            progress = iter(([1], [2]))
            r.view = lambda _, method: next(progress) if method.startswith("progress(") else [1]
            r.compose = Mock(return_value='')
            r.view_text = Mock(return_value='[1,2,3,4,5,6,7,8]')
            r.pos_smoke()
            r.view_text.return_value = '[1,2,3,4]'
            with self.assertRaisesRegex(rehearse.Failure, '8 genesis members'):
                r.pos_smoke()

    def test_the_assignment_id_is_read_from_the_single_line_the_tool_prints(self):
        self.assertEqual(pos.assignment_id('x\ngenesis assignment id '+self.ID1+'\n'),self.ID1)
        for bad in ('','genesis assignment id 0x12\n','genesis assignment id %s\ngenesis assignment id %s\n'%(self.ID1,self.ID2)):
            with self.assertRaises(pos.PosError): pos.assignment_id(bad)
    def test_the_pos_accounts_never_overwrite_the_funding(self):
        g={'alloc':{'ABCD':{'balance':'0x1'}}}
        self.assertEqual(pos.merge_alloc(g,{'0x1234':{'code':'0x00'}})['alloc']['0x1234'],{'code':'0x00'})
        for clash in ('0xabcd','0xABCD','abcd'):
            with self.assertRaises(pos.PosError): pos.merge_alloc({'alloc':{'ABCD':{}}},{clash:{}})
    def test_the_deployment_file_and_profile_flags_follow_the_contracts_deployment(self):
        d={'networkWord':'0xaa','chainId':31337,'custody':'0xc','custodyCodeHash':'0xch','election':'0xe','electionCodeHash':'0xeh','rewardPool':'0xrp','rewardPoolCodeHash':'0xrph'}
        self.assertEqual(pos.deployment_of(d,{'runtimeHash':'0xrh'}),{'networkWord':'0xaa','chainId':'31337','custody':'0xc','custodyCodeHash':'0xch',
            'registry':pos.REGISTRY,'registryCodeHash':'0xrh','election':'0xe','electionCodeHash':'0xeh','rewardPool':'0xrp','rewardPoolCodeHash':'0xrph'})
        args=pos.profile_args(d,{'election':'/m.json','hook':'/h.jsonl'})
        self.assertEqual((args[args.index('--records-custody')+1],args[args.index('--election')+1],args[args.index('--elect-caps')+1]),('0xc','0xe','16,1,6'))
        self.assertEqual((args[args.index('--elect-measurement')+1],args[args.index('--hook-measurement')+1]),('/m.json','/h.jsonl'))
    def test_the_deployment_file_carries_exactly_the_fields_the_pinned_roots_and_relayer_read(self):
        # the pinned roots refuse unknown fields and the relayer's loadRewardPool needs the pool pair: the generated keys are the deployment struct's json keys
        go=(generate.REPO/'cli/ubft/cmd/pos_deployment.go').read_text()
        struct=go[go.index('type posDeploymentFile struct'):]
        keys=set(re.findall(r'`json:"(\w+)(?:,omitempty)?"`',struct[:struct.index('\n}')]))
        d={'networkWord':'0xaa','chainId':31337,'custody':'0xc','custodyCodeHash':'0xch','election':'0xe','electionCodeHash':'0xeh','rewardPool':'0xrp','rewardPoolCodeHash':'0xrph'}
        self.assertEqual(set(pos.deployment_of(d,{'runtimeHash':'0xrh'})),keys)
    def test_the_rehearsal_stages_are_methods_and_the_workflow_runs_it(self):
        import rehearse
        for name,method in rehearse.STAGES: self.assertTrue(callable(getattr(rehearse.Rehearsal,method)),name)
        self.assertIn('deploy/testnet/rehearse.py',(generate.REPO/'.github/workflows/testnet-rehearsal.yml').read_text())
    def test_the_pos_stages_are_methods_the_workflow_runs_and_the_default_list_excludes_them(self):
        import rehearse
        workflow=(generate.REPO/'.github/workflows/testnet-rehearsal.yml').read_text()
        for name,method in rehearse.POS_STAGES:
            self.assertTrue(callable(getattr(rehearse.Rehearsal,method)),name)
            self.assertIn(name,workflow)
            self.assertNotIn(name,[n for n,_ in rehearse.STAGES])   # the PoA generation has no registry: the default run must not name them
        self.assertIn('--pos-contracts pinned-contracts',workflow)
        self.assertIn('ref: ${{ steps.pins.outputs.contracts }}',workflow)
    def test_every_pos_stage_attached_from_another_module_is_in_the_stage_list(self):
        # a merge once dropped ('pos-resources', ...) from POS_STAGES while the method stayed attached: the stage silently could not be named (#853)
        import rehearse
        listed={method for _,method in rehearse.POS_STAGES}
        attached={n for n in dir(rehearse.Rehearsal) if n.startswith('pos_') and callable(getattr(rehearse.Rehearsal,n))
                  and getattr(getattr(rehearse.Rehearsal,n),'__module__','')!=rehearse.__name__}
        self.assertEqual(sorted(attached-listed),[],'attached stage methods that no stage name reaches')
        self.assertEqual(len(listed),len(rehearse.POS_STAGES),'a method listed twice')
        self.assertIn('pos_resources',attached,'the test sees attachments (pos_sample.pos_resources)')
    def test_the_rotated_epoch_restart_waits_for_the_measured_slowdown_and_still_fails_on_a_stop(self):
        # bft-core #888, #886: PoA waits 240 s and a rotated epoch the design's one-stage ceiling; a transaction never mined still ends in a Failure at exactly that limit (a real stop is not hidden)
        import rehearse
        self.assertEqual(rehearse.MINE_SECONDS,240)
        self.assertGreaterEqual(rehearse.MINE_SECONDS_ROTATED,2*142,'twice the slowest of 22 rotated transitions at bft pin 11051123')
        self.assertLessEqual(rehearse.MINE_SECONDS_ROTATED,360,'the design\'s one-stage ceiling: raising this hides a defect')
        waits=[]
        class Fake(rehearse.Rehearsal):
            def __init__(self): self.n,self.pods,self.manifest,self.evidence=3,[1],{'funder_address':'0x'+'11'*20},Path(tempfile.mkdtemp())
            def say(self,*a): pass
            def expect(self,ok,what,detail=''): assert ok,what
            def compose(self,*a,**k): return ''
            chain_id=1
            def http(self,*a,**k): return (200,'')
            def call(self,method,params=()):
                if method=='eth_getTransactionReceipt': return {'blockHash':'0xb'}
                if method=='eth_sendRawTransaction': return '0xtx'
                return '0x1'
            def ureth(self,j,method,params=None): return '0x1'
            def raw_tx(self,*a): return '0xraw'
            def cast_run(self,*a): return '0xtx'
            def inner_reply(self,*a): return {'result':'0xtx'}
            def wait(self,what,probe,seconds):
                waits.append((what,seconds))
                if 'mines it' in what: raise rehearse.Failure(f'{what}: not within {seconds} s (last: None)')
                return True
        for rotated in (False,True):
            waits.clear()
            with self.assertRaises(rehearse.Failure):
                Fake().pod_restart(rotated=rotated)
            self.assertEqual([x for what,x in waits if 'mines it' in what],[rehearse.MINE_SECONDS_ROTATED if rotated else rehearse.MINE_SECONDS])
        seen=[]
        class Pos(Fake):
            def root_epoch(self,i,t): return 2
            def pod_restart(self,rotated=False): seen.append(rotated); raise rehearse.Failure('stop here')
            gen=Path(tempfile.mkdtemp())
        with patch('rehearse.handoff_ops.DockerTransport',lambda gen: None), self.assertRaises(rehearse.Failure): Pos().pos_restart()
        self.assertEqual(seen,[True])
    def test_the_restart_latency_is_recorded_on_the_passing_path_and_the_note_is_only_for_the_rotated_limit(self):
        import rehearse
        said=[]
        class Fake(rehearse.Rehearsal):
            def __init__(self): self.n,self.pods,self.manifest,self.evidence,self.target=3,[1],{'funder_address':'0x'+'11'*20},Path(tempfile.mkdtemp()),2
            def say(self,m): said.append(m)
            def expect(self,ok,what,detail=''): assert ok,what
            def compose(self,*a,**k): return 'a stop window line'
            chain_id=1
            def http(self,*a,**k): return (200,'')
            def call(self,method,params=()):
                if method=='eth_getTransactionReceipt': return {'blockHash':'0xb'}
                if method=='eth_sendRawTransaction': return '0xtx'
                return '0x1'
            def ureth(self,j,method,params=None): return '0x1'
            def raw_tx(self,*a): return '0xraw'
            def cast_run(self,*a): return '0xtx'
            def inner_reply(self,*a): return {'result':'0xtx'}
            def wait(self,what,probe,seconds):
                if 'mines it' in what: return {'status':'0x1','blockHash':'0xb'}
                if 'catches up' in what: raise rehearse.Failure('stop after the mining check')
                return True
        r=Fake(); r.gen=self._secret_generation()
        with patch.object(rehearse,'AFTER_TRANSITION_SAMPLES',12),self.assertRaises(rehearse.Failure): r.pod_restart(rotated=True)   # past the mining wait: the record is written before anything else can fail
        rows=[json.loads(x) for x in (r.evidence/'restart-latency.jsonl').read_text().splitlines()]
        self.assertEqual([(x['validator_down'],x['limit'],x['tx']) for x in rows if x['phase']=='transition'],[(1,rehearse.MINE_SECONDS_ROTATED,'0xtx')])
        samples=[x for x in rows if x['phase']=='after_transition']
        self.assertEqual([x['sample'] for x in samples],list(range(12)),'after the transition transaction, the validator still down')
        self.assertTrue(all(0<=x['since_stop']<60 for x in samples),'timed from this stop: the fake waits for nothing')
        self.assertEqual(rows[0]['phase'],'transition')
        self.assertEqual((r.evidence/'stop-window-2-v1.log').read_text(),'a stop window line\n')
        self.assertTrue(any('survivors mined it' in m for m in said))
        for rotated,stall,note in ((False,90,False),(True,90,True),(True,5,False)):
            said.clear(); r.record_restart_latency(2,stall,rotated,'0xt')
            self.assertEqual('#886' in said[0],note,(rotated,stall,said))
    def test_a_restarted_validator_catches_up_to_the_last_after_transition_sample(self):
        import rehearse
        said=[]
        class Fake(rehearse.Rehearsal):
            def __init__(self): self.n,self.pods,self.manifest,self.evidence,self.target=3,[1],{'funder_address':'0x'+'11'*20},Path(tempfile.mkdtemp()),2
            def say(self,m): said.append(m)
            def expect(self,ok,what,detail=''): assert ok,what
            def compose(self,*a,**k): return 'a stop window line'
            chain_id=1
            def http(self,*a,**k): return (200,'')
            def call(self,method,params=()):
                if method=='eth_getTransactionReceipt': return {'blockHash':'0xb'}
                if method=='eth_sendRawTransaction': return self.inner_reply()['result']
                return '0x1'
            hashes=[]
            def ureth(self,j,method,params=None):
                if method=='eth_getTransactionReceipt': self.asked=params[0]
                return '0x1'
            def raw_tx(self,*a): return '0xraw'
            def cast_run(self,*a):
                self.hashes.append(f'0xtx{len(self.hashes)}')
                return self.hashes[-1]
            def inner_reply(self,*a): return {'result':self.hashes[-1] if self.hashes else '0xtx'}
            def wait(self,what,probe,seconds):
                if 'mines it' in what: return {'status':'0x1','blockHash':'0xb'}
                if 'catches up to the last' in what:
                    probe()
                    raise rehearse.Failure('stop after the catch-up wait')
                if 'catches up' in what: return {'blockHash':'0xb'}
                return True
        r=Fake()
        with patch.object(rehearse,'AFTER_TRANSITION_SAMPLES',12),self.assertRaises(rehearse.Failure): r.pod_restart(rotated=True)   # past the mining wait
        self.assertEqual(r.asked,r.hashes[-1],'the last after-transition sample, not the transition transaction: the gateway reads the nonce from the restarted validator')
        self.assertGreater(len(r.hashes),1)
    def after_transition_fake(self,replies):
        import rehearse
        class Fake(rehearse.Rehearsal):
            def __init__(self): self.manifest,self.evidence,self.sent={'funder_address':'0x'+'11'*20},Path(tempfile.mkdtemp()),[]
            def say(self,m): pass
            def expect(self,ok,what,detail=''):
                if not ok: raise rehearse.Failure(what+' '+detail)
            def ureth(self,j,method,params=None): return None if method=='eth_getTransactionReceipt' else '0x1'
            def raw_tx(self,*a): return '0xraw'
            def cast_run(self,*a): return '0xtx'
            def inner_reply(self,url,method,params=()):
                self.sent.append(url)
                return replies(url)
            def wait(self,what,probe,seconds): return True
        return Fake()
    def test_the_transition_transaction_uses_the_gateway_while_a_validator_is_down(self):
        import rehearse
        calls = []

        class Fake(rehearse.Rehearsal):
            n, pods, chain_id = 4, [2], 1
            rpc_host = '127.0.0.1:8545'   # the generation's gateway: an instance attribute since review 4, not a module constant
            manifest = {'funder_address': '0x' + '11' * 20}

            def __init__(self): pass
            def say(self, message): pass
            def expect(self, ok, what, detail=''): assert ok, what
            def compose(self, *args): calls.append(args)
            def http(self, host, method, path): return (200, '')
            def raw_tx(self, *args): return '0xraw'
            def cast_run(self, *args): return '0xtx'

            def call(self, method, params=()):
                calls.append((method, params))
                return '0xtx' if method == 'eth_sendRawTransaction' else '0x1'

            def wait(self, what, probe, seconds):
                if 'mines it' in what:
                    raise rehearse.Failure('stop at the mining wait')
                return probe()

        with self.assertRaisesRegex(rehearse.Failure, 'stop at the mining wait'):
            Fake().pod_restart(rotated=True)
        self.assertEqual(calls, [
            ('stop', 'ureth2', 'root2', 'shard2'),
            ('eth_chainId', ()),
            ('eth_getTransactionCount', [Fake.manifest['funder_address'], 'latest']),
            ('eth_gasPrice', ()),
            ('eth_sendRawTransaction', ['0xraw']),
        ])

    def test_the_next_result_is_any_open_result_but_the_last_handoffs(self):
        import rehearse
        done,other,zero='0x'+'aa'*32,'0x'+'bb'*32,'0x'+'00'*32
        self.assertEqual(rehearse.next_open_result(other,done),other,'also when it was already open as the stage started')
        self.assertIsNone(rehearse.next_open_result(done,done))
        self.assertIsNone(rehearse.next_open_result(zero,done))
    def handoff_2_fake(self,state,open_result='0x'+'bb'*32):
        import rehearse
        gen=Path(tempfile.mkdtemp()); (gen/'network'/'handoff').mkdir(parents=True)
        (gen/'network'/'pos-deployment.json').write_text(json.dumps({'election':'0xe','custody':'0xc'}))
        (gen/'network'/'handoff'/'result-epoch-2.txt').write_text('0x'+'aa'*32+'\n')
        class Fake(rehearse.Rehearsal):
            def __init__(self): self.n,self.gen,self.target=1,gen,2
            def say(self,m): pass
            def expect(self,ok,what,detail=''):
                if not ok: raise rehearse.Failure(what+' '+detail)
            def root_epoch(self,i,transport=None): return 2
            def view_text(self,*a): return open_result
            def view(self,*a): return [0]
            def wait(self,what,probe,seconds): return probe()
            def cast_run(self,*a): return '0xdata'
            def call(self,*a,**k): return '0x'+f'{state:064x}'
            def pos_proposal(self): raise rehearse.Failure('reached the proposal')
        return Fake()
    def test_the_second_handoff_needs_the_first_result_acknowledged(self):
        import rehearse
        with patch('rehearse.handoff_ops.DockerTransport'):
            with self.assertRaisesRegex(rehearse.Failure,'reached the proposal'): self.handoff_2_fake(rehearse.RESULT_ACKNOWLEDGED).pos_handoff_2()
            with self.assertRaisesRegex(rehearse.Failure,'is Acknowledged'): self.handoff_2_fake(5).pos_handoff_2()   # Closed also clears openResult
    def test_the_rotated_stop_window_is_kept_redacted_and_fails_closed(self):
        import rehearse
        gen=self._secret_generation()
        said=[]
        class Fake(rehearse.Rehearsal):
            def __init__(self,g): self.evidence,self.gen,self.target=Path(tempfile.mkdtemp()),g,2
            def say(self,m): said.append(m)
        r=Fake(gen); r.keep_stop_window(2,'t1 local timeout\nt2 key hunter2-faucet-password\nt3 private_key=abc')
        out=(r.evidence/'stop-window-2-v2.log').read_text()
        self.assertIn('local timeout',out); self.assertNotIn('hunter2',out); self.assertIn(rehearse.WITHHELD_LINE,out)
        r.keep_stop_window(2,'t9 the second restart')
        self.assertIn('local timeout',(r.evidence/'stop-window-2-v2.log').read_text(),'the first window is not overwritten')
        self.assertIn('the second restart',(r.evidence/'stop-window-2-v2-again.log').read_text())
        r=Fake(gen)
        with patch('rehearse.redact_log',lambda text,secrets=(): (text.splitlines(),0,0)): r.keep_stop_window(1,'t1 hunter2-faucet-password')
        self.assertFalse((r.evidence/'stop-window-2-v1.log').exists(),'a literal survived: nothing is written')
        self.assertTrue(any('NOT kept' in m for m in said))
        for g in (None,Path(tempfile.mkdtemp())):   # no generation, or a scan that finds nothing
            r=Fake(g); r.keep_stop_window(1,'t1 anything')
            self.assertFalse((r.evidence/'stop-window-2-v1.log').exists())
    def test_the_driver_output_is_redacted_before_it_reaches_the_job_log(self):
        import rehearse,io,contextlib
        gen=self._secret_generation()
        class Fake(rehearse.Rehearsal):
            def __init__(self,g): self.gen,self.log,self.results=g,io.StringIO(),[]
        def printed(r,fn):
            out=io.StringIO()
            with contextlib.redirect_stdout(out): fn()
            return out.getvalue()+r.log.getvalue()
        r=Fake(gen)
        out=printed(r,lambda: r.say('relayer: exit 1: key hunter2-faucet-password rejected'))
        self.assertNotIn('hunter2',out); self.assertIn('[redacted]',out)
        out=printed(r,lambda: r.say(r.scrub('the token is checked\nservice line hunter2-faucet-password\nprivate_key=abc',True)))
        self.assertNotIn('hunter2',out); self.assertNotIn('private_key',out); self.assertIn(rehearse.WITHHELD_LINE,out)
        self.assertIn('the token is checked',printed(r,lambda: r.say('the token is checked')),'the driver\'s own words are not withheld by pattern')
        def failing_stage():
            raise rehearse.Failure('ubft: exit 1: hunter2-faucet-password')
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(rehearse.Failure): r.stage('s',failing_stage)
        self.assertNotIn('hunter2',r.log.getvalue()); self.assertNotIn('hunter2',r.results[-1][2])
        calls=[]
        orig=rehearse.known_secrets
        with patch('rehearse.known_secrets',lambda g: calls.append(g) or orig(g)):
            r=Fake(gen)
            for _ in range(5): printed(r,lambda: r.say('a line'))
        self.assertEqual(len(calls),1,'the generation is scanned once, not per line')
        for g in (Path(tempfile.mkdtemp()),Path(tempfile.mkdtemp())/'missing'):   # a scan that finds nothing or fails: the text is withheld, nothing raises
            r=Fake(g); out=printed(r,lambda: r.say('stderr hunter2-faucet-password'))
            self.assertNotIn('hunter2',out); self.assertIn('output withheld',out)
        r=Fake(gen)
        with patch('rehearse.redact_log',lambda text,secrets=(): (text.splitlines(),0,0)):
            out=printed(r,lambda: r.say(r.scrub('x hunter2-faucet-password',True)))
        self.assertNotIn('hunter2',out,'a literal that survives the redaction is withheld')
    def test_a_secret_written_mid_run_is_redacted_after_a_rescan(self):
        import rehearse,io,contextlib
        gen=self._secret_generation()
        class Fake(rehearse.Rehearsal):
            def __init__(self,g): self.gen,self.log,self.results=g,io.StringIO(),[]
        def said(r,text):
            with contextlib.redirect_stdout(io.StringIO()): r.say(text)
            return r.log.getvalue().splitlines()[-1]
        r=Fake(gen); said(r,'first line')   # the generation is scanned here
        late,owner='latekey'+'ab'*20,'ownerkey'+'cd'*20
        (gen/'heavy-joiner'/'root').mkdir(parents=True); (gen/'heavy-joiner'/'root'/'keys.json').write_text(json.dumps({'sigKey':{'privateKey':late}}))
        (gen/'heavy-joiner'/'identity.json').write_text(json.dumps({'ownerKey':owner,'payee':'0x'+'1'*40}))
        (gen/'validator2'/'auth').mkdir(parents=True); (gen/'validator2'/'auth'/'operator.cred').write_text('LATECREDENTIAL0123456789abcdef\n')
        self.assertIn(late,said(r,'x '+late),'documents the cache: a key written after the scan is not known until a rescan')
        r.rescan()
        for secret in (late,owner,'LATECREDENTIAL0123456789abcdef'): self.assertNotIn(secret,said(r,'y '+secret))
        self.assertIn('0x'+'1'*40,said(r,'payee 0x'+'1'*40),'the public fields of an identity file stay readable')
        (gen/'heavy-joiner'/'evm').mkdir(); (gen/'heavy-joiner'/'evm'/'keys.json').write_text(json.dumps({'sigKey':{'privateKey':'second'+'ef'*20}}))
        with contextlib.redirect_stdout(io.StringIO()): r.stage('s',lambda: None)   # a stage starts with a fresh scan
        self.assertNotIn('second'+'ef'*20,said(r,'z second'+'ef'*20))
        def failing():
            (gen/'heavy-joiner'/'third.key').write_text('thirdkey'+'01'*20+'\n')   # written inside the stage, after its first lines
            said(r,'inside'); raise rehearse.Failure('wrote '+'thirdkey'+'01'*20)
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(rehearse.Failure): r.stage('f',failing)
        self.assertNotIn('thirdkey',r.log.getvalue().splitlines()[-1],'a key written inside the failing stage is scanned for before its FAIL line')
    def test_compose_logs_are_redacted_or_withheld_before_upload(self):
        import redact_evidence
        gen=self._secret_generation()
        log=Path(tempfile.mkdtemp())/'compose-logs.txt'
        log.write_text('t1 round 7\nt2 hunter2-faucet-password\nt3 private_key=abc\n')
        redact_evidence.redact_file(gen,log)
        out=log.read_text()
        self.assertIn('t1 round 7',out); self.assertNotIn('hunter2',out); self.assertNotIn('abc',out)
        log.write_text('t1 hunter2-faucet-password\n')
        redact_evidence.redact_file(Path(tempfile.mkdtemp()),log)   # a scan that finds nothing did not see the generation
        self.assertTrue(log.read_text().startswith('[log withheld'),log.read_text())
        log.write_text('t1 hunter2-faucet-password\n')
        with patch('redact_evidence.redact_log',lambda text,secrets=(): (text.splitlines(),0,0)): redact_evidence.redact_file(gen,log)
        self.assertNotIn('hunter2',log.read_text(),'a literal survived: none of the content stays')
    def test_every_workflow_redacts_the_compose_logs_it_uploads(self):
        for name in ('testnet-rehearsal.yml','testnet-bridge.yml'):
            lines=(Path(__file__).resolve().parents[2]/'.github'/'workflows'/name).read_text().splitlines()
            taken=[i for i,l in enumerate(lines) if "compose-logs.txt'" in l and ' logs ' in l]
            self.assertTrue(taken,name)
            for i in taken:
                self.assertIn('redact_evidence.py',lines[i+1],f'{name}:{i+1} uploads compose logs unredacted')
                self._redaction_line_withholds_when_the_script_cannot_start(name,lines[i+1].strip())
    def _redaction_line_withholds_when_the_script_cannot_start(self,name,line):
        """Run the workflow's own line from a directory without the script: the raw log must not survive it."""
        import subprocess
        home=Path(tempfile.mkdtemp()); fake=home/'bin'; fake.mkdir()
        (fake/'sudo').write_text('#!/bin/sh\nexec env "$@"\n'); (fake/'sudo').chmod(0o755)
        temp=home/'runner'
        for d in ('evidence','evidence-pos','evidence-join'): (temp/d).mkdir(parents=True); (temp/d/'compose-logs.txt').write_text('raw hunter2-secret\n')
        done=subprocess.run(['bash','-e','-c',line],cwd=home,env={**os.environ,'PATH':f'{fake}:{os.environ["PATH"]}','RUNNER_TEMP':str(temp),'G':str(home)},capture_output=True,text=True)
        self.assertEqual(done.returncode,0,f'{name}: {line}: {done.stderr}')
        path=re.search(r'\$RUNNER_TEMP/([^"\']+)',line).group(1)
        self.assertEqual((temp/path).read_text(),'[log withheld: redaction did not finish]\n',f'{name}: {line}')
    def test_a_restored_generation_is_scanned_with_its_original(self):
        import rehearse
        original=self._secret_generation(); restored=original.with_name(original.name+'-restored'); restored.mkdir()
        self.assertIn('hunter2-faucet-password',rehearse.known_secrets(restored))
        shutil.rmtree(original)
        with self.assertRaises(rehearse.SecretScanError): rehearse.known_secrets(restored)
    def test_the_join_profile_runs_the_heavy_joiner_before_the_slow_restart(self):
        import rehearse
        text=(Path(__file__).resolve().parents[2]/'.github'/'workflows'/'testnet-rehearsal.yml').read_text()
        wanted=re.search(r'"(?:\$\{JOIN_STAGES:-)?(up,[^"}]*pos-join-heavy[^"}]*)\}?"',text).group(1).split(',')   # the default list; JOIN_STAGES overrides it (#905)
        runs=[name for name,_ in rehearse.STAGES+rehearse.POS_STAGES if name in wanted]   # main() walks these and uses --stages only as a filter
        self.assertEqual(set(runs),set(wanted),'a stage the workflow names does not exist')
        self.assertLess(runs.index('pos-join-heavy'),runs.index('pos-restart'),'pos-restart can outlast the election cadence, and the open attempt never sees the heavy joiner')
    def test_the_restore_abort_pattern_matches_compose_log_lines(self):
        """#905: `compose logs --timestamps` prefixes a line with the service and the time, so a panic is not at the start of the line."""
        import rehearse
        hit=rehearse.Rehearsal.ABORT_LINES
        for line in ('shard5-1  | 2026-11-08T13:57:36.388735271Z panic: runtime error: index out of range',
                     'shard5-1  | 2026-11-08T13:57:36.388735271Z runtime/cgo: pthread_create failed: Resource temporarily unavailable',
                     'shard5-1  | 2026-11-08T13:57:36.390850679Z SIGABRT: abort', 'shard5-1  | fatal error: all goroutines are asleep', 'panic: boom'):
            self.assertTrue(hit.search(line),line)
        for line in ('shard5-1  | 2026-11-08T13:57:36Z goroutine 1 [running]:', 'shard5-1  | Error: restore requires a fresh BFT data directory: /state/execution-journal.db already exists'):
            self.assertFalse(hit.search(line),line)
    def test_a_restore_keeps_the_whole_log_redacted(self):
        import rehearse
        gen=self._secret_generation()
        whole='fatal error: the first line of the crash\nt2 hunter2-faucet-password\n'
        class Fake(rehearse.Rehearsal):
            def __init__(self,up): self.gen,self.dir,self.up=gen,Path(tempfile.mkdtemp()),up
            def evh(self): return self.dir
            def say(self,m): pass
            def expect(self,ok,what,detail=''):
                if not ok: raise rehearse.Failure(what)
            def compose(self,*a,**k):
                if a[0]=='ps': return 'shard5' if self.up else 'shard1'
                return 'the last lines' if '--tail' in a else whole
        with patch('rehearse.time.sleep'):
            r=Fake(False)
            with self.assertRaisesRegex(rehearse.Failure,'runs as a restore'): r.expect_restore_running(5)
            out=(r.dir/'joiner-shard-5-restore-whole.log').read_text()
            self.assertIn('the first line of the crash',out); self.assertNotIn('hunter2',out)
            r=Fake(True); r.expect_restore_running(5)
            self.assertIn('the first line of the crash',(r.dir/'joiner-shard-5-restore-whole.log').read_text(),'a restart loop can read as running at the look')
    def test_every_log_of_a_service_is_kept_redacted(self):
        here=Path(__file__).resolve().parent
        for name in ('rehearse.py','pos_crash.py','pos_join.py'):
            for n,line in enumerate((here/name).read_text().splitlines(),1):
                if 'head + body' in line: continue   # capture_restart_window, which has redacted it
                self.assertFalse(re.search(r"\.log'?\)\.write_text\(",line),f'{name}:{n} writes a log raw: {line.strip()}')
    def test_an_after_transition_sample_goes_to_every_survivor(self):
        import rehearse
        r=self.after_transition_fake(lambda url:{'result':'0xtx'})
        with patch.object(rehearse,'AFTER_TRANSITION_SAMPLES',2): self.assertEqual(r.after_transition_latency(2,[1,3,4],600,0),'0xtx')
        self.assertEqual(r.sent,[f'http://ureth{j}:8545' for j in (1,3,4)]*2,'the validators have no peers: a pool not sent it never holds it')
    def test_an_after_transition_row_says_when_its_sample_was_accepted(self):
        import datetime,rehearse,time
        r=self.after_transition_fake(lambda url:{'result':'0xtx'})
        before=datetime.datetime.now(datetime.timezone.utc)
        with patch.object(rehearse,'AFTER_TRANSITION_SAMPLES',2): r.after_transition_latency(2,[1,3,4],600,time.monotonic()-100)
        rows=[json.loads(x) for x in (r.evidence/'restart-latency.jsonl').read_text().splitlines()]
        self.assertEqual([x['sample'] for x in rows],[0,1])
        for row in rows:
            self.assertTrue(100<=row['since_stop']<160,row)   # #886: the report splits the samples still in the adaptation burst on this
            self.assertLess((datetime.datetime.fromisoformat(row['accepted_at'].replace('Z','+00:00'))-before).total_seconds(),60,row)
    def test_a_refused_after_transition_sample_fails_at_once(self):
        import rehearse
        r=self.after_transition_fake(lambda url:{'error':{'message':'replacement underpriced'}} if 'ureth3' in url else {'result':'0xtx'})
        with patch.object(rehearse,'AFTER_TRANSITION_SAMPLES',2),self.assertRaisesRegex(rehearse.Failure,'survivor 3 accepts'): r.after_transition_latency(2,[1,3,4],600,0)
        self.assertEqual(r.sent,[f'http://ureth{j}:8545' for j in (1,3)],'not after a 600 s wait for its receipt')
    def test_after_transition_samples_are_off_until_the_pin_has_886(self):
        import rehearse
        said=[]
        class Fake(rehearse.Rehearsal):
            def __init__(self): self.n,self.pods,self.manifest,self.evidence,self.target=3,[1],{'funder_address':'0x'+'11'*20},Path(tempfile.mkdtemp()),2
            def say(self,m): said.append(m)
            def expect(self,ok,what,detail=''): assert ok,what
            def compose(self,*a,**k): return 'a stop window line'
            chain_id=1
            def http(self,*a,**k): return (200,'')
            def call(self,method,params=()):
                if method=='eth_getTransactionReceipt': return {'blockHash':'0xb'}
                if method=='eth_sendRawTransaction': return self.inner_reply()['result']
                return '0x1'
            def ureth(self,j,method,params=None):
                if method=='eth_getTransactionReceipt': self.asked=params[0]
                return '0x1'
            def raw_tx(self,*a): return '0xraw'
            def cast_run(self,*a): return '0xtx'
            def inner_reply(self,*a): return {'result':'0xtx'}
            def wait(self,what,probe,seconds):
                if 'mines it' in what: return {'status':'0x1','blockHash':'0xb'}
                if 'catches up to the last' in what:
                    self.last=probe()
                    raise rehearse.Failure('stop after the catch-up wait')
                if 'catches up' in what: return {'blockHash':'0xb'}
                return True
        r=Fake()
        with patch.object(rehearse,'AFTER_TRANSITION_SAMPLES',0),self.assertRaises(rehearse.Failure): r.pod_restart(rotated=True)   # past the mining wait: the record is written before anything else can fail
        self.assertEqual(rehearse.AFTER_TRANSITION_SAMPLES,12,'the pin contains #886: twelve after-transition samples (0 at a pin without it: run 41737297875)')
        rows=[json.loads(x) for x in (r.evidence/'restart-latency.jsonl').read_text().splitlines()]
        self.assertEqual([x['phase'] for x in rows],['transition','window'],'no samples')
        self.assertEqual(r.asked,'0xtx','the wait falls back to the transition transaction')
    def _secret_generation(self):
        gen=Path(tempfile.mkdtemp())
        (gen/'faucet-secrets').mkdir(); (gen/'faucet-secrets'/'password').write_text('hunter2-faucet-password\n')
        (gen/'faucet-secrets'/'keystore.json').write_text(json.dumps({'address':'a'*40,'crypto':{'ciphertext':'c0ffee'*8,'kdf':'scrypt'}}))
        (gen/'validator1'/'auth'/'client').mkdir(parents=True); (gen/'validator1'/'auth'/'client'/'client.cred').write_text('CREDENTIALBYTES0123456789abcdef\n')
        (gen/'validator1'/'root').mkdir(); (gen/'validator1'/'root'/'keys.json').write_text(json.dumps({'signingKey':{'privateKey':'deadbeef'*8,'publicKey':'pub'+'0'*30}}))
        (gen/'validator1'/'jwt').mkdir(); (gen/'validator1'/'jwt'/'jwt.hex').write_text('9f'*32+'\n')   # the Engine JWT: mounted by the root, the shard and ureth
        (gen/'validator1'/'jwt'/'engine-note.txt').write_text('ONLYTHEDIRECTORYRULECATCHESTHIS\n')   # a file in a secret directory is a secret whatever its name
        (gen/'validator1'/'root'/'jwt.hex.bak').write_text('ONLYTHENAMERULECATCHESTHIS0123\n')   # a secret by its name wherever it is
        (gen/'validator1'/'data').mkdir(); (gen/'validator1'/'data'/'password').write_text('inside-a-data-dir-never-read')
        (gen/'manifest.json').write_text(json.dumps({'validators':3}))
        return gen
    def test_the_secret_files_of_a_generation_are_found_and_public_fields_are_not(self):
        import rehearse
        found=rehearse.known_secrets(self._secret_generation())
        for secret in ('hunter2-faucet-password','c0ffee'*8,'CREDENTIALBYTES0123456789abcdef','deadbeef'*8,'9f'*32,'ONLYTHEDIRECTORYRULECATCHESTHIS','ONLYTHENAMERULECATCHESTHIS0123'):
            self.assertIn(secret,found)
        self.assertNotIn('pub'+'0'*30,found,'a public key field is not a secret')
        self.assertNotIn('a'*40,found,'the keystore address is public')
        self.assertNotIn('inside-a-data-dir-never-read',found,'chain data directories are not entered')
    def test_the_secret_scan_fails_closed_when_it_finds_nothing_or_cannot_read(self):
        import rehearse
        with self.assertRaises(rehearse.SecretScanError): rehearse.known_secrets(Path(tempfile.mkdtemp())/'missing')
        with self.assertRaises(rehearse.SecretScanError): rehearse.known_secrets(Path(tempfile.mkdtemp()))   # a generation always has its faucet password and JWT: an empty scan did not see it
        gen=self._secret_generation()
        real=Path.read_text
        def unreadable(self,*a,**k):
            if self.name=='client.cred': raise PermissionError(13,'Permission denied')
            return real(self,*a,**k)
        with patch.object(Path,'read_text',unreadable), self.assertRaises(rehearse.SecretScanError) as e: rehearse.known_secrets(gen)
        self.assertIn('client.cred',str(e.exception))
        with patch('rehearse.os.walk',lambda top,onerror=None: (onerror(OSError(13,'Permission denied','/x')),iter(()))[1]), self.assertRaises(rehearse.SecretScanError): rehearse.known_secrets(gen)
    def test_a_log_is_redacted_by_literal_and_by_pattern(self):
        import rehearse
        text='\n'.join(['2026 round 7 local timeout leader=3','2026 loaded key hunter2-faucet-password from disk','2026 config private_key=abcd','2026 Authorization: Bearer x','2026 vote sent'])
        lines,scrubbed,withheld=rehearse.redact_log(text,{'hunter2-faucet-password'})
        self.assertEqual(lines[0],'2026 round 7 local timeout leader=3')
        self.assertEqual(lines[-1],'2026 vote sent')
        self.assertEqual(lines[1],'2026 loaded key [redacted] from disk','a known literal is scrubbed in place')
        self.assertTrue(all(l==rehearse.WITHHELD_LINE for l in lines[2:4]),lines)
        self.assertEqual((scrubbed,withheld),(1,2))
        self.assertFalse(any('hunter2' in l for l in lines))
    def _capture_fake(self,logs):
        import rehearse
        calls=[]
        class Fake(rehearse.Rehearsal):
            def __init__(self,gen): self.n,self.evidence,self.gen=3,Path(tempfile.mkdtemp()),gen
            def say(self,m): calls.append(('say',m))
            def compose(self,*a,**k): calls.append(('compose',a)); return logs.get(a[-1],'')
        return Fake,calls
    def test_the_stop_window_capture_reads_only_root_and_shard_logs_and_keeps_no_secret(self):
        import rehearse
        gen=self._secret_generation()
        logs={'root2':'t1 local timeout round 9\nt2 key hunter2-faucet-password\nt3 leader 2 down','shard1':'t4 CREDENTIALBYTES0123456789abcdef in line\nt5 proposal sent pub'+'0'*30,'shard3':'t6 engine jwt '+'9f'*32+' loaded'}
        Fake,calls=self._capture_fake(logs); r=Fake(gen)
        r.capture_restart_window(2,'2026-11-04T10:00:00.000000Z',41)
        services=[c[1][-1] for c in calls if c[0]=='compose']
        self.assertEqual(services,[f'{role}{j}' for role in ('root','shard') for j in (1,2,3)],'no authority, signer or ureth service is read')
        self.assertTrue(all(c[1][0]=='logs' and '--since' in c[1] and '--until' in c[1] for c in calls if c[0]=='compose'))
        out=(r.evidence/'pod-restart-logs'/'validator2-down-41s.log').read_text()
        for secret in ('hunter2-faucet-password','CREDENTIALBYTES0123456789abcdef','9f'*32): self.assertNotIn(secret,out)
        self.assertIn('local timeout round 9',out); self.assertIn('leader 2 down',out); self.assertIn('pub'+'0'*30,out)
        self.assertIn('3 secret literals scrubbed',out)
    def test_the_stop_window_capture_writes_nothing_when_a_secret_literal_survives(self):
        import rehearse
        gen=self._secret_generation()
        Fake,calls=self._capture_fake({'root1':'t1 value hunter2-faucet-password'}); r=Fake(gen)
        with patch('rehearse.redact_log',lambda text,secrets=(): (text.splitlines(),0,0)):
            r.capture_restart_window(1,'2026-11-04T10:00:00.000000Z',5)
        self.assertFalse((r.evidence/'pod-restart-logs').exists(),'fail closed: nothing is written')
        self.assertTrue(any('NOT kept' in m for k,m in calls if k=='say'))
        Fake2,calls2=self._capture_fake({}); r2=Fake2(None)   # no generation: nothing is scanned (never the working directory) and nothing is written
        with patch('rehearse.known_secrets',side_effect=AssertionError('no generation, no scan')):
            r2.capture_restart_window(1,'2026-11-04T10:00:00.000000Z',5)
        self.assertFalse((r2.evidence/'pod-restart-logs').exists())
        self.assertTrue(any('not kept' in m for k,m in calls2 if k=='say'))
        Fake3,calls3=self._capture_fake({'root1':'t1 anything'}); r3=Fake3(Path(tempfile.mkdtemp()))   # a generation the scan finds nothing in: fail closed
        r3.capture_restart_window(1,'2026-11-04T10:00:00.000000Z',5)
        self.assertFalse((r3.evidence/'pod-restart-logs').exists())
        self.assertFalse(any(k=='compose' for k,m in calls3),'no log is even read when the scan is incomplete')
    def test_only_the_poa_pod_restart_keeps_the_stop_window_logs(self):
        import rehearse
        kept=[]
        class Fake(rehearse.Rehearsal):
            def __init__(self): self.n,self.pods,self.manifest,self.evidence,self.target=3,[1],{'funder_address':'0x'+'11'*20},Path(tempfile.mkdtemp()),2
            def say(self,*a): pass
            def expect(self,ok,what,detail=''): assert ok,what
            def compose(self,*a,**k): return ''
            chain_id=1
            def http(self,*a,**k): return (200,'')
            def call(self,method,params=()):
                if method=='eth_getTransactionReceipt': return {'blockHash':'0xb'}
                if method=='eth_sendRawTransaction': return '0xtx'
                return '0x1'
            def ureth(self,j,method,params=None): return '0x1'
            def raw_tx(self,*a): return '0xraw'
            def cast_run(self,*a): return '0xtx'
            def inner_reply(self,*a): return {'result':'0xtx'}
            def capture_restart_window(self,i,start,stall): kept.append((i,start.endswith('Z'),stall))
            def wait(self,what,probe,seconds):
                if 'mines it' in what: return {'status':'0x1','blockHash':'0xb'}
                if 'catches up' in what: raise rehearse.Failure('stop after the mining check')
                return True
        for rotated,expect in ((False,1),(True,0)):
            kept.clear()
            with self.assertRaises(rehearse.Failure): Fake().pod_restart(rotated=rotated)
            self.assertEqual(len(kept),expect,rotated)
    def test_the_window_is_tagged_with_its_t2_repeats(self):
        import rehearse
        line=lambda node,shard,root: f'{node}-1  | '+json.dumps({'message':'certificate admitted','round':shard,'rootRound':root,'time':f't{root}'})
        log='\n'.join([line('shard1',177,612),line('shard3',177,612),'root1-1  | not json',line('shard1',177,624),line('shard3',177,624),line('shard1',179,628),line('shard3',179,628),line('shard1',179,628)])
        self.assertEqual(rehearse.repeated_certificates(log),[{'shardRound':177,'rootRound':624,'firstRootRound':612,'time':'t624'}],'one repeat, once; the same certificate logged again is not one')
        self.assertEqual(rehearse.repeated_certificates(line('shard1',1,2)+'\n'+line('shard1',2,3)),[])
    def test_pos_owner_names_the_revert_selector_it_expects(self):
        import json,rehearse,pos_owner
        class Fake:   # the two helpers it needs: a selector table and an eth_call that fails with a given revert data
            cast='cast'
            def __init__(self,data): self.data=data
            def cast_run(self,*a):
                assert all(isinstance(x,str) for x in a),a   # subprocess takes strings only
                return '0xaaaaaaaa' if a[0]=='sig' else '0xcalldata'
            def rpc(self,body,ip): return 200,json.dumps({'error':{'data':self.data}})
            def expect(self,ok,what,detail=''):
                if not ok: raise rehearse.Failure(what)
        Fake.__module__=rehearse.__name__
        pos_owner.expect_reverts(Fake('0xaaaaaaaa00'),'NotOwner()','0x1','0x2','f()')
        pos_owner.expect_reverts(Fake('0xaaaaaaaa00'),'NotOwner()','0x1','0x2','f(uint256,address)',1,'0x3')   # a number argument (the first run failed on it)
        with self.assertRaises(rehearse.Failure): pos_owner.expect_reverts(Fake('0xbbbbbbbb'),'NotOwner()','0x1','0x2','f()')   # another error
        with self.assertRaises(rehearse.Failure): pos_owner.expect_reverts(Fake(''),'NotOwner()','0x1','0x2','f()')   # no revert at all
        receipt={'blockNumber':'0x8','blockHash':'0x'+'aa'*32}
        covered=Fake('0xaaaaaaaa00')
        covered.wait_receipt_block=Mock()
        covered.inner_reply=Mock(return_value={'error':{'data':covered.data}})
        covered.rpc=Mock(side_effect=AssertionError('the gateway latest read can be behind'))
        pos_owner.expect_reverts(covered,'NotOwner()','0x1','0x2','f()',receipt=receipt)
        covered.wait_receipt_block.assert_called_once_with(receipt)
        covered.inner_reply.assert_called_once_with('http://ureth1:8545','eth_call',[{'from':'0x1','to':'0x2','value':'0x0','data':'0xcalldata'},'0x8'])
    def test_the_paired_client_gets_the_registry_genesis_commitment(self):
        # ureth requires --unicity.genesis-commitment (a required argument since 6e59b68c, still at the pinned ureth), and b1-profile does not print it
        slot='0x'+'ab'*32
        class Done: stdout=slot+'\n'
        real=generate.subprocess.run
        generate.subprocess.run=lambda *a,**k: Done()
        try:
            reg=pos.REGISTRY.lower().removeprefix('0x')
            word='0x'+'01'*32
            self.assertEqual(generate.genesis_commitment({'alloc':{pos.REGISTRY:{'storage':{slot.upper().replace('0X','0x'):word}}}}),word)
            self.assertEqual(generate.genesis_commitment({'alloc':{reg:{'storage':{slot:'0x5'}}}}),'0x'+'00'*31+'05')
            for bad in ({}, {slot:'0x0'}):
                with self.assertRaises(ValueError): generate.genesis_commitment({'alloc':{reg:{'storage':bad}}})
        finally: generate.subprocess.run=real
    def test_the_shadow_profile_has_the_hook_and_no_election(self):
        d={'custody':'0xc','election':'0xe'}
        args=pos.profile_args(d,{'election':'/m.json','hook':'/h.jsonl'},shadow=True)
        self.assertNotIn('--election',args);self.assertNotIn('--elect-measurement',args)
        self.assertEqual((args[args.index('--records-custody')+1],args[args.index('--hook-measurement')+1],args[args.index('--elect-caps')+1]),('0xc','/h.jsonl','16,1,6'))
        full=pos.profile_args(d,{'election':'/m.json','hook':'/h.jsonl'})
        self.assertEqual(sorted(set(full)-set(args)),sorted(['--election','--elect-measurement','0xe','/m.json']))
    def test_the_rehearsal_trust_base_carries_the_elected_weights(self):
        """The rehearsal's own handoff stages (#1505): next_trust_base reads the result's frozen weights and passes them as --root-weights, so a weighted
        election becomes a weighted successor trust base (the candidate and the shard configuration carry the same weights)."""
        import rehearse
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            class Fake:
                gen, evidence, n, target, calls, joiners = root / 'gen', root / 'ev', 4, 2, [], set()
                network_id = rehearse.Rehearsal.network_id
                previous_trust_base = rehearse.Rehearsal.previous_trust_base

                def view_text(self, *args):
                    return '[(1, 1, 1, 1, 0xaa), (2, 1, 1, 1, 0xbb), (3, 1, 1, 1, 0xcc), (4, 1, 2, 2, 0xdd)]'
                def expect(self, cond, what, detail=''):
                    assert cond, f'{what}: {detail}'
                def host_ubft(self, *args):
                    self.calls.append(args)
                    return ''
            Fake.elected_weights, Fake.next_trust_base = rehearse.Rehearsal.elected_weights, rehearse.Rehearsal.next_trust_base
            fake = Fake()
            (fake.gen / 'network').mkdir(parents=True)
            (fake.gen / 'network' / 'trust-base.json').write_text(json.dumps({'networkId': 17}))
            (fake.gen / 'network' / 'pos-deployment.json').write_text(json.dumps({'election': '0xe', 'custody': '0xc'}))
            (fake.gen / 'network' / 'pos-plan.json').write_text(json.dumps({'identities': [{'stakingId': i} for i in (1, 2, 3, 4)]}))
            fake.evidence.mkdir()
            fake.next_trust_base('result')
            generate_call = [c for c in fake.calls if c[:2] == ('trust-base', 'generate')][0]
            self.assertEqual(generate_call[generate_call.index('--network-id') + 1], 17)
            self.assertEqual(generate_call[generate_call.index('--root-weights') + 1], '1,1,1,2')
            self.assertEqual(fake.elected_weights('result'), {1: 1, 2: 1, 3: 1, 4: 2})
    def test_a_higher_lots_cap_must_name_the_hook_reservation_its_measurement_admits(self):
        """At (16,2,6) the cold recovery record measures 2,897,998 gas (script/measure-hook-gas.sh), so the package's 3,500,000 is below the 25% margin
        (3,622,498): a --pos-lots above 1 generation must name its own reservation instead of silently keeping the pin."""
        d = {'custody': '0xc', 'election': '0xe'}
        args = pos.profile_args(d, {'election': '/m.json', 'hook': '/h.jsonl'}, caps=(16, 2, 6), hook_record_gas=3_700_000)
        self.assertEqual(args[args.index('--hook-record-gas') + 1], '3700000')
        default = pos.profile_args(d, {'election': '/m.json', 'hook': '/h.jsonl'})
        self.assertEqual(default[default.index('--hook-record-gas') + 1], str(pos.HOOK_RECORD_GAS))
        base = [sys.executable, str(Path(__file__).parent / 'generate.py'), '--out', '/nonexistent/tn-x', '--validators', '4', '--ubft', 'x', '--keygen', 'x',
                '--b1genesis', 'x', '--images', 'x', '--captcha-sitekey', 'a', '--captcha-secret-file', 'x', '--first-generation', '--pos', '--pos-contracts', 'x']
        done = subprocess.run([*base, '--pos-lots', '2'], text=True, capture_output=True)
        self.assertEqual(done.returncode, 2)
        self.assertIn('measure script/measure-hook-gas.sh', done.stderr)
        done = subprocess.run([*base, '--hook-record-gas', '3700000'], text=True, capture_output=True)
        self.assertNotIn('measure script/measure-hook-gas.sh', done.stderr)
    def test_the_rehearsal_lots_change_the_caps_the_measurement_is_taken_at(self):
        """--pos-lots (rehearsal only) raises lMax: the profile's caps follow it, so b1-profile's AtCaps check is taken at the same caps. The package's own
        caps stay (16,1,6) and the genesis-weight rule stays unit: unequal weights are elected, never a genesis."""
        d={'custody':'0xc','election':'0xe'}
        args=pos.profile_args(d,{'election':'/m.json','hook':'/h.jsonl'},caps=(16,2,6))
        self.assertEqual(args[args.index('--elect-caps')+1],'16,2,6')
        self.assertEqual(pos.CAPS,(16,1,6))
        with tempfile.TemporaryDirectory() as tmp:
            g=pos.Genesis(Path(tmp)/'w','x','x',Path(tmp),'tn-x',31337,(1,2),caps=(16,2,6))
            self.assertEqual(g.caps,(16,2,6))
    def test_pos_lots_needs_pos_and_stays_in_the_contracts_ceiling(self):
        base=[sys.executable,str(Path(__file__).parent/'generate.py'),'--out','/nonexistent/tn-x','--validators','4','--ubft','x','--keygen','x','--b1genesis','x',
              '--images','x','--captcha-sitekey','a','--captcha-secret-file','x','--first-generation']
        done=subprocess.run([*base,'--pos-lots','2'],text=True,capture_output=True)
        self.assertEqual(done.returncode,2);self.assertIn('--pos-lots needs --pos',done.stderr)
        done=subprocess.run([*base,'--pos','--pos-contracts','x','--pos-lots','9'],text=True,capture_output=True)
        self.assertEqual(done.returncode,2);self.assertIn('--pos-lots must be 1..8',done.stderr)
    def test_the_caps_are_covered_by_the_per_record_reservation(self):
        # Hosted CI reported 3,174,198 after margin for the cold RecoveryAck at the legacy caps.
        self.assertEqual(pos.CAPS,(16,1,6))
        self.assertLessEqual(3_174_198,pos.HOOK_RECORD_GAS)
        self.assertGreater(3_629_888*125//100,pos.HOOK_RECORD_GAS)
    def test_pos_refuses_more_validators_than_the_caps_cover_before_any_key(self):
        done=subprocess.run([sys.executable,str(Path(__file__).parent/'generate.py'),'--out','/nonexistent/tn-x','--validators',str(pos.CAPS[2]+1),'--ubft','x','--keygen','x','--b1genesis','x',
            '--images','x','--captcha-sitekey','a','--captcha-secret-file','x','--first-generation','--pos','--pos-contracts','x'],text=True,capture_output=True)
        self.assertEqual(done.returncode,2);self.assertIn('cover at most %d genesis identities'%pos.CAPS[2],done.stderr)
    def test_genesis_weights_default_to_one_and_nothing_else_is_buildable(self):
        self.assertEqual(pos.genesis_weights(4),[1,1,1,1]);self.assertEqual(pos.genesis_weights(3,['1','1','1']),[1,1,1])
        for bad,why in ((['1','1'],'one per identity'),(['0','1','1'],'positive'),(['2','1','1'],'stake == 1'),(['1','1','4'],'elected by a handoff')):
            with self.assertRaises(pos.PosError) as e: pos.genesis_weights(3,bad)
            self.assertIn(why,str(e.exception))
    def test_the_plan_carries_one_weight_per_identity_in_the_trust_base_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp=Path(tmp);(tmp/'tb.json').write_text(json.dumps({'rootNodes':[{'nodeId':'r%d'%i,'sigKey':'0x0%d'%i} for i in (1,2,3)]}))
            (tmp/'c.json').write_text(json.dumps({'validators':[{'nodeId':'e%d'%i,'sigKey':'0x1%d'%i} for i in (1,2,3)]}))
            script=Path(__file__).resolve().parents[2]/'scripts/p85-genesis-plan.py'
            plan=lambda units:subprocess.run([sys.executable,str(script),str(tmp/'tb.json'),str(tmp/'c.json'),'100',units],text=True,capture_output=True)
            self.assertEqual([r['bondUnits'] for r in json.loads(plan('1').stdout)['identities']],[1,1,1])          # the lane's single number
            self.assertEqual([r['bondUnits'] for r in json.loads(plan('1,2,4').stdout)['identities']],[1,2,4])
            self.assertNotEqual(plan('1,2').returncode,0)
    def test_the_topology_runs_the_roots_on_the_pos_flags_and_not_the_poa_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'tn-fixture';out.mkdir()
            images={k:'sha256:'+'a'*64 for k in ['node','rpc','guard','signer']}
            ids={'root':['r%d'%i for i in range(3)],'evm':['e%d'%i for i in range(3)]}
            for with_pos in (False,True):
                cfg=generate.topology(out,3,ids,images,'captcha',(),30000000,with_pos)
                for i in (1,2,3):
                    root=cfg['services']['root%d'%i]['entrypoint']
                    self.assertIn('--q3-lane',root);self.assertIn('--b1-registry',root);self.assertIn('--profile-3',root)
                    if with_pos:
                        self.assertEqual(root[root.index('--pos-deployment')+1],'/network/pos-deployment.json')
                        self.assertEqual(root[root.index('--pos-genesis-identities')+1],'/network/pos-genesis-identities.json')
                        self.assertEqual(root[root.index('--pos-evm-rpc')+1],'http://ureth%d:8545'%i)
                        self.assertNotIn('--genesis-identities',root)
                    else:
                        self.assertNotIn('--pos-deployment',root);self.assertIn('--genesis-identities',root)
    def test_the_contracts_checkout_must_be_clean_at_the_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo=Path(tmp)/'contracts';(repo/'script').mkdir(parents=True);(repo/'script/p85-genesis.sh').write_text('#!/bin/sh\n')
            git=lambda *a:subprocess.run(['git','-C',str(repo),*a],check=True,capture_output=True,text=True)
            git('init','-q');git('-c','user.name=t','-c','user.email=t@t','add','-A');git('-c','user.name=t','-c','user.email=t@t','commit','-qm','x')
            head=git('rev-parse','HEAD').stdout.strip()
            genesis=pos.Genesis(Path(tmp)/'work','ubft',repo,generate.REPO,'tn-x',1,(1,2))
            with patch('pos.shutil.which',return_value='/bin/forge'):
                genesis.check_tools(head)
                with self.assertRaisesRegex(pos.PosError,'pinned commit'): genesis.check_tools('0'*40)
                (repo/'script/dirty').write_text('x')
                with self.assertRaisesRegex(pos.PosError,'modified'): genesis.check_tools(head)
            with patch('pos.shutil.which',return_value=None):
                with self.assertRaisesRegex(pos.PosError,'forge'): genesis.check_tools(head)
            with patch('pos.shutil.which',side_effect=lambda t:'/bin/forge' if t=='forge' else None):
                with self.assertRaisesRegex(pos.PosError,'cast'): genesis.check_tools(head)
    def test_the_genesis_is_prepared_again_from_the_full_configuration_when_the_ids_differ(self):
        with tempfile.TemporaryDirectory() as tmp:
            genesis=pos.Genesis(Path(tmp)/'work','ubft',tmp,generate.REPO,'tn-x',1,(1,2))
            calls=[]
            def run(*args,**kw):
                class R: stderr='genesis assignment id '+self.ID2
                return R
            def prepare(conf,provisional):
                calls.append((str(conf),provisional));genesis.assignment=self.ID2;return genesis.assignment
            genesis.assignment=genesis.first=self.ID1;genesis.trust_base=Path('tb')
            with patch.object(genesis,'_run',side_effect=run),patch.object(genesis,'prepare',side_effect=prepare):
                self.assertEqual(genesis.reconcile('full.json'),self.ID2)
            self.assertEqual(calls,[('full.json',False)])
            genesis.assignment=self.ID2;calls.clear()
            with patch.object(genesis,'_run',side_effect=run),patch.object(genesis,'prepare',side_effect=prepare):
                genesis.reconcile('full.json')
            self.assertEqual(calls,[],'an id that already is the full configuration\'s is not prepared again')
            genesis.assignment=self.ID1
            with patch.object(genesis,'_run',side_effect=run),patch.object(genesis,'prepare',side_effect=lambda c,provisional:setattr(genesis,'assignment',self.ID1)):
                with self.assertRaisesRegex(pos.PosError,'carries'): genesis.reconcile('full.json')
    def test_verify_refuses_a_changed_full_configuration_and_an_unconfirmed_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            a,b=Path(tmp)/'a.json',Path(tmp)/'b.json';a.write_text('1');b.write_text('2')
            genesis=pos.Genesis(Path(tmp)/'work','ubft',tmp,generate.REPO,'tn-x',1,(1,2));genesis.assignment=self.ID1;genesis.trust_base=Path('tb')
            class R: stderr="genesis assignment %s is the full shard configuration's\n"%self.ID1
            with patch.object(genesis,'_run',return_value=R):
                with self.assertRaisesRegex(pos.PosError,'changed after'): genesis.verify(a,b)
                self.assertEqual(genesis.verify(a,a),self.ID1)
            class Other: stderr="genesis assignment %s is the full shard configuration's\n"%self.ID2
            with patch.object(genesis,'_run',return_value=Other):
                with self.assertRaisesRegex(pos.PosError,'did not confirm'): genesis.verify(a,a)

    def test_a_second_contracts_genesis_that_deploys_elsewhere_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            genesis=pos.Genesis(Path(tmp)/'work','ubft',tmp,generate.REPO,'tn-x',1,(1,2));genesis.trust_base=Path('tb')
            deployed={'custody':'0xc','custodyCodeHash':'0x1','election':'0xe','electionCodeHash':'0x2','assignmentId':self.ID1}
            def run(*args,**kw):
                class R: stderr='genesis assignment id '+self.ID1;stdout='{}'
                if 'utb-manifest' in map(str,args): R.stdout='x\nroot genesis id  0x'+'ab'*32+'\nroot network id  5\nutb genesis id    0x00\n'
                if str(args[0]).endswith('p85-genesis.sh'):
                    (genesis.dir/'genesis').mkdir(exist_ok=True);(genesis.dir/'genesis/deployment.json').write_text(json.dumps(deployed))
                return R
            with patch.object(genesis,'_run',side_effect=run):
                genesis.prepare('base.json',provisional=True)
                deployed['assignmentId']=self.ID2;deployed['manifestHash']='0x9'   # the id and the manifest hash over it may differ
                genesis.prepare('full.json',provisional=False)
                deployed['custody']='0xd'                  # an address may not
                with self.assertRaisesRegex(pos.PosError,'custody'): genesis.prepare('full.json',provisional=False)
    def test_the_root_identity_reaches_the_contracts_genesis_and_is_never_guessed(self):
        with tempfile.TemporaryDirectory() as tmp:
            genesis=pos.Genesis(Path(tmp)/'work','ubft',tmp,generate.REPO,'tn-x',1,(1,2));genesis.trust_base=Path('tb')
            (Path(tmp)/'script').mkdir();(Path(tmp)/'script/P85Genesis.s.sol').write_text('vm.envBytes32("P85_ROOT_GENESIS")')
            envs=[]
            def run(*args,**kw):
                class R: stderr='genesis assignment id '+self.ID1;stdout='{}'
                if 'utb-manifest' in map(str,args): R.stdout='root genesis id  0x'+'ab'*32+'\nroot network id  5\n'
                if str(args[0]).endswith('p85-genesis.sh'):
                    envs.append(kw['env']);(genesis.dir/'genesis').mkdir(exist_ok=True)
                    (genesis.dir/'genesis/deployment.json').write_text(json.dumps({'custody':'0xc','custodyCodeHash':'0x1','election':'0xe','electionCodeHash':'0x2','assignmentId':self.ID1}))
                return R
            with patch.object(genesis,'_run',side_effect=run):
                genesis.prepare('base.json',provisional=True)
            self.assertEqual((envs[0]['P85_ROOT_NETWORK'],envs[0]['P85_ROOT_GENESIS']),('5','0x'+'ab'*32))
            for out in ('root genesis id  0x'+'ab'*32+'\n','root genesis id  0x12\nroot network id  5\n','root genesis id  0x'+'ab'*32+'\nroot network id  0\n'):
                bad=pos.Genesis(Path(tmp)/('w'+str(hash(out))),'ubft',tmp,generate.REPO,'tn-x',1,(1,2));bad.trust_base=Path('tb')
                class R: stdout=out;stderr=''
                with patch.object(bad,'_run',return_value=R):
                    with self.assertRaisesRegex(pos.PosError,'no root network id'): bad.root_identity()
    def test_an_older_contracts_checkout_gets_no_root_identity_and_the_manifest_tool_is_not_asked(self):
        with tempfile.TemporaryDirectory() as tmp:
            genesis=pos.Genesis(Path(tmp)/'work','ubft',tmp,generate.REPO,'tn-x',1,(1,2));genesis.trust_base=Path('tb')
            (Path(tmp)/'script').mkdir();(Path(tmp)/'script/P85Genesis.s.sol').write_text('vm.envBytes32("P85_NETWORK_WORD")')
            self.assertFalse(genesis.contracts_take_root_identity())
            seen=[]
            def run(*args,**kw):
                class R: stderr='genesis assignment id '+self.ID1;stdout='{}'
                seen.append((list(map(str,args)),kw.get('env')))
                if str(args[0]).endswith('p85-genesis.sh'):
                    (genesis.dir/'genesis').mkdir(exist_ok=True)
                    (genesis.dir/'genesis/deployment.json').write_text(json.dumps({'custody':'0xc','custodyCodeHash':'0x1','election':'0xe','electionCodeHash':'0x2','assignmentId':self.ID1}))
                return R
            with patch.object(genesis,'_run',side_effect=run):
                genesis.prepare('base.json',provisional=True)
            self.assertFalse(any('utb-manifest' in a for a,_ in seen))
            genv=[e for a,e in seen if a[0].endswith('p85-genesis.sh')][0]
            self.assertNotIn('P85_ROOT_GENESIS',genv)
            (Path(tmp)/'script/P85Genesis.s.sol').write_text('P85_ROOT_GENESIS')
            self.assertTrue(genesis.contracts_take_root_identity())
    def test_the_owner_keys_replace_the_hash_derived_addresses_and_must_cover_every_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            genesis=pos.Genesis(Path(tmp)/'work','ubft',tmp,generate.REPO,'tn-x',1,(1,2))
            tb,conf=Path(tmp)/'tb.json',Path(tmp)/'conf.json'
            tb.write_text(json.dumps({'rootNodes':[{'nodeId':'r1','sigKey':'k1'},{'nodeId':'r2','sigKey':'k2'}]}))
            conf.write_text(json.dumps({'validators':[{'nodeId':'e1','sigKey':'q1'},{'nodeId':'e2','sigKey':'q2'}]}))
            owners=[{'stakingId':i,'owner':'0xo%d'%i,'withdrawal':'0xw%d'%i,'payee':'0xp%d'%i} for i in (1,2)]
            genesis.plan(tb,conf,owners)
            rows=json.loads((genesis.dir/'plan.json').read_text())['identities']
            self.assertEqual([(r['owner'],r['withdrawal'],r['payee'],r['rootNodeId']) for r in rows],[('0xo1','0xw1','0xp1','r1'),('0xo2','0xw2','0xp2','r2')])
            other=pos.Genesis(Path(tmp)/'work2','ubft',tmp,generate.REPO,'tn-x',1,(1,2))
            with self.assertRaisesRegex(pos.PosError,'one to one'): other.plan(tb,conf,owners[:1])
            hashed=pos.Genesis(Path(tmp)/'work3','ubft',tmp,generate.REPO,'tn-x',1,(1,2));hashed.plan(tb,conf)
            self.assertNotEqual(json.loads((hashed.dir/'plan.json').read_text())['identities'][0]['owner'],'0xo1')
    def test_the_code_hash_is_taken_from_the_code_the_genesis_carries(self):
        genesis={'alloc':{'0xAA':{'code':'0x6001'},'0xbb':{'balance':'0x1'}}}
        class R: returncode=0;stdout='0xABCD\n';stderr=''
        with patch('pos.subprocess.run',return_value=R) as run:
            self.assertEqual(pos.code_hash(genesis,'0xaa'),'0xabcd');self.assertEqual(run.call_args[0][0],['cast','keccak','0x6001'])
        for address in ('0xbb','0xcc'):
            with self.assertRaisesRegex(pos.PosError,'no code'): pos.code_hash(genesis,address)
        d=pos.Genesis.__new__(pos.Genesis);d.deployment={'custody':'0xaa','custodyCodeHash':'0xdead','election':'0xaa','electionCodeHash':'0xabcd','electionPublication':'0xaa'}
        with patch('pos.subprocess.run',return_value=R):
            with self.assertRaisesRegex(pos.PosError,'custody code'): d.alloc_code_hashes(genesis)
    def test_the_reward_pool_code_and_funding_are_checked_against_the_genesis_state(self):
        class R: returncode=0;stdout='0xABCD\n';stderr=''
        dep={'custody':'0xaa','custodyCodeHash':'0xabcd','election':'0xaa','electionCodeHash':'0xabcd','policy':'0xaa','policyCodeHash':'0xabcd',
             'rewardPool':'0xcc','rewardPoolCodeHash':'0xabcd','rewardFunding':'1000','electionPublication':'0xdd','electionPublicationCodeHash':'0xabcd'}
        def genesis(balance, publication=True):
            return {'alloc':{'0xAA':{'code':'0x6001'},'0xCC':{'code':'0x6001','balance':balance},**({'0xDD':{'code':'0x6001'}} if publication else {})}}
        d=pos.Genesis.__new__(pos.Genesis);d.deployment=dep
        with patch('pos.subprocess.run',return_value=R):
            d.alloc_code_hashes(genesis(hex(1000)))
            for wrong in (hex(999),hex(1001),'0x0'):
                with self.assertRaisesRegex(pos.PosError,'recorded funding'): d.alloc_code_hashes(genesis(wrong))
            d.deployment=dict(dep,rewardPoolCodeHash='0xdead')
            with self.assertRaisesRegex(pos.PosError,'rewardPool code'): d.alloc_code_hashes(genesis(hex(1000)))
            d.deployment=dict(dep,policyCodeHash='0xdead')
            with self.assertRaisesRegex(pos.PosError,'policy code'): d.alloc_code_hashes(genesis(hex(1000)))
            # the election's publication implementation (PoPs, finalization): recorded, allocated and the recorded code (contracts P85Genesis)
            d.deployment=dict(dep,electionPublicationCodeHash='0xdead')
            with self.assertRaisesRegex(pos.PosError,'electionPublication code'): d.alloc_code_hashes(genesis(hex(1000)))
            d.deployment=dep
            with self.assertRaisesRegex(pos.PosError,'no code at 0xdd'): d.alloc_code_hashes(genesis(hex(1000),publication=False))
            d.deployment={k:v for k,v in dep.items() if not k.startswith('electionPublication')}
            with self.assertRaisesRegex(pos.PosError,'records no electionPublication'): d.alloc_code_hashes(genesis(hex(1000)))

class EntityNamespace(unittest.TestCase):
    def cfg(self,n=4):
        tmp=tempfile.mkdtemp();self.addCleanup(shutil.rmtree,tmp)
        out=Path(tmp)/'tn-fixture';out.mkdir()
        images={k:'sha256:'+'a'*64 for k in ['node','rpc','guard','signer']}
        return generate.topology(out,n,{'root':['r%d'%i for i in range(n)],'evm':['e%d'%i for i in range(n)]},images,'captcha'),out
    def test_root_and_shard_of_one_entity_share_one_namespace_and_other_entities_do_not(self):
        cfg,_=self.cfg();services=cfg['services']
        for i in (1,2,3,4):
            holder=services['pod%d'%i]
            # validator 1's namespace also holds the one aggregator: it reads root 1's loopback-only trust-base endpoint
            self.assertEqual(holder['networks'],{'validators':{'aliases':['root1','shard1','aggregator']},'aggregator':{}} if i==1 else {'validators':{'aliases':['root%d'%i,'shard%d'%i]}});self.assertIs(holder['init'],True)
            for name in ('root%d'%i,'shard%d'%i,'metrics%d'%i):
                self.assertEqual(services[name]['network_mode'],'service:pod%d'%i);self.assertNotIn('networks',services[name])
            for name in ('authority%d'%i,'ureth%d'%i):
                self.assertNotIn('network_mode',services[name]);self.assertEqual(services[name]['networks'],['validators'])
        for i in (1,2,3,4): self.assertIn('./validator%d/jwt:/jwt:ro'%i,services['root%d'%i]['volumes'],'readiness runs in the root with only this entity\'s JWT')
        self.assertEqual(services['aggregator']['network_mode'],'service:pod1');self.assertNotIn('networks',services['aggregator'])
        joined=[n for n,s in services.items() if 'network_mode' in s]
        self.assertEqual(sorted(joined),sorted([f'{k}{i}' for k in ('root','shard','metrics') for i in (1,2,3,4)]+['aggregator']))
        self.assertEqual([n for n,s in services.items() if isinstance(s.get('networks'),dict)],['pod1','pod2','pod3','pod4'])
        for name,svc in services.items():
            if name.startswith(('pod','root','shard','metrics','authority','ureth')): self.assertNotIn('ports',svc)
    def test_the_operator_listeners_bind_to_loopback_and_nothing_else_serves_them(self):
        cfg,_=self.cfg(3)
        for i in (1,2,3):
            root=cfg['services']['root%d'%i]['entrypoint'];shard=cfg['services']['shard%d'%i]['entrypoint']
            self.assertEqual(root[root.index('--rpc-server-address')+1],'127.0.0.1:8002')
            self.assertEqual(shard[shard.index('--rpc-server-address')+1],'127.0.0.1:9101')
        text=json.dumps(cfg)
        self.assertNotIn('0.0.0.0:8002',text);self.assertNotIn('0.0.0.0:9101',text)
    def test_the_bind_is_a_loopback_config_value_that_every_reader_follows(self):
        import operator_rpc
        self.assertEqual(operator_rpc.DEFAULT_BIND,'127.0.0.1')
        for ok in ('127.0.0.1','127.0.0.2','127.255.255.254'): self.assertEqual(operator_rpc.check_bind(ok),ok)
        for bad in ('0.0.0.0','::','::1','[::1]','10.0.0.5','172.30.88.2','128.0.0.1','localhost','','1.2.3'):
            with self.assertRaises(operator_rpc.BindError,msg=bad): operator_rpc.check_bind(bad)
        self.assertEqual(operator_rpc.listen('127.0.0.2',8002),'127.0.0.2:8002')
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'tn-fixture';out.mkdir()
            images={k:'sha256:'+'a'*64 for k in ['node','rpc','guard','signer']}
            ids={'root':['r%d'%i for i in range(3)],'evm':['e%d'%i for i in range(3)]}
            cfg=generate.topology(out,3,ids,images,'captcha',(),30000000,False,'127.0.0.2')
            generate.write(out/'compose.yaml',cfg)
            for i in (1,2,3):
                root=cfg['services']['root%d'%i]['entrypoint'];shard=cfg['services']['shard%d'%i]['entrypoint']
                self.assertEqual((root[root.index('--rpc-server-address')+1],shard[shard.index('--rpc-server-address')+1]),('127.0.0.2:8002','127.0.0.2:9101'))
                self.assertEqual(cfg['services']['metrics%d'%i]['environment'],{'ROOT_RPC':'127.0.0.2:8002','SHARD_RPC':'127.0.0.2:9101'})
            # the wrapper reads the listener from the generated file, not from a constant
            self.assertEqual(handoff_ops.DockerTransport(out).root_rpc,'http://127.0.0.2:8002')
            self.assertEqual(handoff_ops.abort_commands(out,[1],[])[1][0][-1],'http://127.0.0.2:8002')
    def test_the_relay_takes_its_upstreams_from_the_environment(self):
        self.assertEqual(metrics_relay.routes({'ROOT_RPC':'127.0.0.2:8002','SHARD_RPC':'127.0.0.3:9101'}),{'/root/metrics':'http://127.0.0.2:8002/api/v1/metrics','/shard/metrics':'http://127.0.0.3:9101/api/v1/metrics'})
        with self.assertRaises(KeyError): metrics_relay.routes({})
    def test_the_generator_refuses_a_non_loopback_bind_before_any_key(self):
        for bad in ('0.0.0.0','10.1.2.3','example.org'):
            done=subprocess.run([sys.executable,str(Path(__file__).parent/'generate.py'),'--out','/nonexistent/tn-x','--validators','4','--ubft','x','--keygen','x','--b1genesis','x',
                '--images','x','--captcha-sitekey','a','--captcha-secret-file','x','--first-generation','--rpc-bind',bad],text=True,capture_output=True)
            self.assertEqual(done.returncode,2,bad);self.assertIn('--rpc-bind',done.stderr)
    def test_every_root_must_carry_the_same_operator_address(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg,out=EntityNamespace.cfg(self,3)
            self.assertEqual(operator_rpc.common_urls(cfg),('http://127.0.0.1:8002','http://127.0.0.1:9101'))
            for victim,want in (('root2','roots'),('shard3','shards')):
                bad=json.loads(json.dumps(cfg));entry=bad['services'][victim]['entrypoint']
                entry[entry.index('--rpc-server-address')+1]='127.0.0.9:'+entry[entry.index('--rpc-server-address')+1].split(':')[1]
                with self.assertRaisesRegex(operator_rpc.BindError,want+' carry different'): operator_rpc.common_urls(bad)
                if victim=='root2':
                    generate.write(out/'compose.yaml',bad)
                    with self.assertRaises(operator_rpc.BindError): handoff_ops.DockerTransport(out)
            bad=json.loads(json.dumps(cfg));entry=bad['services']['root3']['entrypoint']
            entry[entry.index('--rpc-server-address')+1]='127.0.0.9:8002';generate.write(out/'compose.yaml',bad)
            with self.assertRaises(operator_rpc.BindError): handoff_ops.abort_commands(out,[1,2,3],[])
    def test_the_validator_count_is_capped_at_the_registry_ceiling_with_the_reason(self):
        for n,ok in ((2,False),(3,True),(16,True),(17,False),(32,False)):
            done=subprocess.run([sys.executable,str(Path(__file__).parent/'generate.py'),'--out','/nonexistent/tn-x','--validators',str(n),'--ubft','/nonexistent/ubft','--keygen','x','--b1genesis','x',
                '--images','x','--captcha-sitekey','a','--captcha-secret-file','x','--first-generation'],text=True,capture_output=True)
            if ok: self.assertNotIn('validators must be 3..16',done.stderr,n)
            else:
                self.assertEqual(done.returncode,2,n);self.assertIn('validators must be 3..16, got %d'%n,done.stderr);self.assertIn('at most 16 committee members',done.stderr)
    def test_no_source_hardcodes_an_operator_listener_address(self):
        here=Path(__file__).parent
        for name in ('generate.py','handoff_ops.py','compose_guard.py','metrics_relay.py','validate-pos.py','validate-aggregator.py','validate-handoff.py'):
            text=(here/name).read_text()
            for literal in ("'127.0.0.1:8002'","'127.0.0.1:9101'","http://127.0.0.1:8002","http://127.0.0.1:9101","0.0.0.0:8002","0.0.0.0:9101"):
                self.assertNotIn(literal,text,f'{name} hardcodes {literal}')
    def test_generated_prometheus_loads_storage_alerts_and_scrapes_the_relay(self):
        cfg,out=self.cfg(3)
        generate.write_monitoring(out,3)
        monitoring=out/'monitoring'
        config=json.loads((monitoring/'prometheus.json').read_text())
        self.assertEqual(config['rule_files'],['/etc/prometheus/alerts.json','/etc/prometheus/validator-storage-alerts.yml'])
        mounts=cfg['services']['prometheus']['volumes']
        for path in config['rule_files']:
            name=Path(path).name
            self.assertIn(f'./monitoring/{name}:{path}:ro',mounts)
            self.assertTrue((monitoring/name).is_file())
        alerts=json.loads((monitoring/'alerts.json').read_text())['groups'][0]['rules']
        self.assertEqual([rule['alert'] for rule in alerts],['TestnetTargetDown','TestnetRPCFailures'])
        rules=(monitoring/'validator-storage-alerts.yml').read_text()
        self.assertEqual(rules,(generate.HERE/'monitoring'/'validator-storage-alerts.yml').read_text())
        for alert in ('UnicityRootEvidenceJournalNearCap','UnicityRootObservationBacklog',
                      'UnicityArchiveReplicasUnverified','UnicityShardJournalLowHeadroom'):
            self.assertIn(f'- alert: {alert}\n',rules)
        jobs={job['job_name']:job for job in config['scrape_configs']}
        for name in ('root','shard'):
            self.assertEqual(jobs[name]['metrics_path'],f'/{name}/metrics')
            self.assertEqual(jobs[name]['static_configs'],[
                {'targets':[f'pod{i}:9102'],'labels':{'validator':str(i)}} for i in range(1,4)])
    def test_compose_accepts_the_namespace_topology(self):
        if shutil.which('docker') is None: self.skipTest('no docker CLI')
        cfg,out=self.cfg(3);generate.write(out/'compose.yaml',cfg)
        import compose_guard
        # every Compose call goes through the helper: the project is the generation's, pinned, and the caller's environment cannot select another
        done=compose_guard.run(out,'config','--format','json',check=False)
        self.assertEqual(done.returncode,0,done.stderr)
        rendered=json.loads(done.stdout)['services']
        self.assertEqual(rendered['root1']['network_mode'],'service:pod1')
        self.assertEqual(rendered['pod1']['networks']['validators']['aliases'],['root1','shard1','aggregator'])
        self.assertEqual(rendered['aggregator']['network_mode'],'service:pod1')

class MetricsRelay(unittest.TestCase):
    def setUp(self):
        seen=self.seen=[]
        class Upstream(http.server.BaseHTTPRequestHandler):
            def do_GET(h):
                seen.append((h.path,dict(h.headers)));body=b'metric 1\n'
                h.send_response(200);h.send_header('Content-Length',str(len(body)));h.end_headers();h.wfile.write(body)
            def log_message(h,*a): pass
        self.up=http.server.HTTPServer(('127.0.0.1',0),Upstream);threading.Thread(target=self.up.serve_forever,daemon=True).start()
        self.addCleanup(self.up.shutdown)
        base='http://127.0.0.1:%d'%self.up.server_address[1]
        patcher=patch.object(metrics_relay,'ROUTES',{'/root/metrics':base+'/api/v1/metrics','/shard/metrics':base+'/api/v1/metrics'});patcher.start();self.addCleanup(patcher.stop)
        self.relay=http.server.ThreadingHTTPServer(('127.0.0.1',0),metrics_relay.Handler);threading.Thread(target=self.relay.serve_forever,daemon=True).start()
        self.addCleanup(self.relay.shutdown)
    def request(self,method,path,headers=None,body=None):
        conn=http.client.HTTPConnection('127.0.0.1',self.relay.server_address[1],timeout=3);conn.request(method,path,body,headers or {})
        r=conn.getresponse();data=r.read();conn.close();return r.status,data
    def test_only_the_two_metrics_paths_by_get_reach_the_node(self):
        self.assertEqual(self.request('GET','/root/metrics'),(200,b'metric 1\n'))
        self.assertEqual(self.request('GET','/shard/metrics')[0],200)
        for path in ('/','/api/v1/metrics','/api/v1/handoff/plan','/root/metrics?x=1','/root/metrics/','/ROOT/metrics','/root/metrics/..','/root/../api/v1/handoff/abort','/q3/status'):
            self.assertEqual(self.request('GET',path)[0],404,path)
        for method in ('POST','PUT','DELETE','PATCH','OPTIONS'):
            self.assertEqual(self.request(method,'/root/metrics',{'Content-Type':'application/json'},'{}')[0],405,method)
        self.assertEqual([p for p,_ in self.seen],['/api/v1/metrics']*2,'only the fixed metrics URL was ever requested')
    def test_nothing_the_client_sends_reaches_the_node(self):
        self.request('GET','/root/metrics',{'Origin':'http://evil','Content-Type':'application/json','X-Forwarded-For':'127.0.0.1','Cookie':'a=b'})
        headers={k.lower() for k in self.seen[0][1]}
        self.assertFalse(headers&{'origin','content-type','x-forwarded-for','cookie'},headers)

class HandoffWrapper(unittest.TestCase):
    class Fake:
        """A transport that records every call. `endorse_script[entity]` is the list of (status, body) the entity answers, last one repeating."""
        def __init__(self,entities,plans=None,endorse_script=None):
            self.calls=[];self.entities=entities;self.plans=list(plans or [b'PLAN-1']);self.script=endorse_script or {}
        def root_node_id(self, entity):
            return f'root{entity}'
        def post(self,entity,path,body,timeout=10):
            self.calls.append((entity,path,body))
            if path.endswith('/plan'): return 200,self.plans.pop(0) if len(self.plans)>1 else self.plans[0]
            if path.endswith('/intent'): return 204,b''
            answers=self.script.get(entity,[(204,b'')]);index=sum(1 for c in self.calls if c[0]==entity and c[1].endswith('/endorse'))-1
            return answers[min(index,len(answers)-1)]
    def wrapper(self,fake,rows,**kw):
        clock=[0.0]
        def sleep(s): clock[0]+=s
        return handoff_ops.Wrapper(fake,[1,2,3,4],rows.append,sleep=sleep,now=lambda:clock[0],**kw)

    def incumbent_base(self, tmp, weights, threshold):
        base = Path(tmp) / 'trust-base.json'
        base.write_text(json.dumps({'rootNodes': [{'nodeId': f'root{i}', 'stake': weight} for i, weight in enumerate(weights, 1)],
                                    'quorumThreshold': threshold}))
        return base

    def test_a_proposal_selects_the_preceding_trust_base_for_the_wrapper(self):
        with tempfile.TemporaryDirectory() as tmp:
            generation = Path(tmp)
            (generation / 'manifest.json').write_text(json.dumps({'utb': {'protocol_revision': 5, 'protocol_config_id': 'selected'}}))
            network = generation / 'network'
            (network / 'handoff').mkdir(parents=True)
            old = network / 'handoff' / 'trust-base-epoch2.json'
            old.write_text('{"epoch":2}')
            next_base = network / 'handoff' / 'trust-base-epoch3.json'
            next_base.write_text('{"epoch":3}')
            self.assertEqual(handoff_ops.proposal_incumbent_base(generation, next_base, None), old)
            with self.assertRaisesRegex(handoff_ops.HandoffError, 'does not name incumbent epoch 2'):
                handoff_ops.proposal_incumbent_base(generation, next_base, next_base)

    def test_the_quorum_is_the_incumbent_weight_not_a_count_of_roots(self):
        refused = [(422, b'refused')]
        for weights, threshold, refusing, accepted in (
                ([2, 1, 1, 1], 4, [4], 3),      # the heavy root and two others
                ([2, 1, 1, 1], 4, [1], None),   # three of four roots, weight 3: too light
                ([1, 1, 1, 1], 3, [4], 3),
                ([1, 1, 1, 1], 3, [3, 4], None),
                ([6, 1, 1, 1], 7, [3, 4], 2)):  # two of four roots are a quorum
            with self.subTest(weights=weights, refusing=refusing), tempfile.TemporaryDirectory() as tmp:
                fake = self.Fake([1, 2, 3, 4], endorse_script={entity: refused for entity in refusing})
                wrapper = self.wrapper(fake, [], incumbent_trust_base=self.incumbent_base(tmp, weights, threshold), tolerate_unavailable=False)
                if accepted:
                    self.assertEqual(wrapper.propose(b'REQUEST'), accepted)
                else:
                    with self.assertRaisesRegex(handoff_ops.HandoffError, f'need {threshold}'):
                        wrapper.propose(b'REQUEST')

    def test_revision5_intents_must_cover_the_full_incumbent_weight_threshold(self):
        fake = self.Fake([1, 2, 3, 4])
        original = fake.post

        def post(entity, path, body, timeout=10):
            if entity == 4 and path.endswith('/intent'):
                return 503, b'root offline'
            return original(entity, path, body, timeout)

        fake.post = post
        rows = []
        with tempfile.TemporaryDirectory() as tmp:
            base = self.incumbent_base(tmp, [1, 1, 1, 6], 7)
            with self.assertRaisesRegex(handoff_ops.HandoffError, 'weight 3, need 7'):
                self.wrapper(fake, rows, incumbent_trust_base=base).propose(b'REQUEST')
        self.assertEqual(list(rows[-1]['unavailable']), [4])
        self.assertFalse(any(path.endswith('/endorse') for _, path, _ in fake.calls))

    def test_revision5_counts_endorsement_weight_when_an_incumbent_stops_answering(self):
        fake = self.Fake([1, 2, 3, 4], endorse_script={3: [(422, b'endorsement refused')]})
        original = fake.post

        def post(entity, path, body, timeout=10):
            if entity == 4 and path.endswith('/endorse'):
                raise subprocess.TimeoutExpired('endorse', timeout)
            return original(entity, path, body, timeout)

        fake.post = post
        rows = []
        with tempfile.TemporaryDirectory() as tmp:
            base = self.incumbent_base(tmp, [4, 3, 1, 1], 7)
            self.assertEqual(self.wrapper(fake, rows, incumbent_trust_base=base).propose(b'REQUEST'), 2)
        self.assertEqual((rows[-1]['weight'], rows[-1]['threshold']), (7, 7))
        self.assertEqual(list(rows[-1]['unavailable']), [4])
        self.assertEqual(rows[-1]['refusals'], ['entity 3: 422 endorsement refused'])

    def test_revision5_hold_distributes_to_an_incumbent_quorum_and_only_one_endorses(self):
        fake = self.Fake([1, 2, 3, 4])
        original = fake.post

        def post(entity, path, body, timeout=10):
            if entity == 4 and path.endswith('/intent'):
                raise handoff_ops.HandoffError('root4 is down')
            return original(entity, path, body, timeout)

        fake.post = post
        rows = []
        with tempfile.TemporaryDirectory() as tmp:
            base = self.incumbent_base(tmp, [1, 1, 1, 1], 3)
            self.assertEqual(self.wrapper(fake, rows, incumbent_trust_base=base).hold(b'REQUEST'), b'PLAN-1')
        self.assertEqual([entity for entity, path, _ in fake.calls if path.endswith('/endorse')], [1])
        self.assertEqual(list(rows[-1]['unavailable']), [4])
    def test_one_plan_from_the_first_entity_the_same_bytes_as_every_intent_then_endorsements_of_that_plan(self):
        fake=self.Fake([1,2,3,4]);rows=[]
        self.assertEqual(self.wrapper(fake,rows).propose(b'REQUEST'),4)
        plans=[c for c in fake.calls if c[1].endswith('/plan')];intents=[c for c in fake.calls if c[1].endswith('/intent')];endorsements=[c for c in fake.calls if c[1].endswith('/endorse')]
        self.assertEqual([(c[0],c[2]) for c in plans],[(1,b'REQUEST')])
        self.assertEqual(sorted((c[0],c[2]) for c in intents),[(2,b'PLAN-1'),(3,b'PLAN-1'),(4,b'PLAN-1')])
        self.assertEqual(sorted((c[0],c[2]) for c in endorsements),[(e,b'PLAN-1') for e in (1,2,3,4)])
        self.assertEqual(fake.calls.index(plans[0]),0,'the plan precedes every intent and endorsement')
        self.assertEqual([r['event'] for r in rows],['plan','intent','endorse'])
        self.assertEqual(rows[0]['plan_sha256'],handoff_ops.sha(b'PLAN-1'));self.assertEqual(rows[0]['request_sha256'],handoff_ops.sha(b'REQUEST'))
    def test_hold_endorses_at_the_first_entity_only_and_the_abort_target_is_derived_from_the_context_and_the_plan(self):
        import base64,json
        body=b'CANONICAL-BODY';plan=json.dumps({'Attempt':3,'Body':base64.b64encode(body).decode()}).encode()
        fake=self.Fake([1,2,3,4],plans=[plan]);rows=[]
        self.assertEqual(self.wrapper(fake,rows).hold(b'R'),plan)
        self.assertEqual([c[0] for c in fake.calls if c[1].endswith('/endorse')],[1],'one endorsement, below the quorum: no Freeze follows')
        self.assertEqual(sorted(c[0] for c in fake.calls if c[1].endswith('/intent')),[2,3,4])
        self.assertEqual([r['event'] for r in rows],['plan','intent','hold'])
        class Context(self.Fake):
            def post(self,entity,path,body,timeout=10):
                return (200,json.dumps({'network':7,'attempt':3,'predecessor':'0x'+'ab'*32}).encode()) if path.endswith('/evm-assignment/context') else (422,b'invalid operator approval')
        context=handoff_ops.abort_context(Context([1]),1)
        target=handoff_ops.abort_target(context,plan,1)
        self.assertEqual(target,{'network':7,'oldEpoch':1,'predecessorBodyId':'0x'+'ab'*32,'attempt':3,'nextBodyId':'0x'+handoff_ops.sha(body)})
        with self.assertRaisesRegex(handoff_ops.HandoffError,'planned attempt 3'):
            handoff_ops.abort_target(context,json.dumps({'Attempt':2,'Body':base64.b64encode(body).decode()}).encode(),1)
        with self.assertRaises(ValueError,msg='a tampered plan (a body that is not canonical base64) names no target'):
            handoff_ops.abort_target(context,json.dumps({'Attempt':3,'Body':'not base64!'}).encode(),1)
        with self.assertRaises(KeyError,msg='a plan without a body names no target'):
            handoff_ops.abort_target(context,json.dumps({'Attempt':3}).encode(),1)
        with self.assertRaisesRegex(handoff_ops.HandoffError,'refused the context: 422'):
            handoff_ops.abort_context(type('Busy',(),{'post':lambda self,*a,**k:(422,b'invalid operator approval')})(),1)
    def test_hold_is_not_held_when_the_first_endorsement_is_refused_and_a_proposal_records_the_plan_identity_abort_names(self):
        import base64,json
        body=b'B2';plan=json.dumps({'Attempt':1,'Body':base64.b64encode(body).decode()}).encode()
        fake=self.Fake([1,2,3,4],plans=[plan],endorse_script={1:[(422,b'refused')]});rows=[]
        with self.assertRaises(handoff_ops.HandoffError):
            self.wrapper(fake,rows).hold(b'R')
        self.assertEqual(rows[-1]['event'],'hold');self.assertEqual(rows[-1]['endorsed'],[],'nothing is held when the endorsement is refused')
        rows=[];self.wrapper(self.Fake([1,2,3,4],plans=[plan]),rows).propose(b'R')
        self.assertEqual((rows[0]['plan_attempt'],rows[0]['next_body_id']),(1,'0x'+handoff_ops.sha(body)),'the plan row carries what pos-too-late names in the Abort')
    def test_an_endorsement_refused_before_the_prepare_is_retried_until_it_is_prepared(self):
        fake=self.Fake([1,2,3,4],endorse_script={2:[(409,b'endorsed before the handoff is prepared')]*2+[(204,b'')]})
        self.assertEqual(self.wrapper(fake,[]).propose(b'R'),4)
        self.assertEqual(sum(1 for c in fake.calls if c[0]==2 and c[1].endswith('/endorse')),3)
    def test_a_prepare_that_never_comes_is_refused_after_the_timeout_and_a_quorum_is_two_thirds_plus_one(self):
        never=[(409,b'before the handoff is prepared')]
        fake=self.Fake([1,2,3,4],endorse_script={3:never,4:never})   # 2 of 4 < 4*2//3+1 = 3
        with self.assertRaisesRegex(handoff_ops.HandoffError,'only 2/4'): self.wrapper(fake,[],prepare_timeout=5).propose(b'R')
        fake=self.Fake([1,2,3,4],endorse_script={4:never})           # 3 of 4 is a quorum
        self.assertEqual(self.wrapper(fake,[],prepare_timeout=5).propose(b'R'),3)
    def test_a_lapsed_prepare_replans_a_new_attempt_and_is_bounded(self):
        lapsed=[(409,b"the Prepare's freeze has lapsed")]
        fake=self.Fake([1,2,3,4],plans=[b'PLAN-1',b'PLAN-2'],endorse_script={e:lapsed for e in (1,2,3,4)})
        rows=[]
        with self.assertRaises(handoff_ops.HandoffLapsed): self.wrapper(fake,rows,max_attempts=2).propose(b'R')
        self.assertEqual(sum(1 for c in fake.calls if c[1].endswith('/plan')),2,'two attempts, no more')
        self.assertEqual([r['event'] for r in rows].count('lapsed'),2)
        # an attempt that lapses once and then succeeds: the second plan's bytes are what the second round distributes
        fake=self.Fake([1,2,3,4],plans=[b'PLAN-1',b'PLAN-2'])
        original=fake.post
        state={'n':0}
        def post(entity,path,body,timeout=10):
            if path.endswith('/endorse') and body==b'PLAN-1': return 409,b"the Prepare's freeze has lapsed"
            return original(entity,path,body,timeout)
        fake.post=post
        self.assertEqual(self.wrapper(fake,[]).propose(b'R'),4)
        self.assertEqual([c[2] for c in fake.calls if c[1].endswith('/intent')][-3:],[b'PLAN-2']*3)
    def test_a_root_that_refuses_the_intent_stops_the_attempt_before_any_endorsement(self):
        fake=self.Fake([1,2,3,4]);original=fake.post
        fake.post=lambda e,p,b,timeout=10:(422,b'no') if (e==3 and p.endswith('/intent')) else original(e,p,b,timeout)
        with self.assertRaisesRegex(handoff_ops.HandoffError,'validator 3 refused the plan'): self.wrapper(fake,[]).propose(b'R')
        self.assertFalse([c for c in fake.calls if c[1].endswith('/endorse')])
    def test_the_intent_delay_pauses_before_each_intent_only(self):
        fake=self.Fake([1,2,3,4]);clock=[0.0];slept=[]
        def sleep(s): slept.append(s);clock[0]+=s
        wrapper=handoff_ops.Wrapper(fake,[1,2,3,4],[].append,sleep=sleep,now=lambda:clock[0],intent_delay=1.5)
        self.assertEqual(wrapper.propose(b'R'),4)
        self.assertEqual(slept,[1.5,1.5,1.5],'one pause for each of the three intents')
    def test_an_intent_refused_because_its_prepare_lapsed_replans_and_any_other_refusal_is_final_and_recorded(self):
        later=(422,b"root handoff: invalid operator approval: the plan is for attempt 0, this validator's committed state plans attempt 1")
        fake=self.Fake([1,2,3,4],plans=[b'PLAN-1',b'PLAN-2']);original=fake.post
        fake.post=lambda e,p,b,timeout=10:later if (e==4 and p.endswith('/intent') and b==b'PLAN-1') else original(e,p,b,timeout)
        rows=[]
        self.assertEqual(self.wrapper(fake,rows).propose(b'R'),4)
        self.assertEqual([c[2] for c in fake.calls if c[1].endswith('/intent')][-3:],[b'PLAN-2']*3)
        self.assertEqual([r['event'] for r in rows].count('lapsed'),1)
        refused=[r for r in rows if r['event']=='intent-refused']
        self.assertEqual((refused[0]['entity'],refused[0]['status']),(4,422))
        # a lapse that repeats is bounded like any other
        fake=self.Fake([1,2,3,4],plans=[b'PLAN-1',b'PLAN-2']);original=fake.post
        fake.post=lambda e,p,b,timeout=10:later if (e==4 and p.endswith('/intent')) else original(e,p,b,timeout)
        with self.assertRaises(handoff_ops.HandoffLapsed): self.wrapper(fake,[],max_attempts=2).propose(b'R')
        # the bare refusal is not retried or turned into a lapse
        bare=(422,b'root handoff: invalid operator approval')
        fake=self.Fake([1,2,3,4]);original=fake.post;n={'x':0}
        def post(e,p,b,timeout=10):
            if e==4 and p.endswith('/intent'): n['x']+=1;return bare
            return original(e,p,b,timeout)
        fake.post=post
        with self.assertRaisesRegex(handoff_ops.HandoffError,'validator 4 refused the plan'): self.wrapper(fake,[]).propose(b'R')
        self.assertEqual(n['x'],1)
    def test_the_helper_runs_inside_the_entity_namespace_without_privileges_and_the_abort_is_dispatched_to_each_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg,out=EntityNamespace.cfg(self,3);generate.write(out/'compose.yaml',cfg)
            transport=handoff_ops.DockerTransport(out)
            self.assertEqual(transport.entities,[1,2,3])
            with patch.object(transport,'holder',return_value='CID2'):
                command=transport.command(2,'/api/v1/handoff/intent',10)
            self.assertIn('container:CID2',command);self.assertIn('--read-only',command);self.assertEqual(command[command.index('--cap-drop')+1],'ALL')
            self.assertNotIn('-v',command);self.assertNotIn('--volume',command);self.assertNotIn('--privileged',command)
            self.assertEqual(command[-2:],['http://127.0.0.1:8002/api/v1/handoff/intent','10'])   # the default bind
            calls=handoff_ops.abort_commands(out,[1,2,3],['--network','3','--old-epoch','1'])
            self.assertEqual(sorted(calls),[1,2,3])
            # a ready-to-run call: the argv and the cleared child environment (compose_guard.command, bft-core#1589 review 5)
            command,child_env=calls[2]
            self.assertEqual(command[-2:],['--root-rpc','http://127.0.0.1:8002'])
            self.assertIn('root2',command);self.assertEqual(command.count('--root-rpc'),1)
            self.assertEqual(command[:4],['docker','compose','-p',out.name])
            import compose_guard
            for cleared in compose_guard.CLEARED: self.assertNotIn(cleared,child_env)

class HandoffHelper(unittest.TestCase):
    def test_the_helper_posts_json_and_reports_status_then_body_including_refusals(self):
        seen=[]
        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(h):
                body=h.rfile.read(int(h.headers['Content-Length']));seen.append((h.path,h.headers['Content-Type'],body,h.headers.get('Origin')))
                status=204 if h.path.endswith('/ok') else 409;data=b'' if status==204 else b'before the handoff is prepared'
                h.send_response(status);h.send_header('Content-Length',str(len(data)));h.end_headers();h.wfile.write(data)
            def log_message(h,*a): pass
        server=http.server.HTTPServer(('127.0.0.1',0),H);threading.Thread(target=server.serve_forever,daemon=True).start();self.addCleanup(server.shutdown)
        base='http://127.0.0.1:%d'%server.server_address[1]
        run=lambda path,data:subprocess.run(['python3','-c',handoff_ops.HELPER,base+path,'5'],input=data,capture_output=True)
        ok=run('/ok',b'{"a":1}');self.assertEqual(ok.stdout,b'204\n')
        refused=run('/no',b'{}');self.assertEqual(refused.stdout,b'409\nbefore the handoff is prepared')
        self.assertEqual(seen[0],('/ok','application/json',b'{"a":1}',None))

class Handoff(unittest.TestCase):
    def test_the_install_override_adds_the_flag_to_every_root_and_nothing_else(self):
        compose={'services':{'root1':{'entrypoint':['ubft','root-node','run'],'volumes':['x']},'root2':{'entrypoint':['ubft','root-node','run']},
                             'shard1':{'entrypoint':['ubft','shard-node']},'root':{'entrypoint':['x']}}}
        override=handoff.install_override(compose,2)
        self.assertEqual(override,{'services':{'root1':{'entrypoint':['ubft','root-node','run','--install-handoff-epoch','2']},
                                                'root2':{'entrypoint':['ubft','root-node','run','--install-handoff-epoch','2']}}})
        self.assertEqual(compose['services']['root1']['entrypoint'],['ubft','root-node','run'],'the generated compose file is not modified')
        with self.assertRaisesRegex(ValueError,'below epoch 2'): handoff.install_override(compose,1)
        with self.assertRaisesRegex(ValueError,'already installs'): handoff.install_override({'services':{'root1':{'entrypoint':['a','--install-handoff-epoch','2']}}},3)
        with self.assertRaisesRegex(ValueError,'no root'): handoff.install_override({'services':{'shard1':{'entrypoint':['a']}}},2)

class HandoffDryForm(unittest.TestCase):
    def load(self):
        import importlib.util
        spec=importlib.util.spec_from_file_location('validate_handoff',Path(__file__).parent/'validate-handoff.py')
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
    def test_the_flag_reader_and_the_cli_check_name_a_missing_command_or_flag(self):
        dry=self.load()
        self.assertEqual(dry.flags_of("Flags:\n  -h, --help   help\n      --next-trust-base string   x\n  -o, --out string  y\n"),{'help','next-trust-base','out'})
        with tempfile.TemporaryDirectory() as tmp:
            fake=Path(tmp)/'ubft'
            fake.write_text("#!/bin/sh\ncase \"$*\" in\n *known*) printf 'Flags:\\n      --a  x\\n      --b  y\\n';;\n *) exit 1;;\nesac\n");fake.chmod(0o755)
            self.assertEqual(dry.check_cli(fake,{'known cmd':['a','b']}),1)
            with self.assertRaisesRegex(AssertionError,'lacks --c'): dry.check_cli(fake,{'known cmd':['a','c']})
            with self.assertRaisesRegex(AssertionError,'does not exist'): dry.check_cli(fake,{'other cmd':['a']})

class TokenBucket(unittest.TestCase):
    """gateway.Limiter: a token bucket per address under a total bucket, on a controlled clock."""
    def limiter(self, *args, **kw):
        self.now=1000.0
        clock=patch('gateway.time.monotonic',side_effect=lambda: self.now); clock.start(); self.addCleanup(clock.stop)
        return gateway.Limiter(*args, **kw)
    def test_a_burst_of_sixty_passes_and_the_sixty_first_in_the_same_instant_is_refused(self):
        lim=self.limiter(*gateway.RPC_LIMIT)
        self.assertEqual(gateway.RPC_LIMIT,(20,60,400,400))
        self.assertEqual([lim.allowed('a') for _ in range(61)],[True]*60+[False])
        self.assertTrue(lim.allowed('b'),'another address has its own bucket')
    def test_the_bucket_refills_at_its_rate_up_to_its_burst(self):
        lim=self.limiter(20,60,400,400)
        for _ in range(60): lim.allowed('a')
        self.assertFalse(lim.allowed('a'))
        self.now+=0.049; self.assertFalse(lim.allowed('a'),'under one token after 49 ms at 20/s')
        self.now+=0.002; self.assertTrue(lim.allowed('a'),'one token after 50 ms'); self.assertFalse(lim.allowed('a'))
        self.now+=1.0; self.assertEqual(sum(lim.allowed('a') for _ in range(30)),20,'20 tokens a second')
        self.now+=3600; self.assertEqual(sum(lim.allowed('a') for _ in range(100)),60,'never more than the burst')
    def test_refused_requests_take_nothing_and_sustained_traffic_gets_the_rate(self):
        lim=self.limiter(20,60,400,400)
        served=0
        for _ in range(100):           # ten seconds of 100 requests a second, most of them refused
            served+=sum(lim.allowed('a') for _ in range(100)); self.now+=1.0
        self.assertEqual(served,60+20*99)
    def test_the_total_holds_and_one_address_cannot_take_more_of_it_than_its_bucket(self):
        lim=self.limiter(20,60,400,400)
        self.assertEqual(sum(lim.allowed('greedy') for _ in range(10000)),60)
        # the greedy address's refused requests cost the total nothing: other addresses still get the rest of it
        self.assertEqual(sum(lim.allowed(f'10.0.{i//60}.{i%60}') for i in range(400)),340)
        self.assertFalse(lim.allowed('fresh'),'the total is spent: a fresh address is refused too')
        self.now+=0.5
        self.assertEqual(sum(lim.allowed(f'192.0.2.{i}') for i in range(250)),200,'the total refills at 400/s')
        self.now+=1.0
        self.assertEqual(sum(lim.allowed('greedy') for _ in range(100)),30,'and the greedy address only its own 20/s: 1.5 s of tokens')
    def test_the_total_refusal_does_not_spend_the_address_bucket(self):
        lim=self.limiter(5,5,3,3)
        self.assertEqual([lim.allowed('a') for _ in range(4)],[True,True,True,False])
        self.now+=1.0   # three more total tokens; the address has two left and gains five
        self.assertEqual(sum(lim.allowed('a') for _ in range(10)),3)
    def test_the_client_table_is_bounded_least_recently_seen_first(self):
        lim=self.limiter(1,1,10**9,10**9,clients=3)
        for ip in 'abc': self.assertTrue(lim.allowed(ip))
        self.assertFalse(lim.allowed('a'))   # a is now the most recent
        self.assertTrue(lim.allowed('d'))    # drops b
        self.assertEqual(list(lim.clients),['c','a','d'])
        self.assertEqual(len(gateway.Limiter(*gateway.RPC_LIMIT).clients),0); self.assertEqual(gateway.CLIENTS,10000)
        big=self.limiter(1,1,10**9,10**9)
        for i in range(gateway.CLIENTS+500): big.allowed(i)
        self.assertEqual(len(big.clients),gateway.CLIENTS)
    def test_the_limiter_is_thread_safe(self):
        # a frozen clock: every bucket is exact, so one lost update under 16 threads that switch as often as possible would show
        interval=sys.getswitchinterval(); sys.setswitchinterval(1e-6); self.addCleanup(sys.setswitchinterval,interval)
        one=self.limiter(1,500,10**9,10**9)
        total=gateway.Limiter(1,500,700,700)
        with concurrent.futures.ThreadPoolExecutor(16) as pool:
            self.assertEqual(sum(pool.map(lambda _: one.allowed('a'),range(4000))),500,'one address: its burst')
            self.assertEqual(sum(pool.map(lambda i: total.allowed(i),range(4000))),700,'4000 addresses: the total')
    def test_the_defaults(self):
        self.assertEqual((gateway.HEAVY_LIMIT,gateway.AGG_LIMIT),((4,20,40,80),(20,60,200,200)))
        server=gateway.Server(('127.0.0.1',0),gateway.Handler,FakeRelay())
        self.addCleanup(server.server_close); self.addCleanup(server.pool.shutdown)
        for lim,want in ((server.rpc_limit,gateway.RPC_LIMIT),(server.heavy_limit,gateway.HEAVY_LIMIT),(server.agg_limit,gateway.AGG_LIMIT)):
            self.assertEqual((lim.rate,lim.burst,lim.total,lim.total_burst),want)
        gateway.guard_limits(server)
        self.assertEqual(server.rpc_limit.rate,4*gateway.RPC_LIMIT[2],'the guard sees all public reads as one address, each up to four calls')
        self.assertEqual(server.heavy_limit.total,2*gateway.HEAVY_LIMIT[2])
        self.assertEqual(gateway.Server.request_queue_size,gateway.SOCKETS)

class PublicRPC(unittest.TestCase):
    def setUp(self):
        self.relay=FakeRelay()
        self.server=gateway.Server(('127.0.0.1',0),gateway.Handler,self.relay)
        self.thread=threading.Thread(target=self.server.serve_forever)
        self.thread.start()
    def tearDown(self):
        self.server.shutdown();self.thread.join();self.server.server_close();self.server.pool.shutdown()
    def send(self, data, path='/', *, client=None):
        conn=http.client.HTTPConnection(*self.server.server_address,timeout=3)
        headers = {'Content-Type': 'application/json'}
        if client is not None:
            headers['X-Forwarded-For'] = client
        conn.request('POST',path,data,headers)
        response=conn.getresponse(); status=response.status; result=json.loads(response.read());conn.close()
        return status,result
    def declared(self, length, path='/'):
        """A request that declares a body of LENGTH and sends a small one: the bound is checked on the declaration, before any read."""
        conn=http.client.HTTPConnection(*self.server.server_address,timeout=3)
        conn.request('POST',path,b'{}',{'Content-Type':'application/json','Content-Length':str(length)})
        response=conn.getresponse(); status=response.status; response.read();conn.close()
        return status
    def get(self, path):
        conn=http.client.HTTPConnection(*self.server.server_address,timeout=3)
        conn.request('GET',path)
        response=conn.getresponse(); status=response.status; body=response.read();conn.close()
        return status,body
    def rpc(self, method):
        return self.send(json.dumps({'jsonrpc':'2.0','id':17,'method':method,'params':[]}))
    def test_public_preserves_id(self):
        status,result=self.rpc('eth_sendRawTransaction')
        self.assertEqual((status,result['id']),(200,17))
    def test_only_the_current_chain_specific_rpc_route_is_served(self):
        body = json.dumps({'jsonrpc': '2.0', 'id': 3, 'method': 'eth_chainId', 'params': []})
        for path in ('/', '/rpc', '/rpc/70'):
            self.assertEqual(self.send(body, path)[0], 200, path)
        self.relay.chain_id = 71
        for path in ('/rpc/70', '/rpc/071', '/rpc/71/', '/rpc/71/extra'):
            self.assertEqual(self.send(body, path)[0], 404, path)
        self.assertEqual(len(self.relay.calls), 3)
        self.assertEqual(self.send(body, '/rpc/71')[0], 200)
        self.assertEqual(self.send(body, '/rpc')[0], 200)
    def call(self, method, params, rid=1, *, client=None):
        return self.send(json.dumps({'jsonrpc':'2.0','id':rid,'method':method,'params':params}), client=client)
    def test_wallet_evidence_reads_are_public(self):
        # bft-core#1102: the native bridge v2 wallet builds every proof from these, with no bridge-specific service
        block='0x'+'11'*32
        for method,params in [('eth_getBlockByHash',[block,False]),('eth_getBlockReceipts',[block]),('unicity_getSealCompanionV1',[block]),
                              ('unicity_sealCompanionHorizonV1',[]),('eth_getLogs',[{'address':'0x'+'22'*20,'blockHash':block}])]:
            self.assertEqual(self.call(method,params,9)[0],200,method)
            self.assertEqual(self.relay.calls[-1],(method,params))
    def test_log_queries_name_one_address_and_a_bounded_window(self):
        self.server.rpc_limit=self.server.heavy_limit=gateway.Limiter(1000,1000,1000)   # this test is about the filter, not the limit
        vault='0x'+'aB'*20
        topics=[['0x'+'06'*32],['0x'+'00'*31+'05','0x'+'00'*31+'06']]
        ok=[{'address':vault,'fromBlock':'0x0','toBlock':hex(gateway.LOG_BLOCK_RANGE-1),'topics':topics},
            {'address':vault,'fromBlock':'0x10','toBlock':'0x10'},
            {'address':vault,'blockHash':'0x'+'33'*32,'topics':[None,'0x'+'00'*32]}]
        for f in ok:
            self.assertEqual(self.call('eth_getLogs',[f])[0],200,f)
        sent=len(self.relay.calls)
        bad=[{'fromBlock':'0x0','toBlock':'0x1'},                                          # no address: every contract's logs
             {'address':[vault,vault],'fromBlock':'0x0','toBlock':'0x1'},                  # a list of addresses
             {'address':vault},                                                            # no window
             {'address':vault,'fromBlock':'0x0','toBlock':hex(gateway.LOG_BLOCK_RANGE)},  # one block over the range
             {'address':vault,'fromBlock':'0x5','toBlock':'0x4'},
             {'address':vault,'fromBlock':'earliest','toBlock':'latest'},                 # tags: the window is fixed before it is asked for
             {'address':vault,'fromBlock':'0x00','toBlock':'0x1'},                        # not a canonical quantity
             {'address':vault,'fromBlock':'0x0','toBlock':'0x1','blockHash':'0x'+'33'*32},
             {'address':vault,'fromBlock':'0x0','toBlock':'0x1','topics':'0x06'},
             {'address':vault,'fromBlock':'0x0','toBlock':'0x1','extra':1}]
        for f in bad:
            status,result=self.call('eth_getLogs',[f])
            self.assertEqual(status,400,f)
            self.assertIn(str(gateway.LOG_BLOCK_RANGE),result['error'],'the refusal names the window a wallet pages by')
        for params in [[],[ok[0],ok[0]],['0x1']]:
            self.assertEqual(self.call('eth_getLogs',params)[0],400)
        self.assertEqual(len(self.relay.calls),sent)
    def refused(self, cases, status=400):
        """Every (method, params) or raw body in CASES is refused with STATUS and reaches no upstream."""
        sent=len(self.relay.calls)
        for case in cases:
            body=case if isinstance(case,str) else json.dumps({'jsonrpc':'2.0','id':3,'method':case[0],'params':case[1]})
            self.assertEqual(self.send(body)[0],status,case)
        self.assertEqual(len(self.relay.calls),sent,'a refused request reached the upstream')
    def test_evidence_reads_take_exactly_their_params(self):
        self.server.rpc_limit=self.server.heavy_limit=gateway.Limiter(1000,1000,1000)
        h='0x'+'ab'*32
        for case in [('eth_getBlockByHash',[h,False]),('eth_getBlockReceipts',[h]),('eth_getBlockReceipts',['0x1f']),
                     ('unicity_getSealCompanionV1',[h]),('unicity_sealCompanionHorizonV1',[])]:
            self.assertEqual(self.call(*case)[0],200,case)
        self.refused([('eth_getBlockByHash',[h,True]),             # full transactions
                      ('eth_getBlockByHash',[h]),('eth_getBlockByHash',[h,False,1]),('eth_getBlockByHash',[h,0]),
                      ('eth_getBlockByHash',['0x'+'ab'*31,False]),('eth_getBlockByHash',['0x'+'zz'*32,False]),
                      ('eth_getBlockReceipts',[]),('eth_getBlockReceipts',[h,h]),('eth_getBlockReceipts',['latest']),
                      ('eth_getBlockReceipts',['0x01']),('eth_getBlockReceipts',[31]),('eth_getBlockReceipts',['0x'+'g'*64]),
                      ('unicity_getSealCompanionV1',[]),('unicity_getSealCompanionV1',[h,False]),('unicity_getSealCompanionV1',[h[:-1]+'x']),
                      ('unicity_getSealCompanionV1',[{'hash':h}]),('unicity_sealCompanionHorizonV1',[1])])
        status,result=self.call('eth_getBlockByHash',[h,True])
        self.assertIn('[blockHash, false]',result['error'],'the refusal names the accepted shape')
    def test_nb2_imported_tip_read_requires_fixed_slot_and_canonical_block_hash(self):
        method = 'eth_getStorageAt'
        registry, slot = gateway.B1_REGISTRY, gateway.B1_IMPORTED_TIP_SLOT
        block_hash = '0x' + 'ab' * 32
        block = {'blockHash': block_hash, 'requireCanonical': True}
        self.assertEqual(self.call(method, [registry, slot, block])[0], 200)
        self.refused([
            (method, ['0x' + '11' * 20, slot, block]),
            (method, [registry, '0x' + '00' * 32, block]),
            (method, [registry, slot, 'finalized']),
            (method, [registry, slot, {'blockHash': block_hash}]),
            (method, [registry, slot, {**block, 'requireCanonical': False}]),
            (method, [registry, slot, {**block, 'requireCanonical': 1}]),
            (method, [registry, slot, {**block, 'blockNumber': '0x1'}]),
            (method, [registry, slot, {**block, 'blockHash': '0x0'}]),
        ])

    def test_block_history_reads_are_public_and_exact(self):
        self.server.rpc_limit = self.server.heavy_limit = gateway.Limiter(1000, 1000, 1000)
        path, proof = 'unicity_getBlockHistoryProofV1', 'eth_getProof'
        block = {'blockHash': '0x' + 'ab' * 32, 'requireCanonical': True}
        words = ['0x' + '11' * 32, '0x' + '22' * 32]
        for case in [(path, ['0x0']), (path, ['0x1f']), (path, ['0x1f', '0x2']), (proof, [gateway.B1_REGISTRY, words, block])]:
            self.assertEqual(self.call(*case)[0], 200, case)
            self.assertEqual(self.relay.calls[-1], case)
        self.refused([(path, []), (path, [31]), (path, ['latest']), (path, ['0x01']), (path, ['0x1', None]), (path, ['0x1', 2]),
                      (path, ['0x1', '0x2', '0x3']), (path, [block['blockHash']]),
                      (proof, [gateway.B1_REGISTRY, words[:1], block]), (proof, [gateway.B1_REGISTRY, [words[0]] * 2, block]),
                      (proof, [gateway.B1_REGISTRY, [*words, '0x' + '33' * 32], block]), (proof, [gateway.B1_REGISTRY, ['0x1', '0x2'], block]),
                      (proof, [gateway.B1_REGISTRY, words, 'latest']), (proof, [gateway.B1_REGISTRY, words, block, words]),
                      (proof, ['0x' + '44' * 20, words, block])])
        self.assertEqual(self.call(path, ['0x1f', 'latest'])[1]['error'],
                         f'{path}: params must be exactly [hex block number] or [hex block number, hex root epoch]')
        self.server.heavy_limit = gateway.Limiter(0, 1, 0, 1)
        self.assertEqual([self.call(path, ['0x1f'])[0] for _ in range(2)], [200, 429])

    def test_log_filter_edges_are_refused_before_any_upstream_call(self):
        self.server.rpc_limit=self.server.heavy_limit=gateway.Limiter(1000,1000,1000)
        vault='0x'+'cd'*20; h='0x'+'11'*32
        self.refused([json.dumps([{'jsonrpc':'2.0','id':1,'method':'eth_getLogs','params':[{'address':vault,'blockHash':h}]}]),   # a batch
                      ('eth_getLogs',[{'address':vault,'fromBlock':'10','toBlock':'0x20'}]),        # decimal
                      ('eth_getLogs',[{'address':vault,'fromBlock':'0x1','toBlock':'pending'}]),
                      ('eth_getLogs',[{'address':vault,'fromBlock':'safe','toBlock':'0x2'}]),
                      ('eth_getLogs',[{'address':vault,'fromBlock':'0x1'}]),                        # toBlock missing
                      ('eth_getLogs',[{'address':vault,'toBlock':'0x1'}]),
                      ('eth_getLogs',[{'address':vault,'blockHash':'0x'+'zz'*32}]),                 # malformed hashes
                      ('eth_getLogs',[{'address':vault,'blockHash':'0x'+'11'*31+'1'}]),
                      ('eth_getLogs',[{'address':vault,'blockHash':'11'*33}]),
                      ('eth_getLogs',[{'address':'0x'+'zz'*20,'blockHash':h}]),
                      ('eth_getLogs',[{'address':vault,'blockHash':h,'topics':[None]*5}]),          # topics
                      ('eth_getLogs',[{'address':vault,'blockHash':h,'topics':['0x06']}]),
                      ('eth_getLogs',[{'address':vault,'blockHash':h,'topics':[[]]}]),
                      ('eth_getLogs',[{'address':vault,'blockHash':h,'topics':[[h]*(gateway.LOG_TOPIC_ALTERNATIVES+1)]}]),
                      ('eth_getLogs',[{'address':vault,'blockHash':h,'topics':[[h,[h]]]}]),
                      ('eth_getLogs',[{'address':vault,'blockHash':h,'topics':[7]}]),
                      ('ETH_getLogs',[{'address':vault,'blockHash':h}]),                            # method spellings
                      ('eth_getLogsX',[{'address':vault,'blockHash':h}]),('Eth_GetLogs',[{'address':vault,'blockHash':h}]),
                      ('unicity_getSealCompanionV2',[h]),('unicity_getSealCompanion',[h]),('UNICITY_getSealCompanionV1',[h])])
        ok={'address':vault,'blockHash':h,'topics':[None,h,[h]*gateway.LOG_TOPIC_ALTERNATIVES,None]}
        self.assertEqual(self.call('eth_getLogs',[ok])[0],200)
    def test_heavy_reads_have_their_own_rate_limit(self):
        h='0x'+'ab'*32
        self.server.rpc_limit=gateway.Limiter(1000,1000,1000)
        with patch('gateway.time.monotonic',return_value=1000.0):
            self.server.heavy_limit=gateway.Limiter(2,2,20)
            self.assertEqual([self.call('eth_getBlockReceipts',[h])[0] for _ in range(3)],[200,200,429])
            self.assertEqual(self.call('eth_getLogs',[{'address':'0x'+'cd'*20,'blockHash':h}])[0],429)
            self.assertEqual(self.call('unicity_getSealCompanionV1',[h])[0],200,'the light reads keep the general limit')
        self.assertEqual(sum(1 for m,_ in self.relay.calls if m in gateway.HEAVY_METHODS),2)
    def test_vault_proof_obeys_the_per_client_and_total_heavy_limits_and_response_cap(self):
        vault = '0x' + 'ab' * 20
        block = '0x' + 'cd' * 32
        params = [vault, [f'0x{n:064x}' for n in range(3)], {'blockHash': block, 'requireCanonical': True}]
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {'TRUSTED_PROXY_IP': '127.0.0.1'}):
            self.relay.chain_id, self.relay.genesis_hash = 31337, block
            self.server.proof_vault_file = Path(tmp) / gateway.VAULT_PROOF_CONFIG
            self.server.proof_vault_file.write_text(json.dumps({'chainId': 31337, 'genesisHash': block, 'vaults': [vault]}))
            with patch('gateway.time.monotonic', return_value=1000.0):
                self.server.heavy_limit = gateway.Limiter(0, 2, 0, 3)
                first, second, third = '192.0.2.1', '192.0.2.2', '192.0.2.3'
                self.assertEqual([self.call('eth_getProof', params, client=first)[0] for _ in range(3)], [200, 200, 429])
                self.assertEqual(self.call('eth_getProof', params, client=second)[0], 200)
                self.assertEqual(self.call('eth_getProof', params, client=third)[0], 429)
                self.assertEqual(self.relay.calls, [('eth_getProof', params)] * 3)
                self.assertEqual(self.call('eth_getBlockByHash', [block, False], client=third)[0], 200)
            self.server.heavy_limit = gateway.Limiter(*gateway.HEAVY_LIMIT)
            self.relay.too_large = True
            self.assertEqual(self.call('eth_getProof', params, client=first)[0], 413)
            self.assertEqual(self.relay.max_bytes[-1], gateway.MAX_RESULT_BYTES)

    def test_an_answer_above_the_size_cap_is_refused_with_413(self):
        self.server.rpc_limit=self.server.heavy_limit=gateway.Limiter(1000,1000,1000)
        h='0x'+'ab'*32
        self.relay.too_large=True
        status,result=self.call('eth_getBlockReceipts',[h])
        self.assertEqual(status,413)
        self.assertIn(str(gateway.MAX_RESULT_BYTES),result['error'])
        self.assertEqual(self.relay.max_bytes[-1],gateway.MAX_RESULT_BYTES,'the relay reads at most the cap')
    def test_privileged_never_reaches_upstream(self):
        for method in ['admin_nodeInfo','engine_newPayloadV3','personal_sign','eth_sign','debug_traceTransaction','eth_sendTransaction']:
            self.assertEqual(self.rpc(method)[0],400)
        self.assertEqual(self.relay.calls,[])
    def test_the_nb2_limits_stage_reads_the_over_bound_refusal_as_the_gateway_gives_it(self):
        # #1126's limits stage (rehearse_nb2.py): the accepted eth_call body plus whitespace to one byte over MAX_RAW_TX_BODY, through Rehearsal.http.
        # gateway.py refuses it on the declared length with 400, unread; the client sees the 400 or a broken pipe. It expected a 413 once and
        # passed only while the pipe broke first (8fdf699f8), failing when the 400 arrived (a84f4ce18).
        import importlib.util
        for d in ('bridge','bridge/nb2'):
            sys.path.insert(0,str(Path(__file__).parent/d)); self.addCleanup(sys.path.remove,str(Path(__file__).parent/d))
        spec=importlib.util.spec_from_file_location('rehearse_nb2',Path(__file__).parent/'bridge/nb2/rehearse_nb2.py')
        m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        big=json.dumps({'jsonrpc':'2.0','id':1,'method':'eth_call','params':[{'to':'0x'+'11'*20,'data':'0x'+'00'*(gateway.MAX_RAW_TX_BODY//2-200)},'latest']}).encode()
        host='%s:%d'%self.server.server_address
        status,text=m.Rehearsal.http(host,'POST','/',big+b' '*(gateway.MAX_RAW_TX_BODY-len(big)+1),{'Content-Type':'application/json'})
        self.assertTrue(m.gateway_size_refusal(status,text),(status,text[:120]))
        self.assertEqual(self.relay.calls,[],'nothing relayed')
        status,text=m.Rehearsal.http(host,'POST','/',big,{'Content-Type':'application/json'})
        self.assertEqual(status,200,'the same body at the bound is read and relayed')
        for status,text in ((413,'{"error": "body too large"}'),(200,'{"result": "0x"}'),(400,'{"error": "eth_getLogs: ..."}'),(400,'not json'),(0,'TimeoutError'),(0,'RemoteDisconnected')):
            self.assertFalse(m.gateway_size_refusal(status,text),(status,text))
        self.assertTrue(m.gateway_size_refusal(0,'ConnectionResetError'))
        self.assertTrue(m.gateway_size_refusal(400,'{"error": "invalid or forbidden JSON-RPC request"}'),'the answer a84f4ce18\'s lane saw (run 43973406475)')
    def test_malformed_batch_and_size(self):
        for body in ['{','[]','null',json.dumps([{'method':'eth_chainId'}])]:
            self.assertEqual(self.send(body)[0],400)
        self.assertEqual(self.declared(gateway.MAX_RAW_TX_BODY+1),400)   # over every bound: refused on the declared length
        self.assertEqual(self.declared(gateway.AGG_MAX_BODY+1,'/aggregator'),400)
        self.assertEqual(self.relay.calls,[])
    def test_only_the_redemption_methods_may_exceed_the_ordinary_body_bound(self):
        raw='0x'+'ab'*(gateway.MAX_BODY+100)   # a body above 16 KiB, far below the raw-transaction bound
        status,result=self.send(json.dumps({'jsonrpc':'2.0','id':5,'method':'eth_sendRawTransaction','params':[raw]}))
        self.assertEqual((status,result['id']),(200,5))
        self.assertEqual(self.relay.calls,[('eth_sendRawTransaction',[raw])])
        # the call and the estimate a wallet makes on the same calldata first take the same path (bft-core#835 run 40069178284: a split part's redeem)
        for i,method in enumerate(['eth_call','eth_estimateGas']):
            status,result=self.send(json.dumps({'jsonrpc':'2.0','id':10+i,'method':method,'params':[{'data':raw},'latest']}))
            self.assertEqual((status,result['id']),(200,10+i),method)
        self.assertEqual([m for m,_ in self.relay.calls],['eth_sendRawTransaction','eth_call','eth_estimateGas'])
        # the same size for any other method is refused before the relay
        for method in ['eth_getBalance','eth_getCode','eth_getTransactionReceipt']:
            self.assertEqual(self.send(json.dumps({'jsonrpc':'2.0','id':6,'method':method,'params':[raw,'latest']}))[0],400,method)
        self.assertEqual(len(self.relay.calls),3)

    def test_large_body_backpressure_does_not_change_the_size_policy(self):
        raw = '0x' + 'ab' * (gateway.MAX_BODY // 2)
        body = json.dumps({'jsonrpc': '2.0', 'id': 7, 'method': 'eth_sendRawTransaction', 'params': [raw]})
        self.assertGreater(len(body), gateway.MAX_BODY)
        self.assertLessEqual(len(body), gateway.MAX_RAW_TX_BODY)
        for _ in range(gateway.LARGE_SLOTS):
            self.server.large.acquire()
        try:
            # The absolute bound is checked before competing for a reader.
            self.assertEqual(self.declared(gateway.MAX_RAW_TX_BODY + 1), 400)
            connection = http.client.HTTPConnection(*self.server.server_address, timeout=3)
            try:
                connection.request('POST', '/', body, {'Content-Type': 'application/json'})
                response = connection.getresponse()
                self.assertEqual(response.status, 429)
                self.assertEqual(response.getheader('Retry-After'), '1')
                self.assertEqual(json.loads(response.read()), {'error': 'gateway busy before reading large request'})
            finally:
                connection.close()
            self.assertEqual(self.relay.calls, [])
            self.assertEqual(self.rpc('eth_chainId')[0], 200, 'a small body has its own admission path')
        finally:
            for _ in range(gateway.LARGE_SLOTS):
                self.server.large.release()
        status, result = self.send(body)
        self.assertEqual((status, result['id']), (200, 7))
        self.assertEqual(self.relay.calls, [('eth_chainId', []), ('eth_sendRawTransaction', [raw])])
    def test_the_aggregator_route_forwards_the_sdk_methods_only(self):
        self.server.agg_limit=gateway.Limiter(1000,1000,1000)   # this test is about routing, not the limit
        seen=[]
        def fake(url, payload=None, content_type='application/json'):
            seen.append((url,payload)); return 200,'application/json',b'{"jsonrpc":"2.0","id":1,"result":{"blockNumber":"7"}}'
        with patch('gateway.upstream',side_effect=fake):
            for m in sorted(gateway.AGG_METHODS):
                body=json.dumps({'jsonrpc':'2.0','id':1,'method':m,'params':{}})
                status,result=self.send(body,'/aggregator')
                self.assertEqual((status,result['result']['blockNumber']),(200,'7'))
                self.assertEqual(seen[-1],(gateway.AGG_URL+'/',body.encode()))   # forwarded unchanged
            n=len(seen)
            for bad in [json.dumps({'jsonrpc':'2.0','id':1,'method':'eth_sendRawTransaction','params':[]}),json.dumps({'jsonrpc':'2.0','id':1,'method':'admin_x'}),'[]','{',
                        json.dumps({'jsonrpc':'2.0','id':1,'method':'get_block_height','params':{'x':'a'*gateway.AGG_MAX_BODY}})]:
                self.assertEqual(self.send(bad,'/aggregator')[0],400)
            self.assertEqual(len(seen),n)
            # the trust-base pages: the path and query forwarded, the body and content type passed through
            with patch('gateway.upstream',return_value=(200,'application/cbor',b'\xd9\x98\x67')) as up:
                status,body=self.get('/api/v1/trustbases?from=2&max=64')
                self.assertEqual((status,body),(200,b'\xd9\x98\x67'))
                up.assert_called_once_with(gateway.AGG_URL+'/api/v1/trustbases?from=2&max=64')
            self.assertEqual(self.get('/api/v1/other')[0],404)
        self.assertEqual(self.relay.calls,[])   # nothing of the aggregator route reaches the execution chain
    def test_the_aggregator_route_has_its_own_rate_limit_and_answers_unavailable(self):
        body=json.dumps({'jsonrpc':'2.0','id':1,'method':'get_block_height','params':{}})
        with patch('gateway.upstream',return_value=(200,'application/json',b'{"result":1}')):
            with patch('gateway.time.monotonic',return_value=1000.0):
                self.server.agg_limit=gateway.Limiter(*gateway.AGG_LIMIT)
                for _ in range(60): self.assertEqual(self.send(body,'/aggregator')[0],200)
                self.assertEqual(self.send(body,'/aggregator')[0],429)
                self.assertEqual(self.get('/api/v1/trustbases')[0],429,'the trust-base pages share the aggregator route\'s bucket')
                self.assertEqual(self.rpc('eth_chainId')[0],200)   # the execution route's limit is separate
        self.server.agg_limit=gateway.Limiter(*gateway.AGG_LIMIT)
        with patch('gateway.upstream',side_effect=OSError('down')):
            self.assertEqual(self.send(body,'/aggregator')[0],503)
    def test_rate_limit(self):
        with patch('gateway.time.monotonic',return_value=1000.0):
            self.server.rpc_limit=gateway.Limiter(*gateway.RPC_LIMIT)
            for _ in range(60): self.assertEqual(self.rpc('eth_chainId')[0],200)
            self.assertEqual(self.rpc('eth_chainId')[0],429)
    def test_a_request_that_waited_past_the_queue_bound_is_closed_unanswered(self):
        sock=unittest.mock.Mock()
        with patch.object(self.server,'finish_request') as finish, patch.object(self.server,'shutdown_request') as shut:
            self.server.slots.acquire(); self.server.worker(sock,('127.0.0.1',1),time.monotonic()-gateway.QUEUE_WAIT-1)
            finish.assert_not_called(); shut.assert_called_once_with(sock)
            self.server.slots.acquire(); self.server.worker(sock,('127.0.0.1',1),time.monotonic())
            finish.assert_called_once()
        self.assertLess(gateway.QUEUE_WAIT,45,'under nginx proxy_read_timeout')
    def test_fifteen_parallel_reads_from_one_address_are_all_served(self):
        # a plan's return in the demo wallet: about fifteen eth_getCode at once, then eth_getBlockByNumber (2026-11-26, nginx 503 then gateway 429)
        start=threading.Barrier(15)
        def code(i):
            start.wait(3)
            return self.send(json.dumps({'jsonrpc':'2.0','id':i,'method':'eth_getCode','params':['0x'+'%040x'%i,'latest']}))
        with concurrent.futures.ThreadPoolExecutor(15) as clients:
            answers=list(clients.map(code,range(15)))
        self.assertEqual([(s,r['id']) for s,r in answers],[(200,i) for i in range(15)])
        self.assertEqual(self.rpc('eth_getBlockByNumber')[0],200)
        self.assertEqual(sum(1 for m,_ in self.relay.calls if m=='eth_getCode'),15)
    def test_partial_broadcast_is_not_retried(self):
        with patch.object(self.relay,'call',side_effect=ValueError('partial')) as call:
            self.assertEqual(self.rpc('eth_sendRawTransaction')[0],503)
            self.assertEqual(call.call_count,1)

class Topology(unittest.TestCase):
    def test_mongo_uses_the_mirror_with_the_same_digest(self):
        digest = generate.PINS['mongo'].partition('@')[2]
        mirror = f'mirror.gcr.io/library/mongo@{digest}'
        images = {k: 'sha256:' + 'a' * 64 for k in ('node', 'rpc', 'guard', 'signer')}
        images['mongo'] = mirror
        records = {'sources': generate.PINS, 'images': images}
        self.assertIsNone(generate.image_sources_error(records, 'integration'))
        ids = {'root': ['r0', 'r1', 'r2'], 'evm': ['e0', 'e1', 'e2']}
        cfg = generate.topology(Path('/tmp/tn-fixture'), 3, ids, images, 'captcha')
        self.assertEqual(cfg['services']['mongo']['image'], mirror)
        images['mongo'] = 'mirror.gcr.io/library/mongo@sha256:' + '0' * 64
        self.assertIn('does not match', generate.image_sources_error(records, 'integration'))

    def test_private_pods_and_limits(self):
        for n in [3,4,7]:
            with tempfile.TemporaryDirectory() as tmp:
                out=Path(tmp)/'tn-fixture';out.mkdir()
                images={k:'sha256:'+'a'*64 for k in ['node','rpc','guard','signer']}
                cfg=generate.topology(out,n,{'root':['r%d'%i for i in range(n)],'evm':['e%d'%i for i in range(n)]},images,'captcha')
                for name,svc in cfg['services'].items():
                    self.assertIn('mem_limit',svc);self.assertGreater(svc['cpus'],0)
                    self.assertEqual(svc['restart'],'no' if name.startswith('authority') else 'unless-stopped')
                    self.assertEqual(svc['logging']['options']['max-file'],'3')
                    for port in svc.get('ports',[]): self.assertTrue(port.startswith('127.0.0.1:'))
                    if name.startswith(('root','shard','authority','ureth')): self.assertNotIn('ports',svc)
                    if name.startswith('root'):
                        self.assertEqual(svc['mem_limit'], '6g')
                        self.assertEqual(svc['memswap_limit'], '8g')
                # Compose overrides the image entrypoint: verify the actual invocation.
                script=Path(__file__).parent/'faucet/backend-entrypoint.sh'
                signer=cfg['services']['signer']['entrypoint']
                if signer[0]=='/app/backend-entrypoint.sh':
                    self.assertTrue(os.access(script,os.X_OK), 'direct entrypoint must be executable')
                else:
                    self.assertEqual(signer,['/bin/sh','/app/backend-entrypoint.sh'])
                    self.assertTrue(os.access(script,os.R_OK))
                for svc in cfg['services'].values():
                    command=svc['entrypoint']
                    if command[0].endswith('.sh'):
                        source=Path(__file__).parent/'faucet'/Path(command[0]).name
                        self.assertTrue(source.is_file() and os.access(source,os.X_OK),command)
                # the one aggregator (owner decision 40): aggregator-go, one full-range shard, no HA, beside root 1 (its trust-base endpoint is loopback-only)
                agg=cfg['services']['aggregator']
                env=agg['environment']
                self.assertEqual(agg['entrypoint'],['aggregator']);self.assertEqual(agg['network_mode'],'service:pod1')
                self.assertEqual((env['SHARDING_MODE'],env['BFT_ENABLED'],env['DISABLE_HIGH_AVAILABILITY'],env['SMT_BACKEND']),('standalone','true','true','memory'))
                self.assertEqual(env['COMMITMENT_COUNT_ENABLED'], 'false')
                self.assertEqual(env['BFT_RPC_ADDRESS'],'http://127.0.0.1:%d'%operator_rpc.ROOT_PORT)
                self.assertEqual(env['BFT_BOOTSTRAP_ADDRESSES'].count('/dns4/root'),n)
                self.assertEqual(env['SIGNING_KEY_FILE'],'/state/keys.json');self.assertIn('./aggregator:/state:ro',agg['volumes'])
                self.assertNotIn('env_file',agg)
                self.assertFalse([k for k in env if re.search('KEY|SECRET|PASSWORD',k) and k!='SIGNING_KEY_FILE'],'no secret in the public manifest')
                self.assertEqual(agg['depends_on'],{'mongo':{'condition':'service_healthy'}})
                self.assertIn('aggregator',cfg['services']['pod1']['networks']['validators']['aliases'])
                self.assertFalse(any('aggregator' in cfg['services']['pod%d'%i]['networks']['validators']['aliases'] for i in range(2,n+1)))
                # #905: at the shared limit a restore's thread spike aborts the node in pthread_create
                self.assertEqual({cfg['services']['shard%d'%i]['pids_limit'] for i in range(1,n+1)},{512})
                self.assertEqual(cfg['services']['root1']['pids_limit'],128)
                mongo=cfg['services']['mongo']
                self.assertEqual(mongo['image'],generate.PINS['mongo']);self.assertRegex(mongo['image'],r'^mongo:[0-9.]+@sha256:[0-9a-f]{64}$')
                self.assertEqual(mongo['networks'],['aggregator']);self.assertNotIn('ports',mongo);self.assertTrue(cfg['networks']['aggregator']['internal'])
                self.assertEqual([k for k,v in cfg['services'].items() if 'aggregator' in (v.get('networks') or {})],['pod1','mongo'],'only the aggregator\'s namespace reaches MongoDB')
                self.assertEqual((mongo['user'],mongo['read_only'],mongo['cap_drop']),('10001:10001',True,['ALL']))
                self.assertIn('--replSet',mongo['entrypoint']);self.assertIn('rs.initiate',mongo['healthcheck']['test'][-1])
                self.assertEqual(mongo['stop_grace_period'],'30s');self.assertEqual(mongo['volumes'],['./mongo:/data/db']);self.assertIn('/data/configdb:size=1m,mode=1777',mongo['tmpfs'])
                if os.environ.get('TN_REQUIRE_COMPOSE')=='1':
                    # config needs no daemon; do not silently skip this check in CI.
                    generate.write(out/'compose.yaml',cfg)
                    import compose_guard
                    compose_guard.run(out,'config','--quiet')
                self.assertTrue(cfg['networks']['validators']['internal'])
                for i in range(1,n+1):
                    shard=cfg['services']['shard%d'%i]['entrypoint']
                    self.assertNotIn('--archive-replica',shard,'the node derives its archive replicas')
                    self.assertIn('--signing-authority-socket',shard)
                    self.assertIn('./validator%d/evm:/state'%i,cfg['services']['shard%d'%i]['volumes'])


class InPlaceRestore(unittest.TestCase):
    def setUp(self):
        import backup
        self.backup = backup
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.enterContext(patch.dict(os.environ, CHECKPOINT_GENERATIONS_ROOT=str(self.base)))
        self.live = self.base / 'tn-original'
        self.archive = self.base / 'backup.tar.gz'
        self.auth = self.live / 'validator1/auth'
        self.auth.mkdir(parents=True)
        (self.auth / 'client').mkdir()
        (self.auth / 'client/client.sock').touch()
        self.db = self.live / 'validator1/root/state'
        self.db.parent.mkdir()
        self.db.write_text('snapshot')
        (self.live / 'network').mkdir()
        (self.live / 'compose.yaml').write_text(json.dumps({
            'name': self.live.name, 'services': {'authority1': {}, 'root1': {}, 'shard1': {}, 'signer': {}},
            'networks': {'edge': {'ipam': {'config': [{'subnet': '192.168.15.0/24'}]}}}}))
        (self.live / 'manifest.json').write_text(json.dumps({
            'generation': self.live.name, 'genesis_hash': '0x1', 'config_sha256': {}}))
        self.rows = [{'Service': 'authority1', 'State': 'running'},
                     {'Service': 'root1', 'State': 'exited', 'ID': 'a' * 64},
                     {'Service': 'shard1', 'State': 'exited', 'ID': 'b' * 64}]
        self.started = dict.fromkeys(('a' * 64, 'b' * 64, 'c' * 64), '2026-12-01T10:00:00.000000001Z')

        def inspect(*args, **kwargs):
            if args[2] == '{{.State.Status}} {{.State.StartedAt}}':
                return Mock(stdout='exited ' + self.started[args[-1]])
            return Mock(returncode=0, stdout=args[-1] + '\t' + json.dumps({docker_guard.COMPOSE_OWNER_LABEL: self.live.name}))

        self.enterContext(patch.object(docker_guard, 'call', side_effect=inspect))
        self.health = dict(enrollmentComplete=True, faulted=False, keyLost=False, lifetime='first')

        def compose(gen, action, *args, **kwargs):
            self.assertEqual(self.live, gen)
            if action == 'stop':
                self.assertEqual(set(args), {'root1', 'shard1', 'signer'})
                return ''
            if action == 'ps':
                return json.dumps(self.rows)
            self.assertEqual((action, *args[:2]), ('exec', '-T', 'authority1'))
            return json.dumps(self.health)

        self.docker = self.enterContext(patch.object(backup.compose_guard, 'output', side_effect=compose))
        self.call('backup', self.live)
        self.docker.reset_mock()
        self.db.write_text('before restore')

    def call(self, action, path):
        args = ['backup.py', action, str(path), str(self.archive)]
        if action == 'restore':
            args.extend(['--live-generation', str(self.live)])
        with patch.object(sys, 'argv', args), redirect_stdout(io.StringIO()):
            self.backup.main()

    def test_restore_keeps_the_project_network_and_live_socket(self):
        socket = self.auth / 'client/client.sock'
        paths = (self.auth, socket, self.live / 'network', self.live / 'compose.yaml')
        inodes = [p.stat().st_ino for p in paths]
        self.call('restore', self.live)
        self.assertEqual('tn-original', self.backup.compose_guard.project_of(self.live, require_root=True))
        self.assertEqual('snapshot', self.db.read_text())
        self.assertEqual(inodes, [p.stat().st_ino for p in paths])
        self.assertEqual({call.args[1] for call in self.docker.call_args_list}, {'ps', 'exec'})
        self.assertEqual(list(self.base.glob('.restore-*')), [])

    def test_refuse_a_copy_even_with_the_same_basename_before_docker_or_extraction(self):
        for other in (self.base / 'tn-renamed', self.base / 'copy' / self.live.name):
            with self.assertRaises(SystemExit), patch('sys.stderr', new=io.StringIO()):
                self.call('restore', other)
            self.assertFalse(other.exists())
        self.docker.assert_not_called()

    def test_refuse_active_signers_or_a_changed_authority(self):
        for service, state in [('signer', 'running'), ('root1', 'paused'), ('root1', 'restarting'), ('authority1', 'running')]:
            self.rows.append({'Service': service, 'State': state})
            with self.assertRaisesRegex(ValueError, 'ALL other services stopped'):
                self.backup.restore(self.live, self.archive)
            self.rows.pop()
        self.health['lifetime'] = 'another'
        with self.assertRaisesRegex(ValueError, 'authority lifetime'):
            self.backup.restore(self.live, self.archive)
        self.assertEqual('before restore', self.db.read_text())

    def test_authority_advance_during_extraction_prevents_install(self):
        before, services = self.backup.status(self.live)
        after = {'authority1': dict(self.health, session=2)}
        with patch.object(self.backup, 'status', side_effect=[(before, services), (after, services)]), self.assertRaisesRegex(ValueError, 'advanced'):
            self.backup.restore(self.live, self.archive)
        self.assertEqual('before restore', self.db.read_text())
        self.assertEqual(list(self.base.glob('.restore-*')), [])

    def test_root_restarted_and_stopped_without_a_shard_signature(self):
        # The same container is stopped again and the authority did not advance.
        self.started['a' * 64] = '2026-12-01T10:00:00.000000002Z'
        self.db.write_text('voted after backup')
        with self.assertRaisesRegex(ValueError, 'root may have voted.*fresh reset'):
            self.backup.restore(self.live, self.archive)
        self.assertEqual('voted after backup', self.db.read_text())

    def test_replaced_or_missing_stopped_service(self):
        self.rows[-1]['ID'] = 'c' * 64
        with self.assertRaisesRegex(ValueError, 'containers changed'):
            self.backup.restore(self.live, self.archive)
        self.rows.pop()
        with self.assertRaisesRegex(ValueError, 'containers changed'):
            self.backup.restore(self.live, self.archive)
        self.assertEqual('before restore', self.db.read_text())

    def test_archive_without_stopped_services_is_not_restorable(self):
        import tarfile
        with tarfile.open(self.archive, 'w:gz') as tar:
            tar.add(self.live, arcname='generation', filter=lambda i: None if i.name.endswith('backup-services.json') else i)
        self.archive.with_suffix('.gz.sha256').write_text(hashlib.sha256(self.archive.read_bytes()).hexdigest())
        self.db.write_text('voted after old backup')
        with self.assertRaisesRegex(ValueError, 'no stopped-service record.*fresh reset'):
            self.backup.restore(self.live, self.archive)
        self.assertEqual('voted after old backup', self.db.read_text())

    def test_busy_or_interrupted_restore_has_a_recovery_message(self):
        import fcntl
        config = self.live / 'compose.yaml'
        with config.open('rb') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with self.assertRaises(SystemExit), patch('sys.stderr', new=io.StringIO()) as err:
                self.call('restore', self.live)
            self.assertIn('generation lock', err.getvalue())
        config.unlink()
        with self.assertRaises(SystemExit), patch('sys.stderr', new=io.StringIO()) as err:
            self.call('restore', self.live)
        self.assertIn('.restore-*/previous', err.getvalue())
        self.docker.assert_not_called()

    def test_refuse_mismatched_network_or_project(self):
        (self.live / 'manifest.json').write_text('{}')
        with self.assertRaisesRegex(ValueError, 'live generation'):
            self.backup.restore(self.live, self.archive)
        (self.live / 'compose.yaml').write_text('{"name":"tn-other"}')
        with self.assertRaises(self.backup.compose_guard.Refused):
            self.backup.restore(self.live, self.archive)
        self.assertEqual('before restore', self.db.read_text())

    def test_failed_install_restores_original_files(self):
        rename = Path.rename
        def fail_once(src, dst):
            if dst == self.db.parent and 'staged' in src.parts:
                raise OSError('simulated installation failure')
            return rename(src, dst)
        with patch.object(Path, 'rename', fail_once), self.assertRaisesRegex(OSError, 'simulated'):
            self.backup.restore(self.live, self.archive)
        self.assertEqual('before restore', self.db.read_text())
        self.assertEqual('tn-original', self.backup.compose_guard.project_of(self.live))


class Restore(unittest.TestCase):
    def test_restore_integrity_and_path_refusal(self):
        import hashlib
        import subprocess
        import sys
        import tarfile
        import io
        import backup
        here=Path(__file__).parent
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp);source=base/'source';(source/'network').mkdir(parents=True)
            (source/'network/config.json').write_text('{}')
            (source/'manifest.json').write_text(json.dumps({'config_sha256':{'config.json':hashlib.sha256(b'{}').hexdigest()}}))
            archive=base/'safe.tar.gz'
            with tarfile.open(archive,'w:gz') as tar: tar.add(source,arcname='generation')
            digest=archive.with_suffix('.gz.sha256')
            digest.write_text(hashlib.sha256(archive.read_bytes()).hexdigest())
            target=base/'restored'
            backup.extract(archive,target)
            self.assertEqual((target/'network/config.json').read_text(),'{}')
            with self.assertRaises(ValueError): backup.extract(archive,target)
            digest.write_text('0'*64)
            with self.assertRaises(ValueError): backup.extract(archive,base/'corrupt')
            self.assertFalse((base/'corrupt').exists())
            with tarfile.open(archive,'w:gz') as tar:
                member=tarfile.TarInfo('generation/../../escape'); member.size=1
                tar.addfile(member,io.BytesIO(b'x'))
            digest.write_text(hashlib.sha256(archive.read_bytes()).hexdigest())
            with self.assertRaises(ValueError): backup.extract(archive,base/'unsafe')
            self.assertFalse((base/'unsafe').exists())

class TesterCheck(unittest.TestCase):
    """deploy/testnet/tester-check.py against a stub JSON-RPC endpoint."""
    GEN='0x'+'ab'*32
    def module(self):
        import importlib.util
        spec=importlib.util.spec_from_file_location('tester_check',Path(__file__).parent/'tester-check.py')
        m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
    def serve(self,chain=31337,zero=None,heights=(5,6),net=None):
        zero=zero or self.GEN;hs=iter(heights);last=[heights[0]]
        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self,*a): pass
            def do_POST(self):
                req=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                r={'eth_chainId':hex(chain),'net_version':str(net or chain),'eth_getBlockByNumber':{'hash':zero}}.get(req['method'])
                if req['method']=='eth_blockNumber':
                    last[0]=next(hs,last[0]);r=hex(last[0])
                body=json.dumps({'jsonrpc':'2.0','id':1,'result':r}).encode()
                self.send_response(200);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
        srv=http.server.HTTPServer(('127.0.0.1',0),H);threading.Thread(target=srv.serve_forever,daemon=True).start();self.addCleanup(srv.shutdown)
        return f'http://127.0.0.1:{srv.server_port}/'
    def run_check(self,url,*extra):
        import io,contextlib
        out=io.StringIO();err=io.StringIO()
        with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
            code=self.module().main(['--rpc',url,*extra])
        return code,out.getvalue(),err.getvalue()
    def test_the_published_network_passes(self):
        code,out,_=self.run_check(self.serve(),'--chain-id','31337','--genesis-hash','0x'+'AB'*32,'--wait','5')
        self.assertEqual(code,0,out);self.assertIn('serves the published network',out)
    def test_a_wrong_chain_id_fails(self):
        code,out,_=self.run_check(self.serve(chain=1),'--chain-id','31337','--genesis-hash',self.GEN)
        self.assertEqual(code,1);self.assertIn('FAIL chain ID',out)
    def test_a_wrong_net_version_alone_fails(self):
        code,out,_=self.run_check(self.serve(net=1),'--chain-id','31337','--genesis-hash',self.GEN)
        self.assertEqual(code,1);self.assertIn('FAIL net_version',out);self.assertIn('ok   chain ID',out)
    def test_a_manifest_together_with_explicit_values_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp)/'m.json';f.write_text(json.dumps({'chain_id':31337,'genesis_hash':self.GEN}))
            self.assertEqual(self.run_check(self.serve(),'--manifest',str(f),'--chain-id','31337')[0],2)
    def test_a_reset_network_with_another_block_zero_fails(self):
        code,out,_=self.run_check(self.serve(zero='0x'+'cd'*32),'--chain-id','31337','--genesis-hash',self.GEN)
        self.assertEqual(code,1);self.assertIn('FAIL block-zero hash',out);self.assertIn('DO NOT USE',out)
    def test_a_stalled_chain_fails_only_when_a_block_is_required(self):
        url=self.serve(heights=(5,))
        self.assertEqual(self.run_check(url,'--chain-id','31337','--genesis-hash',self.GEN)[0],0)
        self.assertEqual(self.run_check(url,'--chain-id','31337','--genesis-hash',self.GEN,'--wait','2')[0],1)
    def test_the_manifest_file_form_is_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp)/'m.json';f.write_text(json.dumps({'chain_id':31337,'genesis_hash':self.GEN,'captcha_sitekey':'x','validators':4}))
            self.assertEqual(self.run_check(self.serve(),'--manifest',str(f))[0],0)
    def test_a_malformed_publication_or_unreachable_endpoint_is_exit_2(self):
        self.assertEqual(self.run_check(self.serve(),'--chain-id','31337','--genesis-hash','0x12')[0],2)
        self.assertEqual(self.run_check('http://127.0.0.1:1/','--chain-id','31337','--genesis-hash',self.GEN)[0],2)

def install_bridge_table(network):
    import bridge_receipts as br
    native = br.native_plan('0x' + '99' * 20)
    factory = br.factory_plan(json.loads(br.ERC20_BUILD.read_bytes()), native['deployer'])
    entries = br.emitters(native, factory)
    pins = {'release': br.release_digest(next(iter(br.RULE_URETH_RELEASES))), 'digest': br.digest(entries), 'notBeforeUcTime': 0}
    params = dict(item.split('=', 1) for item in br.partition_params(pins))
    (network / 'full-shard-conf.json').write_text(json.dumps({'partitionParams': params}))
    (network / 'genesis.json').write_text(json.dumps({'alloc': {br.TABLE: br.table_account(entries)}}))
    return {'table': br.TABLE, 'ruleId': br.rule_id(), 'pins': pins, 'native': native, 'erc20': factory,
            'emitters': [{'address': a, 'role': r} for a, r in entries]}


class NB2Release(unittest.TestCase):
    """bridge/nb2/release_nb2.py on a fake generation: the wallets' pins, the limits read where they are in force, and the refusals."""
    IMAGE='sha256:'+'11'*32
    def module(self):
        bridge = Path(__file__).parent/'bridge'
        for path in (str(bridge), str(bridge/'nb2')):
            sys.path.insert(0, path)
            self.addCleanup(sys.path.remove, path)
        import release_nb2
        return release_nb2
    def generation(self,tmp,*,vr_pos=False):
        gen=Path(tmp)/'gen';(gen/'bridge/nb2').mkdir(parents=True);(gen/'network').mkdir();art=Path(tmp)/'artifacts';art.mkdir()
        section = install_bridge_table(gen / 'network')
        plan = section['native']
        (gen/'manifest.json').write_text(json.dumps({'bridge_receipts':section,'generation':'tn-x','chain_id':31337,'genesis_hash':'0x'+'ab'*32,'validators':4,
            'pos':{'profile':'vr-pos16'} if vr_pos else None,'artifacts':{'sources':{'ureth':'u'},'images':{'node':'n'}}}))
        (art/'bridge-images.json').write_text(json.dumps({'sources':{'contracts':'c'*40,'native-bridge-plugins':'p'*40},'images':{'bridge':self.IMAGE}}))
        (gen/'network/b1-profile.json').write_text(json.dumps({
            'maxGas': 329547540, 'systemGas': 269547540, 'forcedGas': 0, 'ordinaryCapacity': 60000000}))
        record={'deployer':plan['deployer'],'build':'production','gamma':'0x9301','domain':'0x'+'dd'*32,'firstBlock':11,
                'contracts':{'vault':{'address':plan['addresses']['NativeBridgeVault11'],'block':12,'runtimeCodeHash':'0x'+'a1'*32},
                             'recovery':{'address':plan['addresses']['NativeBridgeRecovery11'],'runtimeCodeHash':'0x'+'b1'*32}},
                'descriptors':{'semantic-profile':'0x'+'a9'*32},
                'salt':'0x'+'a8'*32,'pins':'0x'+'a7'*32,'trustPin':'0x'+'99'*32}
        return gen,art,record
    POOL_FLAGS=['--txpool.max-tx-gas=60000000','--txpool.max-tx-input-bytes=3110912']   # the B1 profile's ureth flags (ubft engine-api b1-profile)
    URETH=['unicity-reth','node','--http',*POOL_FLAGS]
    def svc(self,entrypoint=None,**extra):
        """One execution-client service in generate.py's form (every key topology() writes), with ENTRYPOINT and EXTRA keys."""
        base={'cap_drop':['ALL'],'cpus':1.0,'entrypoint':list(entrypoint if entrypoint is not None else self.URETH),'image':'sha256:'+'a'*64,'logging':{},'mem_limit':'1536m',
              'networks':{'validators':{}},'pids_limit':128,'read_only':True,'restart':'unless-stopped','security_opt':[],'stop_grace_period':'60s','tmpfs':[],'volumes':[]}
        return {**base,**extra}
    def services(self,**changed):
        """compose.yaml services of the 4 validators' execution clients, with ureth<i>=COMMAND replaced (None: the service is missing)."""
        out={f'ureth{i}':self.svc() for i in range(1,5)}
        for name,command in changed.items():
            if command is None: out.pop(name)
            else: out[name]=self.svc(command)
        return out
    def build(self,gen,art,record,services=None,**kwargs):
        m=self.module()
        with patch.object(m,'ARTIFACTS',art):
            return m.build(gen,record,self.IMAGE,services or self.services(),**kwargs)
    def test_the_pins_are_the_wallets_deployment_pins(self):
        with tempfile.TemporaryDirectory() as tmp:
            gen, art, graph = self.generation(tmp)
            plan = json.loads((gen / 'manifest.json').read_text())['bridge_receipts']['native']
            r=self.build(gen, art, graph)
        self.assertEqual(r['limits']['poolMaxTxInputBytes']['value'],3110912);self.assertEqual(r['limits']['poolMaxTxGas']['value'],60000000)
        self.assertIn('ureth1, ureth2, ureth3, ureth4',r['limits']['poolMaxTxInputBytes']['source'])
        self.assertEqual(r['pins'],{'gamma':'0x9301','build':'production','vaultRuntimeCodeHash':'0x'+'a1'*32,
                                    'executionGenesis':'0x'+'ab'*32,'vaultAddress':plan['addresses']['NativeBridgeVault11'],
                                    'maxEncodedTxBytes':524288,'userGasLimit':'24000000','gasReserve':'500000',
                                    'returnReserveSegments':64,'deploymentBlock':12,'stateReadOnly':False,'sealSpacingBlocks':0})
        self.assertEqual(r['deployment']['firstBlock'],11)
        self.assertEqual(r['trust']['freshnessMs'], 900000)
        self.assertNotIn('origin', r['trust'])
        self.assertEqual(r['recovery']['address'],plan['addresses']['NativeBridgeRecovery11'])
        self.assertEqual(r['recovery']['pins'],'0x'+'a7'*32)
        self.assertIn('backlog', r['recovery'])
        self.assertEqual(r['status'],'testnet-provisional')
        self.assertIs(r['realValueAuthorized'], False)
        envelope = r['admissionEnvelope']
        self.assertEqual(envelope['schema'], 'unicity-nb2-admission-v2')
        self.assertEqual(envelope['qualification'], 'unqualified')
        self.assertIsNone(envelope['bounds'])
        self.assertIsNone(envelope['binding']['token'])
        self.assertEqual(envelope['binding']['sealSpacingBlocks'], 0)
        self.assertNotIn('specification', r['profile'])
        self.assertTrue(any(x['max']['entry']=='redeemRecovered' for x in r['recovery']['ranges']))
        self.assertEqual(r['limits']['blockGasLimit']['value'],329547540)
        self.assertGreaterEqual(r['limits']['gatewayMaxRawTxBodyBytes']['value'],2*524288+(64<<10))   # section 12.7
        self.assertEqual(r['limits']['gatewayLogBlockRange']['value'],gateway.LOG_BLOCK_RANGE)
        self.assertEqual(r['limits']['gatewayMaxResultBytes']['value'],gateway.MAX_RESULT_BYTES)

    def test_no_provisional_release_without_the_exact_genesis_table(self):
        with tempfile.TemporaryDirectory() as tmp:
            gen, art, graph = self.generation(tmp)
            for role in ('vault', 'recovery'):
                node = graph['contracts'][role]
                with patch.dict(node, address='0x' + '01' * 20), self.assertRaisesRegex(SystemExit, 'genesis emitter table'):
                    self.build(gen, art, graph)
            with patch.dict(graph, deployer='0x' + '22' * 20), self.assertRaisesRegex(SystemExit, 'factory plan'):
                self.build(gen, art, graph)
            (gen / 'network/genesis.json').write_text('{"alloc": {}}')
            with self.assertRaisesRegex(SystemExit, 'execution genesis emitter table'):
                self.build(gen, art, graph)
            manifest = gen / 'manifest.json'
            package = json.loads(manifest.read_text())
            del package['bridge_receipts']
            manifest.write_text(json.dumps(package))
            with self.assertRaisesRegex(SystemExit, 'requires the genesis bridge table'):
                self.build(gen, art, graph)

    def test_release_names_the_generation_wallet_rpc(self):
        with tempfile.TemporaryDirectory() as tmp:
            gen, artifacts, deployment = self.generation(tmp)
            manifest_path = gen/'manifest.json'
            manifest = json.loads(manifest_path.read_text())
            rpc_url = generate.wallet_rpc_url('https://pos.example.org/rpc', manifest['chain_id'])
            manifest_path.write_text(json.dumps({**manifest, 'rpc_url': rpc_url}))
            release = self.build(gen, artifacts, deployment)
        self.assertEqual(release['package']['rpcUrl'], rpc_url)

    def test_issuer_profile_uses_only_the_finalized_network_and_reusable_calibration(self):
        from bridge_receipts import ERC20_BUILD, RULE_URETH_RELEASES, factory_plan, native_plan, rule_id
        m = self.module()
        import publish_admission

        with tempfile.TemporaryDirectory() as tmp:
            gen, art, graph = self.generation(tmp)
            manifest = gen / 'manifest.json'
            package = json.loads(manifest.read_bytes())
            profile_path = gen / 'network/b1-profile.json'
            package['config_sha256'] = {'b1-profile.json': hashlib.sha256(profile_path.read_bytes()).hexdigest()}
            ureth = next(iter(RULE_URETH_RELEASES))
            package['artifacts']['sources']['ureth'] = ureth
            package['utb'] = {'genesis_id': graph['trustPin']}
            package['nb2'] = {'seal_spacing_blocks': 11}
            graph['deployer'] = '0x' + '99' * 20
            plan = native_plan(graph['deployer'])
            build = json.loads(ERC20_BUILD.read_bytes())
            factory = factory_plan(build, graph['deployer'])
            block = '0x' + '25' * 32
            graph['executionGenesis'] = package['genesis_hash']
            graph['sealSpacing'] = 11
            graph['contracts']['vault'].update(address=plan['addresses']['NativeBridgeVault11'],
                constructorArgs='0x' + ''.join(f'{v:064x}' for v in (160, 1, 2, 3, 11, 0)))
            graph['contracts']['recovery']['address'] = plan['addresses']['NativeBridgeRecovery11']
            graph['readbackCheckpoints'] = [{'validator': i, 'blockHash': block, 'blockNumber': 14} for i in range(1, 5)]
            manifest.write_text(json.dumps(package))
            (gen / 'compose.yaml').write_text(json.dumps({'services': self.services()}))
            image = json.loads((art / 'bridge-images.json').read_bytes())
            image['sources']['contracts'] = publish_admission.ISSUER_CONTRACTS
            (art / 'bridge-images.json').write_text(json.dumps(image))
            native = self.build(gen, art, graph)
            profile_hash = '0x' + '33' * 32
            factory_hash = '0x' + 'c0' * 32
            factory_record = {'fundingQualified': False, 'factory': factory['factory'], 'factoryRuntimeHash': factory_hash,
                              'semanticProfile': profile_hash, 'sealSpacing': 11, 'assets': {},
                              'nodes': {'ERC20BridgeFactory': {'address': factory['factory'], 'block': 13, 'blockHash': block,
                                         'transaction': '0x' + '68' * 32, 'runtimeCodeHash': factory_hash}}}
            record_path = gen / 'bridge/nb2/deployment.json'
            record_path.write_text(json.dumps({**graph, 'erc20': factory_record}))
            bounds = {'assetClass': 'erc20-exact', 'ordinaryAttempts': 0, 'maxRunCalls': 3, 'advanceBatch': 3,
                      'reserveSegments': 6, 'settlementRetries': 2, 'maxCalls': 8, 'maxReplacementsPerNonce': 2,
                      'evidenceSha256': '0x' + '84' * 32}
            shapes = [('run', 1, 0, 0), ('run', 1, 0, 26489)]
            shapes += [('advanceGaps', 0, g, 26489) for g in range(1, 4)]
            shapes += [('redeemRecovered', 0, g, 26489) for g in range(3)]
            ranges = [{'minReceiptBytes': int(receipt > 0),
                       'max': {'entry': entry, 'operations': ops, 'pages': ops * 12, 'gaps': gaps,
                               'calldataBytes': 100000, 'receiptBytes': receipt, 'openingBytes': ops * 25000},
                       'execution': '1000000', 'maxGas': '4000000', 'maxSignedBytes': 101000}
                      for entry, ops, gaps, receipt in shapes]
            template = {'bounds': bounds, 'ranges': ranges, 'payoutLogs': [{'topics': 3, 'dataLength': 32}],
                        'runAndGapWork': [{'ownGas': 1000000, 'coldGas': 0, 'memoryWords': 0, 'calls': []} for _ in ranges]}
            calibration = {'schema': publish_admission.CALIBRATION_SCHEMA,
                           'scope': {'planner': publish_admission.ISSUER_PLANNER, 'contracts': publish_admission.ISSUER_CONTRACTS, 'ureth': ureth,
                                     'bridgeBuildSha256': publish_admission.digest(build), 'semanticProfileHash': profile_hash,
                                     'receiptRule': rule_id(), 'sealSpacingBlocks': 11},
                           'measurements': {name: template for name in publish_admission.ISSUER_TEMPLATES}}

            def publish(document=calibration):
                raw = json.dumps(document).encode()
                return publish_admission.issuer_network(gen, native, raw, hashlib.sha256(raw).hexdigest())

            genesis = gen / 'network/genesis.json'
            original = genesis.read_bytes()
            genesis.write_text('{"alloc": {}}')
            with self.assertRaisesRegex(SystemExit, 'execution genesis emitter table'):
                publish()
            genesis.write_bytes(original)
            profile = publish()
            self.assertEqual(profile['factoryBlock'], '13')
            self.assertEqual(profile['factoryRuntimeHash'], factory_hash)
            self.assertEqual(profile['rootGenesis'], graph['trustPin'])
            self.assertEqual(profile['sealSpacingBlocks'], 11)
            self.assertIs(profile['realValueAuthorized'], False)
            self.assertNotIn('fundingQualified', profile)
            self.assertEqual(profile['measurements']['FixedSupplyToken'], {k: v for k, v in template.items() if k != 'runAndGapWork'})
            batch = {**calibration, 'scope': {**calibration['scope'], 'planner': publish_admission.ISSUER_BATCH_PLANNER}}
            with self.assertRaisesRegex(SystemExit, 'packet widths do not match the planner'):
                publish(batch)
            resume = next(i for i, row in enumerate(ranges) if row['minReceiptBytes'] == 1 and row['max']['entry'] == 'run')
            wider = {**ranges[resume], 'max': {**ranges[resume]['max'], 'operations': 2}}
            batch_template = {**template, 'ranges': ranges + [wider],
                              'runAndGapWork': template['runAndGapWork'] + [template['runAndGapWork'][resume]]}
            batch['measurements'] = {name: batch_template for name in publish_admission.ISSUER_TEMPLATES}
            batched_profile = publish(batch)
            self.assertEqual(batched_profile['planner'], publish_admission.ISSUER_BATCH_PLANNER)
            stable_pins = lambda doc: {k: v for k, v in doc.items() if k not in ('planner', 'measurements')}
            self.assertEqual(stable_pins(profile), stable_pins(batched_profile))
            for wrong_scope in ('contracts', 'ureth', 'receiptRule', 'sealSpacingBlocks'):
                with self.subTest(wrong_scope=wrong_scope), self.assertRaisesRegex(SystemExit, 'match the pinned rule'):
                    publish({**calibration, 'scope': {**calibration['scope'], wrong_scope: 'different'}})
            with self.assertRaisesRegex(SystemExit, 'cover both templates'):
                publish({**calibration, 'measurements': {'FixedSupplyToken': template}})
            with self.assertRaisesRegex(SystemExit, 'full signed call'), patch.dict(ranges[-1], {'maxSignedBytes': 100000}):
                publish()
            with self.assertRaisesRegex(SystemExit, 'finalized factory'), patch.dict(factory_record, {'sealSpacing': 0}):
                record_path.write_text(json.dumps({**graph, 'erc20': factory_record}))
                publish()
            record_path.write_text(json.dumps({**graph, 'erc20': factory_record}))
            with self.assertRaisesRegex(SystemExit, 'calibration digest differs'):
                publish_admission.issuer_network(gen, native, json.dumps(calibration).encode(), '0' * 64)

    def test_published_template_limits_fit_the_issuer_publisher(self):
        m = self.module()
        import publish_admission

        calibration = json.loads(Path(m.__file__).with_name('issuer-calibration-v1.json').read_bytes())
        ingress = {'gas': 24_000_000, 'calldataBytes': 393_216, 'signedBytes': 524_288,
                   'peerSignedBytes': 10_485_696, 'frameBytes': 1_048_576}
        measurements = publish_admission.verify_issuer_measurements(calibration, calibration['scope'], ingress)
        self.assertEqual(calibration['scope']['planner'], publish_admission.ISSUER_PLANNER)
        self.assertEqual(measurements['FixedSupplyToken'], measurements['CappedMintToken'])
        bounds = measurements['FixedSupplyToken']['bounds']
        self.assertEqual(bounds['maxRunCalls'], 604)
        self.assertEqual(bounds['maxCalls'], 1024)
        with patch.dict(calibration['measurements']['FixedSupplyToken']['bounds'], {'maxRunCalls': 605}):
            with self.assertRaisesRegex(SystemExit, 'incomplete issuer calibration'):
                publish_admission.verify_issuer_measurements(calibration, calibration['scope'], ingress)

    def test_published_issuer_batches_keep_legacy_single_operation_quotes(self):
        m = self.module()
        import publish_admission

        folder = Path(m.__file__).parent
        legacy = json.loads((folder / 'issuer-calibration-v1.json').read_bytes())
        batches = json.loads((folder / 'issuer-calibration-batches-v1.json').read_bytes())
        ingress = {'gas': 24_000_000, 'calldataBytes': 393_216, 'signedBytes': 524_288,
                   'peerSignedBytes': 10_485_696, 'frameBytes': 1_048_576}
        self.assertEqual(batches['scope']['planner'], publish_admission.ISSUER_BATCH_PLANNER)
        self.assertEqual({**batches['scope'], 'planner': publish_admission.ISSUER_PLANNER}, legacy['scope'])
        measurements = publish_admission.verify_issuer_measurements(batches, batches['scope'], ingress)
        for template in publish_admission.ISSUER_TEMPLATES:
            baseline = legacy['measurements'][template]['ranges']
            ranges = measurements[template]['ranges']
            self.assertEqual(ranges[:len(baseline)], baseline)
            self.assertTrue(any(r['max']['operations'] == 16 and r['minReceiptBytes'] == 1 for r in ranges))
            self.assertEqual(measurements[template]['bounds']['ordinaryAttempts'], 1)
            self.assertEqual(measurements[template]['ordinaryRanges'], batches['measurements'][template]['ordinaryRanges'])
            self.assertNotIn('ordinaryWork', measurements[template])
        row = batches['measurements']['FixedSupplyToken']['ordinaryRanges'][0]
        for field, invalid in [('maxGas', '16777217'), ('maxGas', '5000000'), ('maxSignedBytes', 56196),
                               ('execution', '1'), ('maxGaps', '1')]:
            original = row[field]
            row[field] = invalid
            with self.assertRaises(SystemExit):
                publish_admission.verify_issuer_measurements(batches, batches['scope'], ingress)
            row[field] = original

    def test_v2_native_release_binds_exact_review_and_block_profile(self):
        import importlib.util
        m = self.module()
        import publish_admission

        with tempfile.TemporaryDirectory() as tmp:
            gen, art, graph = self.generation(tmp)
            manifest = gen / 'manifest.json'
            package = json.loads(manifest.read_bytes())
            profile = gen / 'network/b1-profile.json'
            profile_bytes = profile.read_bytes()
            package.update(nb2={'seal_spacing_blocks': 11}, config_sha256={'b1-profile.json': hashlib.sha256(profile_bytes).hexdigest()})
            manifest.write_text(json.dumps(package))
            image = json.loads((art / 'bridge-images.json').read_bytes())
            wallet = 'b' * 40
            image['sources']['native-bridge-plugins'] = wallet
            (art / 'bridge-images.json').write_text(json.dumps(image))
            graph['contracts']['ordinary'] = {'runtimeCodeHash': '0x'+'23'*32}
            graph['contracts']['vault']['constructorArgs'] = '0x' + ''.join(f'{v:064x}' for v in (160, 1, 2, 3, 11, 0))
            graph.update(sealSpacing=11, walletRevision=wallet, executionGenesis=package['genesis_hash'],
                         readbackCheckpoints=[{'validator': i, 'blockHash': '0x'+'cc'*32, 'blockNumber': 13} for i in range(1, 5)])
            deployment = gen / 'bridge/nb2/deployment.json'
            deployment.write_text(json.dumps(graph))
            provisional = self.build(gen, art, graph)
            envelope = provisional['admissionEnvelope']
            digest = m.b1_admission.digest
            self.assertEqual(envelope['binding']['admissionBoundsSha256'], digest(None))
            self.assertEqual(envelope['binding']['walletRevision'], wallet)
            self.assertNotIn('specification', provisional['profile'])
            self.assertIn('backlog', provisional['recovery'])
            self.assertEqual(provisional['status'], 'testnet-provisional')
            self.assertIs(provisional['realValueAuthorized'], False)

            def row(entry, *, operations=0, gaps=0, minimum=1):
                return {'minReceiptBytes': minimum, 'execution': '100000', 'maxGas': '1000000', 'maxSignedBytes': 2000,
                        'max': {'entry': entry, 'operations': operations, 'pages': 1 if operations else 0,
                                'gaps': gaps, 'calldataBytes': 1000, 'receiptBytes': 26489 if minimum else 0,
                                'openingBytes': 0}}

            rows = [row('run', operations=1, minimum=0), row('run', operations=1),
                    row('advanceGaps', gaps=1), row('redeemRecovered')]
            work = {'ownGas': 100000, 'coldGas': 0, 'memoryWords': 0, 'calls': []}
            bounds = {'assetClass': 'native-eoa', 'evidenceSha256': '0x'+'45'*32, 'ordinaryAttempts': 0,
                      'maxRunCalls': 4, 'advanceBatch': 1, 'reserveSegments': 2, 'settlementRetries': 1,
                      'maxCalls': 9, 'maxReplacementsPerNonce': 1}
            binding = {**envelope['binding'], 'calibrationSha256': digest({'ranges': rows, 'ordinaryRanges': []}),
                       'admissionBoundsSha256': digest(bounds)}
            review = {'binding': binding, 'bounds': bounds, 'ranges': rows, 'ordinaryRanges': [],
                      'runAndGapWork': [work] * len(rows), 'ordinaryWork': []}
            qualified = publish_admission.publish(gen, provisional, review)
            self.assertEqual(qualified['admissionEnvelope'], {'schema': 'unicity-nb2-admission-v2',
                                                               'qualification': 'qualified', 'binding': binding, 'bounds': bounds})
            self.assertEqual(qualified['profile']['specification'], binding['specification'])
            self.assertNotIn('backlog', qualified['recovery'])
            self.assertIs(qualified['realValueAuthorized'], False)
            self.assertEqual(publish_admission.publish(gen, qualified, review), qualified)
            old_terms = {m.b1_admission.BASE_SPEC: binding['specification'][m.b1_admission.BASE_SPEC],
                         'docs/design/nb2-continuation-v1.1-holder-commitment.md':
                             '67a60baf36aef059991ce2dea86a9d7054b2c90472efe84f69f2165712833504'}
            with self.assertRaisesRegex(SystemExit, 'v1.2 holder terms'):
                publish_admission.publish(gen, {**qualified, 'profile': {**qualified['profile'], 'specification': old_terms}}, review)
            with self.assertRaisesRegex(SystemExit, 'another graph'):
                publish_admission.publish(gen, provisional, {**review, 'binding': {**binding, 'specification': old_terms}})
            for field in ('feeEnvelope', 'peakWindowEnvelope', 'blockRate'):
                self.assertNotIn(field, qualified)
                with self.assertRaisesRegex(SystemExit, 'funding-disabled v2'):
                    publish_admission.publish(gen, {**provisional, field: None}, review)
            with self.assertRaisesRegex(SystemExit, 'another graph'):
                publish_admission.publish(gen, provisional, {**review, 'binding': {**binding, 'sealSpacingBlocks': 0}})
            with self.assertRaisesRegex(SystemExit, 'admission or call bounds'):
                publish_admission.publish(gen, provisional, {**review, 'runAndGapWork': [{**work, 'ownGas': 9}] + [work] * 3})
            self.assertFalse(m.b1_admission.valid_bounds({**bounds, 'maxFeePerGas': '1'}, False))
            self.assertFalse(m.b1_admission.valid_bounds({**bounds, 'settlementRetries': True}, False))
            wuct_bounds = {**bounds, 'assetClass': 'erc20-exact', 'advanceBatch': 3}
            self.assertTrue(m.b1_admission.valid_bounds(wuct_bounds, True))
            for change in ({'ordinaryAttempts': 2}, {'advanceBatch': 4}, {'maxRunCalls': 605}):
                self.assertFalse(m.b1_admission.valid_bounds({**wuct_bounds, **change}, True))
            for bad_release in ({**provisional, 'realValueAuthorized': True}, {**provisional, 'fundingQualified': 0}):
                with self.assertRaisesRegex(SystemExit, 'funding-disabled v2'):
                    publish_admission.publish(gen, bad_release, review)
            with self.assertRaisesRegex(SystemExit, 'block profile differs'):
                profile.write_bytes(profile_bytes + b'\n')
                publish_admission.publish(gen, provisional, review)
            profile.write_bytes(profile_bytes)
            with self.assertRaisesRegex(SystemExit, 'differs from the generation'):
                deployment.write_text(json.dumps({**graph, 'gamma': '0x1234'}))
                publish_admission.publish(gen, provisional, review)
            deployment.write_text(json.dumps(graph))
            package['bridge_receipts']['emitters'].pop()
            manifest.write_text(json.dumps(package))
            with self.assertRaisesRegex(SystemExit, 'exactly three static emitters'):
                publish_admission.publish(gen, provisional, review)

            checker_path = Path(__file__).resolve().parents[2] / 'scripts/nb2-t7/check-qualification.py'
            spec = importlib.util.spec_from_file_location('b1_campaign_checker', checker_path)
            checker = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(checker)
            published = qualified['admissionEnvelope']
            self.assertEqual(checker.checked_admission_binding(published, binding, block_profile=profile_bytes), binding)
            for field, value in (('blockRateSha256', '0x' + '99' * 32), ('maxFeePerGas', '1'), ('expiresAtUcTime', 1)):
                with self.subTest(retired_field=field):
                    obsolete = {**binding, field: value}
                    with self.assertRaisesRegex(SystemExit, 'invalid v2 admission binding fields'):
                        checker.checked_admission_binding({**published, 'binding': obsolete}, obsolete, block_profile=profile_bytes)
            incomplete = {key: value for key, value in binding.items() if key != 'sealSpacingBlocks'}
            with self.assertRaisesRegex(SystemExit, 'invalid v2 admission binding fields'):
                checker.checked_admission_binding({**published, 'binding': incomplete}, incomplete, block_profile=profile_bytes)
            obsolete = {**binding, 'specification': old_terms}
            with self.assertRaisesRegex(SystemExit, 'v1.2 holder terms'):
                checker.checked_admission_binding({**published, 'binding': obsolete}, obsolete, block_profile=profile_bytes)
            with self.assertRaisesRegex(SystemExit, 'independently verified'):
                checker.checked_admission_binding(published, {}, block_profile=profile_bytes)
            with self.assertRaisesRegex(SystemExit, 'invalid B1 admission bounds'):
                checker.checked_admission_binding({**published, 'bounds': {**bounds, 'maxCalls': 10}}, binding, block_profile=profile_bytes)
            with self.assertRaisesRegex(SystemExit, 'require.*--admission-block-profile'):
                checker.checked_admission_binding(published, binding)
            wrong_profile = json.dumps({**json.loads(profile_bytes), 'forcedGas': 1}).encode()
            wrong_binding = {**binding, 'blockPolicySha256': '0x' + hashlib.sha256(wrong_profile).hexdigest()}
            with self.assertRaisesRegex(SystemExit, 'requires 60000000 ordinary gas capacity'):
                checker.checked_admission_binding({**published, 'binding': wrong_binding}, wrong_binding, block_profile=wrong_profile)

    def test_any_validator_that_is_not_pinned_or_not_a_proof_source_is_refused(self):
        u=self.URETH
        cases={
            'proof source':dict(ureth2=u+['--unicity.no-proof-source']),                                       # only a non-primary validator is wrong
            'proof source ':dict(ureth4=u+['--prune.receipts.distance=64']),                                  # the NAME=VALUE form
            'max-tx-input-bytes':dict(ureth3=['unicity-reth','node','--http','--txpool.max-tx-gas=60000000']),           # no pool byte pin
            'below L_max':dict(ureth4=['unicity-reth','node','--http','--txpool.max-tx-gas=60000000','--txpool.max-tx-input-bytes=131072']),
            'max-tx-gas':dict(ureth2=['unicity-reth','node','--http','--txpool.max-tx-gas=50000000','--txpool.max-tx-input-bytes=3110912']),
            'no ureth4':dict(ureth4=None),                                                                    # a missing validator
            'differ':dict(ureth3=['unicity-reth','node','--http','--txpool.max-tx-gas=60000000','--txpool.max-tx-input-bytes=8388608']),
        }
        with tempfile.TemporaryDirectory() as tmp:
            g=self.generation(tmp)
            for want,changed in cases.items():
                with self.subTest(want):
                    with self.assertRaisesRegex(SystemExit,want.strip()): self.build(*g,services=self.services(**changed))
            # only the form generate.py writes is judged: exactly its keys, an entrypoint list of plain strings (Compose's splitting, escapes,
            # ${VAR} interpolation and extends are never emulated). sol's reproductions, each on ureth3 only:
            cmd=['--unicity.no-proof-source','--unicity.companion-retention-depth=1000']
            refused={
                'command list':(self.svc(command=cmd),'not the generated service form'),
                'command string':(self.svc(command=' '.join(cmd)),'not the generated service form'),
                'extends (an inherited command)':(self.svc(extends={'file':'other.json','service':'evil'}),'not the generated service form'),
                'an x- merge key':(self.svc(**{'x-merge':{'command':cmd}}),'not the generated service form'),
                'a key missing':({k:v for k,v in self.svc().items() if k!='image'},'not the generated service form'),
                'backslash':(self.svc(u+['--unicity.no-\\proof-source']),'would rewrite'),
                'interpolation in a list':(self.svc(u+['${NO_PROOF}']),'would rewrite'),
                'interpolation in a string':({**self.svc(),'entrypoint':' '.join(u)+' ${NO_PROOF}'},'not a list of strings'),
                'quote':(self.svc(u+['"--unicity.no-proof-source"']),'would rewrite'),
            }
            for what,(svc,want) in refused.items():
                with self.subTest(form=what):
                    with self.assertRaisesRegex(SystemExit,want): self.build(*g,services={**self.services(),'ureth3':svc})
            # a joiner's execution client (ureth5, cloned by joiner.py) is a validator too: judged like the genesis ones
            with self.assertRaisesRegex(SystemExit,'ureth5 is not a full proof source'): self.build(*g,services={**self.services(),'ureth5':self.svc(u+['--unicity.no-proof-source'])})
            # ureth1 alone being healthy is not enough, and every validator healthy passes
            self.assertEqual(self.build(*g)['limits']['poolMaxTxInputBytes']['value'],3110912)
    def write_compose(self,gen,base,joiner=None,restore=None):
        (gen/'compose.yaml').write_text(json.dumps({'services':base}))
        for name,doc in (('compose.joiner.json',joiner),('compose.joiner-restore.json',restore)):
            if doc is not None: (gen/name).write_text(json.dumps({'services':doc}))
    def test_every_compose_file_the_package_selects_is_judged(self):
        m=self.module();u=self.URETH
        with tempfile.TemporaryDirectory() as tmp:
            gen,art,record=self.generation(tmp)
            self.write_compose(gen,self.services())
            self.assertEqual(sorted(m.active_services(gen, vr_pos=False)),['ureth1','ureth2','ureth3','ureth4'])
            # an override that adds --unicity.no-proof-source to a genesis validator (Compose would merge it in): refused
            self.write_compose(gen,self.services(),joiner={'ureth2':{'entrypoint':u+['--unicity.no-proof-source']}})
            with self.assertRaisesRegex(SystemExit,'overrides ureth2'): m.active_services(gen, vr_pos=False)
            self.write_compose(gen,self.services(),joiner={'ureth2':{'command':['--unicity.no-proof-source']}})
            with self.assertRaisesRegex(SystemExit,'overrides ureth2'): m.active_services(gen, vr_pos=False)
            # the joiner's own execution client is added, and judged by build
            self.write_compose(gen,self.services(),joiner={'ureth5':self.svc(u+['--unicity.no-proof-source']),'shard5':{'entrypoint':['ubft']}})
            svc=m.active_services(gen, vr_pos=False)
            self.assertEqual(sorted(svc),['ureth1','ureth2','ureth3','ureth4','ureth5'])
            with self.assertRaisesRegex(SystemExit,'ureth5 is not a full proof source'): self.build(gen,art,record,services=svc)
            self.write_compose(gen,self.services(),joiner={'ureth5':self.svc()})
            self.assertIn('ureth5',self.build(gen,art,record,services=m.active_services(gen, vr_pos=False))['limits']['poolMaxTxInputBytes']['source'])
            # the restore override never touches an execution client
            self.write_compose(gen,self.services(),joiner={'ureth5':self.svc()},restore={'ureth5':{'entrypoint':u+['--unicity.no-proof-source']}})
            with self.assertRaisesRegex(SystemExit,'overrides ureth5'): m.active_services(gen, vr_pos=False)
            self.write_compose(gen,self.services(),joiner={'ureth5':self.svc()},restore={'shard5':{'entrypoint':['ubft','shard-node']}})
            self.assertEqual(len(m.active_services(gen, vr_pos=False)),5)
            # every other override beside compose.yaml (an install-epoch one, the bridge overlay) may not define an execution client
            (gen/'compose.install-epoch-2.json').write_text(json.dumps({'services':{'root1':{'entrypoint':['ubft']}}}))
            self.assertEqual(len(m.active_services(gen, vr_pos=False)),5)
            (gen/'compose.install-epoch-3.json').write_text(json.dumps({'services':{'ureth6':self.svc()}}))
            with self.assertRaisesRegex(SystemExit,'only the joiner override'): m.active_services(gen, vr_pos=False)
            (gen/'compose.install-epoch-3.json').unlink();(gen/'compose.extra.yaml').write_text('services:\n  ureth2:\n    command: [--unicity.no-proof-source]\n')
            with self.assertRaisesRegex(SystemExit,'not the generated JSON form'): m.active_services(gen, vr_pos=False)
    def test_the_key_allowlist_is_what_topology_writes(self):
        m=self.module()
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'tn-fixture';out.mkdir()
            images={k:'sha256:'+'a'*64 for k in ['node','rpc','guard','signer']}
            cfg=generate.topology(out,4,{'root':['r%d'%i for i in range(4)],'evm':['e%d'%i for i in range(4)]},images,'captcha',['--x=1'],123456)
        for i in range(1,5):
            self.assertEqual(set(cfg['services'][f'ureth{i}']),set(m.URETH_KEYS),'release_nb2.URETH_KEYS must be exactly the keys topology() writes')
        self.assertEqual(set(self.svc()),set(m.URETH_KEYS))   # the fixture is the generated form too
    def test_the_ureth_services_generate_py_writes_are_accepted(self):
        import ureth_key
        m = self.module()
        for vr_pos in (False, True):
            with self.subTest(vr_pos=vr_pos), tempfile.TemporaryDirectory() as tmp:
                gen, art, _ = self.generation(tmp, vr_pos=vr_pos)
                manifest = json.loads((gen / 'manifest.json').read_text())
                self.assertEqual(m.is_vr_package(manifest), vr_pos)
                cfg = self.generated_layout(gen, vr_pos)
                self.write_compose(gen, cfg['services'], joiner=joiner.joiner_services(cfg, 5, 'r5', 'e5'))
                services = m.active_services(gen, vr_pos=m.is_vr_package(manifest))
                for name, service in services.items():
                    ep = service['entrypoint']
                    self.assertEqual(set(service), m.URETH_POD_KEYS if vr_pos else m.URETH_KEYS)
                    self.assertEqual(ep[:4], ['/bin/sh', '-c', ureth_key.PREFLIGHT, 'ureth'])
                    self.assertEqual(m.effective_argv(name, service, vr_pos=vr_pos), ep[4:])
                    self.assertEqual(ep[4:6], ['unicity-reth', 'node'])
                with patch.object(m, 'ARTIFACTS', art):
                    limits = m.admission(gen, manifest, self.IMAGE, services)
                    self.assertEqual(limits[3:5], (3110912, 60000000))
                    self.assertEqual(limits[-1], 'ureth1, ureth2, ureth3, ureth4, ureth5')

    @classmethod
    def generated_layout(cls, gen, vr_pos):
        ids = {kind: [f'{prefix}{i}' for i in range(1, 5)] for kind, prefix in (('root', 'r'), ('evm', 'e'))}
        images = {key: 'sha256:' + 'a' * 64 for key in ('node', 'rpc', 'guard', 'signer')}
        return generate.topology(gen, 4, ids, images, 'captcha', cls.POOL_FLAGS, vr_pos=vr_pos, utb='0x' + 'aa' * 32)

    def test_generated_vr_execution_pod_references_fail_closed(self):
        m = self.module()
        with tempfile.TemporaryDirectory() as tmp:
            gen, art, _ = self.generation(tmp, vr_pos=True)
            manifest = json.loads((gen / 'manifest.json').read_text())
            for scenario, error in (
                ('wrong pod', 'must use network_mode service:pod1'),
                ('both network forms', 'not the generated service form'),
                ('missing holder', 'requires pod1'),
                ('missing execution alias', 'requires pod1'),
                ('holder override', 'overrides pod1'),
                ('wrong loopback', 'must serve the VR execution RPC on pod loopback'),
                ('pruned proof source', 'not a full proof source'),
            ):
                with self.subTest(scenario=scenario), patch.object(m, 'ARTIFACTS', art):
                    services = self.generated_layout(gen, True)['services']
                    compose = services['ureth1']
                    override = {}
                    if scenario == 'wrong pod':
                        compose['network_mode'] = 'service:pod2'
                    elif scenario == 'both network forms':
                        compose['networks'] = ['validators']
                    elif scenario == 'missing holder':
                        del services['pod1']
                    elif scenario == 'missing execution alias':
                        services['pod1']['networks']['validators']['aliases'].remove('ureth1')
                    elif scenario == 'holder override':
                        override['pod1'] = {'network_mode': 'host'}
                    elif scenario == 'wrong loopback':
                        compose['entrypoint'] += ['--http.addr=0.0.0.0']
                    elif scenario == 'pruned proof source':
                        compose['entrypoint'] += ['--unicity.no-proof-source']
                    self.write_compose(gen, services, joiner=override)
                    with self.assertRaisesRegex(SystemExit, error):
                        m.admission(gen, manifest, self.IMAGE, m.active_services(gen, vr_pos=True))

    def test_mixed_execution_layouts_are_refused(self):
        m = self.module()
        for vr_pos, name in ((True, 'ureth2'), (True, 'ureth5'), (False, 'ureth2')):
            with self.subTest(vr_pos=vr_pos, service=name), tempfile.TemporaryDirectory() as tmp:
                gen, art, _ = self.generation(tmp, vr_pos=vr_pos)
                manifest = json.loads((gen / 'manifest.json').read_text())
                cfg = self.generated_layout(gen, vr_pos)
                base = cfg['services']
                extra = joiner.joiner_services(cfg, 5, 'r5', 'e5')
                service = (base | extra)[name]
                if vr_pos:
                    service.pop('network_mode')
                    service['networks'] = ['validators']
                else:
                    service.pop('networks')
                    service['network_mode'] = 'service:pod2'
                self.write_compose(gen, base, joiner=extra)
                expected = 'VR pod' if vr_pos else 'plain'
                with self.assertRaisesRegex(SystemExit, f'{name}.*{expected} layout'):
                    m.active_services(gen, vr_pos=m.is_vr_package(manifest))
                services = {key: value for key, value in (base | extra).items() if m.URETH_SERVICE.fullmatch(key)}
                with patch.object(m, 'ARTIFACTS', art), self.assertRaisesRegex(SystemExit, f'{name}.*{expected} layout'):
                    m.admission(gen, manifest, self.IMAGE, services)

    def test_execution_http_must_be_enabled(self):
        m = self.module()
        for vr_pos in (False, True):
            with self.subTest(vr_pos=vr_pos), tempfile.TemporaryDirectory() as tmp:
                gen, art, _ = self.generation(tmp, vr_pos=vr_pos)
                manifest = json.loads((gen / 'manifest.json').read_text())
                base = self.generated_layout(gen, vr_pos)['services']
                base['ureth3']['entrypoint'].remove('--http')
                self.write_compose(gen, base)
                services = m.active_services(gen, vr_pos=m.is_vr_package(manifest))
                with patch.object(m, 'ARTIFACTS', art), self.assertRaisesRegex(SystemExit, 'ureth3 must enable the execution RPC with --http'):
                    m.admission(gen, manifest, self.IMAGE, services)

    def test_only_the_generated_key_preflight_is_stripped(self):
        # #1155's /bin/sh -c '<preflight>; exec "$@"' wrapper: exactly ureth_key's text is recognised; any other wrapper or text Compose would rewrite is refused
        import ureth_key
        m=self.module();u=self.URETH
        pre=ureth_key.PREFLIGHT
        self.assertEqual(m.effective_argv('ureth1',self.svc(ureth_key.entrypoint(u)),vr_pos=False),u)
        self.assertEqual(m.effective_argv('ureth1',self.svc(u),vr_pos=False),u,'the bare generated form still judges')
        self.assertIsNone(m.COMPOSE_REWRITES.search(pre),'Compose leaves the preflight as written: its one $ is "$@"')
        for name,ep,msg in (
                ('$$-escaped preflight (Compose renders it the same, generate.py never writes it)',['/bin/sh','-c',pre.replace('"$@"','"$$@"'),'ureth',*u],'other than the generated'),
                ('a changed preflight',['/bin/sh','-c',pre.replace('exit 78','exit 0'),'ureth',*u],'other than the generated'),
                ('a preflight that runs something else',['/bin/sh','-c','exec "$@"','ureth',*u],'other than the generated'),
                ('another $0',['/bin/sh','-c',pre,'sh',*u],'other than the generated'),
                ('the preflight alone',['/bin/sh','-c',pre,'ureth'],'no command after it'),
                ('interpolation behind the preflight',[*ureth_key.entrypoint(u),'${NO_PROOF}'],'would rewrite'),
                ('an escaped $ behind the preflight',[*ureth_key.entrypoint(u),'--x=$$y'],'would rewrite'),
                ('sh by another path',['sh','-c',pre,'ureth',*u],'would rewrite')):
            with self.subTest(name):
                with self.assertRaisesRegex(SystemExit,msg): m.effective_argv('ureth1',self.svc(ep),vr_pos=False)
        with patch.object(ureth_key,'PREFLIGHT',pre.replace('"$@"','"${@}"')):
            with self.assertRaisesRegex(SystemExit,'would interpolate'): m.effective_argv('ureth1',self.svc(u),vr_pos=False)
    def test_another_image_than_the_recorded_one_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            gen,art,record=self.generation(tmp)
            m=self.module()
            with patch.object(m,'ARTIFACTS',art):
                with self.assertRaisesRegex(SystemExit,'records'): m.build(gen,record,'sha256:'+'22'*32,self.services())
    def test_the_driver_runs_read_only_with_the_lane_directory_mounted(self):
        m=self.module()
        with patch('deploy_bridge.image',return_value=self.IMAGE),patch('deploy_bridge.validators_network',return_value='tn_validators'):
            cmd=m.driver_cmd(Path('/srv/g'),'state',env_file=Path('/srv/g/bridge/nb2/driver.env'))
        self.assertIn('--read-only',cmd);self.assertIn(f'{Path(__file__).parent/"bridge/nb2"}:/opt/bridge/native-bridge-plugins/tests/live/nb2lane:ro',cmd)
        self.assertEqual(cmd[cmd.index('--env-file')+1],'/srv/g/bridge/nb2/driver.env');self.assertEqual(cmd[-2:],['tests/live/nb2lane/driver.ts','state'])

class NB2DriverKeys(unittest.TestCase):
    """bridge/nb2/rehearse_nb2.py's driver keys (sol's review of #1126): never in the console or the evidence, deleted at the end of a run unless --keep-keys."""
    KEY='0x'+'5a7e'*16
    def module(self):
        import importlib.util
        for d in ('bridge','bridge/nb2'):
            sys.path.insert(0,str(Path(__file__).parent/d)); self.addCleanup(sys.path.remove,str(Path(__file__).parent/d))
        spec=importlib.util.spec_from_file_location('rehearse_nb2',Path(__file__).parent/'bridge/nb2/rehearse_nb2.py')
        m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
    def generation(self,tmp):
        gen=Path(tmp)/'gen';(gen/'faucet-secrets').mkdir(parents=True)
        (gen/'faucet-secrets/password').write_text('not-a-real-faucet-password\n')
        (gen/'manifest.json').write_text(json.dumps({'generation':'tn-x','chain_id':31337,'genesis_hash':'0x'+'ab'*32,'validators':4}))
        (gen/'compose.yaml').write_text(json.dumps({'name':'tn-x','services':{'rpc':{'ports':['127.0.0.1:9545:8545']},
                                                                         'faucet':{'ports':['127.0.0.1:9088:8080']}}}))
        return gen
    def run_main(self,m,gen,evidence,*extra):
        out=__import__('io').StringIO()
        argv=['rehearse_nb2.py','--generation',str(gen),'--evidence',str(evidence),'--nb2-evidence','/bin/true','--cast','/bin/false',*extra]
        # These driver-key fixtures execute mocked stages without a Compose
        # project. Keep the stage's lifecycle instrumentation on a fake inventory.
        with patch.object(sys,'argv',argv),patch('sys.stdout',out), \
                patch('service_lifecycle.compose_guard.project_of',return_value='tn-fixture'), \
                patch('service_lifecycle.snapshot',return_value={}):
            code=m.main()
        return code,out.getvalue()
    def write_keys(self,r):
        r.nb2.mkdir(parents=True,exist_ok=True);(r.nb2/'driver.env').write_text(f'NB2_KEY_MAIN={self.KEY}\nNB2_KEY_ROT=0x{"11"*32}\n')
    def test_a_failed_command_carrying_a_key_publishes_it_nowhere_and_the_keys_are_deleted(self):
        m=self.module()
        key=self.KEY
        def fund(r):
            self.write_keys(r)
            r.say(f'  $ cast mktx --private-key {key} (a command line, as a failure would print it)')
            raise subprocess.CalledProcessError(1,['cast','mktx','--private-key',key,'--legacy'],output=f'error with {key[2:]}')
        with tempfile.TemporaryDirectory() as tmp, patch.object(m.NB2Rehearsal,'fund',fund):
            gen=self.generation(tmp);ev=Path(tmp)/'ev'
            code,console=self.run_main(m,gen,ev,'--stages','fund')
            self.assertEqual(code,1)
            for text in (console,(ev/'rehearsal.log').read_text(),(ev/'nb2-result.json').read_text()):
                self.assertNotIn(key[2:],text);self.assertNotIn(key[2:].upper(),text);self.assertNotIn('11'*32,text)
            self.assertIn('FAIL fund',console)
            self.assertFalse((gen/'bridge/nb2/driver.env').exists(),'a failed run deletes its driver keys')
    def test_the_keys_outlive_an_invocation_only_with_keep_keys(self):
        m=self.module()
        with tempfile.TemporaryDirectory() as tmp, patch.object(m.NB2Rehearsal,'fund',lambda r: self.write_keys(r)), patch.object(m.NB2Rehearsal,'custody',lambda r: None):
            gen=self.generation(tmp)
            code,_=self.run_main(m,gen,Path(tmp)/'ev1','--stages','fund','--keep-keys')
            self.assertEqual(code,0);self.assertTrue((gen/'bridge/nb2/driver.env').exists(),'--keep-keys hands the keys to the next invocation')
            code,console=self.run_main(m,gen,Path(tmp)/'ev2','--stages','custody')   # the PoS sequence's last invocation
            self.assertEqual(code,0);self.assertFalse((gen/'bridge/nb2/driver.env').exists(),'the last invocation deletes them')
            self.assertIn('driver keys are deleted',console)
            code,_=self.run_main(m,gen,Path(tmp)/'ev3','--stages','fund')   # a complete standalone run
            self.assertEqual(code,0);self.assertFalse((gen/'bridge/nb2/driver.env').exists(),'a successful run deletes its keys')
    def test_the_keys_are_deleted_when_reporting_itself_fails(self):
        m=self.module()
        with tempfile.TemporaryDirectory() as tmp, patch.object(m.NB2Rehearsal,'fund',lambda r: self.write_keys(r)):
            gen=self.generation(tmp)
            # the result file cannot be written (a directory in its place)
            ev=Path(tmp)/'ev1';(ev/'nb2-result.json').mkdir(parents=True)
            with self.assertRaises(IsADirectoryError): self.run_main(m,gen,ev,'--stages','fund')
            self.assertFalse((gen/'bridge/nb2/driver.env').exists(),'a failing result write still deletes the keys')
            # the RESULT log line fails
            real=m.NB2Rehearsal.say
            def say(r,text):
                if text.startswith('RESULT'): raise OSError(28,'No space left on device')
                return real(r,text)
            with patch.object(m.NB2Rehearsal,'say',say):
                with self.assertRaises(OSError): self.run_main(m,gen,Path(tmp)/'ev2','--stages','fund')
            self.assertFalse((gen/'bridge/nb2/driver.env').exists(),'a failing RESULT line still deletes the keys')
            # and --keep-keys still keeps them through a reporting failure
            with patch.object(m.NB2Rehearsal,'say',say):
                with self.assertRaises(OSError): self.run_main(m,gen,Path(tmp)/'ev3','--stages','fund','--keep-keys')
            self.assertTrue((gen/'bridge/nb2/driver.env').exists())
    def test_deploy_runs_before_fund_and_fund_before_the_rest(self):
        # every driver command reads lane.json, which deploy writes; fund derives the keys' addresses through the driver (#1126's lane, ENOENT)
        m=self.module()
        for stages,want in (('fund,limits,deploy',['deploy','fund','limits']),('limits,fund',['fund','limits']),('deploy,fund,pos-deposit',['deploy','fund','pos-deposit']),('pos-return,custody',['pos-return','custody'])):
            ran=[]
            rec=lambda name:(lambda r:ran.append(name))
            with tempfile.TemporaryDirectory() as tmp, patch.object(m.NB2Rehearsal,'deploy',rec('deploy')), patch.object(m.NB2Rehearsal,'fund',rec('fund')), \
                    patch.object(m.NB2Rehearsal,'limits',rec('limits')), patch.object(m.NB2Rehearsal,'pos_deposit',rec('pos-deposit')), \
                    patch.object(m.NB2Rehearsal,'pos_return',rec('pos-return')), patch.object(m.NB2Rehearsal,'custody',rec('custody')):
                code,_=self.run_main(m,self.generation(tmp),Path(tmp)/'ev','--stages',stages)
            self.assertEqual((code,ran),(0,want),stages)
    def test_the_keys_exist_before_any_driver_command(self):
        m=self.module()
        with tempfile.TemporaryDirectory() as tmp:
            gen=self.generation(tmp);r=m.NB2Rehearsal(gen,Path(tmp)/'ev','/bin/false')
            r.make_keys();env=gen/'bridge/nb2/driver.env';first=env.read_text()
            self.assertEqual(oct(env.stat().st_mode&0o777),'0o600');self.assertEqual(len(first.splitlines()),len(m.WALLETS))
            r.make_keys();self.assertEqual(env.read_text(),first,'made once: deploy and fund share the keys')
        src=(Path(__file__).parent/'bridge/nb2/rehearse_nb2.py').read_text()
        deploy=src[src.index('    def deploy(self):'):src.index('    def ',src.index('    def deploy(self):')+10)]
        self.assertLess(deploy.index('self.make_keys()'),deploy.index("self.driver('gamma-check')"),'deploy makes the keys before its driver commands open a wallet')
    # the boundary stage (the owner's default claim): every probe executed as the preflight judged it, and the bound within the margin
    LIM=60_000_000
    def boundary_run(self,tmp,tries,search,redeem=None,preflight=None,ledger=None,code=0,exits=None,hooks=None):
        """rehearse_nb2.boundary() against a driver that plays the search's file (TRIES, SEARCH) and the burns, redemptions, preflights and ledger
        reads it asks (LEDGER[label]: the ledger file, None for none written; EXITS[(command, label)]: the driver's exit status)."""
        m=self.module()
        gen=self.generation(tmp);r=m.NB2Rehearsal(gen,Path(tmp)/'ev','/bin/false')
        (r.nb2/'public').mkdir(parents=True,exist_ok=True);(r.nb2/'public/nb2-release.json').write_text(json.dumps({'pins':{'userGasLimit':str(self.LIM)}}))
        asked=[]
        def driver(rr,*args,check=True,timeout=None):
            out=rr.nb2/'out';out.mkdir(parents=True,exist_ok=True);asked.append(args)
            if args[0]!='boundary-estimate' and args[0]!='boundary': self.assertIsNotNone(timeout,f'{args[0]} runs under a timeout')
            if hooks and args[0] in hooks: hooks[args[0]](args)
            if args[0]=='boundary-estimate': (out/'boundary-estimate-ge.json').write_text(json.dumps({'estimate':255}));return 0,''
            if args[0]=='boundary':
                self.assertFalse(check,'the search runs unchecked, so its file is kept first')
                (out/'boundary-g.json').write_text(json.dumps({'tries':tries,**search}));return code,''
            l=args[2]
            if args[0]=='ledger':
                self.assertFalse(check);self.assertEqual(len(args),4,'the refusal time is passed')
                v=(ledger or {}).get(l,{'verdict':'unspent','snapshot':{'rootRound':'900','sealTimestampSeconds':args[3]}})
                if callable(v): v=v(args)
                if v is not None: (out/f'ledger-{l}.json').write_text(json.dumps(v))
            if args[0]=='burn': (out/f'burn-{l}.json').write_text(json.dumps({'preflightGas':str(self.LIM-1)}))
            if args[0]=='redeem': (out/f'redeem-{l}.json').write_text(json.dumps((redeem or {}).get(l,{'result':'paid','paid':{'gasLimit':str(self.LIM),'gasUsed':'36607007'}})))
            if args[0]=='preflight': (out/f'preflight-{l}.json').write_text(json.dumps((preflight or {}).get(l,{'ok':False,'rule':'CapacityPreflight','detail':'over'})))
            return (exits or {}).get((args[0],l),0),''
        return m,r,driver,asked
    def probe(self,label,k,gas,real,detail=None):
        # a refused probe records why (boundary_search.ts refusalOf): over by its own gas unless the test says otherwise
        if detail is None and real=='CapacityPreflight': detail={'over':'gas'}
        p={'label':label,'transfers':k,'conditions':'30 certificates ab, need 64','gas':None if gas is None else str(gas),'up':'265000','down':'265000','real':real,'shape':{}}
        if detail is not None: p['detail']=detail
        return p
    def tries(self):
        L=self.LIM
        return [self.probe('g0c',255,L+11_000_000,'CapacityPreflight'),self.probe('g1c',208,L+260_000,'CapacityPreflight'),
                self.probe('g2c',204,L-350_000,'passes'),self.probe('g3c',206,L+600_000,'CapacityPreflight')]
    def test_the_boundary_stage_executes_every_probe_as_judged_and_locates_the_bound_within_the_margin(self):
        with tempfile.TemporaryDirectory() as tmp:
            t=self.tries();search={'admitted':t[2],'refused':t[3],'spread':2,'margin':2,'window':['g1c','g2c','g3c']}
            m,r,driver,asked=self.boundary_run(tmp,t,search)
            with patch.object(m.NB2Rehearsal,'driver',driver): r.boundary()
            self.assertEqual([a[:3] for a in asked if a[0] in ('burn','redeem','preflight','ledger')],
                             [('preflight','big','g0c'),('ledger','big','g0c'),('preflight','big','g1c'),('ledger','big','g1c'),('burn','big','g2c'),('redeem','big','g2c'),
                              ('preflight','big','g3c'),('ledger','big','g3c')],
                             'every probe: the admitted one burned and redeemed, every refused one judged again and read from the ledger, never burned')
            self.assertEqual([a[0] for a in asked].count('burn'),1)
            sound=json.loads((Path(tmp)/'ev/nb2/boundary-soundness.json').read_text())
            self.assertEqual([(x['label'],x['verdict'],x['status']) for x in sound],[('g0c','refused','sound'),('g1c','refused','sound'),('g2c','admitted','sound'),('g3c','refused','sound')])
            self.assertEqual([x.get('ledger') for x in sound if x['verdict']=='refused'],['unspent']*3)
            for f in ('boundary-g','boundary-estimate-ge','burn-g2c','redeem-g2c','preflight-g0c','preflight-g3c','ledger-g0c','ledger-g3c'): self.assertTrue((Path(tmp)/f'ev/nb2/{f}.json').is_file(),f)
    def test_any_probe_that_execution_contradicts_fails_the_stage(self):
        L=self.LIM
        cases={
            'an admitted token not paid':({'redeem':{'g2c':{'result':'unconfirmed'}}},'g2c .* admitted'),
            'an admitted token whose redemption needs more than userGasLimit':({'redeem':{'g2c':{'result':'paid','paid':{'gasLimit':str(L+1),'gasUsed':'36607007'}}}},'g2c .* admitted'),
            'a refused token the wallet admits when asked again':({'preflight':{'g3c':{'ok':True}}},'g3c .* refused'),
            'a refused token refused for another rule':({'preflight':{'g1c':{'ok':False,'rule':'StaleEndpoint'}}},'g1c .* refused'),
            # sol r12: a certified burn with no local burn report: the ledger shows the state spent
            'a refused token whose state the ledger shows spent':({'ledger':{'g1c':{'verdict':'included','reason':'a verified proof that the state is certified'}}},'g1c .* refused'),
            'a refused token with no ledger evidence':({'ledger':{'g1c':None},'exits':{('ledger','g1c'):1}},'g1c .* refused'),
            'a refused token whose ledger proof does not verify':({'ledger':{'g3c':{'verdict':'rejected','reason':'authority_rejected'}}},'g3c .* refused'),
            'a refused token whose ledger snapshot is older than the refusal':({'ledger':{'g0c':{'verdict':'stale'}}},'g0c .* refused'),
            'a refused token whose preflight command failed':({'exits':{('preflight','g3c'):1}},'g3c .* refused'),
            'an admitted token whose burn command failed':({'exits':{('burn','g2c'):1}},'g2c .* admitted'),
        }
        for name,(kw,msg) in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                t=self.tries();m,r,driver,_=self.boundary_run(tmp,t,{'admitted':t[2],'refused':t[3],'spread':2,'margin':2,'window':['g1c','g2c','g3c']},**kw)
                with patch.object(m.NB2Rehearsal,'driver',driver):
                    with self.assertRaisesRegex(m.Failure,msg): r.boundary()
        # a refused probe whose own gas is within the limit: the preflight's verdict and its gas disagree
        with tempfile.TemporaryDirectory() as tmp:
            t=self.tries();t[1]=self.probe('g1c',208,L,'CapacityPreflight')
            m,r,driver,_=self.boundary_run(tmp,t,{'admitted':t[2],'refused':t[3],'spread':2,'margin':2,'window':['g1c','g2c','g3c']})
            with patch.object(m.NB2Rehearsal,'driver',driver):
                with self.assertRaisesRegex(m.Failure,'g1c .* refused'): r.boundary()
    def test_a_refusal_is_sound_only_by_its_recorded_gas_or_a_genuine_byte_overflow(self):
        # sol's round 2 on #1186: the Python oracle, not only the driver's refusalOf(); g1c is the probe under test
        L=self.LIM
        cases={
            'an unbounded gas (null), the bytes fitting':(self.probe('g1c',208,None,'CapacityPreflight',{'over':'unbounded','need':'64','pMax':'70','baseFits':'true'}),False),
            'a byte refusal without its counts':(self.probe('g1c',208,None,'CapacityPreflight',{'over':'bytes'}),False),
            'a byte refusal whose counts fit':(self.probe('g1c',208,L-1,'CapacityPreflight',{'over':'bytes','need':'64','pMax':'70','baseFits':'true'}),False),
            'a gas refusal without its gas':(self.probe('g1c',208,None,'CapacityPreflight',{'over':'gas'}),False),
            'a genuine byte overflow (more proofs needed than fit)':(self.probe('g1c',208,L-1,'CapacityPreflight',{'over':'bytes','need':'64','pMax':'63','baseFits':'true'}),True),
            'a genuine byte overflow (not even the evidence fits)':(self.probe('g1c',208,None,'CapacityPreflight',{'over':'bytes','need':'64','pMax':'0','baseFits':'false'}),True),
        }
        for name,(probe,sound) in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                t=self.tries();t[1]=probe
                m,r,driver,_=self.boundary_run(tmp,t,{'admitted':t[2],'refused':t[3],'spread':2,'margin':2,'window':['g1c','g2c','g3c']})
                with patch.object(m.NB2Rehearsal,'driver',driver):
                    if sound: r.boundary()
                    else:
                        with self.assertRaisesRegex(m.Failure,'g1c .* refused'): r.boundary()
                verdicts={x['label']:x['status'] for x in json.loads((Path(tmp)/'ev/nb2/boundary-soundness.json').read_text())}
                self.assertEqual(verdicts['g1c'],'sound' if sound else 'contradicted')
    def test_a_contradicted_probe_leaves_its_evidence_and_the_soundness_file_so_far(self):
        # sol r12: the admitted g2c is not paid: the stage fails, with g2c's burn and redeem outputs and the soundness file kept, g0c and g1c
        # sound, g2c contradicted, g3c not executed
        with tempfile.TemporaryDirectory() as tmp:
            t=self.tries();m,r,driver,asked=self.boundary_run(tmp,t,{'admitted':t[2],'refused':t[3],'spread':2,'margin':2,'window':['g1c','g2c','g3c']},
                                                              redeem={'g2c':{'result':'unconfirmed'}})
            with patch.object(m.NB2Rehearsal,'driver',driver):
                with self.assertRaisesRegex(m.Failure,'g2c .* admitted'): r.boundary()
            ev=Path(tmp)/'ev/nb2'
            self.assertEqual(json.loads((ev/'redeem-g2c.json').read_text())['result'],'unconfirmed')
            self.assertTrue((ev/'burn-g2c.json').is_file())
            sound=json.loads((ev/'boundary-soundness.json').read_text())
            self.assertEqual([(x['label'],x['status']) for x in sound],[('g0c','sound'),('g1c','sound'),('g2c','contradicted'),('g3c','not executed')])
            self.assertEqual(sound[2]['result'],'unconfirmed')
            self.assertNotIn(('preflight','big','g3c'),[a[:3] for a in asked])
        # a refused probe the ledger shows spent: its ledger file is kept beside the soundness file
        with tempfile.TemporaryDirectory() as tmp:
            t=self.tries();m,r,driver,_=self.boundary_run(tmp,t,{'admitted':t[2],'refused':t[3],'spread':2,'margin':2,'window':['g1c','g2c','g3c']},
                                                           ledger={'g1c':{'verdict':'included','reason':'certified'}})
            with patch.object(m.NB2Rehearsal,'driver',driver):
                with self.assertRaisesRegex(m.Failure,'g1c'): r.boundary()
            ev=Path(tmp)/'ev/nb2'
            self.assertEqual(json.loads((ev/'ledger-g1c.json').read_text())['verdict'],'included')
            sound=json.loads((ev/'boundary-soundness.json').read_text())
            self.assertEqual([(x['label'],x['status']) for x in sound],[('g0c','sound'),('g1c','contradicted'),('g2c','not executed'),('g3c','not executed')])
            self.assertEqual(sound[1]['ledger'],'included')
    def test_the_ledger_snapshot_must_be_sealed_after_the_refusal_completed(self):
        # sol r13: a preflight that starts at 1000.2 and completes at 1005.4 asks the ledger for a seal at 1006 or later; a snapshot sealed at
        # 1005 (while it ran, in its last second) is not fresh. Completing exactly at 1005.0 still asks for 1006: the seal second is whole
        for done,snapshot,fresh in ((1005.4,1005,False),(1005.4,1006,True),(1005.0,1005,False),(1005.0,1006,True),(1005.4,1001,False)):
            with self.subTest(done=done,snapshot=snapshot), tempfile.TemporaryDirectory() as tmp:
                clock=[1000.2]
                def preflight_runs(args,clock=clock,done=done): clock[0]=done
                def chain_ledger(args,snapshot=snapshot):   # the driver's rule: unspent only when sealed at or after the threshold it is given
                    return {'verdict':'unspent' if snapshot>=int(args[3]) else 'stale','snapshot':{'sealTimestampSeconds':str(snapshot)}}
                t=[self.probe('g0c',206,self.LIM+260_000,'CapacityPreflight'),self.probe('g1c',204,self.LIM-300_000,'passes')]
                m,r,driver,asked=self.boundary_run(tmp,t,{'admitted':t[1],'refused':t[0],'spread':2,'margin':2,'window':['g0c','g1c']},
                                                   ledger={'g0c':chain_ledger},hooks={'preflight':preflight_runs})
                with patch.object(m.NB2Rehearsal,'driver',driver), patch.object(m.time,'time',lambda clock=clock: clock[0]):
                    if fresh:
                        r.boundary()
                    else:
                        with self.assertRaisesRegex(m.Failure,'g0c .* refused'): r.boundary()
                self.assertEqual([a[3] for a in asked if a[0]=='ledger'],['1006'])
                sound=json.loads((Path(tmp)/'ev/nb2/boundary-soundness.json').read_text())
                self.assertEqual((sound[0]['ledgerNotBefore'],sound[0]['status']),(1006,'sound' if fresh else 'contradicted'))
    def test_a_driver_command_over_its_timeout_is_killed_and_reported(self):
        # sol r13: a stalled command (a ledger read whose transport never completes) cannot hold the stage: its container is killed and the
        # command reports 124. sol r14: the kill is bounded too, and whether it took is recorded: confirmed, failed (rc), or timeout
        m=self.module()
        for name,kill,cleanup in (('confirmed',lambda cmd,kw: subprocess.CompletedProcess(cmd,0,'',''),'confirmed'),
                                  ('a failed kill',lambda cmd,kw: subprocess.CompletedProcess(cmd,1,'','Error response from daemon: cannot kill container'),'failed (rc 1: Error response from daemon: cannot kill container)'),
                                  ('a stalled daemon',lambda cmd,kw: (_ for _ in ()).throw(subprocess.TimeoutExpired(cmd,kw['timeout'])),'timeout (docker kill over 30 s)')):
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                gen=self.generation(tmp);r=m.NB2Rehearsal(gen,Path(tmp)/'ev','/bin/false')
                ran=[]
                def run(cmd,*a,kill=kill,**kw):
                    if cmd[1:3]==['inspect','--format']:   # the guard's identity and owner check before the kill
                        return subprocess.CompletedProcess(cmd,0,f'{cmd[-1]}-id\t'+json.dumps({docker_guard.OWNER_LABEL: 'nb2-driver'}),'')
                    ran.append((cmd,kw.get('timeout')))
                    if cmd[:2]==['docker','kill']: return kill(cmd,kw)
                    raise subprocess.TimeoutExpired(cmd,kw['timeout'],output=b'polling the aggregator',stderr=b'')
                with patch.object(m.subprocess,'run',run), patch.object(m.os,'getuid',lambda: 1000), \
                        patch.object(m.release_nb2,'driver_cmd',lambda gen,*args,env_file=None,extra=(): ['docker','run',*extra,'img',*args]):
                    code,text=r.driver('ledger','big','g0c','1006',check=False,timeout=240)
                    with self.assertRaisesRegex(m.Failure,'the driver failed'): r.driver('ledger','big','g0c','1006',timeout=240)   # checked: the stage stops
                self.assertEqual(code,124);self.assertIn('polling the aggregator',text);self.assertIn(f'cleanup: {cleanup}]',text)
                container=ran[0][0][ran[0][0].index('--name')+1]
                self.assertEqual(ran[0][1],240);self.assertEqual(ran[1],(['docker','kill',container+'-id'],30),'the kill runs under its own timeout, on the inspected id')
                self.assertEqual(r.timeouts[0],{'command':['ledger','big','g0c','1006'],'container':container,'timeout':240,'cleanup':cleanup})
        # in the stage: the probe's entry keeps the timed-out command and its cleanup, the probe is contradicted, the rest is not executed
        with tempfile.TemporaryDirectory() as tmp:
            t=self.tries()
            m,r,driver,_=self.boundary_run(tmp,t,{'admitted':t[2],'refused':t[3],'spread':2,'margin':2,'window':['g1c','g2c','g3c']},
                                           ledger={'g0c':None},exits={('ledger','g0c'):124},
                                           hooks={'ledger':lambda args: r.timeouts.append({'command':list(args),'container':'nb2-driver-x','timeout':240,'cleanup':'timeout (docker kill over 30 s)'})})
            with patch.object(m.NB2Rehearsal,'driver',driver):
                with self.assertRaisesRegex(m.Failure,'g0c .* refused'): r.boundary()
            sound=json.loads((Path(tmp)/'ev/nb2/boundary-soundness.json').read_text())
            self.assertEqual((sound[0]['status'],sound[0]['ledgerExit'],sound[0]['ledger']),('contradicted',124,None))
            self.assertEqual(sound[0]['timeouts'][0]['cleanup'],'timeout (docker kill over 30 s)')
            self.assertEqual([x['status'] for x in sound[1:]],['not executed']*3)
    def test_a_spread_over_the_margin_fails_the_location(self):
        with tempfile.TemporaryDirectory() as tmp:
            t=self.tries();m,r,driver,_=self.boundary_run(tmp,t,{'admitted':t[2],'refused':t[1],'spread':4,'margin':2,'window':['g1c','g2c','g3c']})
            with patch.object(m.NB2Rehearsal,'driver',driver):
                with self.assertRaisesRegex(m.Failure,'within 2 transfers'): r.boundary()
    def test_a_failed_boundary_search_keeps_every_probe_in_the_evidence_and_still_executes_them(self):
        # the console keeps the driver's last lines only: run 43985010186 lost all but two of its twenty probes
        with tempfile.TemporaryDirectory() as tmp:
            t=self.tries();m,r,driver,asked=self.boundary_run(tmp,t,{'admitted':None,'refused':None,'margin':2,'error':'no bound within 2'},code=1)
            with patch.object(m.NB2Rehearsal,'driver',driver):
                with self.assertRaisesRegex(m.Failure,'boundary-g.json'): r.boundary()
            self.assertEqual(len(json.loads((Path(tmp)/'ev/nb2/boundary-g.json').read_text())['tries']),4)
            self.assertTrue((Path(tmp)/'ev/nb2/boundary-estimate-ge.json').is_file())
            self.assertIn(('redeem','big','g2c'),[a[:3] for a in asked],'soundness is judged on every probe even when the search failed')
    def deploy_module(self):
        import importlib.util
        nb2_dir = Path(__file__).parent / 'bridge/nb2'
        spec = importlib.util.spec_from_file_location('deploy_nb2', nb2_dir / 'deploy_nb2.py')
        sys.path.insert(0, str(nb2_dir))
        self.addCleanup(sys.path.remove, str(nb2_dir))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_nb2_deploys_only_on_the_registry_with_the_block_history(self):
        m = self.deploy_module()
        ordinary = {'protocol_revision': 5, 'protocol_config_id': '0x' + '11' * 32}
        governed = dict(ordinary, quorum_profile=m.utb_protocol.PROFILES[m.utb_protocol.GOVERNED_GENESIS])
        older = json.loads((m.REPO / 'evm/registry/artifact/seal-registry.json').read_bytes())
        quality = json.loads((m.REPO / 'evm/registry/artifact/quality-seal-registry.json').read_bytes())
        functions = lambda artifact: {entry.get('name') for entry in artifact['abi']}
        self.assertIn('blockInHistory', functions(quality))
        self.assertNotIn('blockInHistory', functions(older))
        self.assertEqual(json.loads((m.REPO / 'scripts/nb2-t7/pins.json').read_bytes())['registryRuntimeKeccak'], quality['codeHash'])
        m.check_registry(governed, quality['codeHash'])
        with self.assertRaisesRegex(SystemExit, 'native seal registry runtime'):
            m.check_registry(governed, older['codeHash'])
        for artifact in (older, quality):
            with self.assertRaisesRegex(SystemExit, 'registry with the block history'):
                m.check_registry(ordinary, artifact['codeHash'])

    def test_nb2_deployment_pins_the_verified_vault_for_the_gateway_and_guards(self):
        m = self.deploy_module()
        with tempfile.TemporaryDirectory() as tmp:
            gen = Path(tmp)
            network = gen / 'network'
            network.mkdir()
            path = network / gateway.VAULT_PROOF_CONFIG
            genesis = '0x' + 'ab' * 32
            vault = '0x' + 'cD' * 20
            release = {'package': {'chainId': 31337, 'genesisHash': genesis},
                       'deployment': {'contracts': {'vault': {'address': vault}}}}
            m.pin_proof_vault(gen, release)
            self.assertEqual(gateway.read_proof_vaults(path, 31337, genesis), {vault.lower()})
            self.assertEqual(gateway.read_proof_vaults(path, 31338, genesis), set())
            self.assertEqual(list(network.iterdir()), [path], 'deployment publishes only the final config file')
            self.assertEqual(path.stat().st_mode & 0o777, 0o644, 'unprivileged listeners can read the public pins')

    def test_nb2_deployment_binds_the_imported_tip_profile(self):
        m = self.deploy_module()
        with tempfile.TemporaryDirectory() as tmp:
            gen = Path(tmp)
            (gen / 'public').mkdir()
            (gen / 'network').mkdir()
            pins = json.loads((m.REPO / 'deploy/testnet/pins.json').read_bytes())
            manifest = {'utb': True, 'artifacts': {'sources': {'ureth': pins['ureth']},
                                                  'binary_sha256': {}, 'images': {}}}
            (gen / 'manifest.json').write_text(json.dumps(manifest))
            hashes = m.descriptors(gen, manifest, 'bridge', gen)
            cert = json.loads((gen / 'public/descriptors/cert-batch-v2.json').read_bytes())
            profile = (gen / 'public/descriptors/semantic-profile.json').read_bytes()
            self.assertEqual(cert['ureth'], pins['ureth'])
            self.assertEqual(hashes['semantic-profile'], '0x' + hashlib.sha256(profile).hexdigest())
            # The deployed configuration and the paired wallets pin these exact bytes.
            self.assertEqual(hashes['semantic-profile'], '0xf6429a83c08cf153557cd90d89e425ead2c5565ce933eb644ddeee5eaf63ca6d')
            self.assertEqual(json.loads(profile)['b1ExecutionRevision'], 2)
            index = (gen / 'public/descriptors/build-index.json').read_bytes()
            self.assertEqual(hashes['build-index'], '0x' + hashlib.sha256(index).hexdigest())
            sources = json.loads(index)['semanticProfileSources']
            self.assertEqual(set(sources) - set(json.loads(profile)['specification']),
                             {'docs/design/nb2-continuation-v1.2-holder-terms.md'})
            self.assertLessEqual(set(json.loads(profile)['specification']), set(sources))
            self.assertEqual(sources['docs/design/nb2-continuation-v1.1.md'],
                             '0ea101251ae133ddb4b24e68b84dec7a6d0cdb725a347d996946cab403187c6b')
            self.assertEqual(sources['docs/design/nb2-continuation-v1.2-holder-terms.md'],
                             'c46cd260b0e9031244efa0406f4167457f8f4cb15ab4a3bdd955003c105005af')
            for name, sha in sources.items():
                self.assertEqual(hashlib.sha256((m.REPO / name).read_bytes()).hexdigest(), sha)
            with self.assertRaisesRegex(SystemExit, 'requires the genesis bridge table'):
                m.run_deployment(gen, gen / 'evidence', 1, gen / 'output')
            manifest['bridge_receipts'] = install_bridge_table(gen / 'network')
            (gen / 'manifest.json').write_text(json.dumps(manifest))
            for revision in ({}, {'executionRevision': 1}):
                (gen / 'network/b1-profile.json').write_text(json.dumps(revision))
                with self.assertRaisesRegex(SystemExit, 'require B1 execution revision 2'):
                    m.run_deployment(gen, gen / 'evidence', 1, gen / 'output')

            tb = gen / 'network/trust-base.json'
            b1 = gen / 'network/b1-profile.json'
            b1.write_text(json.dumps({'executionRevision': 2, 'network': 5}))
            tb.write_text(json.dumps({'networkId': 3}))
            with self.assertRaisesRegex(SystemExit, 'trust-base network ID differs'):
                m.run_deployment(gen, gen / 'evidence', 1, gen / 'output')
            tb.write_text(json.dumps({'networkId': 5}))
            with self.assertRaisesRegex(SystemExit, 'must be an executable file'):
                m.run_deployment(gen, gen / 'evidence', 1, gen / 'output')

    def test_nb2_creation_and_readback_use_the_generated_rpc_layout(self):
        import compose_guard
        m = self.deploy_module()
        receipt = {'status': '0x1', 'contractAddress': '0x1234', 'transactionHash': '0x5678', 'blockNumber': '0x8'}
        pod, ureth = 'a' * 64, 'b' * 64
        namespace = 'container:' + pod
        def answer(text):
            return type('R', (), {'stdout': text})()
        for vr_pos in (False, True):
            with self.subTest(vr_pos=vr_pos), tempfile.TemporaryDirectory() as tmp:
                gen = Path(tmp).resolve() / 'tn-nb2'
                gen.mkdir()
                compose = NB2Release.generated_layout(gen, vr_pos)
                (gen / 'compose.yaml').write_text(json.dumps(compose))
                svc = m.release_nb2.active_services(gen, vr_pos=vr_pos)['ureth2']
                with patch.object(compose_guard, 'run', side_effect=[answer(pod + '\n'), answer(ureth + '\n')]) as ps, \
                     patch.object(m.subprocess, 'check_output', side_effect=[namespace + '\n']) as docker:
                    target = m.execution_rpc(gen, 'ureth2', svc, vr_pos=vr_pos)
                if vr_pos:
                    # the service is read through compose_guard: the project is pinned from the generation's own file, never inherited
                    self.assertEqual([(c.args[0], c.args[1:]) for c in ps.call_args_list],
                                     [(gen, ('ps', '--status', 'running', '-q', 'pod2')), (gen, ('ps', '--status', 'running', '-q', 'ureth2'))])
                    self.assertEqual([c.args[0] for c in docker.call_args_list],
                                     [['docker', 'inspect', '--format', '{{.HostConfig.NetworkMode}}', ureth]])
                    self.assertEqual(target, m.ExecutionRPC('http://127.0.0.1:8545', namespace))
                else:
                    docker.assert_not_called()
                    self.assertEqual(target, m.ExecutionRPC('http://ureth2:8545'))
                with patch.object(m, 'tools', side_effect=['"0x1"', json.dumps(receipt)]) as cast:
                    self.assertEqual(m.rpc(gen, target, 'eth_chainId'), '0x1')
                    self.assertEqual(m.create(gen, '0x6060', 'vault', target=target), receipt)
                for invocation, operation in zip(cast.call_args_list, ('rpc', 'send'), strict=True):
                    self.assertEqual(invocation.args[:5], (gen, 'cast', operation, '--rpc-url', target.url))
                    self.assertEqual(invocation.kwargs, {'capture': True, 'network': namespace} if vr_pos else {'capture': True})

    def test_nb2_wallet_smoke_runs_with_a_plain_or_pod_execution_rpc(self):
        import compose_guard
        nb2_dir = str(Path(__file__).parent / 'bridge/nb2')
        sys.path.insert(0, nb2_dir)
        self.addCleanup(sys.path.remove, nb2_dir)
        import smoke_nb2

        pod = 'a' * 64
        for vr_pos in (False, True):
            with self.subTest(vr_pos=vr_pos), tempfile.TemporaryDirectory() as tmp:
                gen = Path(tmp).resolve() / 'tn-nb2'
                (gen / 'bridge/nb2').mkdir(parents=True)
                public = gen / 'bridge/nb2/public'
                public.mkdir()
                release = b'{"status":"testnet-provisional"}\n'
                (public / 'nb2-release.json').write_bytes(release)
                (gen / 'manifest.json').write_text(json.dumps({'pos': {'profile': 'vr-pos16'} if vr_pos else None}))
                (gen / 'compose.yaml').write_text(json.dumps(NB2Release.generated_layout(gen, vr_pos)))
                checkout = Path(tmp) / 'private-checkout'
                checkout.mkdir(mode=0o700)
                smoke = checkout / 'smoke.ts'
                smoke.write_bytes(b'// Native wallet smoke fixture\n')
                smoke.chmod(0o600)
                for module in ('lineage.ts', 'meter.ts', 'proof.ts', 'pressure.ts'):
                    (checkout / module).write_bytes(b'// Private checkout module\n')
                evidence = Path(tmp) / 'evidence'
                argv = ['smoke_nb2.py', str(gen), '--evidence', str(evidence)]
                network = 'container:' + pod if vr_pos else 'generation_validators'
                authority = 'http://127.0.0.1:8545' if vr_pos else 'http://ureth1:8545'
                lookup = iter([pod, 'b' * 64] if vr_pos else [])
                inspect = iter([network] if vr_pos else [])
                phases = iter(['0x1234', '{"stage":"mint"}', '{"stage":"return"}'])
                staged = []

                def check_output(command, *, text, timeout=None):
                    # Apply subprocess's path-like argument contract to the generated argv.
                    for arg in command:
                        os.fsencode(arg)
                    if command[:2] != ['docker', 'run']:
                        return next(inspect)
                    suffix = f':{smoke_nb2.NBP}/tests/live/nb2lane:ro'
                    mounts = [arg.removesuffix(suffix) for arg in command if arg.endswith(suffix)]
                    self.assertEqual(len(mounts), 1)
                    copy = Path(mounts[0]) / 'smoke.ts'
                    self.assertEqual({p.name for p in copy.parent.iterdir()}, {p.name for p in checkout.iterdir()})
                    self.assertNotEqual(copy, smoke)
                    self.assertEqual(copy.read_bytes(), smoke.read_bytes())
                    self.assertEqual(copy.stat().st_mode & 0o777, 0o644)
                    staged.append(copy)
                    return next(phases)

                def compose_out(*a, **k):
                    return type('R', (), {'stdout': next(lookup)})()

                with (patch.object(sys, 'argv', argv), patch.object(smoke_nb2.os, 'getuid', return_value=10001),
                      patch.object(smoke_nb2, 'HERE', checkout),
                      patch.object(smoke_nb2, 'image', return_value=NB2Release.IMAGE),
                      patch.object(smoke_nb2, 'validators_network', return_value='generation_validators') as validators,
                      patch.object(smoke_nb2, 'cast', return_value='1') as cast,
                      patch.object(smoke_nb2.subprocess, 'check_output', side_effect=check_output) as docker,
                      patch.object(compose_guard, 'run', side_effect=compose_out)):
                    smoke_nb2.main()

                self.assertEqual(smoke.stat().st_mode & 0o777, 0o600)
                self.assertTrue(all(not copy.exists() for copy in staged))
                commands = [c.args[0] for c in docker.call_args_list if c.args[0][:2] == ['docker', 'run']]
                self.assertEqual(len(commands), 3)
                for command, phase in zip(commands, ('key', 'mint', 'return'), strict=True):
                    self.assertEqual(command[command.index('--network') + 1], network)
                    self.assertEqual(command[-5:], [phase, '/work/nb2/wallet-smoke-private', 'http://rpc:8545', authority,
                                                    hashlib.sha256(release).hexdigest()])
                if vr_pos:
                    validators.assert_not_called()
                cast.assert_called_once_with(gen, 'balance', '--rpc-url', 'http://rpc:8545', '0x1234')

    def test_nb2_vr_rpc_refuses_a_stopped_or_unpaired_container(self):
        import compose_guard
        m = self.deploy_module()
        def answer(text):
            return type('R', (), {'stdout': text})()
        with tempfile.TemporaryDirectory() as tmp:
            gen = Path(tmp).resolve() / 'tn-nb2'
            gen.mkdir()
            compose = NB2Release.generated_layout(gen, True)
            (gen / 'compose.yaml').write_text(json.dumps(compose))   # the compose project is pinned from it
            svc = compose['services']['ureth1']
            for responses, error in (
                ([''], 'pod1 must have exactly one running container'),
                (['a' * 64, ''], 'ureth1 must have exactly one running container'),
                (['a' * 64, 'b' * 64, 'container:' + 'c' * 64], 'outside its configured pod1'),
            ):
                # the two Compose reads are the helper's; the third answer is the docker inspect
                with self.subTest(error=error), patch.object(compose_guard, 'run', side_effect=[answer(x) for x in responses[:2]]), \
                     patch.object(m.subprocess, 'check_output', side_effect=responses[2:]):
                    with self.assertRaisesRegex(SystemExit, error):
                        m.execution_rpc(gen, 'ureth1', svc, vr_pos=True)

    @unittest.skipUnless(os.getenv('TN_PINNED_URETH'), 'requires the pinned ureth checkout')
    def test_nb2_descriptors_match_paired_source_revisions(self):
        m = self.deploy_module()
        pins = json.loads((m.REPO / 'deploy/testnet/pins.json').read_bytes())
        bft = (os.getenv('TN_PINNED_BFT', m.REPO), pins['bft'])
        ureth = (os.environ['TN_PINNED_URETH'], pins['ureth'])
        manifest = {'artifacts': {'sources': {'bft': pins['bft'], 'ureth': pins['ureth']},
                                  'binary_sha256': {}, 'images': {}}}
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / 'public').mkdir()
            hashes = m.descriptors(work, manifest, 'bridge', work)
            release = m.HERE
            for name, template, sections in (
                ('cert-batch-v2', release / 'cert-batch-v2-tip.json', {'sources': ureth}),
                ('rsmt-member-v1', release / 'rsmt-member-v1-tip.json', {'sources': ureth}),
                ('execution', release / 'execution-tip.json', {'rules': ureth}),
                ('primitive-vectors', release / 'primitive-vectors-tip.json', {'artifacts': bft}),
                ('registry-layout', release / 'registry-layout-tip.json', {'sources': bft, 'native': ureth}),
                ('semantic-profile', release / 'semantic-profile-tip.json', {}),
            ):
                with self.subTest(descriptor=name):
                    expected = json.loads(template.read_bytes())
                    if 'ureth' in expected:
                        expected['ureth'] = pins['ureth']
                    for section, (checkout, revision) in sections.items():
                        for path in expected[section]:
                            blob = subprocess.check_output(
                                ['git', '-C', str(checkout), 'show', f'{revision}:{path}'])
                            expected[section][path] = hashlib.sha256(blob).hexdigest()
                    data = (work / 'public/descriptors' / f'{name}.json').read_bytes()
                    self.assertEqual(json.loads(data), expected)
                    self.assertEqual(hashes[name], '0x' + hashlib.sha256(data).hexdigest())
            profile = json.loads((release / 'semantic-profile-tip.json').read_bytes())
            index = (work / 'public/descriptors/build-index.json').read_bytes()
            sources = {}
            for path in profile['specification']:
                blob = subprocess.check_output(['git', '-C', str(bft[0]), 'show', f'{bft[1]}:{path}'])
                sources[path] = hashlib.sha256(blob).hexdigest()
            amendment = 'docs/design/nb2-continuation-v1.2-holder-terms.md'
            sources[amendment] = hashlib.sha256((m.REPO / amendment).read_bytes()).hexdigest()
            self.assertEqual(json.loads(index)['semanticProfileSources'], sources)
            self.assertEqual(hashes['build-index'], '0x' + hashlib.sha256(index).hexdigest())

    def test_graph_readback_uses_the_recorded_finalized_hash(self):
        m = self.deploy_module()
        roles = ['registry', 'receipts', 'lineage', 'ordinary', 'recovery', 'vault']
        graph = {role: {'address': f'0x{i+1:040x}', 'runtimeCodeHash': f'0x{i+1:064x}'}
                 for i, role in enumerate(roles)}
        head = {'hash': '0x' + 'f1' * 32, 'number': '0x20'}
        latest = {'hash': '0x' + 'f2' * 32, 'number': '0x21'}
        expected_selector = {'blockHash': head['hash'], 'requireCanonical': True}
        for i, role in enumerate(roles[1:], 1):
            graph[role].update(block=i, blockHash=f'0x{i+8:064x}', transaction=f'0x{i+20:064x}')
        want = {
            'LINEAGE()': graph['lineage']['address'], 'LINEAGE_HASH()': graph['lineage']['runtimeCodeHash'],
            'RECEIPTS()': graph['receipts']['address'], 'RECEIPTS_HASH()': graph['receipts']['runtimeCodeHash'],
            'REGISTRY_HASH()': graph['registry']['runtimeCodeHash'], 'PROFILE_HASH()': '0x56',
            'ORDINARY()': graph['ordinary']['address'], 'ORDINARY_HASH()': graph['ordinary']['runtimeCodeHash'],
            'VAULT()': graph['vault']['address'], 'DOMAIN()': '0x12', 'PINS()': '0x34', 'GENERATION()': '0x78',
            'config()': '0xab', 'domain()': '0x12', 'RECOVERY()': graph['recovery']['address'],
            'RECOVERY_RUNTIME()': graph['recovery']['runtimeCodeHash'], 'RECOVERY_PINS()': '0x34',
            'RECOVERY_GENERATION()': '0x78',
        }
        record = {'contracts': graph, 'gamma': '0xab', 'domain': '0x12', 'pins': '0x34',
                  'recoveryGeneration': '0x78', 'descriptors': {'semantic-profile': '0x56'}}
        by_addr = {node['address']: node['runtimeCodeHash'] for node in graph.values()}
        creation_hashes = {hex(node['block']): node['blockHash'] for node in graph.values() if 'block' in node}
        creation_input = ''

        def code_hash(gen, target, addr, at):
            self.assertEqual(at, expected_selector)
            return by_addr[addr]

        def response(gen, target, method, *params):
            if method == 'eth_getBlockByNumber':
                if params[0] == 'latest':
                    return latest
                self.assertIn(params[0], creation_hashes)
                return {'hash': creation_hashes[params[0]]}
            if method == 'eth_getTransactionByHash':
                self.assertEqual(params, (graph['vault']['transaction'],))
                return {'to': None, 'blockHash': graph['vault']['blockHash'], 'input': creation_input}
            self.assertEqual(params[-1], expected_selector)
            self.assertEqual(method, 'eth_call')
            return want[params[0]['data']]

        def cast(gen, operation, *args):
            if operation == 'sig':
                return args[0]
            self.assertEqual(operation, 'abi-decode')
            return args[-1]

        with patch.object(m, 'code_hash', side_effect=code_hash), \
             patch.object(m, 'rpc', side_effect=response) as call, \
             patch.object(m, 'cast', side_effect=cast), \
             patch.object(m, 'keccak', return_value='0x12') as keccak:
            m.verify_graph(Path('/srv/g'), record, head)
            self.assertFalse(any(c.args[2] == 'eth_getStorageAt' for c in call.call_args_list))
            self.assertFalse(any('latest' in c.args for c in call.call_args_list))
            for spacing in (0, 11):
                args = ''.join(f'{v:064x}' for v in (160, 1, 2, 3, spacing, 0))
                creation_input = '0x60' + args
                with self.subTest(spacing=spacing), patch.dict(record, {'sealSpacing': spacing}), \
                     patch.dict(graph['vault'], {'constructorArgs': '0x' + args, 'creationCodeHash': '0x12'}):
                    m.verify_graph(Path('/srv/g'), record, head)
                    keccak.assert_called_with(Path('/srv/g'), b'\x60')
                    creation_input = '0x60' + args[:-1] + '1'
                    with self.assertRaisesRegex(SystemExit, 'constructor differs from the finalized creation'):
                        m.verify_graph(Path('/srv/g'), record, head)
            want['RECOVERY_PINS()'] = '0x00'
            with self.assertRaisesRegex(SystemExit, 'vault RECOVERY_PINS'):
                m.verify_graph(Path('/srv/g'), record, head)
            creation_hashes['0x1'] = latest['hash']
            with self.assertRaisesRegex(SystemExit, 'receipts canonical creation block'):
                m.verify_graph(Path('/srv/g'), record, head)

    def test_a_failed_creation_reports_casts_own_reason(self):
        m = self.deploy_module()
        def tools(gen,*args,capture=False):
            raise subprocess.CalledProcessError(1,['docker','run','cast','send','--create','0x'+'60'*4000],output='',stderr='Error: server returned an error response: error code -32000: nonce too low\n')
        with patch.object(m,'tools',tools):
            with self.assertRaises(SystemExit) as e: m.create(Path('/srv/g'),'0x6060','production vault')
        self.assertIn('the production vault creation failed: cast exited 1: Error: server returned an error response: error code -32000: nonce too low',str(e.exception))
        self.assertNotIn('6060606060',str(e.exception),'not the initcode')
        initcode = '0x' + '60' * 4000
        error = 'server returned an error response: error code -32000: nonce too low'
        structured = json.dumps({'schema_version': 1, 'success': False, 'data': None, 'errors': [
            {'code': 'cast.error', 'message': error},
            {'code': 'cast.error.context', 'message': error},
            {'code': 'cast.error.context', 'message': f'transaction input {initcode}'},
        ]})
        with patch.object(m, 'tools', side_effect=subprocess.CalledProcessError(
            1, ['docker', 'run', 'cast', 'send', '--create', initcode], output=structured, stderr='',
        )):
            with self.assertRaises(SystemExit) as e:
                m.create(Path('/srv/g'), initcode, 'production verifier')
        self.assertEqual(
            str(e.exception), f'the production verifier creation failed: cast exited 1: {error}; '
                              'transaction input [creation bytecode redacted]',
        )
    def test_creation_retries_only_the_moving_estimate_head(self):
        m = self.deploy_module()
        def cast_error(message):
            return subprocess.CalledProcessError(1, ['cast'], output=json.dumps({
                'schema_version': 1, 'success': False, 'errors': [{'code': 'cast.error', 'message': message}],
            }), stderr='')

        refusal = 'error code -32603: bound execution input rejected the block: bound parent hash mismatch'
        transient = cast_error('Failed to estimate gas: server returned an error response: ' + refusal)
        receipt = {'status': '0x1', 'contractAddress': '0x1234', 'transactionHash': '0x5678', 'blockNumber': '0x8'}
        with patch.object(m, 'tools', side_effect=[transient, json.dumps(receipt)]) as send, patch.object(m.time, 'sleep') as sleep:
            self.assertEqual(m.create(Path('/srv/g'), '0x6060', 'production verifier'), receipt)
            self.assertEqual(send.call_count, 2)
            self.assertEqual(send.call_args_list[0], send.call_args_list[1])
            sleep.assert_called_once_with(2)

        with patch.object(m, 'tools', side_effect=transient) as send, patch.object(m.time, 'sleep') as sleep:
            with self.assertRaisesRegex(SystemExit, 'bound parent hash mismatch'):
                m.create(Path('/srv/g'), '0x6060', 'production vault')
            self.assertEqual(send.call_count, m.ESTIMATE_ATTEMPTS)
            self.assertEqual(sleep.call_count, m.ESTIMATE_ATTEMPTS - 1)

        for permanent in ('Failed to estimate gas: execution reverted', 'Failed to send transaction: ' + refusal):
            with self.subTest(permanent=permanent), patch.object(m, 'tools', side_effect=cast_error(permanent)) as send, patch.object(m.time, 'sleep') as sleep:
                with self.assertRaises(SystemExit):
                    m.create(Path('/srv/g'), '0x6060', 'production verifier')
                send.assert_called_once()
                sleep.assert_not_called()

    def test_no_key_is_given_to_a_command_line(self):
        src=(Path(__file__).parent/'bridge/nb2/rehearse_nb2.py').read_text()
        self.assertNotIn('--private-key',src);self.assertNotIn('self.key(',src)

class LoadGenerator(unittest.TestCase):
    """deploy/testnet/loadgen.py against an in-memory node and a fake clock."""
    def module(self):
        import importlib.util
        spec=importlib.util.spec_from_file_location('loadgen',Path(__file__).parent/'loadgen.py')
        m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
    class Node:
        def __init__(self,limit_every=0,status='0x1',fail_at=None,mine=True,receipt_limit=0):
            self.sent=[];self.calls=0;self.limit_every=limit_every;self.status=status;self.fail_at=fail_at;self.mine=mine;self.xff=set();self.receipt_limit=receipt_limit;self.receipt_calls=0
        def post(self,method,params,xff=None):
            self.xff.add(xff)
            ok=lambda r:(200,json.dumps({'jsonrpc':'2.0','id':1,'result':r}))
            if method=='eth_getTransactionCount': return ok(hex(0 if params[1]=='pending' else (len(self.sent) if self.mine else 0)))
            if method=='eth_gasPrice': return ok('0x1')
            if method=='eth_sendRawTransaction':
                self.calls+=1
                if self.limit_every and self.calls%self.limit_every==0: return 429,'limited'
                if self.fail_at is not None and len(self.sent)==self.fail_at: return 500,'boom'
                self.sent.append(params[0]);return ok('0x%064x'%len(self.sent))
            if method=='eth_getTransactionReceipt':
                self.receipt_calls+=1
                if self.receipt_calls<=self.receipt_limit: return 429,'{"error": "rate limit"}'
                return ok({'status':self.status} if self.mine else None)
            raise AssertionError(method)
    def run_load(self,node,**kw):
        now=[0.0]
        def sleep(d): now[0]+=d
        args=dict(sender='0xaa',sign=lambda to,n,p: f'raw{n}',rate=10,duration=3,ips=0,ip_prefix='203.0.113.',recipients=4,receipt_wait=5,min_accepted=1)
        args.update(kw)
        return self.module().run(node,args.pop('sender'),args.pop('sign'),args.pop('rate'),args.pop('duration'),args.pop('ips'),args.pop('ip_prefix'),args.pop('recipients'),
                                 args.pop('receipt_wait'),args.pop('min_accepted'),clock=lambda:now[0],sleep=sleep)
    def test_every_accepted_transfer_mined_is_a_pass(self):
        node=self.Node();s,problems=self.run_load(node)
        self.assertEqual(problems,[]);self.assertEqual((s['submitted'],s['accepted'],s['mined_ok'],s['rate_limited_429']),(30,30,30,0))
        self.assertEqual(node.sent,[f'raw{i}' for i in range(30)])
    def test_the_transfers_are_signed_in_parallel_and_still_sent_in_nonce_order(self):
        # cast decrypts the keystore on every call (about 0.7 s of a core): serial signing made 2,400 transfers a 27 minute preparation on the host
        import threading
        live=[0];peak=[0];lock=threading.Lock()
        def sign(to,n,p):
            with lock: live[0]+=1;peak[0]=max(peak[0],live[0])
            time.sleep(0.02)
            with lock: live[0]-=1
            return f'raw{n}'
        node=self.Node();s,problems=self.run_load(node,sign=sign)
        self.assertEqual(problems,[]);self.assertEqual(node.sent,[f'raw{i}' for i in range(30)])
        self.assertGreater(peak[0],1 if (os.cpu_count() or 1)>1 else 0)
    def test_rate_limited_submissions_are_counted_and_resent_with_the_same_nonce(self):
        node=self.Node(limit_every=4);s,problems=self.run_load(node)
        self.assertEqual(problems,[]);self.assertGreater(s['rate_limited_429'],0);self.assertEqual(node.sent,[f'raw{i}' for i in range(30)])
    def test_a_long_run_has_the_time_to_ask_for_every_receipt(self):
        # on the host 9,596 accepted transfers at 8/s: the receipt deadline ended the checks at 3,617 and the rest read as not mined, with the nonce drained in 2 s
        node=self.Node();s,problems=self.run_load(node,rate=100,duration=96,ips=4,receipt_wait=180)
        self.assertEqual((s['accepted'],s['mined_ok'],s['not_mined_in_time']),(9600,9600,0))
        self.assertEqual(problems,[])
    def test_receipts_the_deadline_left_unasked_are_not_called_not_mined(self):
        # rev3: a long run on a slow gateway. Each query takes time on the fake clock until the deadline passes
        node=self.Node();now=[0.0];post=node.post
        def slow(method,params,xff=None):
            if method=='eth_getTransactionReceipt': now[0]+=1.0
            return post(method,params,xff)
        node.post=slow
        s,problems=self.module().run(node,'0xaa',lambda to,n,p: f'raw{n}',10,3,0,'203.0.113.',4,5,1,clock=lambda:now[0],sleep=lambda d:now.__setitem__(0,now[0]+d))
        self.assertGreater(s['receipts_not_asked'],0);self.assertLess(s['mined_ok'],30)
        self.assertEqual(s['not_mined_in_time'],0,'never asked is not not mined')
        self.assertEqual(s['mined_ok']+s['receipts_not_asked'],30)
        self.assertTrue(any('not checked' in p for p in problems),problems)
        self.assertFalse(any('not mined within' in p for p in problems),problems)
    def test_a_rate_limited_receipt_query_is_counted_and_asked_again_not_a_crash(self):
        # host run, 100/s over 13 addresses: the receipt phase hit the gateway's overall limit and the tool died with the transfers already sent
        node=self.Node(receipt_limit=5);s,problems=self.run_load(node,ips=13,receipt_wait=60)
        self.assertEqual(problems,[]);self.assertEqual((s['accepted'],s['mined_ok']),(30,30));self.assertEqual(s['receipt_queries_rate_limited_429'],5)
    def test_receipt_queries_are_paced_under_the_overall_limit_of_the_gateway(self):
        import inspect;src=inspect.getsource(self.module().run)
        self.assertIn('min(8 * max(ips, 1), 80)',src)
    def test_the_requests_are_spread_over_the_client_addresses(self):
        node=self.Node();self.run_load(node,ips=3)
        self.assertEqual(node.xff,{'203.0.113.1','203.0.113.2','203.0.113.3'})
    def test_a_transfer_mined_with_a_failed_status_fails_the_run(self):
        s,problems=self.run_load(self.Node(status='0x0'))
        self.assertTrue(any('failed status' in p for p in problems),problems)
    def test_a_refused_submission_other_than_the_rate_limit_fails_the_run(self):
        s,problems=self.run_load(self.Node(fail_at=5))
        self.assertTrue(any('HTTP 500' in p for p in problems),problems);self.assertEqual(s['errors'],25)
    def test_accepted_transfers_that_are_never_mined_fail_the_run(self):
        s,problems=self.run_load(self.Node(mine=False))
        self.assertTrue(any('not mined within' in p for p in problems),problems)
        self.assertEqual((s['mined_ok'],s['not_mined_in_time']),(0,30),'asked, and the node has no receipt')
    def test_too_few_accepted_fails_the_run(self):
        s,problems=self.run_load(self.Node(),min_accepted=31)
        self.assertTrue(any('only 30 accepted' in p for p in problems),problems)



class UrethKey(unittest.TestCase):
    """bft-core#1148: the execution client's devp2p node key is made once per entity, kept outside its data directory, mounted read-only into that
    entity's ureth only, and a missing key stops ureth instead of giving it a new identity."""
    def cfg(self,n=4):
        tmp=tempfile.mkdtemp();self.addCleanup(shutil.rmtree,tmp)
        out=Path(tmp)/'tn-fixture';out.mkdir()
        images={k:'sha256:'+'a'*64 for k in ['node','rpc','guard','signer']}
        return generate.topology(out,n,{'root':['r%d'%i for i in range(n)],'evm':['e%d'%i for i in range(n)]},images,'captcha',['--unicity.network-id','3'])
    def test_the_generated_config_mounts_each_entitys_key_persistently_and_read_only(self):
        import ureth_key
        services=self.cfg()['services']
        for i in (1,2,3,4):
            svc=services['ureth%d'%i];entry=svc['entrypoint']
            self.assertIn('./validator%d/ureth-key:/ureth-key:ro'%i,svc['volumes'],'a bind mount of the generation directory: it outlives every restart and recreate')
            self.assertIn('./validator%d/ureth:/state'%i,svc['volumes'])
            self.assertEqual(entry[entry.index('--p2p-secret-key')+1],'/ureth-key/p2p-secret')
            self.assertFalse(ureth_key.PATH.startswith('/state/'),'not in the data directory a cold restore empties')
            self.assertNotIn('--p2p-secret-key-hex',entry)   # the key is never in the manifest
            self.assertEqual(entry[:2]+entry[3:6],['/bin/sh','-c','ureth','unicity-reth','node'],'the preflight runs first, then execs the client with its arguments')
            self.assertIn('-s /ureth-key/p2p-secret',entry[2]);self.assertIn('exec "$@"',entry[2])
            self.assertEqual(entry[-5:-2],['--unicity.network-id','3','--unicity.fee-collector='+generate.FEE])
        for name,svc in services.items():   # each service keeps its own key: no other service (nor another entity's ureth) mounts it
            mounts=[m for m in svc.get('volumes',[]) if 'ureth-key' in m]
            self.assertEqual(mounts,['./validator%s/ureth-key:/ureth-key:ro'%name[5:]] if name.startswith('ureth') else [],name)
        self.assertEqual(services['ureth1']['restart'],'unless-stopped')
    def test_node_id_is_the_enode_public_key(self):
        import ureth_key
        # secp256k1: 1*G and the published 2*G
        self.assertEqual(ureth_key.node_id('%064x'%1),'%064x%064x'%ureth_key.G)
        self.assertEqual(ureth_key.node_id('%064x'%2),'c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5'
                                                       '1ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a')
        for bad in ('0'*64,'%064x'%ureth_key.N):
            with self.assertRaises(ValueError): ureth_key.node_id(bad)
    def test_each_genesis_ureth_trusts_every_other_one(self):
        # bft-core#1362: ureth gossips pending transactions among trusted peers only (trusted_nodes_only, ristik/ureth#34); without them a
        # transaction sent to one execution client stayed in that pool, and the direct-RPC finalizer rehearsal stalled when its leader could not build
        import ureth_key
        tmp=tempfile.mkdtemp();self.addCleanup(shutil.rmtree,tmp)
        out=Path(tmp)/'tn-fixture';out.mkdir()
        for i in (1,2,3,4): (out/f'validator{i}').mkdir(); ureth_key.create(out/f'validator{i}'/ureth_key.DIR)
        ids=ureth_key.node_ids(out,4)
        self.assertEqual(len(set(ids.values())),4)
        images={k:'sha256:'+'a'*64 for k in ['node','rpc','guard','signer']}
        for vr_pos in (False,True):
            with self.subTest(vr_pos=vr_pos):
                services=generate.topology(out,4,{'root':['r%d'%i for i in range(4)],'evm':['e%d'%i for i in range(4)]},images,'captcha',
                                           ['--unicity.network-id','3'],vr_pos=vr_pos,ureth_peers=ids)['services']
                for i in (1,2,3,4):
                    entry=services['ureth%d'%i]['entrypoint']
                    peers=entry[entry.index('--trusted-peers')+1].split(',')
                    self.assertEqual(peers,['enode://%s@ureth%d:30303'%(ids[j],j) for j in (1,2,3,4) if j!=i])
                    self.assertIn('--disable-discovery',entry)
                    self.assertNotIn('--trusted-peers',entry[entry.index('--log.file.max-files'):],'not part of the shipped chain-bound vector (#1321)')
                    self.assertFalse(services['ureth%d'%i].get('ports'),'the devp2p port stays on the private network')
                    if vr_pos: self.assertIn('ureth%d'%i,services['pod%d'%i]['networks']['validators']['aliases'])
                clone=joiner.joiner_services({'services':services},5,'r5','e5')['ureth5']['entrypoint']
                self.assertNotIn('--trusted-peers',clone,'a joiner is not trusted by the genesis ureths: no one-sided list')
        boot=self.cfg()['services']
        self.assertNotIn('--trusted-peers',boot['ureth1']['entrypoint'],'the boot compose (no keys yet) names no peers')
    def test_the_joiner_clone_mounts_its_own_key(self):
        services=joiner.joiner_services(self.cfg(),5,'r5','e5')
        self.assertIn('./validator5/ureth-key:/ureth-key:ro',services['ureth5']['volumes'])
        self.assertNotIn('./validator4/ureth-key:/ureth-key:ro',services['ureth5']['volumes'])
    def test_the_laptop_entity_keeps_the_key_in_a_volume_of_its_own_that_a_cold_restore_never_mounts(self):
        import remote_joiner
        self.assertEqual(remote_joiner.volume_mount('./validator5/ureth-key:/ureth-key:ro',5),'ureth-key:/ureth-key:ro')
        self.assertIn('ureth-key',remote_joiner.PRIVATE);self.assertNotIn('ureth-key',remote_joiner.COLD_RESTORE_VOLUMES)
        self.assertNotIn('ureth-key',remote_joiner.COLD_RESTORE_WIPE)
    def test_create_makes_one_private_key_and_never_replaces_it(self):
        import stat,ureth_key
        with tempfile.TemporaryDirectory() as d:
            old=os.umask(0o022)   # a permissive caller
            try: path=ureth_key.create(Path(d)/'ureth-key')
            finally: os.umask(old)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600);self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode),0o700)
            text=path.read_text();self.assertRegex(text,r'^[0-9a-f]{64}$','64 hex digits, no newline: reth parses the whole file')
            self.assertTrue(0<int(text,16)<ureth_key.N)
            with self.assertRaises(FileExistsError): ureth_key.create(Path(d)/'ureth-key')
            self.assertEqual(path.read_text(),text)
    def test_the_preflight_refuses_a_missing_or_empty_key_and_otherwise_execs_the_client(self):
        import ureth_key
        with tempfile.TemporaryDirectory() as d:
            key=Path(d)/'p2p-secret'
            def run():
                entry=ureth_key.entrypoint(['echo','started','--p2p-secret-key',str(key)])
                return subprocess.run([entry[0],entry[1],entry[2].replace(ureth_key.PATH,str(key)),*entry[3:]],capture_output=True,text=True)
            for state in ('missing','empty'):
                if state=='empty': key.write_text('')
                r=run();self.assertEqual(r.returncode,78,state);self.assertEqual(r.stdout,'')
                self.assertIn('refusing to start under a new identity',r.stderr);self.assertIn('never regenerated',r.stderr)
            key.write_text('ab'*32)
            r=run();self.assertEqual((r.returncode,r.stdout),(0,'started --p2p-secret-key %s\n'%key))
            # sol on #1155: test -s follows a link, so a non-empty key linked into the writable /state passed; a link is refused whatever it points to
            target=Path(d)/'state-discovery-secret';target.write_text('cd'*32)
            key.unlink();key.symlink_to(target)
            r=run();self.assertEqual((r.returncode,r.stdout),(78,''),'a link to a readable non-empty file');self.assertIn('symbolic link is refused',r.stderr)
            target.unlink()
            r=run();self.assertEqual((r.returncode,r.stdout),(78,''),'a dangling link (reth would write a new key through it)')
            key.unlink();key.mkdir()
            r=run();self.assertEqual((r.returncode,r.stdout),(78,''),'a directory');key.rmdir()
            key.write_text('ab'*32);key.chmod(0o000)
            try:
                if os.geteuid()!=0:   # root reads anything; the service runs as 10001
                    r=run();self.assertEqual((r.returncode,r.stdout),(78,''),'an unreadable key');self.assertIn('unreadable',r.stderr)
            finally: key.chmod(0o600)
            r=run();self.assertEqual(r.returncode,0,'the readable regular file again')
    def test_a_repeated_laptop_init_never_replaces_a_lost_key(self):
        import remote_joiner
        class Lap:
            rpc_image='sha256:rpc'
            def __init__(self): self.state={};self.saved=[];self.made=[]
            def vol(self,v): return 'p_'+v
            def save(self): self.saved.append(dict(self.state))
            def one(self,image,args,mounts,**kw): self.made.append(mounts);volume['key']=True
        with tempfile.TemporaryDirectory() as d:
            compose=Path(d)/'compose.json';volume={'key':False}
            have=lambda v,rel:(v,rel)==('ureth-key','p2p-secret') and volume['key']
            lap=Lap()
            self.assertEqual(remote_joiner.ensure_ureth_key(lap,have,compose),'created')   # the first init
            self.assertEqual(lap.made,[['p_ureth-key:/k']]);self.assertIn(remote_joiner.URETH_KEY_MARK,lap.saved[-1],'the marker is saved at once')
            compose.write_text(json.dumps({'services':{'ureth5':{'volumes':['ureth:/state','ureth-key:/ureth-key:ro']}}}))
            self.assertEqual(remote_joiner.ensure_ureth_key(lap,have,compose),'kept');self.assertEqual(len(lap.made),1)   # init again: the key is there
            volume['key']=False   # the file (or the whole volume) lost
            with self.assertRaises(remote_joiner.Failure) as e: remote_joiner.ensure_ureth_key(lap,have,compose)
            self.assertIn('restore the file',str(e.exception));self.assertEqual(len(lap.made),1,'no new key')
            fresh=Lap()   # state.json lost too: the compose that mounts the key still says the entity was initialized with one
            with self.assertRaises(remote_joiner.Failure): remote_joiner.ensure_ureth_key(fresh,have,compose)
            self.assertEqual(fresh.made,[])
            compose.unlink()   # the marker alone suffices
            with self.assertRaises(remote_joiner.Failure): remote_joiner.ensure_ureth_key(lap,have,compose)
            self.assertEqual(len(lap.made),1)
            volume['key']=True;old=Lap()   # an entity whose key predates the marker: kept, and marked
            self.assertEqual(remote_joiner.ensure_ureth_key(old,have,compose),'kept');self.assertIn(remote_joiner.URETH_KEY_MARK,old.state);self.assertEqual(old.made,[])
    def test_reruns_of_generate_and_prepare_cannot_make_a_second_key(self):
        import ureth_key
        source=(Path(__file__).parent/'generate.py').read_text()
        self.assertIn("if out.exists(): p.error('output exists: choose a new generation directory')",source)   # a generation is made once, into a new directory
        with tempfile.TemporaryDirectory() as d:
            gen=Path(d)/'gen';gen.mkdir();(gen/'compose.yaml').write_text(json.dumps(generate.topology(gen,4,{'root':['r%d'%i for i in range(4)],'evm':['e%d'%i for i in range(4)]},
                {k:'sha256:'+'a'*64 for k in ['node','rpc','guard','signer']},'captcha')))
            (gen/'validator5'/'ureth-key').mkdir(parents=True)   # a prepared joiner whose key was lost
            with self.assertRaisesRegex(ValueError,'validator5 exists'): joiner.prepare(gen,'/nonexistent/ubft',5)
            self.assertFalse((gen/'validator5'/'ureth-key'/'p2p-secret').exists())
            ureth_key.create(gen/'k')
            with self.assertRaises(FileExistsError): ureth_key.create(gen/'k')
    def test_a_public_generation_name_selects_the_public_project_only_when_asked(self):
        """The Compose project is the output's basename, so the generator itself refuses a tn-public* output (bft-core#1589 review 3): a driver
        that checks its own NAME first is not enough, because a nested path could reach the generator with a public basename."""
        source=(Path(__file__).parent/'generate.py').read_text()
        self.assertIn('--public-project-name',source)
        self.assertLess(source.index('pass --public-project-name only when generating the published testnet'),
                        source.index('compose_guard.'),'the refusal is before the first Compose call')
        self.assertIn("if re.fullmatch(r'tn-[a-z0-9][a-z0-9_-]*', out.parent.name):",source)   # a generation inside a generation
        with tempfile.TemporaryDirectory() as d:
            secret=Path(d)/'secret';secret.write_text('x');secret.chmod(0o400)
            cli=[sys.executable,str(Path(__file__).parent/'generate.py'),'--first-generation','--offline-validation',
                 '--captcha-sitekey','s','--captcha-secret-file',str(secret)]
            for out,extra,want in [(Path(d)/'tn-public-regen10',[],'public Compose project'),
                                   (Path(d)/'tn-x'/'tn-public-regen10',[],'public Compose project'),      # the basename is what -p takes
                                   (Path(d)/'tn-x'/'tn-public-regen10',['--public-project-name'],'inside the generation')]:
                done=subprocess.run(cli+['--out',str(out)]+extra,capture_output=True,text=True,timeout=120)
                self.assertNotEqual(0,done.returncode,out)
                self.assertIn(want,done.stderr,done.stderr)
            private=subprocess.run(cli+['--out',str(Path(d)/'tn-x'/'tn-private')],capture_output=True,text=True,timeout=120)
            self.assertIn('inside the generation',private.stderr)   # nesting is refused whatever the name
            ok=subprocess.run(cli+['--out',str(Path(d)/'tn-cp-live-x')],capture_output=True,text=True,timeout=120)
            self.assertNotIn('public Compose project',ok.stderr);self.assertNotIn('inside the generation',ok.stderr)

    def test_generate_and_prepare_make_the_key_before_anything_starts(self):
        source=(Path(__file__).parent/'generate.py').read_text()
        self.assertIn("ureth_key.create(val/ureth_key.DIR)",source)
        self.assertLess(source.index("ureth_key.create(val/ureth_key.DIR)"),source.index("write(out/'compose.yaml',final)"))

class Joiner(unittest.TestCase):
    images={k:'sha256:'+'a'*64 for k in ['node','rpc','guard','signer']}
    def topology(self,n):
        with tempfile.TemporaryDirectory() as d:
            return generate.topology(Path(d),n,{'root':['r%d'%i for i in range(n)],'evm':['e%d'%i for i in range(n)]},self.images,'captcha',['--unicity.network-id','3'],123456,True)
    def test_the_joiner_services_are_exactly_what_a_generation_of_one_more_validator_writes(self):
        four,five=self.topology(4),self.topology(5)
        got=joiner.joiner_services(four,5,'r4','e4')
        want={n:five['services'][n] for n in ('pod5','metrics5','root5','authority5','ureth5','shard5')}
        self.assertEqual(sorted(got),sorted(want))
        got['shard5'],follow=strip_follow(got['shard5'])
        for name in want: self.assertEqual(got[name],want[name],name)
        # the one difference: the joiner follows the genesis shard nodes, never a root, until its activation
        self.assertEqual([a.split('/')[2] for a in follow.split(',')],['shard1','shard2','shard3','shard4'])
    def test_the_relayer_identity_file_has_the_fields_it_reads_and_no_evm_key(self):
        f=pos_join.joiner_file('0x'+'1'*64,'0x'+'2'*64,'0x'+'3'*40,'0x'+'4'*40,'rid','eid')
        self.assertEqual(sorted(f),['evmNodeId','expiry','ownerKey','payee','rootKey','rootNodeId','withdrawal'])
        self.assertNotIn('evmKey',f,'the EVM key stays in the signing authority')
    def test_a_fresh_wallet_is_read_from_whatever_cast_prints(self):
        one={'address':'0x'+'a'*40,'private_key':'0x'+'b'*64}
        for out in (json.dumps(one),json.dumps([one]),json.dumps({'Address':one['address'],'PrivateKey':one['private_key']}),'Address: %s\nPrivate key: %s'%(one['address'],one['private_key'])):
            self.assertEqual(pos_join.new_wallet(type('R',(),{'cast_run':lambda self,*a,out=out:out})()),one)
        with self.assertRaises(RuntimeError): pos_join.new_wallet(type('R',(),{'cast_run':lambda self,*a:'nothing'})())
    def test_the_heavy_joiner_runs_before_the_slow_restore_stage_and_signing_is_proved_after_it(self):
        """#1006: pos-restore-repeat outlasts several election cadences; an attempt that came due meanwhile leaves a result open that only the automatic RejectResult
        clears (16384 progress rounds), so pos-join-heavy, which needs none open, runs straight after pos-advance, before it. pos-join-signs runs after the repeated
        restores (arch): it proves the joiner still signs after them."""
        import rehearse
        names=[n for n,_ in rehearse.POS_STAGES]
        order=['pos-advance','pos-join-heavy','pos-restore-repeat','pos-join-signs','pos-restart']
        self.assertEqual([names.index(n) for n in order],sorted(names.index(n) for n in order),'stage order: '+' < '.join(order))
        self.assertEqual(names.index('pos-advance')+1,names.index('pos-join-heavy'),'nothing slow between the advance and the heavy joiner')
        self.assertEqual(names.index('pos-join-heavy')+1,names.index('pos-restore-repeat'),'nothing slow between the heavy joiner and the election attempt it provokes')
        src=Path(pos_join.__file__).read_text()
        body=src[src.index('def pos_join_heavy'):]
        self.assertLess(body.index("'openResult()(bytes32)'"),body.index('cursor_before = '),'the cursor is read with no result open')
    # --- the joiner-reuse branch of pos_proposal (review of #1598, P1): the weight check joined entities to node ids backwards and every entity
    # "mismatched", so the existing join path failed even with unit weights. It is exercised here, not stubbed: the branch, its file, and the
    # failure it raises when the file is stale.
    def _reuse_branch(self, file_stakes, frozen, joiner_weight=1):
        """A Rehearsal over a temporary generation with the reuse branch's inputs: a pre-built trust base of five entities, a five-member frozen result."""
        import rehearse
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        gen, evidence = Path(tmp.name), Path(tmp.name) / 'ev'
        (gen / 'network' / 'handoff').mkdir(parents=True)
        (gen / 'network' / 'pos-deployment.json').write_text(json.dumps({'election': '0x' + 'e' * 40, 'custody': '0x' + 'c' * 40}))
        (gen / 'network' / 'pos-plan.json').write_text(json.dumps({'identities': [{'stakingId': i, 'owner': '0x' + str(i) * 40} for i in (1, 2, 3, 4)]}))
        evidence.mkdir()
        (evidence / 'joiner.json').write_text(json.dumps({'stakingId': 5, 'rootNodeId': 'node5'}))
        for i in range(1, 5):
            (gen / f'validator{i}' / 'root').mkdir(parents=True)
            (gen / f'validator{i}' / 'root' / 'node-info.json').write_text(json.dumps({'nodeId': f'node{i}'}))
        (gen / 'network' / 'handoff' / 'trust-base-epoch2.json').write_text(json.dumps({'rootNodes': [{'nodeId': f'node{i}', 'stake': w} for i, w in file_stakes.items()]}))
        r = object.__new__(rehearse.Rehearsal)
        r.gen, r.evidence, r.n, r.target, r.joiners, r.manifest = gen, evidence, 4, 2, {5}, {'pos': {'owner_keys': 'pos-owner-keys'}}
        r.log = open(os.devnull, 'w')
        self.addCleanup(r.log.close)
        members = '[' + ', '.join(f'({i}, 1, {w}, {w}, 0x{ i:02x})' for i, w in frozen.items()) + ']'
        r.view_text = lambda *a: members if 'frozenMembers' in a[1] else '0x' + 'aa' * 32
        r.compose = lambda *a: ' '.join(f'{role}{i}' for i in range(1, 5) for role in ('pod', 'root', 'shard', 'authority', 'ureth'))
        r.root_certifies = lambda transport, i: True
        r.members = lambda: [1, 2, 3, 4]
        r.entity_ids = lambda: {i: (f'node{i}', f'evm{i}') for i in range(1, 6)}
        reached = []
        r.build_assignment = lambda *a, **k: (reached.append(a[0]), (_ for _ in ()).throw(RuntimeError('stop here')))[1]
        return r, reached

    def test_the_joiner_reuse_branch_accepts_the_weights_the_result_froze(self):
        import handoff_ops
        r, reached = self._reuse_branch({1: 1, 2: 1, 3: 1, 4: 2, 5: 1}, {1: 1, 2: 1, 3: 1, 4: 2, 5: 1})
        with unittest.mock.patch.object(handoff_ops, 'DockerTransport', lambda gen: object()), self.assertRaises(RuntimeError) as stopped:
            r.pos_proposal()
        self.assertEqual(str(stopped.exception), 'stop here', 'the branch passed its weight check and went on to the assignment')
        self.assertEqual(reached, ['reserved'])

    def test_the_joiner_reuse_branch_refuses_a_unit_weight_file_over_a_weighted_result(self):
        import handoff_ops, rehearse
        r, reached = self._reuse_branch({1: 1, 2: 1, 3: 1, 4: 1, 5: 1}, {1: 1, 2: 1, 3: 1, 4: 2, 5: 1})
        with unittest.mock.patch.object(handoff_ops, 'DockerTransport', lambda gen: object()), self.assertRaises(rehearse.Failure) as refused:
            r.pos_proposal()
        self.assertIn('(1, 2)', str(refused.exception), 'the refusal names the entity, the file\'s stake and the frozen weight')
        self.assertIn('separate runs', str(refused.exception), 'and says a stake change and a join cannot be one run')
        self.assertEqual(reached, [], 'nothing is built over a stale file')

    def test_the_quorum_probe_is_never_the_root_it_stops(self):
        """P2 of the #1598 review: the stage read root 1 while stopping the heaviest member, and entity 1 is the heaviest in a four-member run when
        only it weighs 2 (ties would also pick 1). The probe must be another root, and a one-root set must be refused rather than read."""
        self.assertEqual(pos_join.heavy_and_probe({1: 1, 2: 1, 3: 1, 4: 2}), (4, 1))
        self.assertEqual(pos_join.heavy_and_probe({1: 2, 2: 1, 3: 1, 4: 1}), (1, 2), 'the heaviest is entity 1: the probe is not')
        self.assertEqual(pos_join.heavy_and_probe({2: 3, 1: 1}), (2, 1))
        self.assertEqual(pos_join.heavy_and_probe({1: 2}), (1, None), 'nothing to read with the only root stopped')

    def test_the_weight_mismatch_joins_by_node_id_not_by_entity_position(self):
        import rehearse
        self.assertEqual(rehearse.trust_base_weight_mismatch({1: 2, 2: 1}, {'n1': 2, 'n2': 1}, {1: 'n1', 2: 'n2'}), {})
        self.assertEqual(rehearse.trust_base_weight_mismatch({2: 2}, {'n1': 2, 'n2': 1}, {1: 'n1', 2: 'n2'}), {2: (1, 2)})
        self.assertEqual(rehearse.trust_base_weight_mismatch({3: 1}, {'n1': 1}, {3: 'n3'}), {3: (None, 1)}, 'a file that omits the entity is a mismatch, not a KeyError')

    def test_the_pos_stage_boundaries_log_the_election_state(self):
        import rehearse
        gen=Path(tempfile.mkdtemp()); (gen/'network').mkdir(); (gen/'network'/'pos-deployment.json').write_text(json.dumps({'election':'0xe'}))
        said=[]
        class Fake(rehearse.Rehearsal):
            def __init__(self,g): self.gen,self.results=g,[]
            def say(self,m): said.append(m)
            def view_text(self,*a): return '0x'+'cc'*32
            def view(self,*a): return [9]
        r=Fake(gen); r.stage('pos-join-heavy',lambda:None); r.stage('up',lambda:None)
        self.assertEqual([m for m in said if m.startswith('  election at')],[f'  election at the start of pos-join-heavy: openResult 0x{"cc"*32}, attemptCursor 9',f'  election at the end of pos-join-heavy: openResult 0x{"cc"*32}, attemptCursor 9'],'PoS stages only')
        said.clear()
        def boom(): raise rehearse.Failure('x')
        with self.assertRaises(rehearse.Failure): r.stage('pos-join-heavy',boom)
        self.assertTrue(any('at the failure of pos-join-heavy' in m for m in said))
        self.assertIsNone(Fake(Path(tempfile.mkdtemp())).election_state(),'no election: nothing logged, nothing raised')
    def test_the_joiner_override_makes_its_services_part_of_every_compose_operation(self):
        with tempfile.TemporaryDirectory() as d:
            compose=self.topology(4);compose['name']='tn-joiner';gen=Path(d).resolve()/'tn-joiner';gen.mkdir();(gen/'compose.yaml').write_text(json.dumps(compose))
            self.assertEqual(handoff_ops.DockerTransport(gen).entities,[1,2,3,4])
            # the project is pinned from the generation's own file: an inherited COMPOSE_PROJECT_NAME must not select another one (#1589 review)
            self.assertEqual(handoff_ops.compose_files(gen),['-p',compose['name'],'-f',str(gen/'compose.yaml')])
            override=gen/'compose.joiner.json';override.write_text(json.dumps({'services':joiner.joiner_services(compose,5,'r4','e4')}))
            self.assertEqual(handoff_ops.DockerTransport(gen).entities,[1,2,3,4,5])
            self.assertEqual(handoff_ops.compose_files(gen),['-p',compose['name'],'-f',str(gen/'compose.yaml'),'-f',str(override)])
            self.assertIn('root5',handoff_ops.load_compose(gen)['services']);self.assertEqual(handoff_ops.load_compose(gen)['name'],compose['name'])
    def test_prepare_makes_the_entity_private_to_its_owner_and_writes_the_override(self):
        import stat
        with tempfile.TemporaryDirectory() as d:
            gen=Path(d)/'gen';gen.mkdir();(gen/'compose.yaml').write_text(json.dumps(self.topology(4)))
            fake=Path(d)/'ubft'   # the three commands prepare runs: init (makes the home), credential (a file), node-id (prints one)
            fake.write_text("#!/usr/bin/env python3\nimport sys,os\na=sys.argv[1:]\n"
                            "if a[1]=='init': h=a[a.index('--home')+1]; os.makedirs(h); open(h+'/node-info.json','w').write('{\"sigKey\":\"0x02'+'ab'*32+'\"}')\n"
                            "elif a[0]=='signing-authority': open(a[a.index('--out')+1],'w').write('c')\n"
                            "elif a[0]=='node-id': print('id-'+os.path.basename(a[a.index('--home')+1]))\n");fake.chmod(0o755)
            # #1297: a root key on the generation's retired list is refused, and the half-made entity is removed
            (gen/'network').mkdir();root_keys.write(gen/'network',{root_keys.key_hash('0x02'+'ab'*32)})
            with self.assertRaises(root_keys.RetiredKeyError): joiner.prepare(gen,fake)
            self.assertFalse((gen/'validator5').exists())
            root_keys.write(gen/'network',set())
            old=os.umask(0o022)   # a permissive caller: prepare must not inherit it
            try: out=joiner.prepare(gen,fake)
            finally: os.umask(old)
            self.assertEqual((out['index'],out['root'],out['evm']),(5,'id-root','id-evm'))
            val=gen/'validator5'
            for path in [val,*val.rglob('*')]:
                mode=stat.S_IMODE(path.stat().st_mode)
                self.assertEqual(mode&0o077,0,f'{path} is accessible to group or others: {oct(mode)}')
            self.assertTrue((val/'jwt'/'jwt.hex').is_file())
            key=val/'ureth-key'/'p2p-secret'   # bft-core#1148: the joiner's execution client has its own node key from prepare on
            self.assertEqual(stat.S_IMODE(key.stat().st_mode),0o600);self.assertRegex(key.read_text(),r'^[0-9a-f]{64}$')
            override=json.loads((gen/'compose.joiner.json').read_text())
            self.assertEqual(sorted(override['services']),['authority5','metrics5','pod5','root5','shard5','ureth5'])
            self.assertIn('./validator5/ureth-key:/ureth-key:ro',override['services']['ureth5']['volumes'])
            self.assertIn('id-evm',override['services']['authority5']['entrypoint'])
    def test_set_scope_moves_only_the_authority_epochs_and_trust_base(self):
        with tempfile.TemporaryDirectory() as d:
            gen=Path(d);compose=self.topology(4)
            services=joiner.joiner_services(compose,5,'r4','e4');(gen/'compose.joiner.json').write_text(json.dumps({'services':services}))
            joiner.set_scope(gen,5,2,1,'/network/handoff/trust-base-epoch2.json')
            got=json.loads((gen/'compose.joiner.json').read_text())['services']
            entry=got['authority5']['entrypoint'];at=lambda f:entry[entry.index(f)+1]
            self.assertEqual((at('--root-epoch'),at('--shard-epoch'),at('--trust-base')),('2','1','/network/handoff/trust-base-epoch2.json'))
            self.assertEqual(at('--node-id'),'e4',"the node id is untouched")
            for name in services:
                if name!='authority5': self.assertEqual(got[name],services[name],name)
    def test_the_restore_override_changes_only_the_joiner_shard_entrypoint_and_only_while_it_exists(self):
        with tempfile.TemporaryDirectory() as d:
            compose=self.topology(4);compose['name']='tn-joiner';gen=Path(d).resolve()/'tn-joiner';gen.mkdir();(gen/'compose.yaml').write_text(json.dumps(compose))
            services=joiner.joiner_services(compose,5,'r4','e4');(gen/'compose.joiner.json').write_text(json.dumps({'services':services}))
            plain=handoff_ops.load_compose(gen)['services']['shard5']
            entry=list(plain['entrypoint']);entry[entry.index('run')]='restore'
            (gen/handoff_ops.RESTORE_OVERRIDE).write_text(json.dumps({'services':{'shard5':{'entrypoint':entry}}}))
            got=handoff_ops.load_compose(gen)['services']['shard5']
            self.assertEqual(got['entrypoint'][2],'restore');self.assertEqual({k:v for k,v in got.items() if k!='entrypoint'},{k:v for k,v in plain.items() if k!='entrypoint'})
            self.assertEqual(handoff_ops.compose_files(gen)[-1],str(gen/handoff_ops.RESTORE_OVERRIDE))
            (gen/handoff_ops.RESTORE_OVERRIDE).unlink()
            self.assertEqual(handoff_ops.load_compose(gen)['services']['shard5']['entrypoint'][2],'run')
    def test_the_restore_is_anchored_to_the_activation_records_not_to_what_a_survivor_archived(self):
        # the package runs the Q3 lane, whose activations are never archived as bundles: a wait for the archive passed only while the newest archived record was of epoch 1
        import rehearse
        with tempfile.TemporaryDirectory() as d:
            r=rehearse.Rehearsal.__new__(rehearse.Rehearsal);r.evidence=Path(d)
            self.assertEqual(r.restore_body_ids(),'','no activation yet: the stage refuses to run')
            for sub,epoch,body in (('handoff-epoch3',3,'c'*64),('handoff',2,'b'*64)):
                (Path(d)/sub).mkdir();(Path(d)/sub/('activation-record-%d.json'%epoch)).write_text(json.dumps({'epoch':epoch,'v3BodyId':body}))
            self.assertEqual(r.restore_body_ids(),'2=%s,3=%s'%('b'*64,'c'*64))
    def test_the_genesis_services_are_untouched_and_a_taken_index_is_refused(self):
        four=self.topology(4);before=json.dumps(four,sort_keys=True)
        joiner.joiner_services(four,5,'r4','e4')
        self.assertEqual(json.dumps(four,sort_keys=True),before)
        with self.assertRaisesRegex(ValueError,'already exists'): joiner.joiner_services(four,3,'x','y')
    def test_incomplete_bootnode_lists_are_refused_rather_than_guessed(self):
        four=self.topology(4)
        for name,svc in four['services'].items():
            if re.fullmatch(r'(root|shard)\d+',name): svc['entrypoint']=[re.sub(r'/dns4/root4/[^,]*,?','',p).rstrip(',') for p in svc['entrypoint']]
        with self.assertRaisesRegex(ValueError,'not all in the bootnode lists'): joiner.joiner_services(four,5,'r4','e4')

class Observe(unittest.TestCase):
    def sample(self,rounds,**kw):
        base={'roots':{str(i+1):{'epoch':1,'round':r} for i,r in enumerate(rounds)},'services':{'root1':{'state':'running','health':None,'restarts':0}},
              'disk_percent':40.0,'gateway':{'healthz':200,'block':self.block},'faucet':{'healthz':200,'body':'{}'}}
        self.block+=1   # the chain moves with every sample unless a test pins the gateway
        base.update(kw);return base
    block=0
    def setUp(self): self.block=0
    def test_a_healthy_sample_raises_nothing_and_a_head_that_moves_resets_the_stall_clock(self):
        w=observe.Watch(stall=120)
        self.assertEqual(w.step(self.sample([10,10,10,10]),0),[])
        self.assertEqual(w.step(self.sample([60,60,60,60]),100),[])
        self.assertEqual(w.step(self.sample([60,60,60,60]),200),[],'100 s since the last move is below the 120 s stall')
        self.assertTrue(any('stopped' in a and 'round 60' in a for a in w.step(self.sample([60,60,60,60]),230)))
    def test_one_root_moving_is_progress_and_a_root_without_a_head_is_an_alert(self):
        w=observe.Watch(stall=120);w.step(self.sample([10,10,10,10]),0)
        alerts=w.step(self.sample([50,10,10,10]),500)
        self.assertEqual(alerts,[],'the heads are the certified chain: one root ahead is progress')
        self.assertTrue(any('root 2 gave no certified head' in a for a in w.step(self.sample([60],roots={'1':{'round':60,'epoch':1},'2':{'error':'x'}}),510)))
    def test_a_down_unhealthy_or_restarted_service_disk_and_gateway_are_alerts(self):
        w=observe.Watch();w.step(self.sample([1]),0)
        bad=self.sample([2],services={'root1':{'state':'exited','health':None,'restarts':0},'shard1':{'state':'running','health':'unhealthy','restarts':3}},disk_percent=91.0,
                        gateway={'healthz':503,'block':None},faucet={'healthz':0,'body':'URLError'})
        text=' | '.join(w.step(bad,10))
        for part in ('root1 is exited','shard1 is unhealthy','disk 91.0%','gateway /healthz answered 503','faucet /healthz answered 0'): self.assertIn(part,text)
        self.assertTrue(any('root1 restarted (0 -> 1)' in a for a in w.step(self.sample([3],services={'root1':{'state':'running','health':None,'restarts':1}}),20)))
        self.assertFalse(any('restarted' in a for a in w.step(self.sample([4],services={'root1':{'state':'running','health':None,'restarts':1}}),30)),'an unchanged count is not a restart')
    def test_roots_moving_while_the_execution_chain_does_not_is_an_alert(self):
        w=observe.Watch(stall=120)
        pinned={'healthz':200,'block':5}
        for at,round_ in ((0,10),(60,70),(100,110)): self.assertEqual(w.step(self.sample([round_]*4,gateway=pinned),at),[],'the chain at block 5 for under 120 s from the start')
        alerts=w.step(self.sample([310]*4,gateway=pinned),130)
        self.assertTrue(any('execution chain stopped' in a and 'block past 5' in a for a in alerts))
        self.assertFalse(any('certified heads stopped' in a for a in alerts),'the roots did move')
        self.assertEqual(w.step(self.sample([320]*4,gateway={'healthz':200,'block':6}),140),[],'a block that moves clears it')
    def test_an_unreadable_gateway_block_is_an_alert_with_its_status(self):
        alerts=observe.Watch().step(self.sample([1],gateway={'healthz':200,'block':None,'block_status':'403 forbidden'}),0)
        self.assertTrue(any('gateway block is unreadable: 403 forbidden' in a for a in alerts))
    def test_the_block_request_carries_the_forwarded_address_the_gateway_requires(self):
        seen={}
        def fake(host,path,body=None,timeout=10,headers=None):
            seen['headers']=headers;seen['host']=host;return 200,'{"result":"0x7"}'
        with patch.object(observe,'get',fake), patch.object(observe.shutil,'disk_usage',lambda p:type('U',(),{'used':1,'total':10})()), patch.object(observe.subprocess,'run',lambda *a,**k:type('R',(),{'stdout':''})()):
            with tempfile.TemporaryDirectory() as d:
                g=Path(d).resolve()/'tn-p';g.mkdir()
                (g/'compose.yaml').write_text(json.dumps({'name':'tn-p','services':{'rpc':{'ports':['127.0.0.1:9545:8545']},'faucet':{'ports':['127.0.0.1:9088:8080']}}}))
                sample=observe.collect(g,type('T',(),{'entities':[]})(),faucet=False)
        self.assertEqual(seen['headers'],{'X-Forwarded-For':observe.CLIENT_IP});self.assertEqual(seen['host'],'127.0.0.1:9545');self.assertEqual(sample['gateway']['block'],7)
    def test_a_service_with_no_container_is_an_alert_and_ps_is_read_in_both_forms(self):
        self.assertTrue(any('signer has no container' in a for a in observe.Watch().step(self.sample([1],missing=['signer']),0)))
        row={'Service':'root1','State':'running','ID':'x'}
        self.assertEqual(observe.ps_rows(json.dumps([row])),[row],'an array')
        self.assertEqual(observe.ps_rows(json.dumps(row)+'\n'+json.dumps(row)),[row,row],'one object per line')
        self.assertEqual(observe.ps_rows(''),[])
    def test_the_faucet_can_be_left_out(self):
        s=self.sample([1]);del s['faucet']
        self.assertEqual(observe.Watch().step(s,0),[])
    def test_a_container_near_its_memory_limit_is_an_alert_only_while_it_stalls_on_memory(self):
        self.assertEqual(observe.memory_use('1.5GiB / 2GiB'),(1.5*2**30,2*2**30))
        self.assertEqual(observe.memory_use('511.6MiB / 512MiB'),(511.6*2**20,512*2**20))
        self.assertIsNone(observe.memory_use('--'),'a stopped container has no usage')
        mem={'p-shard1-1':'1.9GiB / 2GiB','p-root1-1':'100MiB / 384MiB','p-pod1-1':'--'}
        def run(pressure,samples=6,**kw):
            w,alerts=observe.Watch(**kw),[]
            for i in range(samples):
                cg={'p-shard1-1':{'pressure_full_avg60':pressure,'oom_kill':0}}
                alerts.append([a for a in w.step(self.sample([i+1],memory=mem,cgroup=cg),i*60) if 'memory' in a])
            return alerts
        starving=run(4.2)
        self.assertEqual(starving[:4],[[]]*4,'four samples near the limit are not yet an alert')
        self.assertEqual(starving[4],['p-shard1-1 memory 1.9GiB / 2GiB is above 90% of its limit for 5 samples (memory pressure, full avg60: 4.2%)'])
        self.assertEqual(run(0.0),[[]]*6,'page cache at the limit, nobody stalls: no alert on a 24 h run')
        self.assertTrue(run(None)[4],'without pressure figures, the samples in a row alone')
        self.assertEqual(run(4.2,mem_limit=96),[[]]*6)
    def test_an_oom_kill_is_an_alert(self):
        w=observe.Watch()
        cg=lambda n:{'p-shard1-1':{'pressure_full_avg60':0.0,'oom_kill':n}}
        self.assertEqual(w.step(self.sample([1],cgroup=cg(2)),0),[],'the count when sampling starts is history')
        self.assertEqual(w.step(self.sample([2],cgroup=cg(2)),60),[])
        self.assertIn('p-shard1-1 had 1 OOM kill(s)',w.step(self.sample([3],cgroup=cg(3)),120))
    def test_cgroup_memory_reads_pressure_and_oom_kills_and_tolerates_their_absence(self):
        with tempfile.TemporaryDirectory() as d:
            c=Path(d,'system.slice','docker-abc.scope');c.mkdir(parents=True)
            (c/'memory.pressure').write_text('some avg10=8.00 avg60=6.50 avg300=3.00 total=1\nfull avg10=5.00 avg60=4.25 avg300=2.00 total=1\n')
            (c/'memory.events').write_text('low 0\nhigh 0\nmax 4700000\noom 0\noom_kill 2\n')
            self.assertEqual(observe.cgroup_memory('abc',d),{'pressure_full_avg60':4.25,'oom_kill':2})
            self.assertEqual(observe.cgroup_memory('missing',d),{'pressure_full_avg60':None,'oom_kill':None})
    def rates(self,w,per_minute):
        at,block,alerts=0,0,[]
        for minute,rate in enumerate(per_minute):
            block+=rate/60
            alerts.append([a for a in w.step(self.sample([minute+1]*4,gateway={'healthz':200,'block':int(block)}),at) if 'block rate' in a])
            at+=60
        return alerts
    def test_a_falling_block_rate_is_an_alert_before_the_chain_stops(self):
        # staging, 2026-11-12: 2800/h, then 2000, 1000, 700 and 340 blocks/h an hour each while the chain still moved
        decline=[2800]*180+[2000]*60+[1000]*60+[700]*60+[340]*60
        alerts=self.rates(observe.Watch(stall=120,rate_window=3600,rate_drop=0.5),decline)
        first=next(i for i,a in enumerate(alerts) if a)
        self.assertTrue(180+60<first<=180+120+30,f'the alert comes during the hour at 1000/h, at minute {first}')
        usual=int(re.search(r'usual (\d+)/h',alerts[first][0]).group(1))
        self.assertTrue(2000<=usual<=2800,alerts[first])
        self.assertFalse(any('execution chain stopped' in a for x in alerts for a in x))
    def test_a_catch_up_burst_is_not_the_usual_rate(self):
        start=[20000]*20+[2800]*300
        self.assertEqual([a for a in self.rates(observe.Watch(rate_window=3600),start) if a],[],'the warm-up hour keeps a burst at the start out')
        later=[2800]*240+[20000]*20+[2800]*300
        self.assertEqual([a for a in self.rates(observe.Watch(rate_window=3600),later) if a],[],'the median is not moved by a later burst')

class PosSample(unittest.TestCase):
    def pos(self,**kw):
        base={'progress':100,'ucTime':50,'recordCount':3,'recordCursor':3,'liveCount':4,'thresholds':['500','300'],'openResult':None,
              'pool':{'balance':'1000','available':'900','totalCredits':'100','accounted':'1000','nextStart':'0'},'errors':[]}
        base.update(kw);return base
    def test_a_healthy_sample_raises_nothing_and_progress_moving_resets_the_stall(self):
        w=pos_sample.PosWatch(stall=120)
        self.assertEqual(w.step(self.pos(progress=10),0),[])
        self.assertEqual(w.step(self.pos(progress=11),100),[])
        self.assertEqual(w.step(self.pos(progress=11),200),[],'100 s since it last moved is under the stall')
        self.assertTrue(any('registry progress stopped at 11' in a for a in w.step(self.pos(progress=11),230)))
    def test_a_custody_behind_the_registry_is_an_alert_only_after_the_lag_and_catching_up_clears_it(self):
        w=pos_sample.PosWatch(lag=300)
        self.assertEqual(w.step(self.pos(recordCount=5,recordCursor=3),0),[])
        self.assertEqual(w.step(self.pos(progress=101,recordCount=5,recordCursor=3),299),[])
        self.assertTrue(any('custody is behind' in a and '3 of 5' in a for a in w.step(self.pos(progress=102,recordCount=5,recordCursor=3),300)))
        self.assertEqual(w.step(self.pos(progress=103,recordCount=5,recordCursor=5),310),[],'caught up')
        self.assertEqual(w.step(self.pos(progress=104,recordCount=6,recordCursor=5),320),[],'the lag clock starts again')
        self.assertTrue(any('past the registry' in a for a in w.step(self.pos(progress=105,recordCount=3,recordCursor=4),330)))
    def test_an_election_result_open_too_long_is_an_alert_and_resolving_it_clears_it(self):
        w=pos_sample.PosWatch(open_limit=3600);r='0x'+'ab'*32
        self.assertEqual(w.step(self.pos(openResult=r),0),[])
        self.assertTrue(any('open for 3600 s' in a for a in w.step(self.pos(progress=101,openResult=r),3600)))
        self.assertEqual(w.step(self.pos(progress=102),3700),[],'resolved')
        self.assertEqual(w.step(self.pos(progress=103,openResult=r),3800),[],'a new opening is timed from its own start')
    def test_the_pool_books_and_unreadable_views_are_alerts(self):
        w=pos_sample.PosWatch()
        short=self.pos(pool={'balance':'999','available':'900','totalCredits':'100','accounted':'1000','nextStart':'0'})
        self.assertTrue(any('less than the 1000 it has accounted for' in a for a in w.step(short,0)))
        self.assertTrue(any('no funded balance left' in a for a in w.step(self.pos(progress=101,pool={'balance':'5','available':'0','totalCredits':'5','accounted':'5','nextStart':'1'}),10)),'0 after it was funded')
        unfunded=pos_sample.PosWatch()
        self.assertEqual(unfunded.step(self.pos(pool={'balance':'0','available':'0','totalCredits':'0','accounted':'0','nextStart':'0'}),0),[],'a pool never funded is not exhausted')
        alerts=w.step({'errors':['recordCursor: eth_call: 403 forbidden'],'pool':{}},30)
        self.assertEqual(alerts,['unreadable: recordCursor: eth_call: 403 forbidden'])
    def test_collect_reads_the_views_through_the_gateway_and_records_a_refused_one(self):
        def word(n): return '0x'+format(n,'064x')
        by_selector={pos_sample.SELECTORS['progress']:word(7),pos_sample.SELECTORS['ucTime']:word(70),pos_sample.SELECTORS['recordCount']:word(4),
                     pos_sample.SELECTORS['recordCursor']:word(4),pos_sample.SELECTORS['liveCount']:word(4),pos_sample.SELECTORS['thresholds']:word(500)+word(300)[2:],
                     pos_sample.SELECTORS['openResult']:word(0),pos_sample.SELECTORS['available']:word(10**18),pos_sample.SELECTORS['totalCredits']:word(2),
                     pos_sample.SELECTORS['accounted']:word(10**18+2),pos_sample.SELECTORS['nextStart']:word(1000)}
        refuse=set();hosts=[]
        def fake(host,method,params):
            hosts.append(host)
            if method=='eth_getBalance': return hex(10**18+2)
            data=params[0]['data']
            if data in refuse: raise ValueError('eth_call: 403 forbidden')
            return by_selector[data]
        with tempfile.TemporaryDirectory() as d:
            Path(d,'network').mkdir();Path(d,'network','pos-deployment.json').write_text(json.dumps({'custody':'0xc','election':'0xe','rewardPool':'0xp'}))
            Path(d,'compose.yaml').write_text(json.dumps({'services':{'rpc':{'ports':['127.0.0.1:9545:8545']},'faucet':{'ports':['127.0.0.1:9088:8080']}}}))
            with patch.object(pos_sample,'eth',fake):
                got=pos_sample.pos_collect(d)
                refuse.add(pos_sample.SELECTORS['recordCursor'])
                bad=pos_sample.pos_collect(d)
        self.assertEqual((got['progress'],got['recordCount'],got['recordCursor'],got['openResult'],got['thresholds']),(7,4,4,None,['500','300']))
        self.assertEqual(got['pool'],{'available':str(10**18),'totalCredits':'2','accounted':str(10**18+2),'nextStart':'1000','balance':str(10**18+2)},'wei amounts are decimal strings')
        self.assertEqual(got['errors'],[])
        self.assertTrue(hosts and set(hosts)=={'127.0.0.1:9545'},hosts)
        self.assertNotIn('recordCursor',bad);self.assertEqual(bad['errors'],['recordCursor: eth_call: 403 forbidden'])
    def test_a_rate_limited_call_is_retried_and_a_persistent_refusal_is_named(self):
        answers=[(429,'{"error":"rate limit"}'),(429,'{"error":"rate limit"}'),(200,'{"result":"0x01"}')]
        sleeps=[]
        with patch.object(observe,'get',lambda *a,**k:answers.pop(0)), patch.object(pos_sample.time,'sleep',sleeps.append):
            self.assertEqual(pos_sample.eth('127.0.0.1:9545','eth_blockNumber',[]),'0x01')
        self.assertEqual(len(answers),0);self.assertGreaterEqual(sleeps.count(1),2,'a 429 waits a second before the retry')
        calls=[]
        def refuse(*a,**k): calls.append(1);return 429,'{"error":"rate limit"}'
        with patch.object(observe,'get',refuse), patch.object(pos_sample.time,'sleep',lambda s:None):
            with self.assertRaises(ValueError) as e: pos_sample.eth('127.0.0.1:9545','eth_blockNumber',[])
        self.assertIn('429',str(e.exception));self.assertEqual(len(calls),pos_sample.RETRIES+1,'bounded retries')
    def test_not_healthy_lists_services_whose_healthcheck_has_not_reported_healthy(self):
        rows=[{'Service':'rpc','Health':'starting'},{'Service':'root1','Health':'healthy'},{'Service':'shard1','Health':''},{'Service':'x'},{'Service':'ureth1','Health':'unhealthy'}]
        import compose_guard
        with patch.object(compose_guard,'run',lambda *a,**k:type('R',(),{'stdout':'\n'.join(json.dumps(x) for x in rows)})()):
            self.assertEqual(pos_sample.not_healthy('/g'),{'rpc':'starting','ureth1':'unhealthy'})
    def test_the_observe_stage_waits_for_the_health_checks_and_names_what_never_reports(self):
        import rehearse
        waits=[]
        class Fake:
            evidence=Path(tempfile.mkdtemp());gen=Path('/g')
            def say(self,x): pass
            def expect(self,ok,what,detail=''):
                if not ok: raise rehearse.Failure(what+' '+detail)
            def wait(self,what,probe,seconds):
                waits.append((what,seconds));
                for _ in range(3):
                    if probe(): return True
                raise rehearse.Failure(what)
        states=[{'rpc':'starting'},{'rpc':'starting'},{}]
        calls=[]
        def health(g): calls.append(1);return states[min(len(calls)-1,2)]
        def fail(*a,**k): raise AssertionError('the sampler must not start before the services are healthy')
        with patch.object(pos_sample,'not_healthy',lambda g:{'rpc':'starting'}), patch.object(pos_sample.subprocess,'run',fail):
            with self.assertRaises(rehearse.Failure) as e: pos_sample.pos_observe(Fake())
        self.assertIn("rpc",str(e.exception));self.assertEqual(waits[-1],('every healthchecked service is healthy',180))
        waits.clear()
        with patch.object(pos_sample,'not_healthy',health), patch.object(pos_sample.subprocess,'run',lambda *a,**k:(_ for _ in ()).throw(RuntimeError('sampler started'))):
            with self.assertRaises(RuntimeError): pos_sample.pos_observe(Fake())   # healthy on the third look: only then does it start the sampler
        self.assertEqual(len(calls),3)
    def test_pos_crash_scans_logs_and_runs_before_the_stage_that_must_stay_last(self):
        import rehearse
        self.assertEqual(pos_crash.scan_log("ok\nlevel=error msg=x\nthread 'main' panicked at src/x.rs\nWARN y\npanic: boom\n"),(2,2))
        self.assertEqual(pos_crash.scan_log("all quiet\n"),(0,0))
        names=[n for n,_ in rehearse.POS_STAGES]
        names=[n for n in names if n!='pos-joiner']   # the joiner runs on its own fresh generation, not after pos-owner on this one
        self.assertEqual(names[-1],'pos-owner','pos-owner declares a retirement: nothing may follow it')
        for name,_ in pos_crash.STAGES:
            self.assertLess(names.index('pos-recreate'),names.index(name));self.assertLess(names.index(name),names.index('pos-owner'))
            self.assertTrue(callable(getattr(rehearse.Rehearsal,dict(rehearse.POS_STAGES)[name])),name)
        workflow=(generate.REPO/'.github/workflows/testnet-rehearsal.yml').read_text()
        default=re.search(r'POS_STAGES:-([^}]*)\}',workflow).group(1).split(',')
        for name,_ in pos_crash.STAGES: self.assertNotIn(name,default,'the crash stages are opt-in: bft-core #843 fails today')
        self.assertNotIn('pos-resources',default,'opt-in until it has run on a runner')
    def test_restart_counts_reads_each_container_and_reports_a_missing_one(self):
        class R:
            def compose(self,*a,check=True): return {'ureth2':'abc\n','root2':'def\n'}.get(a[-1],'')
        def run(cmd,**k): return type('P',(),{'stdout':{'abc':'3\n','def':'x\n'}[cmd[-1]]})()
        with patch.object(pos_crash.subprocess,'run',run):
            self.assertEqual(pos_crash.restart_counts(R(),['ureth2','root2','shard2']),{'ureth2':3,'root2':None,'shard2':None})
    def test_parse_mem_reads_docker_stats_cells_and_refuses_others(self):
        used,limit=pos_sample.parse_mem('345.2MiB / 1.5GiB')
        self.assertAlmostEqual(used/1024**2,345.2);self.assertEqual(limit,1.5*1024**3)
        self.assertEqual(pos_sample.parse_mem('16B / 16MiB'),(16,16*1024**2))
        with self.assertRaises(ValueError): pos_sample.parse_mem('-- / --')
        with self.assertRaises(ValueError): pos_sample.parse_mem('12XB / 1GiB')
    def test_resources_takes_the_peak_per_container_and_the_growth_per_directory(self):
        rows=[{'memory':{'p-ureth1-1':'100MiB / 1.5GiB','p-root1-1':'200MiB / 384MiB'},'pos':{'state_kb':{'v1/ureth':1000,'v1/root':50}}},
              {'memory':{'p-ureth1-1':'900MiB / 1.5GiB','p-root1-1':'300MiB / 384MiB'},'pos':{'state_kb':{'v1/ureth':1600,'v1/root':50}}},
              {'memory':{'p-ureth1-1':'500MiB / 1.5GiB','p-root1-1':'360MiB / 384MiB'},'pos':{'state_kb':{'v1/ureth':1700,'v1/root':50}}}]
        report,over=pos_sample.resources(rows)
        self.assertEqual(report['peak_memory']['p-ureth1-1']['used_mib'],900.0)
        self.assertEqual(report['state_growth_kb'],{'v1/ureth':700,'v1/root':0})
        self.assertEqual(over,['p-root1-1'],'360 of 384 MiB is above 90%; 900 of 1536 is not')
        self.assertEqual(pos_sample.resources(rows,headroom=1.0)[1],[])
    def test_state_kb_lists_the_validator_state_directories_it_can_read(self):
        with tempfile.TemporaryDirectory() as d:
            for p in ('validator1/ureth','validator1/root','validator2/ureth'): Path(d,p).mkdir(parents=True)
            Path(d,'validator1/ureth','f').write_bytes(b'x'*(64*1024))
            got=pos_sample.state_kb(d)
        self.assertEqual(set(got),{'v1/ureth','v1/root','v2/ureth'});self.assertGreaterEqual(got['v1/ureth'],64)
    def test_a_result_that_is_not_whole_words_is_refused(self):
        with self.assertRaises(ValueError): pos_sample.words('0x'+'00'*31)
        with self.assertRaises(ValueError): pos_sample.words('0x')
    def test_the_selectors_are_cast_sig_of_the_views(self):
        import shutil
        cast=shutil.which('cast') or str(Path.home()/'.foundry'/'bin'/'cast')
        if not Path(cast).exists(): self.skipTest('cast is not installed')
        for name,selector in pos_sample.SELECTORS.items():
            self.assertEqual(subprocess.run([cast,'sig',name+'()'],text=True,capture_output=True,check=True).stdout.strip(),selector,name)

class CheckpointPublication(unittest.TestCase):
    genesis = '0x' + 'ab' * 32

    def stage(self, release, revision5=True, bad_protocol=False):
        utb = {'genesis_id': self.genesis}
        files = {'utb-genesis.id': self.genesis + '\n', 'trust-base.json': '{}',
                 'full-shard-conf.json': '{}', 'genesis.json': '{}'}
        if revision5:
            profile = utb_protocol.PROFILES[utb_protocol.SUCCESSOR_DERIVATION]
            protocol, manifest = utb_manifest(5, 4, self.genesis, profile)
            utb.update(protocol_revision=5, protocol_config_id=protocol)
            if bad_protocol:
                manifest['derived']['utbGenesisEntryId'] = '0x' + 'ef' * 32
        else:
            protocol, manifest = utb_manifest(3, 4, self.genesis)
            utb.update(protocol_revision=3, protocol_config_id=protocol)
        files[utb_protocol.MANIFEST] = json.dumps(manifest)
        files['manifest.json'] = json.dumps({'utb': utb})
        sums = ''.join(f'{hashlib.sha256(data.encode()).hexdigest()}  {name}\n' for name, data in files.items())
        for name, data in files.items():
            (release / name).write_text(data)
        (release / 'SHA256SUMS').write_text(sums)
        return hashlib.sha256(sums.encode()).hexdigest(), protocol

    def args(self, release, digest):
        return ['--release', str(release), '--release-sha256', digest, '--archive', 'full archive',
                '--eth-rpc', 'http://localhost:8545', '--datadir', 'execution', '--max-checkpoint-bytes', '4096']

    def test_revision5_watch_uses_the_release_pins_and_served_catalog(self):
        import publish_checkpoints
        with tempfile.TemporaryDirectory() as tmp:
            release = Path(tmp)
            digest, protocol = self.stage(release)
            with patch.object(publish_checkpoints.os, 'execvp') as launch:
                publish_checkpoints.main(self.args(release, digest) + ['--utb-bundle', 'signed history', '--watch'])
            launch.assert_called_once_with('nice', [
                'nice', '-n', '10', 'ubft', 'seed', 'publish',
                '--utb-genesis-id', self.genesis, '--utb-protocol-config-id', protocol, '--utb-bundle', 'signed history',
                '--trust-base', str(release / 'trust-base.json'), '--full-shard-conf', str(release / 'full-shard-conf.json'),
                '--chain', str(release / 'genesis.json'), '--archive', 'full archive', '--eth-rpc', 'http://localhost:8545',
                '--datadir', 'execution', '--ureth', 'unicity-reth', '--out', str(release / 'checkpoints'),
                '--max-checkpoint-bytes', '4096', '--watch',
            ])

    def test_revision3_defaults_to_one_attempt_with_a_read_only_history_url(self):
        import publish_checkpoints
        with tempfile.TemporaryDirectory() as tmp:
            release = Path(tmp)
            digest, protocol = self.stage(release, revision5=False)
            with patch.object(publish_checkpoints.os, 'execvp') as launch:
                publish_checkpoints.main(self.args(release, digest) + ['--bundle-url', 'http://localhost:8011'])
            command = launch.call_args.args[1]
            self.assertNotIn('--watch', command)
            self.assertEqual(command[command.index('--utb-protocol-config-id') + 1], protocol)
            self.assertEqual(command[command.index('--bundle-url') + 1], 'http://localhost:8011')

    def test_bad_release_digest_config_or_tuple_never_launches(self):
        import publish_checkpoints
        for invalid in ('SHA256SUMS', 'genesis.json', utb_protocol.MANIFEST):
            with self.subTest(invalid=invalid), tempfile.TemporaryDirectory() as tmp:
                release = Path(tmp)
                digest, _ = self.stage(release, bad_protocol=invalid == utb_protocol.MANIFEST)
                if invalid != utb_protocol.MANIFEST:
                    with (release / invalid).open('a') as file:
                        file.write('\n')
                with patch.object(publish_checkpoints.os, 'execvp') as launch, patch('sys.stderr', new_callable=io.StringIO), self.assertRaises(SystemExit):
                    publish_checkpoints.main(self.args(release, digest) + ['--bundle-url', 'http://localhost:8011'])
                launch.assert_not_called()
                self.assertFalse((release / 'checkpoints').exists())


class StagingKnobs(unittest.TestCase):
    """The staging generation's settings as generator options (2026-11-12 dev generation workarounds): the faucet's payout, genesis balance, daily cap and
    per-IP limit; the faucet/edge subnets and their trusted proxies; the public routes (public_routes.py)."""
    def images(self): return {'node':'sha256:'+'1'*64,'rpc':'sha256:'+'2'*64,'guard':'sha256:'+'3'*64,'signer':'sha256:'+'4'*64}
    def topo(self,**kw):
        with tempfile.TemporaryDirectory() as d:
            return generate.topology(Path(d),4,{'root':['r%d'%i for i in range(4)],'evm':['e%d'%i for i in range(4)]},self.images(),'captcha',**kw)
    def test_faucet_defaults_cover_demo_claims(self):
        f=generate.faucet_settings(generate.FAUCET_PAYOUT,generate.FAUCET_BALANCE,generate.FAUCET_DAILY_CLAIMS)
        self.assertEqual(f['network'],{'payout':'200','minimum_balance_wei':400*10**18,'daily_claims':50,'limit_per_ip':False})
        self.assertEqual(f['balance_wei'],50000*10**18)
        self.assertGreaterEqual(f['balance_wei']//(200*10**18),200,'the default balance pays at least 200 claims of 200 UCT')
        self.assertEqual(generate.faucet_settings('0.01','1000',100,True)['network'],{'payout':'0.01','minimum_balance_wei':2*10**16,'daily_claims':100,'limit_per_ip':True})
        # keygen's own default is the same balance (a generation made without the flag still pays the default claims)
        self.assertIn('const DefaultFaucetBalanceWei = "%d"'%(50000*10**18),(Path(__file__).parent/'keygen/main.go').read_text())
    def test_faucet_settings_refuse_bad_values(self):
        self.assertEqual(generate.uct_wei('1.5','x'),15*10**17)
        for bad in ('','0','-1','1e3','.5','5.','abc','0.0000000000000000001',' 1'):
            with self.assertRaises(ValueError,msg=bad): generate.uct_wei(bad,'x')
        for args in (('200','10000',50),('200','50000',0),('200','50000',10001),('0','50000',50)):
            with self.assertRaises(ValueError,msg=args): generate.faucet_settings(*args)
        generate.faucet_settings('200','10400',50)   # exactly the reserve plus one day
    def test_only_the_signer_holds_the_faucet_key(self):
        """bft-core#1287: a transaction from the faucet key outside the eth-faucet signer leaves its nonce stale. The generation's signer service is the only
        user of faucet-secrets/: every tool signs with funder-secrets/ (the funder account) or an operator's --funder."""
        here=Path(__file__).parent
        allowed={'generate.py','validate-pos.py','rehearse.py'}   # making and mounting it for the signer; the captcha-copy check; the secret scan
        for path in sorted(here.rglob('*.py'))+sorted(here.rglob('*.sh'))+sorted(here.rglob('*.ts')):
            if path.name.startswith('test_') or path.name.endswith('.test.ts') or 'evidence' in path.parts: continue
            text=path.read_text()
            if path.name not in allowed:
                self.assertFalse('faucet-secrets' in text,f'{path} names faucet-secrets')
            self.assertFalse('faucet_send' in text,f'{path} sends from the faucet')
            for line in text.splitlines():
                if 'faucet-secrets' in line and path.name=='rehearse.py': self.assertIn('funder-secrets',line,'rehearse.py names faucet-secrets only to scan it for secrets')
                # the faucet address is compared (validate-generation.py, the reset stage), never used as a sender
                if "['faucet_address']" in line and not (path.name=='validate-generation.py' or 'old_faucet' in line):
                    self.fail(f'{path.name}: a sender from the faucet account: {line.strip()}')
        self.assertGreaterEqual(generate.uct_wei(generate.FUNDER_BALANCE,'x'),450*10**18,'the funder pays a full rehearsal')
        # no service mounts the funder's keys (review of #1304): the compose file names neither its directory nor a secret from it
        for kw in ({},{'payout':'0.5'}):
            cfg=self.topo(**kw)
            self.assertNotIn('funder-secrets',json.dumps(cfg))
            self.assertEqual(sorted(cfg['secrets']),['faucet_keystore','faucet_password','hcaptcha_secret'])
            self.assertEqual(sorted(n for n,svc in cfg['services'].items() if svc.get('secrets')),['signer'],'only the signer gets the faucet secrets')
    def test_payout_reaches_the_signer(self):
        cfg=self.topo()
        self.assertEqual(cfg['services']['signer']['environment']['FAUCET_PAYOUT'],'200')
        self.assertEqual(self.topo(payout='0.5')['services']['signer']['environment']['FAUCET_PAYOUT'],'0.5')
        entry=(Path(__file__).parent/'faucet/backend-entrypoint.sh').read_text()
        self.assertIn('-faucet.amount "$FAUCET_PAYOUT"',entry); self.assertNotIn('0.01',entry)
        self.assertNotIn("!= '0.01'",(Path(__file__).parent/'faucet/gateway.py').read_text(),'the guard checks the configured payout, not a constant')
    def test_vr_roots_run_the_one_trial_recovery_deadline_and_other_roots_do_not(self):
        vr = self.topo(vr_pos=True)['services']
        plain = self.topo()['services']
        for i in range(1, 5):
            entry = vr[f'root{i}']['entrypoint']
            self.assertEqual(entry.count('--vr-recovery-after'), 1)
            self.assertEqual(entry[entry.index('--vr-recovery-after') + 1], '240')
            self.assertEqual(entry[entry.index('--vr-recovery-after') + 1], str(generate.TESTNET_VR_RECOVERY_AFTER))
            self.assertNotIn('--vr-recovery-after', plain[f'root{i}']['entrypoint'])
        off = self.topo(vr_pos=True, vr_recovery_after=0)['services']
        for i in range(1, 5):
            entry = off[f'root{i}']['entrypoint']
            self.assertEqual(entry[entry.index('--vr-recovery-after') + 1], '0', 'a generation-wide explicit zero (the manual exact-K lane)')
    def test_vr_authorities_and_archive_execution_stay_in_their_pod(self):
        cfg = self.topo(vr_pos=True, utb='0x' + 'aa' * 32, port_offset=1000,
                        vr_authority_follow='http://127.0.0.2:8002', vr_paired_activation='http://127.0.0.2:8002', rpc_bind='127.0.0.2',
                        captcha_secret_file='/srv/secrets/captcha')
        self.assertEqual(cfg['secrets']['hcaptcha_secret'], {'file': '/srv/secrets/captcha'})
        self.assertEqual(cfg['services']['rpc']['ports'], ['127.0.0.1:9545:8545'])
        for i in range(1, 5):
            services = cfg['services']
            root, authority, ureth, shard, relay = (services[f'{role}{i}'] for role in ('root', 'authority', 'ureth', 'shard', 'evm-rpc'))
            for service in (root, authority, ureth, shard, relay):
                self.assertEqual(service['network_mode'], f'service:pod{i}')
                self.assertNotIn('ports', service)
            shard_flags = shard['entrypoint']
            self.assertEqual(shard_flags[shard_flags.index('--paired-activation-rpc') + 1], 'http://127.0.0.2:8002')
            self.assertIn('--vr-deployment', root['entrypoint'])
            self.assertIn(f'./validator{i}/auth/pop:/pop:ro', root['volumes'])
            self.assertNotIn(f'./validator{i}/auth:/authority', root['volumes'])
            self.assertIn('--fence-provision-file', authority['entrypoint'])
            self.assertIn('--vr-generation', authority['entrypoint'], 'the fence file is read only on a VR generation (#1222)')
            self.assertNotIn('--dev-allow-late-pos-policy', authority['entrypoint'])
            auth = authority['entrypoint']
            self.assertEqual(auth[auth.index('--follow-root-activations') + 1], 'http://127.0.0.2:8002')
            self.assertEqual(auth[auth.index('--follow-client-credential') + 1], '/authority/client/client.cred')
            self.assertEqual(authority['restart'], 'no')
            for flag in ('--http.addr', '--authrpc.addr'):
                entry = ureth['entrypoint']
                self.assertEqual(entry[entry.index(flag) + 1], '127.0.0.1')
            self.assertIn('--rpc.eth-proof-window=16384', ureth['entrypoint'])
            self.assertIn('--prune.account-history.distance=16384', ureth['entrypoint'])
            self.assertIn('--prune.storage-history.distance=16384', ureth['entrypoint'])
            self.assertNotIn('--unicity.archive-state-proofs', ureth['entrypoint'], 'bounded retention: archive proofs keep state forever')
            self.assertIn('http://127.0.0.1:8551', shard['entrypoint'])
            self.assertEqual(relay['environment']['TN_LOCAL_EXECUTION_ALIAS'], f'ureth{i}')

    def test_internal_operator_log_lookup_pins_latest_and_keeps_the_window(self):
        handler = object.__new__(gateway.ExecutionHandler)
        handler.server = unittest.mock.Mock()
        handler.server.relay.call.return_value = {'result': '0x270f'}
        selector = [{'address': '0x' + 'ab' * 20, 'fromBlock': '0x0', 'toBlock': 'latest'}]
        with self.assertRaises(ValueError):
            gateway.check_log_filter(selector)
        handler.log_filter(selector)
        self.assertEqual(selector[0]['toBlock'], '0x270f')
        handler.server.relay.call.assert_called_once_with('eth_blockNumber', [])
        handler.server.relay.call.return_value = {'result': '0x2710'}
        selector[0]['toBlock'] = 'latest'
        with self.assertRaises(ValueError):
            handler.log_filter(selector)

    def test_role_status_can_check_sync_through_the_gateway(self):
        self.assertIn('eth_syncing', gateway.PUBLIC)

    def test_operator_registration_lookup_pages_a_pinned_head(self):
        import validator_rpc
        logs = {'method': 'eth_getLogs', 'id': 42, 'params': [
            {'address': '0x' + '12' * 20, 'fromBlock': '0x0', 'toBlock': 'latest'}]}
        forward = unittest.mock.Mock(side_effect=[(200, {'result': '0x2710'}), (200, {'result': [1]}), (200, {'result': [2]})])
        self.assertEqual(validator_rpc.operator_request(logs, forward), (200, {'jsonrpc': '2.0', 'id': 42, 'result': [1, 2]}))
        filters = [entry.args[0]['params'][0] for entry in forward.call_args_list[1:]]
        self.assertEqual([(f['fromBlock'], f['toBlock']) for f in filters], [('0x0', '0x270f'), ('0x2710', '0x2710')])

    def test_operator_registration_lookup_pages_an_explicit_certified_head(self):
        import validator_rpc
        logs = {'method': 'eth_getLogs', 'id': 42, 'params': [
            {'address': '0x' + '12' * 20, 'fromBlock': '0x0', 'toBlock': '0x2710'}]}
        forward = unittest.mock.Mock(side_effect=[(200, {'result': '0x9000'}), (200, {'result': [1]}), (200, {'result': [2]})])
        self.assertEqual(validator_rpc.operator_request(logs, forward), (200, {'jsonrpc': '2.0', 'id': 42, 'result': [1, 2]}))
        filters = [entry.args[0]['params'][0] for entry in forward.call_args_list[1:]]
        self.assertEqual([(f['fromBlock'], f['toBlock']) for f in filters], [('0x0', '0x270f'), ('0x2710', '0x2710')])
        self.assertEqual(logs['params'][0]['toBlock'], '0x2710')

        forward = unittest.mock.Mock(return_value=(200, {'result': '0x270f'}))
        with self.assertRaisesRegex(ValueError, 'log range ends after latest'):
            validator_rpc.operator_request(logs, forward)
        forward.assert_called_once()

    def test_vr_release_public_opt_in_covers_pod_lookup_and_exec(self):
        import compose_guard
        import vr_release
        with tempfile.TemporaryDirectory() as tmp:
            gen = Path(tmp).resolve() / 'tn-public-fixture'
            gen.mkdir()
            binary = gen / 'binary'
            binary.write_bytes(b'fixture')
            hashes = dict.fromkeys(('ubft', 'unicity-reth'), vr_release.digest(binary))
            (gen / 'manifest.json').write_text(json.dumps({'pos': {'profile': 'vr-pos16'}, 'validators': 8,
                'artifacts': {'binary_sha256': hashes}, 'utb': {'genesis_id': 'pin'}}))
            node = {'entrypoint': ['--rpc-server-address', '127.0.0.1:8002']}
            (gen / 'compose.yaml').write_text(json.dumps({'name': gen.name, 'services': {
                'rpc': {'image': 'fixture'}, 'pod1': {}, 'root1': node, 'shard1': node}}))
            args = gen, gen.parent / 'release', binary, binary
            with patch('compose_guard.root', return_value=gen.parent), patch('vr_release.stage_network_files'), \
                    patch('utb_protocol.generation_pin', return_value=None), patch('utb_protocol.check_compose'), \
                    patch('compose_guard.subprocess.run') as run, patch('vr_release.checked') as inspect, \
                    patch('vr_release.subprocess.check_output', side_effect=RuntimeError('node ID probe')) as probe:
                with self.assertRaises(compose_guard.Refused):
                    vr_release.export_release(*args)
                run.assert_not_called()
                run.return_value.stdout, run.return_value.returncode = 'container', 0
                inspect.return_value = json.dumps({gen.name + '_validators': {'IPAddress': '10.0.0.1'}})
                with self.assertRaisesRegex(RuntimeError, 'node ID probe'):
                    vr_release.export_release(*args, public=True)
                for call, action in ((run, 'ps'), (probe, 'exec')):
                    argv = call.call_args.args[0]
                    self.assertEqual(argv[2:4], ['-p', gen.name])
                    self.assertIn(action, argv)

    def test_vr_release_does_not_forward_caller_stdin(self):
        child = 'import sys; print(repr(sys.stdin.read()))'
        exporter = f'import sys, vr_release; print(vr_release.checked(sys.executable, "-c", {child!r}))'
        run = subprocess.run([sys.executable, '-B', '-c', exporter], cwd=Path(__file__).resolve().parent,
                             input='caller input\n', text=True, capture_output=True, check=True, timeout=10)
        self.assertEqual(run.stdout.strip(), "''")

    def test_vr_release_stages_both_issuer_initcodes_and_refuses_a_mismatched_artifact(self):
        import vr_release
        from evm_keys import keccak256
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source = base / 'wallet'
            source.mkdir()
            for name in ('trust-base.bundle.cbor', 'trust-base.genesis.entryid'):
                (source / name).write_bytes(b'wallet fixture')
            manifest = {'chain_id': 9, 'genesis_hash': '0x' + '99' * 32}

            def stage(name):
                path = base / name
                path.mkdir()
                (path / 'b1-profile.json').write_text('{}\n')
                manifest['bridge_receipts'] = install_bridge_table(path)
                return path

            native = stage('native')
            section = manifest['bridge_receipts']
            plan = section['native']
            vault_address = plan['addresses']['NativeBridgeVault11']
            recovery_address = plan['addresses']['NativeBridgeRecovery11']
            code_hash = '0x' + 'a1' * 32
            release = {'pins': {'executionGenesis': manifest['genesis_hash'], 'vaultAddress': vault_address,
                                'gamma': '0x9301', 'vaultRuntimeCodeHash': code_hash},
                       'recovery': {'address': recovery_address},
                       'deployment': {'deployer': plan['deployer'], 'gamma': '0x9301',
                                      'contracts': {'vault': {'address': vault_address, 'runtimeCodeHash': code_hash},
                                                    'recovery': {'address': recovery_address}}},
                       'admissionEnvelope': {'binding': {'emitterDigest': section['pins']['digest']}}}
            (source / 'nb2-release.json').write_text(json.dumps(release))
            missing = stage('missing')
            (missing / 'genesis.json').write_text('{"alloc": {}}')
            with self.assertRaisesRegex(SystemExit, 'execution genesis emitter table'):
                vr_release.stage_wallet_files(source, missing, manifest)
            with patch.dict(release['pins'], vaultAddress='0x' + '55' * 20):
                (source / 'nb2-release.json').write_text(json.dumps(release))
                with self.assertRaisesRegex(SystemExit, 'wallet release differs'):
                    vr_release.stage_wallet_files(source, stage('wrong-vault'), manifest)
            for name in ('gamma', 'vaultRuntimeCodeHash'):
                with patch.dict(release['pins'], {name: '0x' + '55' * 32}):
                    (source / 'nb2-release.json').write_text(json.dumps(release))
                    with self.assertRaisesRegex(SystemExit, 'differs from the deployment record'):
                        vr_release.stage_wallet_files(source, stage('wrong-' + name), manifest)
            (source / 'nb2-release.json').write_text(json.dumps(release))
            vr_release.stage_wallet_files(source, native, manifest)
            self.assertFalse((native / 'issuer-network.json').exists())
            issuer = stage('issuer')
            vault, recovery = b'\x60\x01', b'\x60\x02'
            profile = {'schema': 'unicity-nb2-issuer-network-v1', 'realValueAuthorized': False,
                       'factory': section['erc20']['factory'], 'emitterDigest': section['pins']['digest'],
                       'chainId': '9', 'executionGenesis': manifest['genesis_hash'],
                       'blockProfileSha256': vr_release.digest(issuer / 'b1-profile.json'),
                       'vaultInitcodeHash': '0x' + keccak256(vault).hex(),
                       'recoveryInitcodeHash': '0x' + keccak256(recovery).hex()}
            with patch.dict(profile, factory=vault_address):
                (source / 'issuer-network.json').write_text(json.dumps(profile))
                with self.assertRaisesRegex(ValueError, 'issuer-network.json differs'):
                    vr_release.stage_wallet_files(source, stage('wrong-factory'), manifest)
            (source / 'issuer-network.json').write_text(json.dumps(profile))
            (source / 'erc20-vault.initcode').write_text('0x' + vault.hex() + '\n')
            (source / 'erc20-recovery.initcode').write_text('0x' + recovery.hex() + '\n')
            vr_release.stage_wallet_files(source, issuer, manifest)
            for name in ('issuer-network.json', 'erc20-vault.initcode', 'erc20-recovery.initcode'):
                self.assertEqual((issuer / name).read_bytes(), (source / name).read_bytes())

            (source / 'erc20-recovery.initcode').write_text('0x' + vault.hex() + '\n')
            with self.assertRaisesRegex(ValueError, 'erc20-recovery.initcode differs'):
                vr_release.stage_wallet_files(source, stage('tampered'), manifest)

    def test_vr_release_checks_staged_network_files_and_rejects_symlinks(self):
        import hashlib
        import vr_release
        sha = lambda value: hashlib.sha256(value).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            net = Path(tmp) / 'network'
            net.mkdir()
            pin = '0x' + '31' * 32
            files = {name: b'{}' for name in vr_release.NETWORK_FILES}
            protocol, doc = utb_manifest(3, 4, pin)
            files[utb_protocol.MANIFEST] = json.dumps(doc).encode()
            files['utb-genesis.id'] = (pin + '\n').encode()
            files['utb-genesis.cbor'] = b'genesis record'
            files['ureth-flags.txt'] = f'--unicity.genesis-commitment={pin}\n'.encode()
            files['fee-collector.txt'] = b'0x00000000000000000000000000000000000000fe\n'
            for name, data in files.items():
                (net / name).write_bytes(data)
            manifest = {'utb': {'genesis_id': pin, 'protocol_config_id': protocol, 'genesis_sha256': sha(files['utb-genesis.cbor'])},
                        'config_sha256': {name: sha(data) for name, data in files.items() if not name.startswith('utb-genesis.')}}
            good = Path(tmp) / 'verified'
            good.mkdir()
            vr_release.stage_network_files(net, good, manifest)
            self.assertFalse((good / root_keys.FILE).exists(), 'a generation that pins no retired-key list ships none')
            self.assertFalse((good / 'vr-participant.py').exists())
            profile = utb_protocol.PROFILES[utb_protocol.GOVERNED_GENESIS]
            config, governed_doc = utb_manifest(5, 4, pin, profile)
            governed = {'utb': dict(manifest['utb'], protocol_revision=5, protocol_config_id=config, quorum_profile=profile),
                        'config_sha256': manifest['config_sha256'].copy()}
            inputs = {utb_protocol.MANIFEST: json.dumps(governed_doc).encode(),
                      **{name: name.encode() for name in vr_release.GOVERNED_FILES}}
            for name, raw in inputs.items():
                (net/name).write_bytes(raw)
                governed['config_sha256'][name] = sha(raw)
            with tempfile.TemporaryDirectory() as out:
                vr_release.stage_network_files(net, Path(out), governed)
                self.assertTrue({'vr-input.json', 'vr-hook-measurement-fresh.json', 'funded-accounts.json',
                                 'governed-genesis.json'} <= {p.name for p in Path(out).iterdir()})
            for name in vr_release.GOVERNED_FILES:
                with self.subTest(name=name), tempfile.TemporaryDirectory() as out:
                    (net/name).write_bytes(b'tampered')
                    with self.assertRaisesRegex(ValueError, name):
                        vr_release.stage_network_files(net, Path(out), governed)
                    (net/name).write_bytes(inputs[name])
            (net/utb_protocol.MANIFEST).write_bytes(files[utb_protocol.MANIFEST])
            # #1297: the pinned retired-root-keys list ships with the release, checked against its digest
            listed = b'{"format":"unicity-retired-root-keys/1","keyHashes":[]}\n'
            (net / root_keys.FILE).write_bytes(listed)
            helper = (generate.HERE / 'vr_participant.py').read_bytes()
            (net / 'vr-participant.py').write_bytes(helper)
            manifest['config_sha256'][root_keys.FILE] = sha(listed)
            manifest['config_sha256']['vr-participant.py'] = sha(helper)
            shipped = Path(tmp) / 'shipped'
            shipped.mkdir()
            vr_release.stage_network_files(net, shipped, manifest)
            self.assertEqual((shipped / root_keys.FILE).read_bytes(), listed)
            self.assertEqual((shipped / 'vr-participant.py').read_bytes(), helper)
            (net / root_keys.FILE).write_bytes(b'{}')
            with tempfile.TemporaryDirectory() as out, self.assertRaisesRegex(ValueError, root_keys.FILE):
                vr_release.stage_network_files(net, Path(out), manifest)
            (net / root_keys.FILE).write_bytes(listed)
            for name, stale in (
                ('utb-genesis.id', b'stale'),
                ('utb-genesis.cbor', b'stale'),
                ('trust-base.json', b'stale'),
                ('ureth-flags.txt', files['ureth-flags.txt'].replace(b'31', b'32')),
                ('fee-collector.txt', files['fee-collector.txt'].replace(b'fe', b'fd')),
                ('vr-participant.py', b'# tampered helper'),
            ):
                with self.subTest(name=name), tempfile.TemporaryDirectory() as out:
                    (net / name).write_bytes(stale)
                    with self.assertRaisesRegex(ValueError, name):
                        vr_release.stage_network_files(net, Path(out), manifest)
                    (net / name).write_bytes(helper if name == 'vr-participant.py' else files[name])
            for name in ('ureth-flags.txt', 'fee-collector.txt'):
                with self.subTest(missing_digest=name), tempfile.TemporaryDirectory() as out:
                    expected = manifest['config_sha256'].pop(name)
                    with self.assertRaisesRegex(ValueError, rf'{re.escape(name)}.*Re-export starts with the next generation'):
                        vr_release.stage_network_files(net, Path(out), manifest)
                    manifest['config_sha256'][name] = expected
            (net / 'genesis.json').unlink()
            (net / 'genesis.json').symlink_to(good / 'genesis.json')
            with tempfile.TemporaryDirectory() as out, self.assertRaises(OSError):
                vr_release.stage_network_files(net, Path(out), manifest)
    def test_subnets_are_options(self):
        cfg=self.topo()
        self.assertEqual(cfg['networks']['faucet']['ipam']['config'],[{'subnet':'172.30.88.0/24','gateway':'172.30.88.1'}])
        self.assertEqual(cfg['networks']['edge']['ipam']['config'],[{'subnet':'172.30.89.0/24','gateway':'172.30.89.1'}])
        self.assertEqual(cfg['services']['rpc']['environment']['TRUSTED_PROXY_IP'],'172.30.89.1')
        nets=generate.bridged_subnets('172.30.90.0/24','172.30.91.0/24')
        self.assertEqual(nets,{'faucet':{'subnet':'172.30.90.0/24','gateway':'172.30.90.1'},'edge':{'subnet':'172.30.91.0/24','gateway':'172.30.91.1'}})
        cfg=self.topo(subnets=nets)
        self.assertEqual(cfg['networks']['edge']['ipam']['config'],[{'subnet':'172.30.91.0/24','gateway':'172.30.91.1'}])
        self.assertEqual(cfg['services']['rpc']['environment']['TRUSTED_PROXY_IP'],'172.30.91.1')
        self.assertNotIn('172.30.8',json.dumps(cfg))
        for f,e in (('172.30.90.0/24','172.30.90.0/25'),('8.8.8.0/24','172.30.91.0/24'),('172.30.90.1/24','172.30.91.0/24'),('172.30.0.0/8','172.30.91.0/24'),('fd00::/64','172.30.91.0/24'),('x','172.30.91.0/24')):
            with self.assertRaises(ValueError,msg=(f,e)): generate.bridged_subnets(f,e)
    def test_subnet_preflight_names_the_conflict(self):
        nets=generate.bridged_subnets()
        existing={'tn-old_faucet':['172.30.88.0/24'],'bridge':['172.17.0.0/16'],'tn-old_validators':['172.30.0.0/16','fd00::/64'],'none':[]}
        self.assertEqual(generate.subnet_conflicts(nets,existing),[('faucet','tn-old_faucet','172.30.88.0/24'),('faucet','tn-old_validators','172.30.0.0/16'),('edge','tn-old_validators','172.30.0.0/16')])
        self.assertEqual(generate.subnet_conflicts(generate.bridged_subnets('10.250.1.0/24','10.250.2.0/24'),existing),[])
        # the network namespace is read through docker_guard (bft-core#1623): `network ls -q` and one `network inspect` of those ids
        answers=[Mock(returncode=0,stdout='a b\n',stderr=''),
                 Mock(returncode=0,stdout=json.dumps([{'Name':'x','IPAM':{'Config':[{'Subnet':'172.30.88.0/24','Gateway':'172.30.88.1'}]}},{'Name':'host','IPAM':{'Config':None}}]),stderr='')]
        with patch.object(generate.docker_guard.subprocess,'run',side_effect=answers) as ran:
            self.assertEqual(generate.docker_subnets(),{'x':['172.30.88.0/24'],'host':[]})
        self.assertEqual(ran.call_args_list[0].args[0],['docker','network','ls','-q'])
    def test_the_generator_refuses_bad_faucet_and_subnet_options_before_any_key(self):
        base=[sys.executable,str(Path(__file__).parent/'generate.py'),'--out','/nonexistent/tn-x','--validators','4','--ubft','x','--keygen','x','--b1genesis','x','--images','x','--captcha-sitekey','a','--captcha-secret-file','x','--first-generation']
        for extra,want in ((['--faucet-payout','0'],'--faucet-payout'),(['--faucet-balance','100'],'--faucet-balance'),(['--funder-balance','0'],'--funder-balance'),(['--funder-balance','1e3'],'--funder-balance'),(['--faucet-subnet','172.30.89.0/24'],'overlap'),(['--edge-subnet','8.8.8.0/24'],'--edge-subnet')):
            done=subprocess.run(base+extra,text=True,capture_output=True)
            self.assertEqual(done.returncode,2,extra); self.assertIn(want,done.stderr)
    def generation(self,tmp):
        gen=Path(tmp)/'tn-pos-staging-x'; (gen/'bridge/public').mkdir(parents=True)
        (gen/'compose.yaml').write_text(json.dumps(self.topo()))
        (gen/'manifest.json').write_text(json.dumps({'chain_id': 1480579750}))
        # a generation of the removed protocol 6/7 bridge: its overlay and tester files are not published any more (#1139)
        (gen/'compose.bridge.yaml').write_text(json.dumps({'services':{'lockproof':{'ports':['127.0.0.1:8090:8090']}}}))
        (gen/'bridge/public/tester-config.json').write_text(json.dumps({'ethUrl':'http://rpc:8545','lockProofUrl':'http://lockproof:8090'}))
        return gen
    def test_public_routes(self):
        import public_routes
        with tempfile.TemporaryDirectory() as tmp:
            gen=self.generation(tmp)
            with patch('builtins.print') as printed:
                public_routes.main([str(gen),'--hostname','pos.staging.unicity.network'])
            paths = json.loads(printed.call_args.args[0])['routes']
            self.assertIn('/release/', paths)
            self.assertIn('/rpc/1480579750', paths)
            routes=(gen/'public/nginx/routes.conf').read_text(); zones=(gen/'public/nginx/zones.conf').read_text()
            for loc in ('location = /rpc ','location = /aggregator ','location = /api/v1/trustbases ','location /faucet/ ','location = /api/network ','location = /api/claim ',
                        'location /demo/ ', 'location /release/ '):
                self.assertIn(loc,routes)
            self.assertIn('proxy_pass http://127.0.0.1:8545/;',routes); self.assertIn('proxy_pass http://127.0.0.1:8088/;',routes)
            self.assertIn('alias /var/www/pos-staging/demo/;',routes)
            self.assertIn('alias /var/www/pos-staging/release/;\n    autoindex off;\n    disable_symlinks on;',routes)
            self.assertIn('location = /release/checkpoints/index.json {\n'
                          '        alias /var/www/pos-staging/release/checkpoints/index.json;\n'
                          '        etag off;\n        if_modified_since off;\n        add_header Cache-Control "no-cache" always;', routes)
            self.assertIn('location ~ ^/release/checkpoints/(?:[^/]+/)*[.] { return 404; }', routes)
            self.assertNotIn('lockproof',routes+zones); self.assertNotIn('/bridge/',routes); self.assertFalse((gen/'public/bridge').exists())
            self.assertEqual(routes.count('{'),routes.count('}'))
            # a wallet page's parallel burst (2026-11-26): /rpc 32 open and burst 60, the other routes on the shared zones 16 and burst 60
            def location(name): return routes[routes.index(name):].split('\n}\n',1)[0]
            for loc in ('location = /rpc ', 'location = /rpc/1480579750 '):
                self.assertIn('limit_conn tn_conn 32;\n    limit_req zone=tn_rpc burst=60 nodelay;',location(loc))
            self.assertIn('proxy_pass http://127.0.0.1:8545;', location('location = /rpc/1480579750 '))
            self.assertIn('location ^~ /rpc/ { return 404; }', routes)
            for loc in ('location = /aggregator ','location = /api/v1/trustbases ','location /release/ '):
                self.assertIn('limit_conn tn_conn 16;\n    limit_req zone=tn_agg burst=60 nodelay;',location(loc),loc)
            self.assertEqual(routes.count('limit_conn tn_conn'),5)
            self.assertIn('zone=tn_rpc:10m rate=20r/s;',zones); self.assertIn('zone=tn_agg:10m rate=20r/s;',zones)
            for zone in set(re.findall(r'zone=(\w+)',routes))|set(re.findall(r'limit_conn (\w+)',routes)):
                self.assertIn(f'zone={zone}:',zones)
            with self.assertRaises(SystemExit), patch('sys.stderr'): public_routes.main([str(gen),'--hostname','pos.staging.unicity.network'])   # never overwrites
    def test_wallet_rpc_url_binds_the_generation_chain_id(self):
        origin = 'https://pos.example.org'
        for url in (origin, origin + '/', origin + '/rpc', origin + '/rpc/70'):
            self.assertEqual(generate.wallet_rpc_url(url, 70), origin + '/rpc/70')
        self.assertEqual(generate.wallet_rpc_url(origin + '/rpc', 71), origin + '/rpc/71')
        for url in (origin + '/rpc/71', origin + '/rpc?x=y', 'https://name@pos.example.org', '/rpc'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                generate.wallet_rpc_url(url, 70)
    def test_release_stages_only_manifest_regular_files(self):
        import hashlib
        import public_routes
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source = base / 'source'
            (source / 'seed').mkdir(parents=True)
            (source / 'seed/manifest.json').write_bytes(b'{}')
            (source / 'private').write_bytes(b'not public')
            digest = hashlib.sha256(b'{}').hexdigest()
            sums = source / 'SHA256SUMS'
            sums.write_text(f'{digest}  seed/manifest.json\n')
            previous = os.umask(0o077)
            try:
                public_routes.stage_release(source, base / 'staged')
            finally:
                os.umask(previous)
            self.assertEqual((base / 'staged/seed/manifest.json').read_bytes(), b'{}')
            self.assertEqual((base / 'staged/SHA256SUMS').read_text(), sums.read_text())
            self.assertFalse((base / 'staged/private').exists())
            for directory in ('staged', 'staged/seed'):
                self.assertEqual((base / directory).stat().st_mode & 0o777, 0o755)
            for file in ('staged/SHA256SUMS', 'staged/seed/manifest.json'):
                self.assertEqual((base / file).stat().st_mode & 0o777, 0o644)
            (source / 'link').symlink_to('seed', target_is_directory=True)
            (source / 'file-link').symlink_to('seed/manifest.json')
            for path in ('../source/seed/manifest.json', 'link/manifest.json', 'file-link', 'seed', 'private'):
                with self.subTest(path=path):
                    sums.write_text(f'{digest}  {path}\n')
                    with self.assertRaises((ValueError, OSError)):
                        public_routes.stage_release(source, base / 'rejected')
                    self.assertFalse((base / 'rejected').exists())
    def test_release_stages_the_validator_bundle_for_its_own_chain(self):
        import hashlib
        import public_routes

        def seal(directory, files):
            sums = ''.join(f'{hashlib.sha256((directory / name).read_bytes()).hexdigest()}  {name}\n'
                           for name in sorted(files))
            (directory / 'SHA256SUMS').write_text(sums)
            return hashlib.sha256(sums.encode()).hexdigest()

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source = base / 'source'
            bundle = source / 'validator-container'
            bundle.mkdir(parents=True)
            genesis = '0x' + '1' * 64
            (source / 'manifest.json').write_text(json.dumps({'chain_id': 123, 'genesis_hash': genesis}))
            core_digest = seal(source, ['manifest.json'])
            files = {'load.py', 'manifest.json', 'handoff-ubft', 'validator-image.tar.gz',
                     'root-peers.txt', 'shard-peers.txt'}
            for name in files:
                (bundle / name).write_text(name)
            (bundle / 'private').write_text('not a release file')
            manifest = {'chainId': 123, 'genesisHash': genesis, 'sourceReleaseSha256': core_digest}
            (bundle / 'manifest.json').write_text(json.dumps(manifest))
            seal(bundle, files)
            public_routes.stage_release(source, base / 'staged')
            self.assertEqual({file.name for file in (base / 'staged/validator-container').iterdir()},
                             files | {'SHA256SUMS'})
            for field, value in (('chainId', 124), ('genesisHash', '0x' + '2' * 64),
                                 ('sourceReleaseSha256', '3' * 64)):
                with self.subTest(field=field):
                    (bundle / 'manifest.json').write_text(json.dumps({**manifest, field: value}))
                    seal(bundle, files)
                    with self.assertRaisesRegex(ValueError, 'another release'):
                        public_routes.stage_release(source, base / 'rejected')
                    self.assertFalse((base / 'rejected').exists())
            seal(bundle, files | {'private'})
            with self.assertRaisesRegex(ValueError, 'unexpected validator bundle files'):
                public_routes.stage_release(source, base / 'rejected')
            self.assertFalse((base / 'rejected').exists())

    def test_public_routes_retries_after_failed_release_under_restrictive_umask(self):
        import hashlib
        import public_routes
        with tempfile.TemporaryDirectory() as tmp:
            gen = self.generation(tmp)
            source = Path(tmp) / 'source'
            (source / 'seed').mkdir(parents=True)
            artifact = b'{}'
            (source / 'seed/manifest.json').write_bytes(artifact)
            sums = source / 'SHA256SUMS'
            sums.write_text(f'{"0" * 64}  seed/manifest.json\n')
            out = Path(tmp) / 'public'
            args = [str(gen), '--hostname', 'pos.example.org', '--out', str(out),
                    '--release-source', str(source)]
            previous = os.umask(0o077)
            try:
                with self.assertRaises(SystemExit), patch('sys.stderr') as err:
                    public_routes.main(args)
                self.assertIn('checksum mismatch', ''.join(call.args[0] for call in err.write.call_args_list))
                self.assertFalse(out.exists())
                sums.write_text(f'{hashlib.sha256(artifact).hexdigest()}  seed/manifest.json\n')
                with patch('builtins.print'):
                    public_routes.main(args)
            finally:
                os.umask(previous)
            for name in ('.', 'release', 'release/seed'):
                self.assertEqual((out / name).stat().st_mode & 0o777, 0o755, name)
            for name in ('release/SHA256SUMS', 'release/seed/manifest.json'):
                self.assertEqual((out / name).stat().st_mode & 0o777, 0o644, name)
            self.assertTrue((out / 'nginx/routes.conf').is_file())

    def test_public_routes_web_root_and_bad_input(self):
        import public_routes
        with tempfile.TemporaryDirectory() as tmp:
            gen=self.generation(tmp)
            with patch('builtins.print'): public_routes.main([str(gen),'--hostname','pos.example.org','--web-root','/srv/www/'])
            routes=(gen/'public/nginx/routes.conf').read_text()
            self.assertIn('alias /srv/www/demo/;',routes)
            self.assertIn('alias /srv/www/release/;',routes)
            for args in (['--hostname','Pos.Example.org'],['--hostname','x;y'],['--hostname','a.org','--web-root','rel/dir'],['--hostname','a.org','--web-root','/a b'],['--hostname','a.org','--web-root','/a/../b']):
                with self.assertRaises(SystemExit,msg=args), patch('sys.stderr'): public_routes.main([str(gen),*args,'--out',str(Path(tmp)/'o')])
            bad=json.loads((gen/'compose.yaml').read_text()); bad['services']['rpc']['ports']=['0.0.0.0:8545:8545']
            with self.assertRaises(SystemExit): public_routes.loopback_port(bad,'rpc',8545)
class RootCpus(unittest.TestCase):
    """The roots' CPU quota (staging slowdown, 2026-11-13): 2 by default, an option, and the only service it changes."""
    def topo(self,**kw):
        images={'node':'sha256:'+'1'*64,'rpc':'sha256:'+'2'*64,'guard':'sha256:'+'3'*64,'signer':'sha256:'+'4'*64}
        with tempfile.TemporaryDirectory() as d:
            return generate.topology(Path(d),4,{'root':['r%d'%i for i in range(4)],'evm':['e%d'%i for i in range(4)]},images,'captcha',**kw)
    def test_roots_get_two_cpus_by_default_and_the_option(self):
        base,custom=self.topo(),self.topo(root_cpus=3.5)
        for i in range(1,5):
            self.assertEqual(base['services'][f'root{i}']['cpus'],2.0)
            self.assertEqual(custom['services'][f'root{i}']['cpus'],3.5)
        for name,svc in base['services'].items():
            if not name.startswith('root'): self.assertEqual(svc['cpus'],custom['services'][name]['cpus'],name)
        self.assertEqual(base['services']['shard1']['cpus'],1.5)
    def test_the_generator_refuses_an_out_of_range_quota_before_any_key(self):
        for bad in ('0.1','9'):
            done=subprocess.run([sys.executable,str(Path(__file__).parent/'generate.py'),'--out','/nonexistent/tn-x','--validators','4','--ubft','x','--keygen','x','--b1genesis','x',
                '--images','x','--captcha-sitekey','a','--captcha-secret-file','x','--first-generation','--root-cpus',bad],text=True,capture_output=True)
            self.assertEqual(done.returncode,2,bad); self.assertIn('--root-cpus',done.stderr)



class PosReadiness(unittest.TestCase):
    def test_revision5_submits_a_verified_quorum_while_one_member_is_silent(self):
        import rehearse

        with tempfile.TemporaryDirectory() as tmp:
            run = rehearse.Rehearsal.__new__(rehearse.Rehearsal)
            run.gen = Path(tmp)
            run.evidence = run.gen / 'evidence'
            run.evidence.mkdir()
            run.n, run.target, run.joiners = 4, 2, set()
            run.ubft = run.gen / 'ubft'
            run.manifest = {'utb': {'protocol_revision': 5, 'protocol_config_id': 'selected'}}
            messages = []
            run.say = messages.append
            run.keep_redacted = lambda path, text: path.write_text(text)
            network = run.gen / 'network'
            work = network / 'handoff'
            work.mkdir(parents=True)
            for name in ('trust-base-epoch2.json', 'published-assignment.json'):
                (work / name).write_text('{}')
            (network / 'trust-base.json').write_text(json.dumps({'rootNodes': [
                {'nodeId': f'root{i}', 'stake': 1} for i in range(1, 5)], 'quorumThreshold': 3}))
            (network / 'genesis.json').write_text(json.dumps({'alloc': {run.REGISTRY: {'code': '0x00'}}}))
            silent = threading.Event()
            submitted = threading.Event()
            checked = []
            intents = []
            endorsements = []
            plan = b'{"Attempt":1,"Body":"YQ=="}'

            def execute(service, *args, **options):
                if 'q3-readiness' in args:
                    if service == 'root4':
                        silent.set()
                        if not submitted.wait(10):
                            raise rehearse.Failure('silent member was waited on')
                        raise rehearse.Failure('silent member produced no receipt')
                    # The executor may cancel queued work as soon as the quorum forms.
                    # Make the silent probe in flight before any receipt can finish.
                    if not silent.wait(10):
                        raise AssertionError('the silent probe never started')
                    return json.dumps({'nodeId': service})
                if args[0] == 'cat':
                    return b'{"signingScheme":2}' if args[-1].endswith('/config.json') else b'candidate'

            class Transport:
                entities = [1, 2, 3, 4]

                def root_node_id(self, i):
                    return f'root{i}'

                def post(self, i, path, body):
                    if i == 4:
                        if path.endswith('/endorse'):
                            raise AssertionError('the wrapper tried to endorse from the unavailable incumbent')
                        raise handoff_ops.HandoffError('root4 is down')
                    if path.endswith('/context'):
                        return 200, b'{"network":3,"predecessor":"00","attempt":1}'
                    if path.endswith('/plan'):
                        ready = set(json.loads(body))
                        checked.append(ready)
                        # The root accepts only once the collected receipts also meet the shard threshold.
                        if ready == {'root1', 'root2', 'root3'}:
                            return 200, plan
                        return 422, b'q3format: readiness quorum not reached'
                    if path.endswith('/intent'):
                        intents.append(body)
                        submitted.set()
                    if path.endswith('/endorse'):
                        endorsements.append((i, body))
                    return 200, b'{}'

            def request(_ubft, _out, _trust, _assignment, receipts):
                return json.dumps([json.loads(Path(p).read_text())['nodeId'] for p in receipts.split(',')]).encode()

            try:
                with patch.object(run, 'exec_in', side_effect=execute), patch.object(run, 'call', return_value={'hash': '0x01'}), \
                        patch.object(handoff_ops, 'load_compose'), patch.object(operator_rpc, 'common_urls', return_value=('root', 'shard')), \
                        patch.object(handoff_ops, 'proposal_transport', return_value=Transport()), patch.object(handoff_ops, 'build_request', side_effect=request), \
                        patch.object(handoff_ops, 'Wrapper', wraps=handoff_ops.Wrapper) as wrapper:
                    run.pos_propose()
            finally:
                submitted.set()
            self.assertTrue(silent.is_set())
            self.assertEqual(wrapper.call_args.kwargs['prepare_timeout'], 180)
            self.assertEqual(list(map(len, checked)), [1, 2, 3])
            self.assertEqual(intents, [plan] * 2)
            self.assertEqual(sorted(endorsements), [(i, plan) for i in (1, 2, 3)])
            self.assertTrue(any('Missing: root4' in line for line in messages))
            self.assertIn('  incumbents that did not answer: root4', messages)
            self.assertEqual(sorted(p.name for p in run.evh().glob('receipt-*.json')), ['receipt-1.json', 'receipt-2.json', 'receipt-3.json'])


class PosInstallAfterAnInProcessSwitch(unittest.TestCase):
    """bft-core#1086: the rehearsal's pos-install restarts only the roots that did not switch into the epoch in process, after the check that each of those holds
    no certificate of the epoch; a switched root (q3/status: the switch published Running or Following in it) is installed and is neither checked nor restarted."""

    class Stop(Exception):
        pass

    def run_install(self, statuses, signers):
        import rehearse
        gen = Path(tempfile.mkdtemp()).resolve() / 'tn-install'
        gen.mkdir()
        (gen / 'compose.yaml').write_text(json.dumps({'name': 'tn-install', 'services': {}}))
        (gen / 'network' / 'handoff').mkdir(parents=True)
        (gen / 'network' / 'handoff' / 'v3-body-id.txt').write_text('ab' * 32)
        asked, restarted = [], []

        class Transport:
            def post(self, i, path, body):
                if path == '/api/v1/q3/status':
                    s = statuses[i]
                    return (503, b'') if s is None else (200, json.dumps(s).encode())
                asked.append(i)
                return (200, json.dumps({'epoch': signers[i]}).encode())

        class Fake(rehearse.Rehearsal):
            def __init__(self):
                self.n, self.gen, self.target, self.joiners = len(statuses), gen, 2, set()
                self.manifest = {}
            def say(self, *a): pass
            def expect(self, ok, what, detail=''):
                if not ok: raise rehearse.Failure(what)

        def run(cmd, **k):
            if 'stop' in cmd:
                restarted.append(cmd[-1])
                raise self.Stop()   # the restarts are not under test
            services = {f'root{i}': {'entrypoint': ['ubft', 'root-node', 'run', handoff.FLAG, '2']} for i in statuses}
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({'services': services}))
        with unittest.mock.patch.object(handoff_ops, 'DockerTransport', lambda gen: Transport()), \
                unittest.mock.patch.object(handoff_ops, 'load_compose', return_value={'services': {}}), \
                unittest.mock.patch.object(handoff_ops, 'compose_files', return_value=[]), \
                unittest.mock.patch.object(handoff, 'install_override', return_value={}), \
                unittest.mock.patch.object(handoff, 'SWITCH_WAIT_SECONDS', 0), unittest.mock.patch('subprocess.run', side_effect=run):
            try:
                Fake().pos_install()
            except self.Stop:
                pass
        return asked, restarted

    def test_switched_roots_are_not_restarted(self):
        published = {'activeEpoch': 2, 'switch': {'phase': 'running', 'epoch': 2, 'target': 2}}
        statuses = {1: published, 2: published, 3: published, 4: {'activeEpoch': 1, 'switch': {'phase': 'running', 'epoch': 1, 'declined': 2}}}
        asked, restarted = self.run_install(statuses, {1: None, 2: None, 3: None, 4: 1})
        self.assertEqual(asked, [4], 'only the root to restart is checked for a certificate of the epoch (a switched one answers 422)')
        self.assertEqual(restarted, ['root4'])

    def test_an_older_image_or_a_faulted_switch_is_restarted_after_the_check(self):
        import rehearse
        statuses = {1: {'activeEpoch': 1}, 2: {'activeEpoch': 2, 'switch': {'phase': 'faulted', 'epoch': 1, 'target': 2}}}
        asked, restarted = self.run_install(statuses, {1: 1, 2: 1})
        self.assertEqual(asked, [1, 2])
        self.assertEqual(restarted, ['root1'])
        with self.assertRaises(rehearse.Failure):
            self.run_install({1: {'activeEpoch': 1}}, {1: 2})   # a certificate of the epoch before the restart: the barrier fails



class PosAbort(unittest.TestCase):
    record = '0x' + 'ab' * 32

    def setUp(self):
        self.gen = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve() / 'tn-abort-fixture'
        self.gen.mkdir()
        self.manifest = {'utb': {'protocol_revision': 5, 'protocol_config_id': 'selected'}, 'pos': {'owner_keys': 'unused'}}
        generate.write(self.gen / 'manifest.json', self.manifest)
        network = self.gen / 'network'
        network.mkdir()
        generate.write(network / 'trust-base.json', {'epoch': 1, 'rootNodes': [
            {'nodeId': f'id{i}', 'stake': weight} for i, weight in enumerate((3, 2, 2, 1), 1)], 'quorumThreshold': 6})
        generate.write(network / 'pos-deployment.json', {'election': 'fixture'})
        services = {'rpc': {'image': 'fixture'}}
        for i in range(1, 5):
            root = self.gen / f'validator{i}' / 'root'
            root.mkdir(parents=True)
            generate.write(root / 'node-info.json', {'nodeId': f'id{i}'})
            (root.parent / 'auth').mkdir()
            services[f'pod{i}'] = {}
            for role, port in (('root', operator_rpc.ROOT_PORT), ('shard', operator_rpc.SHARD_PORT)):
                services[f'{role}{i}'] = {'entrypoint': ['--rpc-server-address', operator_rpc.listen(operator_rpc.DEFAULT_BIND, port)]}
        generate.write(self.gen / 'compose.yaml', {'name': 'tn-abort-fixture', 'services': services})
        self.commands = []
        self.transport = handoff_ops.DockerTransport(self.gen)

    def abort_response(self, command, **kwargs):
        i = int(command[command.index('-T') + 1].removeprefix('root'))
        self.commands.append(i)
        self.assertIn('abort', command)
        if i == 4:
            return subprocess.CompletedProcess(command, 1, '', 'root4 is not running\n')
        prefix = 'Abort already committed: record' if i == 1 else 'committed Abort record'
        return subprocess.CompletedProcess(command, 0, f'{prefix} {self.record} ordered at round 12; committed root block xyz at round 13\n', '')

    def stub_abort_exec(self, response):
        def launch(command, **kwargs):
            done = response(command)
            return unittest.mock.Mock(returncode=done.returncode, communicate=unittest.mock.Mock(return_value=(done.stdout, done.stderr)))
        return launch

    def test_abort_cli_needs_a_matching_weighted_quorum(self):
        def conflicting_response(command, **kwargs):
            done = self.abort_response(command, **kwargs)
            if 'root3' in command:
                done.stdout = done.stdout.replace(self.record, '0x' + 'cd' * 32)
            if 'root4' in command:
                # Even making that record appear in stdout does not count a failed command.
                done.stdout = f'committed Abort record {self.record} ordered at round 12;\n'
            return done

        args = ['handoff_ops.py', 'abort', str(self.gen), '--', '--old-epoch=1']
        for response, code in ((self.abort_response, 0), (conflicting_response, 1)):
            output = io.StringIO()
            with self.subTest(code=code), patch.object(sys, 'argv', args), patch('subprocess.Popen', side_effect=self.stub_abort_exec(response)), \
                    patch.object(handoff_ops, 'kill_abort_exec'), redirect_stdout(output):
                with self.assertRaises(SystemExit) as stopped:
                    handoff_ops.main()
                self.assertEqual(stopped.exception.code, code)
                self.assertEqual(sorted(self.commands), [1, 2, 3, 4])
                self.commands.clear()
                if code == 0:
                    self.assertIn('roots without a matching Abort confirmation: root4', output.getvalue())

    def test_abort_takes_ready_results_before_a_straggler(self):
        output = []
        slow = [sys.executable, '-c', 'import time; time.sleep(20)']
        ready = [sys.executable, '-c', f'print("committed Abort record {self.record} ordered at round 12;")']
        # abort_commands now returns ready-to-run calls (argv, env): the stub keeps that shape
        calls = {i: (cmd, {'PATH': '/usr/bin'}) for i, cmd in {1: slow, 2: ready, 3: ready}.items()}
        with patch.object(handoff_ops, 'abort_commands', return_value=calls):
            record, roots = handoff_ops.run_abort(self.gen, [], {1: 1, 2: 2, 3: 2}, 4, output.append, exec_timeout=5)
        self.assertEqual((record, roots), (self.record, [2, 3]))
        self.assertIn('root1: stopped waiting for Abort confirmation', output)
        self.assertFalse(any('timed out' in line for line in output))

    def test_abort_exec_deadline_applies_without_a_quorum(self):
        slow = [sys.executable, '-c', 'import time; time.sleep(20)']
        output = []
        with patch.object(handoff_ops, 'abort_commands', return_value={1: (slow, {'PATH': '/usr/bin'})}):
            self.assertEqual(handoff_ops.run_abort(self.gen, [], {1: 1}, 1, output.append, exec_timeout=0.1), (None, []))
        self.assertIn('entity 1 (root1): Docker exec timed out after 0.1 s', output)

    def test_pos_abort_prepares_the_next_attempt_with_root_four_offline(self):
        import rehearse

        run = rehearse.Rehearsal.__new__(rehearse.Rehearsal)
        run.gen, run.manifest = self.gen, self.manifest
        run.n, run.target, run.joiners = 4, 2, set()
        run.evidence = self.gen / 'evidence'
        run.evidence.mkdir()
        messages, assembled, signed, probed = [], [], [], []
        run.say = messages.append
        run.keep_redacted = lambda path, text: path.write_text(text)
        plan = b'{"Attempt":1,"Body":"YQ=="}'
        run.pos_candidate = lambda transport: (None, None, b'request', plan)

        def post(i, path, body, **kwargs):
            if i == 4:
                self.assertTrue(path.endswith('/intent'), path)
                raise handoff_ops.HandoffError('root4 is offline')
            if path.endswith('/evm-assignment/context'):
                return 200, json.dumps({'network': 3, 'attempt': 1, 'predecessor': '01' * 32}).encode()
            if path.endswith('/signers'):
                return 200, b'{"epoch":1,"quorum":true}'
            self.assertTrue(path.endswith(('/intent', '/endorse')), path)
            return 204, b''

        # The receipt proves advancement even if a subsequent latest head read would still return 0x1.
        rpc = {'eth_blockNumber': iter(('0x1', '0x1')), 'eth_getTransactionCount': iter(('0x0',)), 'eth_gasPrice': iter(('0x1',)),
               'eth_sendRawTransaction': iter(('tx',)), 'eth_getTransactionReceipt': iter((None, {'status': '0x1', 'blockNumber': '0x2'}))}
        run.call = lambda method, *args: next(rpc[method])
        run.funder_address = lambda: 'sender'
        run.raw_tx = lambda *args: 'raw-tx'
        run.compose = lambda *args: 'root1 root2 root3 ureth1 authority1 authority2 authority3 authority4'
        run.view_text = lambda *args: 'reserved-result'
        run.entity_ids = lambda: [(f'id{i}', f'evm{i}') for i in range(1, 5)]
        run.next_trust_base = lambda result=None: (self.gen / 'network/handoff/trust-base-epoch2.json').write_text('{}')

        def build_assignment(tag, work, result, ids, reserved, evm_pops=None, *, root):
            self.assertEqual(root, 'root1')
            proposal = work / f'{tag}-proposal'
            proposal.mkdir()
            (proposal / 'attempt.txt').write_text('2')
            assignment = work / f'{tag}-assignment.json'
            assignment.write_text('{}')
            return assignment, proposal, work / 'context.json'

        def host_ubft(*args):
            args[args.index('--out') + 1].write_text('{}')
            if args[1] == 'assemble':
                assembled.append(args[args.index('--attempt') + 1])

        def exec_in(service, *args):
            if 'sign-pop' in args:
                signed.append((service, args[args.index('--attempt') + 1]))
                (self.gen / f'validator{service[-1]}/auth/evmpop.json').write_text('{}')
            elif 'q3-candidate' in args:
                probed.append(service)
                self.assertTrue((self.gen / 'network/handoff/published-assignment.json').is_file())
            elif args[0] == 'ls':
                return 'candidate.cbor'

        run.build_assignment, run.host_ubft, run.exec_in = build_assignment, host_ubft, exec_in
        self.transport.post = post
        with patch.object(handoff_ops, 'proposal_transport', return_value=self.transport), \
                patch('subprocess.Popen', side_effect=self.stub_abort_exec(self.abort_response)), patch.object(handoff_ops, 'kill_abort_exec'), \
                patch.object(rehearse.time, 'sleep'), patch.object(rehearse.os, 'chown'):
            run.pos_abort()
        self.assertEqual(sorted(self.commands), [1, 2, 3, 4])
        self.assertEqual(signed, [(f'authority{i}', '2') for i in range(1, 5)])
        self.assertEqual(assembled, ['2'])
        self.assertEqual(probed, ['root1'])
        self.assertIn('  roots without a matching Abort confirmation: root4', messages)


class PosTooLateAfterAnInProcessSwitch(unittest.TestCase):
    """bft-core#1095: pos-too-late after the commit. A root that switched into the epoch at its commit certifies it and the Abort does not move it; a root that did not
    switch still certifies the old epoch, before and after; a root read mid-switch is not taken for either."""

    def run_too_late(self, statuses, signers, after_signers=None):
        import rehearse
        gen = Path(tempfile.mkdtemp())
        phase = {'after': False}

        class Transport:
            def post(self, i, path, body):
                if path == '/api/v1/q3/status':
                    s = statuses[i]
                    if isinstance(s, list):   # answers in turn, the last one repeating
                        s = s.pop(0) if len(s) > 1 else s[0]
                    return (503, b'') if s is None else (200, json.dumps(s).encode())
                epochs = after_signers if (phase['after'] and after_signers) else signers
                return (422, b'{}') if epochs[i] is None else (200, json.dumps({'epoch': epochs[i]}).encode())

        class Fake(rehearse.Rehearsal):
            def __init__(self):
                self.n, self.gen, self.target, self.joiners = len(statuses), gen, 2, set()
                self.committed_target = {'network': 3, 'oldEpoch': 1, 'predecessorBodyId': '0x' + '11' * 32, 'attempt': 1, 'nextBodyId': '0x' + '22' * 32}
            def say(self, *a): pass
            def evh(self): return gen
            def keep_redacted(self, path, text): path.write_text(text)
            def expect(self, ok, what, detail=''):
                if not ok: raise rehearse.Failure(f'{what}: {detail}')

        out = ''.join(f'entity {i}: exit 1\ntoo late: matching handoff H is committed as record 0xab at round 7; Abort was not ordered\n' for i in statuses)

        def run(cmd, **k):
            phase['after'] = True
            return unittest.mock.Mock(returncode=1, stdout=out, stderr='')
        with unittest.mock.patch.object(handoff_ops, 'DockerTransport', lambda gen: Transport()), \
                unittest.mock.patch.object(handoff, 'SWITCH_WAIT_SECONDS', 0), unittest.mock.patch('subprocess.run', side_effect=run), \
                unittest.mock.patch.object(rehearse.time, 'sleep'):
            Fake().pos_too_late()

    published = {'activeEpoch': 2, 'switch': {'phase': 'running', 'epoch': 2, 'target': 2}}

    def test_every_root_switched_at_the_commit(self):
        self.run_too_late({i: self.published for i in (1, 2, 3, 4)}, {1: None, 2: None, 3: 2, 4: 2})   # the raw signers mid-switch do not matter

    def test_a_root_that_did_not_switch_stays_in_the_old_epoch(self):
        import rehearse
        statuses = {1: {'activeEpoch': 1}, 2: self.published}
        self.run_too_late(statuses, {1: 1, 2: None})
        with self.assertRaises(rehearse.Failure):
            self.run_too_late(statuses, {1: 1, 2: None}, after_signers={1: 2, 2: None})   # it moved during the Abort
        with self.assertRaises(rehearse.Failure):
            self.run_too_late(statuses, {1: 2, 2: None})   # it had installed the epoch without a switch

    def test_a_restarted_root_is_not_taken_for_a_switched_one(self):
        import rehearse
        restarted = {'activeEpoch': 2, 'switch': {'phase': 'running', 'epoch': 2}}   # Running in the epoch with no switch target: installed by a restart
        with self.assertRaises(rehearse.Failure) as raised:
            self.run_too_late({1: restarted, 2: self.published}, {1: 2, 2: None})
        self.assertIn('installed nothing', str(raised.exception), 'it gets the certificate check, which a root already in the epoch fails')

    def test_a_switched_root_that_stops_answering_fails(self):
        import rehearse
        # the first two answers are switched_roots' (handoff.awaits_switch, then handoff.switched_in_process): the root has switched; then it stops answering
        for name, answers in (('unavailable before and after', [self.published, self.published, None]),
                              ('unavailable before, good after', [self.published, self.published] + [None] * 10 + [self.published])):
            with self.assertRaises(rehearse.Failure, msg=name) as raised:
                self.run_too_late({1: list(answers), 2: self.published}, {1: None, 2: None})
            self.assertIn('reports its switch into epoch 2 published', str(raised.exception), name)


class RootKeyIsolation(unittest.TestCase):
    """#1297 (astra): a root key signs one root history only. A generation records its root keys and publishes the retired ones of the earlier
    histories it was generated against; generation, joiners, enrollment and rotation refuse a retired key."""
    K1 = '0x02' + '11' * 32
    K2 = '0x03' + '22' * 32
    K3 = '0x02' + '33' * 32

    def generation(self, tmp, name, keys, published=()):
        g = Path(tmp) / name
        (g / 'network').mkdir(parents=True)
        (g / 'manifest.json').write_text(json.dumps({'generation': name, 'root_signing_keys': root_keys.manifest_entries([f'n{i}' for i in range(len(keys))], keys)}))
        root_keys.write(g / 'network', set(published))
        return g

    def test_the_key_hash_is_custody_s_root_key_hash(self):
        import evm_keys
        self.assertEqual(root_keys.key_hash(self.K1), '0x' + evm_keys.keccak256(bytes.fromhex(self.K1[2:])).hex())
        with self.assertRaises(ValueError):
            root_keys.key_hash('0x04' + '11' * 32)

    def test_prior_generations_name_their_keys_and_their_published_lists(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = self.generation(tmp, 'tn-1', [self.K1], published=[root_keys.key_hash(self.K3)])
            want = {root_keys.key_hash(self.K1), root_keys.key_hash(self.K3)}
            self.assertEqual(root_keys.load(old), want)
            self.assertEqual(root_keys.load(old / 'manifest.json'), want)
            self.assertEqual(root_keys.load(old / 'network' / root_keys.FILE), {root_keys.key_hash(self.K3)})
            root_keys.check_fresh([self.K2], want, 'generate')
            with self.assertRaises(root_keys.RetiredKeyError) as e:
                root_keys.check_fresh([self.K2, self.K3], want, 'generate')
            self.assertIn(root_keys.key_hash(self.K3), str(e.exception))
            # a manifest from before the list (no root keys) is refused, never read as "nothing retired"
            keyless = Path(tmp) / 'keyless.json'
            keyless.write_text(json.dumps({'generation': 'tn-0'}))
            with self.assertRaises(root_keys.RetiredKeyError):
                root_keys.load(keyless)

    def test_joiners_refuse_a_retired_or_genesis_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            gen = self.generation(tmp, 'tn-2', [self.K2], published=[root_keys.key_hash(self.K1)])
            root_keys.check_generation(gen, self.K3, 'joiner')
            for key in (self.K1, self.K2):
                with self.assertRaises(root_keys.RetiredKeyError):
                    root_keys.check_generation(gen, key, 'joiner')
            self.assertEqual(root_keys.published(Path(tmp) / 'none'), set())

    def history(self, tmp, epochs):
        h = Path(tmp) / 'prior-utb-keys.json'
        h.write_text(json.dumps({'format': root_keys.HISTORY_FORMAT, 'networkId': 3, 'genesisId': '0x' + '00' * 32, 'tipId': '0x' + '00' * 32,
                                 'epochs': [{'epoch': e, 'keys': keys} for e, keys in epochs]}))
        return h

    def test_keys_that_joined_or_rotated_during_the_prior_generation_are_retired_by_default(self):
        """Generation k: genesis K1, K2; epoch 3 rotates K1 to K3; epoch 4 a joiner with K4. Its manifest names only K1, K2. Generation k+1 is generated
        against k's verified UTB history: K3 and K4 are refused by generate, by the joiner tooling, and land in the shipped list `ubft validator`
        apply/rotate read by default."""
        K4 = '0x03' + '44' * 32
        with tempfile.TemporaryDirectory() as tmp:
            prior = self.generation(tmp, 'tn-k', [self.K1, self.K2])
            hist = self.history(tmp, [(1, [self.K1, self.K2]), (2, [self.K1, self.K2]), (3, [self.K3, self.K2]), (4, [self.K3, self.K2, K4])])
            self.assertTrue(root_keys.is_history(hist))
            self.assertFalse(root_keys.is_history(prior / 'manifest.json'))
            self.assertEqual(root_keys.load(prior), {root_keys.key_hash(self.K1), root_keys.key_hash(self.K2)}, 'the manifest alone misses later keys')
            retired = root_keys.load(hist) | root_keys.load(prior)
            for key in (self.K3, K4):
                with self.assertRaises(root_keys.RetiredKeyError):
                    root_keys.check_fresh([key], retired, 'generate')
            nxt = self.generation(tmp, 'tn-k1', ['0x02' + '55' * 32], published=retired)
            for key in (self.K3, K4):
                with self.assertRaises(root_keys.RetiredKeyError):
                    root_keys.check_generation(nxt, key, 'joiner')
            # the release ships network/retired-root-keys.json as release/retired-root-keys.json: the list `ubft validator` reads by default
            self.assertTrue({root_keys.key_hash(self.K3), root_keys.key_hash(K4)} <= root_keys.read_list(nxt / 'network' / root_keys.FILE))
            with self.assertRaises(root_keys.RetiredKeyError):
                root_keys.load(self.history(tmp, [(1, [])]))

    def test_generate_needs_the_prior_history_or_an_explicit_first_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = [sys.executable, str(generate.HERE / 'generate.py'), '--out', '/nonexistent/tn-x', '--validators', '4', '--ubft', 'x', '--keygen', 'x',
                    '--b1genesis', 'x', '--images', str(Path(tmp) / 'no-images.json'), '--captcha-sitekey', 'a', '--captcha-secret-file', 'x']
            prior = self.generation(tmp, 'tn-k', [self.K1])
            hist = self.history(tmp, [(1, [self.K1])])
            for extra, want in (([], 'needs the prior generation'), (['--prior-generation', str(prior)], 'needs the prior generation'),
                                (['--first-generation', '--prior-generation', str(hist)], 'contradict')):
                done = subprocess.run(base + extra, text=True, capture_output=True)
                self.assertEqual(done.returncode, 2, extra)
                self.assertIn(want, done.stderr, extra)
            for extra in (['--first-generation'], ['--prior-generation', str(hist), '--prior-generation', str(prior)]):
                done = subprocess.run(base + extra, text=True, capture_output=True)
                self.assertNotIn('prior generation', done.stderr, extra)   # past the inventory check (it fails later, on the missing image records)

    def test_the_generator_reads_the_prior_histories_before_any_key_and_records_and_publishes(self):
        source = (generate.HERE / 'generate.py').read_text().split('def main')[1]
        node_init = source.index("'init','--home'")
        trust_base = source.index("cli('trust-base','generate'")
        self.assertLess(source.index('retired|=root_keys.load(prior)'), node_init)
        self.assertLess(source.index('public_keys = root_keys.public_generation_hashes('), node_init)
        self.assertLess(source.index("root_keys.check_fresh(root_signing, retired, 'generate')"), trust_base)
        self.assertLess(source.index("root_keys.check_fresh(root_signing, public_keys,"), trust_base)
        self.assertIn("root_keys.write(out/'network',retired | public_keys)", source)
        self.assertIn("root_identities = root_keys.manifest_entries(roots, root_signing)", source)
        self.assertIn("'root_signing_keys':root_identities", source)
        for name in ('joiner.py', 'pos_join.py', 'remote_joiner.py'):
            self.assertIn('root_keys.check_', (generate.HERE / name).read_text(), name)

if __name__=='__main__': unittest.main()
