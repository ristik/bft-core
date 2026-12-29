#!/usr/bin/env python3
"""Offline ceremony/Compose checks with fixture IDs, explicitly NOT a live cluster."""
import compose_guard
import generate
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import ubft_flags   # noqa: E402  every flag a generated compose file passes ubft must be one the pinned ubft accepts (bft-core#1075)
import utb_protocol  # noqa: E402
from ci_images import pull_pinned_image  # noqa: E402

HERE=Path(__file__).resolve().parent
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--ubft',required=True,type=Path)
p.add_argument('--keygen',required=True,type=Path)
p.add_argument('--b1genesis',required=True,type=Path)
p.add_argument('--check-prometheus',action='store_true')
p.add_argument('--pos-contracts',type=Path,help='a clean unicity-pos-contracts checkout at the pin (forge on PATH): also generate and probe the proof-of-stake profile')
p.add_argument('--vr-fresh-measurement',type=Path,help='independently recorded sixteen-seat hook measurement')
p.add_argument('--aggregator',type=Path,help='CI native nonempty-batch certification probe')
p.add_argument('--aggregator-proof',action='store_true',help='also run the native probe with consistency proofs on the UTB fixture')
p.add_argument('--generation',type=Path,help='check the shipped files and Compose of an existing VR generation')
p.add_argument('--governed-genesis', action='store_true', help='check the governed VR ceremony')
p.add_argument('--quality-profile', type=int, choices=(1,), help='testnet profile for the VR ceremony')
a=p.parse_args()
if a.aggregator_proof and (not a.aggregator or a.generation):
    p.error('--aggregator-proof requires --aggregator and a fresh fixture')
if (a.pos_contracts is None) != (a.vr_fresh_measurement is None):
    p.error('--pos-contracts and --vr-fresh-measurement are required together')
if a.pos_contracts and (not a.governed_genesis or not a.quality_profile):
    p.error(utb_protocol.QUALITY_REQUIRED)
if (a.governed_genesis or a.quality_profile) and (not a.pos_contracts or a.generation):
    p.error('governed ceremony flags require the offline VR fixture inputs')

def paced(generation, manifest, block, *, minimum_s):
    """Check the fixture's certified minimum in the manifest and the committed shard configuration."""
    evm = dict(manifest['evm_block'])
    certification = evm.pop('certification')
    assert evm == block
    assert certification == {'policy': 'v1', 'minimum_ms': minimum_s * 1000, 'ubft_revision': manifest['artifacts']['sources']['bft'],
                             'shard_image': manifest['artifacts']['images']['node']}
    pdr = json.loads((generation/'network/full-shard-conf.json').read_text())
    assert pdr['partitionParams']['min_certified_block_interval'] == f'{minimum_s}s'
    assert manifest['nb2'] == {'seal_spacing_blocks': 11}

def network_ok(generation, compose, manifest):
    if 'network_id' not in manifest:
        return  # releases from before the allocated private network IDs
    network = manifest['network_id']
    net = generation / 'network'
    for name in ('trust-base.json', 'full-shard-conf.json', 'aggregator-conf.json'):
        assert json.loads((net / name).read_text())['networkId'] == network, name
    assert json.loads((net / 'b1-profile.json').read_text())['network'] == network
    if manifest.get('utb'):
        assert json.loads((net / utb_protocol.MANIFEST).read_text())['inputs']['networkId'] == network
        env = compose['services']['aggregator']['environment']
        assert env['UTB_EXPECTED_NETWORK'] == str(network)
        assert env['UTB_GENESIS_FILE'] == '/network/utb-genesis.cbor'
        assert env['UTB_GENESIS_ID'] == manifest['utb']['genesis_id']
        assert 'UTB_ENTRIES_DB' not in env and 'UTB_BUNDLE_FILE' not in env
    for i in range(1, manifest['validators'] + 1):
        entry = compose['services'][f'authority{i}']['entrypoint']
        assert entry[entry.index('--network-id') + 1] == str(network)
    if (net / 'vr-input.json').is_file():
        assert json.loads((net / 'vr-input.json').read_text())['pos']['rootNetwork'] == network
        assert json.loads((net / 'vr-deployment.json').read_text())['rootNetwork'] == network
        flags = (net / 'ureth-flags.txt').read_text().split()
        assert f'--unicity.network-id={network}' in flags

def flags_ok(generation):
    compose = json.loads((generation/'compose.yaml').read_text())
    manifest = json.loads((generation/'manifest.json').read_text())
    print(f"Aggregator proof mode {generate.aggregator_proof_mode(generation/'network', manifest)}")
    network_ok(generation, compose, manifest)
    pin = utb_protocol.generation_pin(generation/'network', manifest.get('utb'), config_sha256=manifest['config_sha256'])
    utb_protocol.check_compose(compose, pin, manifest['validators'])
    errors=ubft_flags.check(a.ubft.resolve(),[compose])
    assert not errors,'; '.join(errors)

def liveness_ok(generation):
    directory = generation/'monitoring/liveness'
    subprocess.run([sys.executable, '-E', '-B', 'liveness_watch.py', '--help'],
                   cwd=directory, check=True, stdout=subprocess.DEVNULL, timeout=10)

if a.generation:
    import importlib.util
    g = a.generation.resolve()
    spec = importlib.util.spec_from_file_location('pos_probe', HERE / 'validate-pos.py')
    probe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(probe)
    manifest = json.loads((g / 'manifest.json').read_text())
    try:
        utb_protocol.check_vr_quality(g / 'network', manifest.get('utb'))
        utb_protocol.check_freeze_commit_expiry(g / 'network', manifest.get('utb'))
    except ValueError as error:
        p.error(str(error))
    network = json.loads((g / 'network/network.json').read_text())
    assert network['chain_id'] == manifest['chain_id'] and network['genesis_hash'] == manifest['genesis_hash']
    assert network['funding_address'] == manifest['faucet_address']
    for name, digest in manifest['config_sha256'].items():
        assert hashlib.sha256((g / 'network' / name).read_bytes()).hexdigest() == digest, name
    flags_ok(g)
    if (g/'monitoring/liveness').exists():  # older generations shipped the watcher via the operator checkout only
        liveness_ok(g)
    print(json.dumps(probe.validate_vr(g, a.ubft.resolve(), manifest), indent=2))
    sys.exit()
with tempfile.TemporaryDirectory(prefix='tnops-validation-',dir='/tmp') as tmp:
    base=Path(tmp)
    images=base/'images.json'
    images.write_text(json.dumps({'sources':json.loads((HERE/'pins.json').read_text()),'binary_sha256':{},
        'images':{k:'sha256:'+'0'*64 for k in ['node','rpc','guard','signer']}}))
    (base/'captcha').write_text('offline-fixture')
    generations=[]
    prometheus_image = None
    # --block-interval-ms 0: the CI lanes' fast cadence, and a command line the pinned ubft accepts whether or not it has --block-interval (bft-core#1167)
    for i, utb_flag in enumerate(('--no-utb', '--utb')):
        generation=base/f'tn-ceremony-{i}'
        proof = a.aggregator_proof and utb_flag == '--utb'
        subprocess.run([sys.executable,str(HERE/'generate.py'),'--out',str(generation),'--validators','3',
            '--ubft',str(a.ubft.resolve()),'--keygen',str(a.keygen.resolve()),'--b1genesis',str(a.b1genesis.resolve()),'--images',str(images),
            '--offline-validation','--first-generation','--captcha-sitekey','fixture','--captcha-secret-file',str(base/'captcha'),'--block-interval-ms','0',utb_flag,
            *(['--aggregator-proof'] if proof else [])],check=True,stdout=subprocess.DEVNULL)
        compose_guard.run(generation,'--profile','OFFLINE-VALIDATION-DO-NOT-START','config','--quiet',check=True)
        flags_ok(generation)
        liveness_ok(generation)
        if utb_flag == '--utb':
            utb_protocol.check_manifest(a.ubft.resolve(), generation/'network')
        if a.check_prometheus:
            if prometheus_image is None:
                compose = json.loads((generation/'compose.yaml').read_text())
                prometheus_image = pull_pinned_image(compose['services']['prometheus']['image'])
            subprocess.run(['docker','run','--pull=never','--rm','--user','0','--entrypoint','/bin/promtool',
                '-v',str(generation/'monitoring')+':/etc/prometheus:ro',prometheus_image,
                'check','config','/etc/prometheus/prometheus.json'],check=True)
        manifest=json.loads((generation/'manifest.json').read_text())
        assert not manifest.get('bridge_receipts'), 'the bridge-receipt rule requires VR-PoS'
        paced(generation, manifest, {'interval_ms': 0, 't2_ms': 5000}, minimum_s=1)
        network=json.loads((generation/'network/network.json').read_text())
        assert manifest['genesis_hash']==network['genesis_hash']
        assert network['funding_address']==manifest['faucet_address']
        assert len(network['validator_rpc_urls'])==3
        genesis=json.loads((generation/'network/genesis.json').read_text())
        # the tools' own funder account (bft-core#1287): separate from the faucet, funded at genesis, its keys host-private beside the faucet's
        assert manifest['funder_address'].lower()!=manifest['faucet_address'].lower()
        assert all((generation/'funder-secrets'/name).is_file() for name in ('keystore.json','password'))
        balances={k.lower().removeprefix('0x'):int(str(v['balance']),0) for k,v in genesis['alloc'].items() if 'balance' in v}
        assert balances.get(manifest['funder_address'].lower().removeprefix('0x'))==int(manifest['funder']['genesis_balance_wei'])
        assert balances.get(manifest['faucet_address'].lower().removeprefix('0x'))==int(manifest['faucet']['genesis_balance_wei'])
        assert 'f39fd6e51aad88f6f4ce6ab8827279cfffb92266' not in str(genesis['alloc']).lower()
        # The deployed registry is the single B1 layout: an independent regeneration agrees with the shipped files, and refuses a changed storage word.
        verify=[str(a.b1genesis.resolve()),'--verify',None,'--profile',str(generation/'network/b1-profile.json'),
            '--root-genesis',str(generation/'network/trust-base.json'),'--shard-conf',str(generation/'network/full-shard-conf.json')]
        verify[2]=str(generation/'network/genesis.json')
        ok=subprocess.run(verify,text=True,capture_output=True)
        assert ok.returncode==0 and 'the deployed registry account matches the regeneration' in ok.stdout, ok.stdout+ok.stderr
        # the roots take the committee's identity RECORDS (an array), not the B1 identity document (an object)
        records=json.loads((generation/'network/genesis-identities.json').read_text())
        assert isinstance(records,list) and len(records)==3, records
        assert isinstance(json.loads((generation/'network/b1-identities.json').read_text()),dict)
        registry=[k for k,v in genesis['alloc'].items() if v.get('storage')]
        assert len(registry)==1, registry
        word=next(iter(genesis['alloc'][registry[0]]['storage']))
        genesis['alloc'][registry[0]]['storage'][word]='0x'+'ff'*32
        (base/f'tampered-{i}.json').write_text(json.dumps(genesis))
        verify[2]=str(base/f'tampered-{i}.json')
        bad=subprocess.run(verify,text=True,capture_output=True)
        assert bad.returncode!=0 and 'matches the regeneration' not in bad.stdout, 'a changed registry word was accepted'
        keys=[]
        for val in range(1,4):
            for kind in ('root','evm'):
                key=generation/f'validator{val}'/kind/'keys.json'
                assert key.stat().st_mode & 0o077==0
                keys.append(hashlib.sha256(key.read_bytes()).hexdigest())
            assert (generation/f'validator{val}/auth/client/client.cred').is_file()
        assert len(keys)==len(set(keys)), 'validator key material reused'
        if a.aggregator and (i==0 or proof):
            import importlib.util
            spec=importlib.util.spec_from_file_location('aggregator_probe',HERE/'validate-aggregator.py')
            probe=importlib.util.module_from_spec(spec);spec.loader.exec_module(probe)
            probe.validate(generation,a.ubft.resolve(),a.aggregator.resolve())
        generations.append(manifest)
    if a.pos_contracts:
        import importlib.util
        generation=base/'tn-ceremony-pos'
        def generate_pos(target, quality=str(a.quality_profile), units='20000,20000,20000,1,1'):
            utb_flags = ['--governed-genesis','--quality-profile',quality,'--quality-genesis-units',units]
            records = json.loads(images.read_bytes())
            subprocess.run([sys.executable,str(HERE/'generate.py'),'--out',str(target),'--validators',str(len(units.split(','))),
                '--ubft',str(a.ubft.resolve()),'--keygen',str(a.keygen.resolve()),'--b1genesis',str(a.b1genesis.resolve()),'--images',str(images),
                '--offline-validation','--first-generation','--captcha-sitekey','fixture','--captcha-secret-file',str(base/'captcha'),
                '--vr-pos','--utb','--pos-contracts',str(a.pos_contracts.resolve()),
                '--vr-fresh-measurement',str(a.vr_fresh_measurement.resolve()),*utb_flags], check=True,stdout=subprocess.DEVNULL)
            document = json.loads((target/'manifest.json').read_bytes())
            evidence = json.loads((target/'network/governed-genesis.json').read_bytes())
            assert evidence['sources'] == document['artifacts']['sources'] == records['sources']
            # a governed genesis always carries the automatic end of a frozen, uncommitted handover
            params = json.loads((target/'network/full-shard-conf.json').read_bytes())['partitionParams']
            assert params.get('genesis_freeze_commit_expiry_release_digest') == vr_genesis.freeze_commit_release_digest(a.ubft.resolve())
            return document

        # Exercise the actual plan, standing consent, Solidity composition and
        # ubft vr-genesis verify, including the second packed places word.
        import quality_layout
        import vr_genesis
        quality_layout.check(a.pos_contracts.resolve())
        for count, units in ((4, '1,1,1,1'), (8, '4,1,1,1,1,1,1,1')):
            target = base / f'tn-ceremony-governed-{count}'
            checked = generate_pos(target, units=units)
            assert checked['validators'] == count
            verified = base / f'verified-{count}.json'
            vr_genesis.verify_compose_pos(a.ubft.resolve(), target / 'network', checked['generation'], output=verified)
            assert verified.read_bytes() == (target / 'network/vr-deployment.json').read_bytes()
        started = int(time.time())
        document = generate_pos(generation)
        compose_guard.run(generation,'--profile','OFFLINE-VALIDATION-DO-NOT-START','config','--quiet',check=True)
        flags_ok(generation)
        liveness_ok(generation)
        spec=importlib.util.spec_from_file_location('pos_probe',HERE/'validate-pos.py')
        probe=importlib.util.module_from_spec(spec);spec.loader.exec_module(probe)
        print(json.dumps(probe.validate(generation,a.ubft.resolve(),a.keygen.resolve()),indent=2))
        import vr_release
        release = base/'vr-public'
        release.mkdir()
        cadence = document['pos']
        planned = json.loads((generation/'network/vr-input.json').read_text())['pos']
        assert (cadence['cadence_rounds'], cadence['cadence_seconds']) == (600, 1200)
        assert (planned['cadenceRounds'], planned['cadenceSeconds']) == (600, 1200)
        profile = json.loads((generation/'network/b1-profile.json').read_text())
        assert started <= planned['genesisUcTime'] == profile['genesisUcTime'] == document['genesis_uc_time'] <= int(time.time())
        import bridge_receipts
        bridge = document['bridge_receipts']
        assert bridge['ruleId'] == bridge_receipts.rule_id(), 'VR-PoS enables the bridge-receipt rule by default'
        assert bridge['pins']['release'] == bridge_receipts.release_digest(document['artifacts']['sources']['ureth'])
        entries = [(e['address'], e['role']) for e in bridge['emitters']]
        assert bridge_receipts.digest(entries) == bridge['pins']['digest']
        assert entries == bridge_receipts.emitters(bridge['native'], bridge['erc20'])
        paced(generation, document, {'interval_ms': 1000, 't2_ms': 5000}, minimum_s=1)
        vr_release.stage_network_files(generation/'network', release, document)
        # A fresh generation pins the participant helper and the retired root key list (empty for --first-generation).
        expected = {*vr_release.NETWORK_FILES, vr_release.root_keys.FILE, 'vr-participant.py'}
        paced_path = base/'tn-ceremony-profile-2'
        paced_doc = generate_pos(paced_path, quality='2')
        paced(paced_path, paced_doc, {'interval_ms': 8000, 't2_ms': 18000}, minimum_s=8)
        assert paced_doc['pos']['cadence_rounds'] == 302400 and paced_doc['pos']['cadence_seconds'] == 604800
        expected.update(vr_release.GOVERNED_FILES)
        verified = base/'verified-public-deployment.json'
        vr_genesis.verify_compose_pos(a.ubft.resolve(), release, document['generation'], output=verified)
        assert verified.read_bytes() == (release/'vr-deployment.json').read_bytes()
        evidence = json.loads((release/'governed-genesis.json').read_bytes())
        assert evidence['genesisHash'] == document['genesis_hash']
        assert evidence['clocks'] == {'cadence': [600,1200], 'emergency': [600,1200]}
        # every contract the deployment report gives a code hash for, and the SealRegistry
        report = json.loads((release/'deployment.json').read_bytes())
        deployed = {k.removesuffix('CodeHash') for k, v in report.items() if k.endswith('CodeHash') and v}
        assert evidence['contracts'].keys() == deployed | {'sealRegistry'}
        accounts = json.loads((release/'genesis-identities.json').read_bytes())
        assert sorted((int(row['rawWeight']),int(row['weight'])) for row in accounts) == [
            (10,10),(10,10),*[(20,20)]*3]
        plan = json.loads((release/'vr-input.json').read_bytes())
        # what the rehearsals expect of a generation is what ubft gave it
        assert vr_genesis.genesis_weights(plan) == {row['rootNodeId']: int(row['weight']) for row in accounts}
        assert int(plan['pos']['bondUnit']) == 10 * 10**18
        minimum = int(plan['pos']['minBond'])
        assert minimum == 100 * 10**18
        params = json.loads((release/'full-shard-conf.json').read_bytes())['partitionParams']
        assert int(params['validator_quality_min_bond']) == minimum == int(evidence['minBond'])
        assert int(params['validator_quality_voting_limit']) == int(plan['pos']['maxVotingStake']) == int(evidence['maxVotingStake']) == 200 * 10**18
        assert {'qualityLimits', 'selectionCore'} <= evidence['contracts'].keys()
        assert int(plan['pos']['minTopUp']) == 10**18
        assert sorted(int(row['principal']) for row in plan['identities']) == [
            minimum, minimum, *[20000*minimum]*3]
        assert [profile[k] for k in ('electGas','hookRecordGas','systemGas','hRecords')] == [96000000,8000000,256000000,16]
        if document.get("utb"):
            expected.add(utb_protocol.MANIFEST)
            pin = document['utb']['protocol_config_id']
            assert utb_protocol.generation_pin(release, document['utb']) == pin
            subprocess.run([str(a.ubft.resolve()), 'trust-base', 'utb-manifest', '--check', str(release/utb_protocol.MANIFEST)], check=True)
        assert {file.name for file in release.iterdir()} == expected
        print(json.dumps({'vr_release_genesis_files':'PASS', 'utb_genesis_id':document['utb']['genesis_id']}))
    assert generations[0]['network_id'] != generations[1]['network_id']
    assert generations[0]['genesis_hash']!=generations[1]['genesis_hash']
    assert generations[0]['faucet_address']!=generations[1]['faucet_address']
    print(json.dumps({'validation':'offline fixtures; optional native aggregator probe; no deployable cluster',
        'generations':[{'genesis_hash':g['genesis_hash'],'faucet_address':g['faucet_address'],
                        'aggregator_proof':g.get('aggregator_proof','off')} for g in generations],
        'result':'PASS'},indent=2))
