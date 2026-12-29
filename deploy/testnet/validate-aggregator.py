#!/usr/bin/env python3
"""CI-only native root/aggregator probe; no EVM or deployable authority lifetime.

Use the generated partition, keys and environment. Only transport addresses and
host paths change. Success requires a root-certified nonempty SMT transition,
not merely HTTP admission or an aggregator health response. aggregator-go needs
MongoDB as a replica set: the probe runs the package's pinned image in Docker,
published on loopback only, and removes it afterwards.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

import docker_guard
import generate
import generation_ports
import operator_rpc
from ci_images import pull_pinned_image

# Canonical absent-deadline SDK request used by the pinned F8 mixed-lane probe.
REQUEST = 'd9987684015820ffb36b55de9bfaf48b766d1f4e041a6c5d35ba23b402ea2a56a6c7692cb8f81ad998778602d9987883014101582103a19eef04b8856f50bf2d688b0d8804575115e53d2a7780da363628343f9635075820e4b183ff6b7a399983cee26e4feea85d517dede0142def5c838e593a9e6152415820c034e096d7bdf71ba759558663b5cafb7279ecb7e284443e5e6cbce0461aceeef6584154ca6b19a7dbcae7a6adc38af5c8672f81943ecaf51345436684299b4b7ac81a57db2653f32048981e37913db4749ca08d998d1fac4a52ab5579988bc2c50de90000'
STATE_ID = 'ffb36b55de9bfaf48b766d1f4e041a6c5d35ba23b402ea2a56a6c7692cb8f81a'


def get(url, body=None):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data, {'Content-Type':'application/json'})
    with urllib.request.urlopen(request, timeout=3) as response:
        return json.load(response)


def check_height(reply):
    """Java SDKs 1.4.0–1.4.2 and 3.0.1 accept only the blockNumber field."""
    result = reply.get('result')
    height = result.get('blockNumber') if isinstance(result, dict) else None
    if not isinstance(height, str) or not re.fullmatch(r'[0-9]+', height) or len(result) != 1:
        raise ValueError(f'incompatible get_block_height reply: {reply}')


MONGO_PORT = 23300


# The probe's own mongod: it carries this label, and the removal in the finally block only removes a container that has it (bft-core#1623).
MONGO_OWNER = 'validate-aggregator'


def start_mongo(name):
    image = pull_pinned_image(generate.PINS['mongo'])
    subprocess.run(['docker','run','--pull=never','-d','--rm','--name',name, *docker_guard.label_args(MONGO_OWNER),
                    '-p',f'127.0.0.1:{MONGO_PORT}:27017',image,
                    'mongod','--replSet','rs0','--bind_ip_all'],check=True,stdout=subprocess.DEVNULL)
    initiate = "try { rs.status().ok } catch (e) { rs.initiate({_id: 'rs0', members: [{_id: 0, host: 'localhost:27017'}]}).ok }"
    deadline = time.monotonic()+120
    while time.monotonic() < deadline:
        state = subprocess.run(['docker','exec',name,'mongosh','--quiet','--eval',initiate+"; rs.status().myState"],text=True,capture_output=True)
        if state.returncode == 0 and state.stdout.strip().endswith('1'):
            return
        time.sleep(1)
    raise RuntimeError('MongoDB replica set did not become primary')


def verified_proof(logs, mode, round_number):
    for path in logs:
        for line in path.read_text().splitlines():
            if 'ZK proof verified successfully' not in line:
                continue
            check = json.loads(line)
            if (check['shard']['partition'] == 7 and check['verifier_type'] == mode
                    and check['round'] == round_number and check['num_leaves'] > 0):
                return True
    return False


def validate(generation, ubft, aggregator):
    cfg = json.loads((generation/'compose.yaml').read_text())
    manifest = json.loads((generation/'manifest.json').read_text())
    mode = generate.aggregator_proof_mode(generation/'network', manifest)
    print(f'Native aggregator proof mode {mode}', flush=True)
    processes = []
    logs = []
    mongo = f'tn-probe-mongo-{os.getpid()}'

    def launch(name, command, env=None):
        path = generation/(name+'.log')
        logs.append(path)
        log = path.open('w')
        proc = subprocess.Popen(command, env=env, stdout=log, stderr=log)
        processes.append((proc, log))

    def wait_for(probe):
        deadline = time.monotonic()+120
        last = None
        while time.monotonic() < deadline:
            if any(proc.poll() is not None for proc, _ in processes):
                raise RuntimeError('native service exited')
            try:
                result = probe()
                if result:
                    return result
                last = result
            except (OSError, ValueError, urllib.error.URLError) as exc:
                last = str(exc)
            time.sleep(1)
        raise RuntimeError(f'certification probe timed out: {last}')

    try:
        n, bind = manifest['validators'], manifest['operator_rpc']['bind']
        for i in range(1,n+1):
            command = cfg['services'][f'root{i}']['entrypoint'].copy()
            command[0] = str(ubft)
            for j, arg in enumerate(command):
                arg = arg.replace('/state',str(generation/f'validator{i}/root'))
                arg = arg.replace('/network',str(generation/'network'))
                arg = re.sub(r'/dns4/root(\d+)/tcp/8000',lambda m:f'/ip4/127.0.0.1/tcp/{23000+int(m[1])}',arg)
                command[j] = arg.replace('/ip4/0.0.0.0/tcp/8000',f'/ip4/127.0.0.1/tcp/{23000+i}').replace(operator_rpc.listen(bind,operator_rpc.ROOT_PORT),f'127.0.0.1:{23100+i}')
            launch(f'root{i}',command)
        generated = cfg['services']['aggregator']['environment']
        assert generated['SHARDING_MODE']=='standalone' and generated['BFT_ENABLED']=='true'
        start_mongo(mongo)
        env = dict(os.environ)
        env.update(generated)
        env.update(PORT='23200', HOST='127.0.0.1',
                   MONGODB_URI=f'mongodb://127.0.0.1:{MONGO_PORT}/?replicaSet=rs0&directConnection=true',
                   SIGNING_KEY_FILE=str(generation/'aggregator/keys.json'),
                   BFT_ADDRESS='/ip4/127.0.0.1/tcp/23201', BFT_ANNOUNCE_ADDRESSES='/ip4/127.0.0.1/tcp/23201',
                   BFT_BOOTSTRAP_ADDRESSES=re.sub(r'/dns4/root(\d+)/tcp/8000',lambda m:f'/ip4/127.0.0.1/tcp/{23000+int(m[1])}',generated['BFT_BOOTSTRAP_ADDRESSES']),
                   BFT_RPC_ADDRESS='http://127.0.0.1:23101',
                   BFT_SHARD_CONF_FILE=str(generation/'network/aggregator-conf.json'),
                   BFT_SHARD_CONF_CHECKPOINT_FILE=str(generation/'aggregator-conf/shard-conf-checkpoint.json'))
        if 'UTB_GENESIS_FILE' in generated:
            env['UTB_GENESIS_FILE'] = str(generation/'network/utb-genesis.cbor')
        else:
            env['BFT_TRUST_BASE_FILES'] = str(generation/'network/trust-base.json')
        launch('aggregator',[str(aggregator)],env)
        root_url = 'http://127.0.0.1:23101/api/v1/roundInfo'
        def certified():
            return next((row for row in get(root_url)['partitionShards'] if row['partitionId']==7 and row['shardId'].lower()=='0x80'),None)
        before = wait_for(certified)
        rpc_url = 'http://127.0.0.1:23200/'
        def submit():
            result = get(rpc_url,{'jsonrpc':'2.0','id':1,'method':'certification_request','params':REQUEST})
            if result.get('result',{}).get('status')=='SERVICE_NOT_READY':
                return False
            assert result.get('result',{}).get('status')=='SUCCESS', result
            return True
        wait_for(submit)
        def included():
            result = get(rpc_url,{'jsonrpc':'2.0','id':2,'method':'get_inclusion_proof.v2','params':{'stateId':STATE_ID}})
            return isinstance(result.get('result'),str) and bool(result['result'])
        wait_for(included)
        def advanced():
            after = certified()
            # The first empty round can replace an absent root with the zero sentinel.
            if after and int(after['roundNumber']) > int(before['roundNumber']) and after['stateRoot'] != before['stateRoot']:
                if after['stateRoot'].removeprefix('0x').strip('0'):
                    return after
            return False
        after = wait_for(advanced)
        if mode != 'off':
            # A changed root alone could be a genesis transition on an older verifier.
            round_number = int(after['roundNumber'])
            if not verified_proof(logs[:n], mode, round_number):
                raise RuntimeError(f'no root verified a nonempty {mode} proof for certified round {round_number}')
        # Exercise the generated settings after the aggregator has certified a nonempty block.
        check_height(get(rpc_url, {'jsonrpc':'2.0','id':3,'method':'get_block_height','params':{}}))
        print(json.dumps({'native_aggregator_nonempty_certification':'PASS','aggregator_proof':mode,'before':before,'after':after}))
    except BaseException:
        for path in logs:
            print(f'--- {path.name} ---\n{path.read_text()[-24000:]}')
        raise
    finally:
        try:
            docker_guard.remove('container', mongo, owner=MONGO_OWNER)
        except (docker_guard.Refused, docker_guard.DockerError) as error:   # a cleanup failure must not hide the probe's own result
            print(f'WARNING: could not remove {mongo}: {error}', file=sys.stderr)
        for proc, _ in processes:
            if proc.poll() is None:
                proc.terminate()
        for proc, log in processes:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill(); proc.wait()
            log.close()


def validate_live(generation, ubft, rpc_url, evidence):
    """Validate the running gateway's aggregator and authenticate the served UTB from the generation pin."""
    gateway = generation_ports.resolve_port(generation, 'rpc')
    if not generation_ports.same_address(rpc_url, gateway):
        raise RuntimeError(f'--rpc {rpc_url!r} is not the generation\'s own gateway {gateway!r}: refusing a live check against another network')
    manifest = json.loads((generation / 'manifest.json').read_text())
    mode = generate.aggregator_proof_mode(generation/'network', manifest)
    headers = {'Content-Type': 'application/json', 'X-Forwarded-For': '198.51.100.45'}
    body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'get_block_height', 'params': {}}).encode()
    with urllib.request.urlopen(urllib.request.Request(rpc_url.rstrip('/') + '/aggregator', body, headers), timeout=20) as response:
        result = json.load(response)
    check_height(result)
    request = urllib.request.Request(rpc_url.rstrip('/') + '/api/v1/trustbases?from=1&maxEntries=64', headers=headers)
    with urllib.request.urlopen(request, timeout=20) as response:
        trust = response.read(16 << 20)
    evidence.mkdir(parents=True, exist_ok=True)
    bundle = evidence / 'served-utb.cbor'
    bundle.write_bytes(trust)
    pin = manifest['utb']['genesis_id']
    subprocess.run([str(ubft), 'trust-base', 'utb-verify', '--bundle', str(bundle), '--utb-genesis-id', pin], check=True)
    print(json.dumps({'live_aggregator_and_utb': 'PASS', 'genesis_id': pin, 'aggregator_proof': mode, 'aggregator': result['result']}))


if __name__ == '__main__':
    import argparse
    cli = argparse.ArgumentParser(description=validate_live.__doc__)
    cli.add_argument('generation', type=Path)
    cli.add_argument('--ubft', type=Path, required=True)
    cli.add_argument('--rpc', required=True, help='gateway origin on loopback')
    cli.add_argument('--evidence', type=Path, required=True)
    args = cli.parse_args()
    try:
        validate_live(args.generation, args.ubft.resolve(), args.rpc, args.evidence)
    except RuntimeError as error:
        cli.error(str(error))
