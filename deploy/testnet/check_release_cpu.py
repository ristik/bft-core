"""Run the package binaries on x86-64-v2, including the KZG path that needs blst."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
QEMU = ['qemu-x86_64-static', '-cpu', 'Nehalem']
REGISTRY = '0xff00000000000000000000000000000000000002'


def check_go(binary):
    metadata = subprocess.check_output(['go', 'version', '-m', binary], text=True, timeout=30)
    if 'GOAMD64=v2' not in metadata.split():
        raise RuntimeError(f'{binary} was not built with GOAMD64=v2')


def check_tools(artifacts, bft, scratch):
    handoff = scratch / 'handoff-ubft'
    build = runpy.run_path(str(HERE / 'validator-container/build.py'))
    build['build_handoff'](bft, handoff)
    bundle = bft / 'testvectors/nb2-continuation-v1.1/transcripts/root/utb.cbor'
    genesis_id = '0x2d0ef1e19cded2205f2701f7d92dff64a133324c482e40506ca4a153cae2e43b'
    for binary in (artifacts / 'ubft', handoff):
        check_go(binary)
        subprocess.run([*QEMU, binary, 'trust-base', 'utb-verify', '--bundle', bundle,
                        '--utb-genesis-id', genesis_id], check=True, timeout=60)

    # The aggregator starts directly. Stop at a known configuration error before opening storage.
    aggregator = artifacts / 'aggregator'
    check_go(aggregator)
    missing = scratch / 'absent-shard-conf.json'
    result = subprocess.run([*QEMU, aggregator], capture_output=True, timeout=60, text=True,
                            env={'PATH': os.environ['PATH'], 'BFT_ENABLED': 'true',
                                 'BFT_SHARD_CONF_FILE': str(missing)})
    if result.returncode != 1 or str(missing) not in result.stdout + result.stderr:
        raise RuntimeError(f'aggregator did not reach shard configuration (exit {result.returncode})')

    # Use the pinned cast to locate the commitment in the execution fixture.
    slot = subprocess.check_output([*QEMU, Path.home() / '.foundry/bin/cast', 'keccak', 'unicity.seal-registry/genesisCommitment'],
                                   text=True, timeout=60).strip()
    return slot


def rpc(port, method, params, timeout):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    try:
        body = json.dumps(dict(jsonrpc='2.0', id=1, method=method, params=params))
        conn.request('POST', '/', body, {'Content-Type': 'application/json'})
        reply = json.load(conn.getresponse())
        if 'error' in reply:
            raise RuntimeError(f'{method}: {reply["error"]}')
        return reply['result']
    finally:
        conn.close()


def check_kzg(port):
    # EIP-4844 zero polynomial at z=0. Commitment and proof are compressed G1 infinity.
    point = b'\xc0' + bytes(47)
    versioned_hash = b'\x01' + hashlib.sha256(point).digest()[1:]
    data = versioned_hash + bytes(64) + point + point
    call = {'to': '0x' + '00' * 19 + '0a', 'data': '0x' + data.hex()}
    expected = f'0x{4096:064x}73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001'
    if rpc(port, 'eth_call', [call, 'latest'], 180) != expected:
        raise RuntimeError('unexpected KZG point evaluation result')


def check_node(binary, fixtures, slot, scratch):
    world = json.loads((fixtures / 'b1-vectors.json').read_text())['world']
    genesis = fixtures / 'signed-beacon-genesis.json'
    commitment = json.loads(genesis.read_text())['alloc'][REGISTRY]['storage'][slot]
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    command = [*QEMU, binary, 'node', '--chain', genesis, '--datadir', scratch,
               '--db.max-size=4294967296', '--log.file.max-files=0', '--log.stdout.filter=error',
               '--disable-discovery', '--nat=none',
               '--addr=127.0.0.1', '--port=0', '--ipcdisable', '--authrpc.port=0',
               '--http', '--http.addr=127.0.0.1', f'--http.port={port}', '--http.api=eth',
               '--unicity.fee-collector=0x000000000000000000000000000000000000dead',
               f'--unicity.root-genesis-id={world["rootGenesisId"]}', f'--unicity.genesis-commitment={commitment}',
               f'--unicity.chain-id={world["executionChainId"]}', f'--unicity.network-id={world["network"]}',
               f'--unicity.profile-hash={world["profileHash"]}', f'--unicity.max-epochs-per-update={world["maxEpochsPerUpdate"]}',
               f'--unicity.max-gas={world["maxGas"]}', f'--unicity.system-gas={world["systemGas"]}']
    with subprocess.Popen(command, cwd=scratch) as node:
        try:
            deadline = time.monotonic() + 180
            while node.poll() is None:
                try:
                    block = rpc(port, 'eth_getBlockByNumber', ['0x0', False], 10)
                    break
                except ConnectionRefusedError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError('unicity-reth RPC did not start')
                    time.sleep(0.25)
            else:
                raise RuntimeError(f'unicity-reth exited during startup ({node.returncode})')
            if block['hash'] != world['genesisHash']:
                raise RuntimeError('unexpected genesis hash')
            check_kzg(port)
        finally:
            node.terminate()
            try:
                node.wait(timeout=15)
            except subprocess.TimeoutExpired:
                node.kill()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bft', type=Path)
    parser.add_argument('ureth', type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        artifacts = HERE / 'artifacts'
        slot = check_tools(artifacts, args.bft.resolve(), Path(tmp))
        check_node(artifacts / 'unicity-reth', args.ureth.resolve() / 'crates/unicity/execution/testdata',
                   slot, Path(tmp))
    print('Nehalem passed for ubft, handoff-ubft, aggregator, cast and unicity-reth (genesis and KZG)')
