"""Submit the local genesis validator's proof from its own authority and gas account."""

import json
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.request


HOME = Path('/participant')
NETWORK = Path('/network')
EXECUTION = 'http://127.0.0.1:8545'
WORD = re.compile(r'0x[0-9a-f]{64}')


def post(url, payload):
    request = urllib.request.Request(url, json.dumps(payload).encode(), {'Content-Type': 'application/json'})
    with urllib.request.urlopen(request, timeout=8) as response:
        return json.load(response)


def rpc(method, params):
    return post(EXECUTION, {'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params})['result']


def check_network(root, chain, genesis, network):
    if int(rpc('eth_chainId', []), 16) != chain or rpc('eth_getBlockByNumber', ['0x0', False])['hash'] != genesis:
        raise ValueError('execution endpoint belongs to another generation')
    if post(f'http://{root}/api/v1/q3/status', {})['network'] != network:
        raise ValueError('root network differs from the generation')


def open_result(election):
    head = rpc('eth_getBlockByNumber', ['finalized', False])
    result = rpc('eth_call', [{'to': election, 'data': '0x5552dcb8'},
                             {'blockHash': head['hash'], 'requireCanonical': True}])
    if not WORD.fullmatch(result):
        raise ValueError('invalid openResult in finalized execution state')
    return result


def ubft(*args):
    # Keep keys, signatures and calldata out of Compose logs.
    result = subprocess.run(['ubft', 'validator', *args], cwd=HOME, stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, timeout=150)
    for line in result.stdout.splitlines():
        if re.fullmatch(r'\s*sent: 0x[0-9a-f]{64}, included in block \d+ \(gas used \d+\)', line):
            print(line.strip(), flush=True)
    if result.returncode:
        raise ValueError(f'validator {args[0]} exited with status {result.returncode}')


def main(root):
    manifest = json.loads(Path('/generation.json').read_text())
    vr = json.loads((NETWORK / 'vr-deployment.json').read_text())
    election = json.loads((NETWORK / 'deployment.json').read_text())['election']
    chain, genesis = manifest['chain_id'], manifest['genesis_hash']
    member = int((HOME / 'member').read_text())
    if HOME.stat().st_mode & 0o077 or member < 1:
        raise ValueError('invalid private participant home or member')
    if vr['chainId'] != chain or election.lower() != manifest['pos']['election'].lower():
        raise ValueError('deployment differs from the generation manifest')

    last_result = last_error = None
    while True:
        try:
            check_network(root, chain, genesis, vr['rootNetwork'])
            if not (HOME / 'validator.json').exists():
                ubft('init', '--rpc', EXECUTION, '--chain-id', str(chain), '--registry', vr['registry'],
                     '--id', str(member), '--operator-key', 'operator/payer.key', '--evm-authority-socket', 'authority/operator.sock',
                     '--evm-authority-credential', 'authority/operator.cred', '--evm-authority-node-info',
                     'authority/node-info.json')
            result = open_result(election)
            if int(result, 16) or any((HOME / 'vr-transactions').glob('*/*.json')):
                if result != last_result:
                    print(f'network={vr["rootNetwork"]} chain={chain} member={member} result={result}', flush=True)
                    last_result = result
                ubft('pos-publish', '--participate', '--result', result, '--proof-member', str(member))
            last_error = None
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
            detail = str(error)
            if detail != last_error:
                print(f'participant {member}: {detail}', file=sys.stderr, flush=True)
                last_error = detail
        time.sleep(3)


if __name__ == '__main__':
    main(sys.argv[1])
