"""Owner operations on the disposable governed rehearsal."""
import json
import re
import sys

import vr_recover

DEAD = '0x' + '88' * 20          # a fresh recipient: it holds nothing before the claims
STRANGER = '0x' + '99' * 20      # an address that owns nothing


def _ip(r):
    return sys.modules[type(r).__module__].PROXY_IPS[0] + '10'


def revert_data(r, sender, to, signature, *args, value=0, receipt=None):
    """The revert data (hex string, '' when the call would succeed) of an eth_call from `sender`: the error selector the contract names."""
    data = r.cast_run('calldata', signature, *map(str, args))
    opts = {'from': sender, 'to': to, 'value': hex(value), 'data': data}
    if receipt is not None:
        r.wait_receipt_block(receipt)
        # A lagging peer's missing-header error could mask the actual revert through the relay.
        response = r.inner_reply('http://ureth1:8545', 'eth_call', [opts, receipt['blockNumber']])
        return str((response.get('error') or {}).get('data', ''))
    status, text = r.rpc({'jsonrpc': '2.0', 'id': 1, 'method': 'eth_call', 'params': [opts, 'latest']}, _ip(r))
    r.expect(status == 200, f'eth_call {signature} answers', f'{status} {text[:120]}')
    return str((json.loads(text).get('error') or {}).get('data', ''))


def expect_reverts(r, error, sender, to, signature, *args, value=0, what='', receipt=None):
    selector = r.cast_run('sig', error)
    got = revert_data(r, sender, to, signature, *args, value=value, receipt=receipt)
    r.expect(got.startswith(selector), what or f'{signature} reverts with {error}', f'{got[:20]} (want {selector})')



def retire(rec):
    r, custody = rec.r, rec.deployment['custody']
    ident, owner, _, _ = vr_recover.genesis_identity(r.gen, 2)
    home = rec.home(2, 'exit-operator')
    r.wait_receipt_block(r.funder_send(owner, 10 ** 18))
    request = 'requestRetirement(uint64)'
    expect_reverts(r, 'NotOwner()', STRANGER, custody, request, ident)
    auth = vr_recover.authority_dir(r.gen, rec.compose, 2)
    done = rec.cli(2, home, 'validator', 'exit', mounts=[(auth, '/home/authority:ro')])
    r.keep_redacted(r.evh() / 'retirement.log', done.stdout + done.stderr)
    tx, = re.findall(r' sent: (0x[0-9a-fA-F]{64}), included in block', done.stdout)
    receipt = r.wait('the retirement receipt', lambda: r.call('eth_getTransactionReceipt', [tx]), 120)
    r.wait_receipt_block(receipt)
    topic = r.cast_run('keccak', 'RetirementRequested(uint64,uint64)')
    r.expect(receipt['status'] == '0x1' and any(
        log['address'].lower() == custody.lower() and log['topics'][0].lower() == topic.lower()
        and [int(t, 16) for t in log['topics'][1:]] == [ident, 1] for log in receipt['logs']),
        'the owner retired the genesis generation', tx)
    expect_reverts(r, 'RetirementAlreadyRequested()', owner, custody, request, ident, receipt=receipt)
    # A seated member hits the governed lot limit before the closing-generation check.
    expect_reverts(r, 'LotCapacity()', owner, custody, 'bond(uint64)', ident, value=1, receipt=receipt)
    block = receipt['blockNumber']
    lots = json.loads(r.view_text(custody, 'generationLots(uint64,uint64)(uint256[])', str(ident), '1', block=block))
    r.expect(len(lots) == 1, 'the retiring identity has one genesis lot')
    expect_reverts(r, 'LotStillReferenced()', STRANGER, custody, 'mature(uint256[])', json.dumps(lots), receipt=receipt)
    r.expect(r.view(custody, 'credit(address)(uint256)', owner, block=block)[0] == 0,
             'the withdrawal address has zero credit')
    expect_reverts(r, 'InsufficientCredit()', owner, custody, 'claim(uint256,address)', 1, DEAD, receipt=receipt)
