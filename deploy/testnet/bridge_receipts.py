"""The bridge-receipt rule's genesis pieces (ristik/bft-core#1355, briefs/design-1355.md revision 2).

A successful ordinary transaction whose final logs include a proof-bearing event of a pinned bridge emitter is valid only if its canonical
receipt is at most 4,083 bytes (ureth enforces it). A generation with the rule carries, at genesis:

- the immutable emitter table at 0xff..e1 (code 0xfe; storage slot 0 the count, slot 1+i role<<160|address, ascending by address);
- the rule's latched epoch-1 entry in VR activations[0] (change id 1), activationCount 1 and nextChangeId 2;
- the tuple (release digest, notBeforeUcTime, table digest) in the coupled EVM shard configuration's PartitionParams, which the roots
  seed their committed schedule from, and the same tuple in the paired ureth's --unicity.bridge-* flags.

The emitter addresses are fixed before genesis by a nonce plan of a dedicated deployer account (never the funder, whose nonces every tool
of the package spends): NB2 deploys FlatReceipts, FlatLineage, the verifier, the recovery and the vault at nonces 0..4, so the recovery and
the vault are CREATE(deployer, 3) and CREATE(deployer, 4). An ERC20 plan adds the factory (CREATE at its planned nonce) and, per approved
token, the factory's CREATE2 vault and recovery (ERC20BridgeFactory.predict). The table is independent of the genesis hash, so the bridge
constructors can still bind the genesis without a circular commitment.

The Go twin is bft-core's bridgereceipts package; the Rust twin is reth-unicity-execution bridge_receipts. The cross-language digest
vector is checked in all three.
"""
import argparse
import json
import re
from pathlib import Path

from evm_keys import keccak256

RULE_NAME = 'bridge-receipt-limit-v1'
MAX_RECEIPT_BYTES = 4083
MAX_EMITTERS = 32
TABLE = '0xff000000000000000000000000000000000000e1'
TABLE_CODE = '0xfe'
TABLE_DOMAIN = b'unicity.bridge-emitters.v1'
ROLES = {'native-vault': 1, 'native-recovery': 2, 'erc20-vault': 3, 'erc20-recovery': 4, 'erc20-factory': 5}
SINGLETON_ROLES = {'native-vault', 'native-recovery', 'erc20-factory'}
# deploy_nb2.deploy_graph's creation order from a fresh deployer
NATIVE_NONCES = {'FlatReceipts': 0, 'FlatLineage': 1, 'NativeBridgeVerifier11': 2, 'NativeBridgeRecovery11': 3, 'NativeBridgeVault11': 4}
ERC20_NONCES = {'ERC20FlatLineage': 5, 'ERC20BridgeVerifier': 6, 'ERC20BridgeFactory': 7}
ERC20_TEMPLATES = (*ERC20_NONCES, 'ERC20BridgeVault', 'ERC20BridgeRecovery', 'WUCT')
PARAM_RELEASE, PARAM_NOT_BEFORE, PARAM_DIGEST = 'bridge_receipt_release', 'bridge_receipt_not_before', 'bridge_emitter_digest'
# The reviewed ureth releases that carry the rule, with the SHA-256 of their Cargo.lock (the NB2 execution descriptor binds it). A package whose
# ureth pin is not listed cannot generate a rule-bearing generation, and deploy_nb2.py refuses one.
RULE_URETH_RELEASES = {
    '8cdc106ea4beb8c5f60950dcfe9dcdbe51a360ce': '2af3ca2bb0f80e3187e81de50f96dab0f8e445d2426d51a1b9837e79b2d16d1e',
}

VR = '0xff00000000000000000000000000000000000003'
VR_NAMESPACE = 0x2015195c564edf8b5942ad7bb1fe48e96d190815eb762db2ddff1d85ce73f900
SLOT_STATUS, SLOT_COUNTERS, SLOT_ACTIVATIONS = 6, 10, 35
STATE_LATCHED = 3


class BridgeReceiptsError(RuntimeError):
    pass


def _addr(a):
    b = bytes.fromhex(a.lower().removeprefix('0x'))
    if len(b) != 20:
        raise BridgeReceiptsError(f'{a} is not an address')
    return b


def _word(w):
    b = bytes.fromhex(w.lower().removeprefix('0x'))
    if len(b) != 32:
        raise BridgeReceiptsError(f'{w} is not 32 bytes')
    return b


def _hex(b):
    return '0x' + b.hex()


def rule_id():
    return _hex(keccak256(('unicity.rule/' + RULE_NAME).encode()))


def release_digest(ureth_commit):
    """The advisory release digest of the activation: the ureth release that carries the rule."""
    return _hex(keccak256(('unicity.release/ureth/' + ureth_commit.lower()).encode()))


def create_address(sender, nonce):
    """keccak256(rlp([sender, nonce]))[12:]"""
    if nonce == 0:
        n = b'\x80'
    elif nonce < 0x80:
        n = bytes([nonce])
    else:
        nb = nonce.to_bytes((nonce.bit_length() + 7) // 8, 'big')
        n = bytes([0x80 + len(nb)]) + nb
    payload = b'\x94' + _addr(sender) + n
    return _hex(keccak256(bytes([0xc0 + len(payload)]) + payload)[12:])


def create2_address(deployer, salt, initcode_hash):
    return _hex(keccak256(b'\xff' + _addr(deployer) + _word(salt) + _word(initcode_hash))[12:])


def erc20_children(factory, token, vault_initcode_hash, recovery_initcode_hash):
    """ERC20BridgeFactory.predict: vault salt bytes32(uint256(token)), recovery salt keccak256(abi.encode(token))."""
    salt = b'\x00' * 12 + _addr(token)
    return (create2_address(factory, _hex(salt), vault_initcode_hash),
            create2_address(factory, _hex(keccak256(salt)), recovery_initcode_hash))


def table(entries):
    """Validated entries [(address, role name)], ascending by address."""
    out = sorted(((a.lower(), r) for a, r in entries), key=lambda e: _addr(e[0]))
    if not 1 <= len(out) <= MAX_EMITTERS:
        raise BridgeReceiptsError(f'{len(out)} emitters (1..{MAX_EMITTERS})')
    seen = set()
    for i, (a, r) in enumerate(out):
        if r not in ROLES or _addr(a) == bytes(20) or a == TABLE:
            raise BridgeReceiptsError(f'emitter {a} with role {r}')
        if i and out[i - 1][0] == a:
            raise BridgeReceiptsError(f'duplicate emitter {a}')
        if r in SINGLETON_ROLES and r in seen:
            raise BridgeReceiptsError(f'a second {r}')
        seen.add(r)
    return out


def digest(entries):
    pre = TABLE_DOMAIN + bytes([len(entries)]) + b''.join(_addr(a) + bytes([ROLES[r]]) for a, r in table(entries))
    return _hex(keccak256(pre))


def table_account(entries):
    """The genesis alloc account of the table."""
    t = table(entries)
    storage = {_hex((0).to_bytes(32, 'big')): _hex(len(t).to_bytes(32, 'big'))}
    for i, (a, r) in enumerate(t, 1):
        storage[_hex(i.to_bytes(32, 'big'))] = _hex(bytes(11) + bytes([ROLES[r]]) + _addr(a))
    return {'balance': '0x0', 'code': TABLE_CODE, 'storage': storage}


def native_plan(deployer):
    """The native emitters of a fresh deployer under NATIVE_NONCES."""
    return {'deployer': deployer.lower(), 'nonces': dict(NATIVE_NONCES),
            'addresses': {name: create_address(deployer, n) for name, n in NATIVE_NONCES.items()}}


def erc20_plan(plan):
    """An ERC20 plan {deployer, factoryNonce, tokens: [...], vaultInitcodeHash, recoveryInitcodeHash}: the factory and its children."""
    factory = create_address(plan['deployer'], int(plan['factoryNonce']))
    children = {t.lower(): erc20_children(factory, t, plan['vaultInitcodeHash'], plan['recoveryInitcodeHash']) for t in plan['tokens']}
    return {'factory': factory, 'children': {t: {'vault': v, 'recovery': r} for t, (v, r) in children.items()}}


def managed_erc20_plan(plan, deployer):
    """Derive the full deployment order from one pinned artifact set and a number of immutable WUCT instances."""
    if not isinstance(plan, dict) or set(plan) != {'version', 'tokenCount', 'artifactKeccak'} or type(plan['version']) is not int or plan['version'] != 1:
        raise BridgeReceiptsError('expected an ERC20 deployment plan version 1')
    count = plan['tokenCount']
    if type(count) is not int or not 1 <= count <= (MAX_EMITTERS - 3) // 2:
        raise BridgeReceiptsError('ERC20 tokenCount exceeds the emitter table capacity or is zero')
    hashes = plan['artifactKeccak']
    if not isinstance(hashes, dict) or set(hashes) != set(ERC20_TEMPLATES):
        raise BridgeReceiptsError('expected all ERC20 and WUCT artifact hashes')
    for name, pair in hashes.items():
        if not isinstance(pair, list) or len(pair) != 2 or any(
                not isinstance(h, str) or not re.fullmatch(r'0x[0-9a-f]{64}', h) or int(h, 16) == 0 for h in pair):
            raise BridgeReceiptsError(f'invalid ERC20 artifact hashes for {name}')
    first = ERC20_NONCES['ERC20BridgeFactory'] + 1
    tokens = [create_address(deployer, first + i) for i in range(count)]
    graph = erc20_plan({'deployer': deployer, 'factoryNonce': ERC20_NONCES['ERC20BridgeFactory'], 'tokens': tokens,
                        'vaultInitcodeHash': hashes['ERC20BridgeVault'][0], 'recoveryInitcodeHash': hashes['ERC20BridgeRecovery'][0]})
    for i, token in enumerate(tokens):
        graph['children'][token].update(tokenNonce=first + i, activationNonce=first + count + i)
    graph.update(plan=plan, nonces=dict(ERC20_NONCES),
                 addresses={name: create_address(deployer, nonce) for name, nonce in ERC20_NONCES.items()})
    return graph


def template_plan(directory, count):
    """Hash the exact checked-out Forge artifacts that the deployment will load."""
    hashes = {}
    for name in ERC20_TEMPLATES:
        artifact = json.loads((directory / f'{name}.sol' / f'{name}.json').read_text())
        hashes[name] = [_hex(keccak256(bytes.fromhex(artifact[field]['object'].removeprefix('0x'))))
                        for field in ('bytecode', 'deployedBytecode')]
    plan = {'version': 1, 'tokenCount': count, 'artifactKeccak': hashes}
    managed_erc20_plan(plan, '0x' + '01' * 20)
    return plan

def emitters(native, erc20=None):
    entries = [(native['addresses']['NativeBridgeVault11'], 'native-vault'), (native['addresses']['NativeBridgeRecovery11'], 'native-recovery')]
    if erc20:
        entries.append((erc20['factory'], 'erc20-factory'))
        for c in erc20['children'].values():
            entries += [(c['vault'], 'erc20-vault'), (c['recovery'], 'erc20-recovery')]
    return table(entries)


def partition_params(pins):
    return [f'{PARAM_RELEASE}={pins["release"]}', f'{PARAM_NOT_BEFORE}={pins["notBeforeUcTime"]}', f'{PARAM_DIGEST}={pins["digest"]}']


def ureth_flags(pins):
    return [f'--unicity.bridge-receipt-release={pins["release"]}', f'--unicity.bridge-receipt-not-before={pins["notBeforeUcTime"]}',
            f'--unicity.bridge-emitter-digest={pins["digest"]}']


def _slot(k):
    return _hex(((VR_NAMESPACE + k) % 2 ** 256).to_bytes(32, 'big'))


def _activation_slot(i, j):
    base = int.from_bytes(keccak256(i.to_bytes(32, 'big') + (VR_NAMESPACE + SLOT_ACTIVATIONS).to_bytes(32, 'big')), 'big')
    return _hex(((base + j) % 2 ** 256).to_bytes(32, 'big'))


def _set_packed(word_hex, off, size, value):
    w = bytearray(_word(word_hex or '0x' + '00' * 32))
    for i in range(size):
        w[31 - off - i] = (value >> (8 * i)) & 0xff
    return _hex(bytes(w))


def patch_vr(vr_account, pins):
    """VR's genesis storage with the latched epoch-1 entry: activations[0], activationCount 1, nextChangeId 2. VR's own allocation must
    have no activation yet and nextChangeId 1."""
    storage = {k.lower(): v for k, v in vr_account.get('storage', {}).items()}
    status, counters = storage.get(_slot(SLOT_STATUS)), storage.get(_slot(SLOT_COUNTERS))
    if counters is None or int(counters, 16) & (2 ** 64 - 1) != 1 or (status and (int(status, 16) >> (17 * 8)) & 0xffffffff):
        raise BridgeReceiptsError('VR genesis already holds an activation or a change id')
    w2 = 1 | (pins['notBeforeUcTime'] << 64) | (STATE_LATCHED << 128) | (1 << 136)
    for j, value in enumerate((rule_id(), pins['release'], _hex(w2.to_bytes(32, 'big')))):
        slot = _activation_slot(0, j)
        if slot in storage:
            raise BridgeReceiptsError('VR genesis already holds activations[0]')
        storage[slot] = value
    storage[_slot(SLOT_STATUS)] = _set_packed(status, 17, 4, 1)
    storage[_slot(SLOT_COUNTERS)] = _set_packed(counters, 0, 8, 2)
    return {**vr_account, 'storage': storage}


def verify_deployment(manifest_bridge, deployed):
    """The deployed NB2 addresses are the genesis table's: {'NativeBridgeVault11': addr, 'NativeBridgeRecovery11': addr}."""
    planned = manifest_bridge['native']['addresses']
    for name in ('NativeBridgeRecovery11', 'NativeBridgeVault11'):
        if deployed[name].lower() != planned[name].lower():
            raise BridgeReceiptsError(f'{name} deployed at {deployed[name]}, the genesis emitter table pins {planned[name]}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Build a protected ERC20 genesis deployment plan from pinned Forge artifacts')
    parser.add_argument('--erc20-artifacts', type=Path, required=True)
    parser.add_argument('--wuct-instances', type=int, default=1)
    args = parser.parse_args()
    print(json.dumps(template_plan(args.erc20_artifacts, args.wuct_instances), indent=2))
