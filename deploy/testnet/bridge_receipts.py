"""The bridge-receipt rule's genesis pieces (https://github.com/ristik/bft-core/issues/1355).

A successful ordinary transaction whose final logs include a proof-bearing event of a pinned bridge emitter is valid only if its canonical
receipt is at most 4,083 bytes (ureth enforces it). A generation with the rule carries, at genesis:

- the immutable emitter table at 0xff..e1 (code 0xfe; storage slot 0 the count, slot 1+i role<<160|address, ascending by address);
- the rule's latched epoch-1 entry in VR activations[0] (change id 1), activationCount 1 and nextChangeId 2;
- the tuple (release digest, notBeforeUcTime, table digest) in the coupled EVM shard configuration's PartitionParams, which the roots
  seed their committed schedule from, and the same tuple in the paired ureth's --unicity.bridge-* flags.

The emitter addresses are fixed before genesis by a nonce plan of a dedicated deployer account (never the funder, whose nonces every tool
of the package spends): NB2 deploys FlatReceipts, FlatLineage, the verifier, the recovery and the vault at nonces 0..4, so the recovery and
the vault are CREATE(deployer, 3) and CREATE(deployer, 4). The ERC20 factory is the third static emitter (CREATE at nonce 7). The factory has no
allocation at genesis. Its slot-zero child role mapping starts empty, and entries are added
as tokens activate their vault and recovery. The table is independent of the genesis hash.

The Go twin is bft-core's bridgereceipts package; the Rust twin is reth-unicity-execution bridge_receipts. The cross-language digest
vector is checked in all three.
"""
import argparse
import json
import re
from pathlib import Path

from evm_keys import keccak256

RULE_NAME = 'bridge-receipt-limit-v2'
MAX_RECEIPT_BYTES = 4083
TABLE = '0xff000000000000000000000000000000000000e1'
TABLE_CODE = '0xfe'
TABLE_DOMAIN = b'unicity.bridge-emitters.v1'
ROLES = {'native-vault': 1, 'native-recovery': 2, 'erc20-factory': 5}
CHILD_ROLES = {'vault': 3, 'recovery': 4}
ISSUER_INITCODE_FILES = {
    'erc20-vault.initcode': ('ERC20BridgeVault', 'vaultInitcodeHash'),
    'erc20-recovery.initcode': ('ERC20BridgeRecovery', 'recoveryInitcodeHash'),
}
ERC20_BUILD = Path(__file__).with_name('bridge-erc20-build.json')
# deploy_nb2.deploy_graph's creation order from a fresh deployer
NATIVE_NONCES = {'FlatReceipts': 0, 'FlatLineage': 1, 'NativeBridgeVerifier11': 2, 'NativeBridgeRecovery11': 3, 'NativeBridgeVault11': 4}
ERC20_NONCES = {'ERC20FlatLineage': 5, 'ERC20BridgeVerifier': 6, 'ERC20BridgeFactory': 7}
ERC20_TEMPLATES = (*ERC20_NONCES, 'ERC20BridgeVault', 'ERC20BridgeRecovery', 'WUCT')
PARAM_RELEASE, PARAM_NOT_BEFORE, PARAM_DIGEST = 'bridge_receipt_release', 'bridge_receipt_not_before', 'bridge_emitter_digest'
# The reviewed ureth releases that carry the rule, with the SHA-256 of their Cargo.lock (the NB2 execution descriptor binds it). A package whose
# ureth pin is not listed cannot generate a rule-bearing generation, and deploy_nb2.py refuses one.
RULE_URETH_RELEASES = {
    'fe30ad3b7ae52e72f90d04c1e301280fce6b8cee': '2af3ca2bb0f80e3187e81de50f96dab0f8e445d2426d51a1b9837e79b2d16d1e',
    '06434a3e0cd20d912c768dd52e55710717892f81': '2af3ca2bb0f80e3187e81de50f96dab0f8e445d2426d51a1b9837e79b2d16d1e',
    'c05f8082f2b0d31c9a1fe9226e3d5a647bad6b53': 'fb2ccd8941cd6c91d45508ae394f564c80a853094dd758b99df11c88f5a26af6',
    # ureth#139 (merge 8758f1cb2): hook fixtures and tests over #137; its Cargo.lock and execution sources are c05f8082f's
    '8758f1cb2a41424fdbb5b5e9f2d47148b04d9f89': 'fb2ccd8941cd6c91d45508ae394f564c80a853094dd758b99df11c88f5a26af6',
    # ureth#141 (merge c810e615b): test-only measured pins in vr_hook.rs and the contracts #126 fixtures over #139; same Cargo.lock and execution sources
    'c810e615ba0ca62d3ba42b4656ac69c93471af6b': 'fb2ccd8941cd6c91d45508ae394f564c80a853094dd758b99df11c88f5a26af6',
    # ureth #143 changes tx-gossip test teardown only and uses the same Cargo.lock.
    '0ec4f30eca74258ac50e0ede7b6c902f997097c0': 'fb2ccd8941cd6c91d45508ae394f564c80a853094dd758b99df11c88f5a26af6',
    # Ureth #133 adds a log RPC history check. B1 execution and receipt rules stay the same.
    '28fdd458dbaa4e65294fb161afacaa1f0a5edcda': '422dafcc14962a93e918b63239657ad86d8ca3d338721e6dfb6b7368c4c0722b',
    '4deacd8dc3fac2c89dc415ac67b32b2d83af75dc': '422dafcc14962a93e918b63239657ad86d8ca3d338721e6dfb6b7368c4c0722b',
    # Ureth #155 disables unsupported peer downloads. The receipt rule and Cargo.lock are unchanged.
    '33926ff1b7fd0f67c093a94aef5bb88abbb96ab3': '422dafcc14962a93e918b63239657ad86d8ca3d338721e6dfb6b7368c4c0722b',
    # Ureth #156 uses portable blst with the same receipt rule and Cargo.lock.
    'e4ed4a2a9b7fe2a7d5c57964b1f12a7e225b4c82': '422dafcc14962a93e918b63239657ad86d8ca3d338721e6dfb6b7368c4c0722b',
    # Ureth #159 checks counted members in the service evidence. The receipt rule and Cargo.lock are unchanged.
    '9137a57125fc2982d33683fa57711be46d75df36': '422dafcc14962a93e918b63239657ad86d8ca3d338721e6dfb6b7368c4c0722b',
    # Ureth #160 keeps the block-hash history and knows the fresh flag of CERT_BATCH_V2. The receipt rule is unchanged, Cargo.lock names one more dependency of the execution crate.
    '95eba8b6f0d3a1c7248ab8f68c62a6725a9a0616': '171ed3c478c883967fe7f26b4378802b4821109717513d83d36a78114345163a',
    # Ureth #167 updates the registry hook tests. The execution code and Cargo.lock are unchanged.
    'f7344e86ef5e0aa69929a49a041374c697b60a57': '171ed3c478c883967fe7f26b4378802b4821109717513d83d36a78114345163a',
    '0051cf6c2acaebda27e3e806ffa01eae99211c94': '171ed3c478c883967fe7f26b4378802b4821109717513d83d36a78114345163a',
    # the registry fixtures with the timing record. A block with the result for a timing record is accepted when the ordinary election is not due. The receipt rule, Freeze and Commit and Cargo.lock are unchanged.
    'a8858af68ddb3f0d4bd23456bf5d0de0cec41bc0': '171ed3c478c883967fe7f26b4378802b4821109717513d83d36a78114345163a',
    # the registry fixtures with stake values. The execution code and Cargo.lock are unchanged.
    '97e10e2c4a06e9db73ab34c44e5e0908b5e1ed36': '171ed3c478c883967fe7f26b4378802b4821109717513d83d36a78114345163a',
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


def child_role_slot(address):
    """Key of the emitting child in the factory's slot-zero mapping."""
    return _hex(keccak256(bytes(12) + _addr(address) + bytes(32)))


def table(entries):
    """Validated entries [(address, role name)], ascending by address."""
    out = sorted(((a.lower(), r) for a, r in entries), key=lambda e: _addr(e[0]))
    if len(out) != len(ROLES):
        raise BridgeReceiptsError('expected exactly three static emitters')
    seen = set()
    for i, (a, r) in enumerate(out):
        if r not in ROLES or _addr(a) == bytes(20) or a == TABLE:
            raise BridgeReceiptsError(f'emitter {a} with role {r}')
        if i and out[i - 1][0] == a:
            raise BridgeReceiptsError(f'duplicate emitter {a}')
        if r in seen:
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


def factory_plan(build, deployer):
    """Derive only the pinned factory and helper deployments from the dedicated deployer's nonce plan."""
    if not isinstance(build, dict) or set(build) != {'version', 'artifactKeccak'} or type(build['version']) is not int or build['version'] != 2:
        raise BridgeReceiptsError('expected an ERC20 factory build version 2')
    hashes = build['artifactKeccak']
    if not isinstance(hashes, dict) or set(hashes) != set(ERC20_TEMPLATES):
        raise BridgeReceiptsError('expected all ERC20 and WUCT artifact hashes')
    for name, pair in hashes.items():
        if not isinstance(pair, list) or len(pair) != 2 or any(
                not isinstance(h, str) or not re.fullmatch(r'0x[0-9a-f]{64}', h) or int(h, 16) == 0 for h in pair):
            raise BridgeReceiptsError(f'invalid ERC20 artifact hashes for {name}')
    addresses = {name: create_address(deployer, nonce) for name, nonce in ERC20_NONCES.items()}
    return {'factory': addresses['ERC20BridgeFactory'], 'nonces': dict(ERC20_NONCES), 'addresses': addresses, 'plan': build}


def factory_pair(graph, token):
    hashes = graph['plan']['artifactKeccak']
    vault, recovery = erc20_children(graph['factory'], token, hashes['ERC20BridgeVault'][0], hashes['ERC20BridgeRecovery'][0])
    return {'vault': vault, 'recovery': recovery}


def template_build(directory):
    """Hash the exact checked-out Forge artifacts that the deployment will load."""
    hashes = {}
    for name in ERC20_TEMPLATES:
        artifact = json.loads((directory / f'{name}.sol' / f'{name}.json').read_text())
        hashes[name] = [_hex(keccak256(bytes.fromhex(artifact[field]['object'].removeprefix('0x'))))
                        for field in ('bytecode', 'deployedBytecode')]
    return {'version': 2, 'artifactKeccak': hashes}


def emitters(native, erc20):
    return table([
        (native['addresses']['NativeBridgeVault11'], 'native-vault'),
        (native['addresses']['NativeBridgeRecovery11'], 'native-recovery'),
        (erc20['factory'], 'erc20-factory'),
    ])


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


def require_genesis_table(network, manifest, deployment=None):
    """Check the same offline genesis inputs before signing, building and publishing."""
    try:
        return _genesis_table(network, manifest, deployment)
    except (BridgeReceiptsError, OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError) as exc:
        raise SystemExit(f'NB2 genesis table: {exc}') from exc


def _genesis_table(network, manifest, deployment):
    section = manifest.get('bridge_receipts')
    if not section:
        raise BridgeReceiptsError('NB2 requires the genesis bridge table')
    if section.get('table') != TABLE:
        raise BridgeReceiptsError('the manifest must name the fixed genesis bridge table')
    params = json.loads((network / 'full-shard-conf.json').read_text()).get('partitionParams', {})
    keys = (PARAM_RELEASE, PARAM_NOT_BEFORE, PARAM_DIGEST)
    if not all(key in params for key in keys):
        raise BridgeReceiptsError('the EVM PDR must pin the complete bridge-receipt tuple')
    if section.get('ruleId') != rule_id():
        raise BridgeReceiptsError('the manifest must pin bridge receipt rule v2')
    entries = [(e['address'], e['role']) for e in section['emitters']]
    computed = digest(entries)
    if computed != params[PARAM_DIGEST].lower() or computed != section['pins']['digest'].lower():
        raise BridgeReceiptsError('the manifest\'s emitter table does not hash to the digest the genesis PDR pins')
    if section['pins']['release'].lower() != params[PARAM_RELEASE].lower() or \
            str(section['pins']['notBeforeUcTime']) != params[PARAM_NOT_BEFORE]:
        raise BridgeReceiptsError('the manifest\'s bridge-receipt tuple is not the genesis PDR\'s')
    native = section['native']
    if native_plan(native['deployer']) != native:
        raise BridgeReceiptsError("the manifest's native plan is not the deployer's CREATE addresses")
    erc20 = section.get('erc20')
    build = json.loads(ERC20_BUILD.read_text())
    if erc20 != factory_plan(build, native['deployer']):
        raise BridgeReceiptsError('the manifest ERC20 factory differs from the pinned build and nonce plan')
    if table(entries) != emitters(native, erc20):
        raise BridgeReceiptsError('the planned bridge graph does not match all genesis emitters')
    alloc = {k.lower().removeprefix('0x'): v for k, v in json.loads((network / 'genesis.json').read_text())['alloc'].items()}
    if erc20['factory'].removeprefix('0x') in alloc:
        raise BridgeReceiptsError('the ERC20 factory must be absent at genesis')
    account = alloc.get(TABLE.lower().removeprefix('0x'))
    want = table_account(entries)

    def canon(storage):
        return {'0x' + int(k, 16).to_bytes(32, 'big').hex(): '0x' + int(v, 16).to_bytes(32, 'big').hex()
                for k, v in (storage or {}).items() if int(v, 16) != 0}

    if account is None or canon(account.get('storage')) != canon(want['storage']) or \
            account.get('code', '').lower() != want['code'].lower() or int(str(account.get('balance', '0x0')), 0) != 0 or \
            int(str(account.get('nonce', '0x0')), 0) != 0:
        raise BridgeReceiptsError('the execution genesis emitter table is not the manifest\'s')
    if deployment is not None:
        nodes = deployment['contracts']
        verify_deployment(section, {'NativeBridgeVault11': nodes['vault']['address'],
                                    'NativeBridgeRecovery11': nodes['recovery']['address']})
        if deployment['deployer'].lower() != native['deployer'].lower() or (
                'erc20' in deployment and deployment['erc20']['factory'].lower() != erc20['factory'].lower()):
            raise BridgeReceiptsError('deployment does not match the genesis factory plan')
    return section


def require_wallet_release(network, manifest, release):
    """Check the addresses the wallet reads, including the native release's factory deployer."""
    section = require_genesis_table(network, manifest, release.get('deployment') or {})
    planned = section['native']['addresses']
    pins = release.get('pins', {})
    deployment = release['deployment']
    if (not pins.get('gamma') or pins['gamma'] != deployment.get('gamma') or
            not pins.get('vaultRuntimeCodeHash') or
            pins['vaultRuntimeCodeHash'] != deployment['contracts']['vault'].get('runtimeCodeHash')):
        raise SystemExit('wallet configuration or vault code hash differs from the deployment record')
    if (pins.get('executionGenesis') != manifest['genesis_hash'] or
            pins.get('vaultAddress') != planned['NativeBridgeVault11'] or
            release.get('recovery', {}).get('address') != planned['NativeBridgeRecovery11'] or
            release.get('admissionEnvelope', {}).get('binding', {}).get('emitterDigest') != section['pins']['digest']):
        raise SystemExit('wallet release differs from the genesis bridge table')
    return section


def verify_deployment(manifest_bridge, deployed):
    """The deployed NB2 addresses are the genesis table's: {'NativeBridgeVault11': addr, 'NativeBridgeRecovery11': addr}."""
    planned = manifest_bridge['native']['addresses']
    for name in ('NativeBridgeRecovery11', 'NativeBridgeVault11'):
        if deployed[name].lower() != planned[name].lower():
            raise BridgeReceiptsError(f'{name} deployed at {deployed[name]}, the genesis emitter table pins {planned[name]}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Hash pinned Forge artifacts for the v2 factory build')
    parser.add_argument('--erc20-artifacts', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(template_build(args.erc20_artifacts), indent=2))
