#!/usr/bin/env python3
"""Deploy and verify the NB2 v1.1 graph on a running testnet generation.

The generation's funder account deploys (never the faucet key: its nonces are the faucet signer's,
bft-core#1287). The release is written only after
readback of the five contracts and the native seal registry. Publish the release
and its trust files together through the authenticated operator channel.
"""
import argparse
import fcntl
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent.parent))
from deploy_bridge import image, record_image, tools   # noqa: E402  (the bridge tools image by its recorded ID, #1092)
import compose_guard   # noqa: E402  (deploy/testnet: the one way this repository runs Compose)
from handoff_ops import compose_files, overrides   # noqa: E402
import release_nb2   # noqa: E402
from release_nb2 import seal_spacing   # noqa: E402
import bridge_receipts   # noqa: E402  (deploy/testnet: the bridge-receipt rule's genesis pieces, bft-core#1355)
from gateway import VAULT_PROOF_CONFIG   # noqa: E402


class ExecutionRPC(NamedTuple):
    url: str
    network: str | None = None


ETH = ExecutionRPC('http://ureth1:8545')
CONTRACTS = '/opt/bridge/contracts'
NBP = '/opt/bridge/native-bridge-plugins'
REPO = HERE.parents[3]
# The package ships the imported-tip certificate relation. The T7 membership
# and execution descriptor sources still match this ureth pin.
RELEASE_URETH = 'fe30ad3b7ae52e72f90d04c1e301280fce6b8cee'
RELEASE_URETH_LOCK = '2af3ca2bb0f80e3187e81de50f96dab0f8e445d2426d51a1b9837e79b2d16d1e'
REGISTRY = '0xff00000000000000000000000000000000000002'
EVM_PARTITION, EVM_SHARD, AGG_PARTITION = 8, '0x80', 7
NATIVE_QMAX_DEFAULT = 10 ** 27
ERC20_QMAX = (1 << 144) - 1
DESCRIPTORS = ('cert-batch-v2', 'rsmt-member-v1', 'registry-layout', 'execution', 'build-index', 'primitive-vectors')
CONTRACT_NAMES = ('FlatReceipts', 'FlatLineage', 'NativeBridgeVerifier11', 'NativeBridgeRecovery11', 'NativeBridgeVault11')
ESTIMATE_ATTEMPTS = 6
BOUND_PARENT_REFUSAL = 'error code -32603: bound execution input rejected the block: bound parent hash mismatch'


def cast(gen, *args):
    return tools(gen, 'cast', *args, capture=True).strip()


def execution_rpc(gen, name, service, *, vr_pos):
    pod = release_nb2.execution_pod(name, service, vr_pos=vr_pos)
    if pod is None:
        return ExecutionRPC(f'http://{name}:8545')

    def running_container(service_name):
        cid = compose_guard.output(gen, 'ps', '--status', 'running', '-q', service_name, extra_files=overrides(gen)).strip()
        if not re.fullmatch(r'[0-9a-f]{64}', cid):
            raise SystemExit(f'{service_name} must have exactly one running container in this generation')
        return cid

    # The validator-network address on port 8545 is the filtered proxy. Only the pod's loopback reaches ureth directly.
    namespace = 'container:' + running_container(pod)
    execution = running_container(name)
    mode = subprocess.check_output(['docker', 'inspect', '--format', '{{.HostConfig.NetworkMode}}', execution], text=True).strip()
    if mode != namespace:
        raise SystemExit(f'{name} is running outside its configured {pod} network namespace')
    return ExecutionRPC('http://127.0.0.1:8545', namespace)


def cast_rpc(gen, target, operation, *args, transport=None):
    run = tools if transport is None else transport
    command = ('cast', operation, '--rpc-url', target.url, *args)
    if target.network:
        return run(gen, *command, network=target.network, capture=True)
    return run(gen, *command, capture=True)


def keccak(gen, data):
    return cast(gen, 'keccak', '0x' + data.hex()).lower()


def digest(data):
    return '0x' + hashlib.sha256(data).hexdigest()


def hash_fields(gen, label, *fields):
    prefix = keccak(gen, ('UNICITY/NB2/CONT/1.1/' + label).encode())
    return keccak(gen, bytes.fromhex(prefix[2:] + ''.join(field.removeprefix('0x') for field in fields)))


def rpc(gen, target, method, *params):
    return json.loads(cast_rpc(gen, target, 'rpc', '--raw', method, json.dumps(params)))


def same(name, actual, expected):
    if not isinstance(actual, str) or actual.lower() != expected.lower():
        raise SystemExit(f'{name}: expected {expected}, got {actual}')


def artifact(gen, name, hashes, directory='out-nb2'):
    data = json.loads(tools(gen, 'cat', f'{CONTRACTS}/{directory}/{name}.sol/{name}.json', capture=True))
    codes = [('0x' + data[field]['object'].removeprefix('0x')).lower() for field in ('bytecode', 'deployedBytecode')]
    for kind, code, expected in zip(('creation', 'runtime template'), codes, hashes, strict=True):
        same(f'{name} {kind} hash', keccak(gen, bytes.fromhex(code[2:])), expected)
    return codes[0]


def cast_failure_reasons(error):
    """Cast --json reports failures on stdout. Older tools use stderr."""
    try:
        result = json.loads(error.stdout or '')
    except json.JSONDecodeError:
        result = None
    if isinstance(result, dict) and isinstance(result.get('errors'), list):
        reasons = [e['message'] for e in result['errors']
                   if isinstance(e, dict) and isinstance(e.get('message'), str) and e['message']]
        if reasons:
            return list(dict.fromkeys(reasons))
    return [(error.stderr or '').strip() or 'no diagnostic from cast']


def moving_estimate_head(reason):
    reason = reason.removeprefix('Error: ')
    prefix = 'Failed to estimate gas: '
    return (reason.startswith(prefix)
            and reason[len(prefix):].removeprefix('server returned an error response: ') == BOUND_PARENT_REFUSAL)


def send(gen, arguments, label, *, target=ETH, transport=None, keys='funder-secrets', nonce=None, preflight=None):
    """Send at the selected nonce, rechecking it before every attempt. Only an unsigned estimate failure is retried."""
    creation = arguments[0] == '--create'
    action = f'the {label} creation' if creation else label
    bound = ['--nonce', str(nonce)] if nonce is not None else []
    for attempt in range(1, ESTIMATE_ATTEMPTS + 1):
        if preflight is not None:
            preflight()
        try:
            out = cast_rpc(gen, target, 'send', '--keystore', f'/gen/{keys}/keystore.json',
                           '--password-file', f'/gen/{keys}/password', *bound, '--json', *arguments, transport=transport)
            break
        except subprocess.CalledProcessError as error:
            reasons = cast_failure_reasons(error)
            # The pending head can advance during estimation (bft-core#1130).
            # This specific failure precedes signing and broadcast.
            if attempt < ESTIMATE_ATTEMPTS and moving_estimate_head(reasons[0]):
                print(f'{label}: gas estimate refused on a moving head (attempt {attempt}/{ESTIMATE_ATTEMPTS}); retrying', flush=True)
                time.sleep(min(attempt * 2, 10))
                continue
            detail = '; '.join(reasons)
            for arg in arguments[1:]:
                if creation or len(arg) > 1024:
                    detail = detail.replace(arg, '[creation bytecode redacted]' if creation else '[bytecode redacted]')
            raise SystemExit(f'{action} failed: cast exited {error.returncode}: {detail[-2000:]}') from None
    receipt = json.loads(out)
    if receipt.get('status') not in ('0x1', 1, '1'):
        raise SystemExit(f'{action} failed: {out[:400]}')
    return receipt


def create(gen, initcode, label, **kwargs):
    receipt = send(gen, ('--create', initcode), label, **kwargs)
    print(f'{label}: {receipt["contractAddress"]} in block {int(receipt["blockNumber"], 16)} (tx {receipt["transactionHash"]})')
    return receipt


def authenticated_bridge(gen, manifest, target=ETH):
    """The manifest's bridge-receipt section (bft-core#1355), held to the authenticated genesis before anything is signed: its presence must
    agree with the coupled EVM PDR the roots certify (network/full-shard-conf.json), its canonical digest, recomputed from its roles and
    addresses, must be the PDR's and the execution genesis table's, and its native addresses must be the planned ones. None for a
    generation without the rule.

    The genesis table is read offline from the generation's execution genesis (network/genesis.json, the file every ureth starts from:
    `vr-genesis verify` held its table to the PDR, and the generator derived manifest.genesis_hash from it), and that genesis is bound to
    the running chain by its block-0 hash. In VR-PoS the deployment reads block 0 directly from ureth's loopback RPC inside the validator pod."""
    section = manifest.get('bridge_receipts')
    params = json.loads((gen / 'network/full-shard-conf.json').read_text()).get('partitionParams', {})
    keys = (bridge_receipts.PARAM_RELEASE, bridge_receipts.PARAM_NOT_BEFORE, bridge_receipts.PARAM_DIGEST)
    pinned = [k for k in keys if k in params]
    if pinned and len(pinned) != len(keys):
        raise SystemExit('the EVM PDR carries a partial bridge-receipt tuple')
    if bool(pinned) != bool(section):
        raise SystemExit('the manifest\'s bridge-receipt section does not agree with the authenticated genesis PDR: '
                         + ('the PDR pins the rule but the manifest has no section' if pinned else 'the manifest has a section the PDR does not pin'))
    if not section:
        return None
    if section.get('ruleId') != bridge_receipts.rule_id():
        raise SystemExit('the manifest must pin bridge receipt rule v2')
    entries = [(e['address'], e['role']) for e in section['emitters']]
    digest = bridge_receipts.digest(entries)
    if digest != params[bridge_receipts.PARAM_DIGEST].lower() or digest != section['pins']['digest'].lower():
        raise SystemExit('the manifest\'s emitter table does not hash to the digest the genesis PDR pins')
    if section['pins']['release'].lower() != params[bridge_receipts.PARAM_RELEASE].lower() or \
            str(section['pins']['notBeforeUcTime']) != params[bridge_receipts.PARAM_NOT_BEFORE]:
        raise SystemExit('the manifest\'s bridge-receipt tuple is not the genesis PDR\'s')
    native = section['native']
    if bridge_receipts.native_plan(native['deployer']) != {'deployer': native['deployer'].lower(), 'nonces': native['nonces'],
                                                          'addresses': native['addresses']}:
        raise SystemExit('the manifest\'s native plan is not the deployer\'s CREATE addresses')
    roles = {r: a.lower() for a, r in entries}
    if roles.get('native-vault') != native['addresses']['NativeBridgeVault11'].lower() or \
            roles.get('native-recovery') != native['addresses']['NativeBridgeRecovery11'].lower():
        raise SystemExit('the protected table does not hold the planned native vault and recovery')
    erc20 = section.get('erc20')
    build = json.loads(bridge_receipts.ERC20_BUILD.read_text())
    if erc20 != bridge_receipts.factory_plan(build, native['deployer']):
        raise SystemExit('the manifest ERC20 factory differs from the pinned build and nonce plan')
    if bridge_receipts.table(entries) != bridge_receipts.emitters(native, erc20):
        raise SystemExit('the planned bridge graph does not match all genesis emitters')
    # the table the execution genesis allocated, word for word, and that genesis is the running chain's: the block-0 hash derived from the
    # local file (validated as its configuration's B1 origin), the manifest's and the live chain's must all agree
    local = local_genesis_hash(gen)
    live = rpc(gen, target, 'eth_getBlockByNumber', '0x0', False)['hash'].lower()
    if not (local == manifest['genesis_hash'].lower() == live):
        raise SystemExit(f'execution genesis mismatch: the local genesis.json derives {local}, the manifest names {manifest["genesis_hash"]}, '
                         f'the running chain has {live}')
    alloc = {k.lower().removeprefix('0x'): v for k, v in json.loads((gen / 'network/genesis.json').read_text())['alloc'].items()}
    if erc20['factory'].removeprefix('0x') in alloc:
        raise SystemExit('the ERC20 factory must be absent at genesis')
    account = alloc.get(bridge_receipts.TABLE.lower().removeprefix('0x'))
    want = bridge_receipts.table_account(entries)
    canon = lambda storage: {'0x' + int(k, 16).to_bytes(32, 'big').hex(): '0x' + int(v, 16).to_bytes(32, 'big').hex()
                             for k, v in (storage or {}).items() if int(v, 16) != 0}
    if account is None or canon(account.get('storage')) != canon(want['storage']) or \
            account.get('code', '').lower() != want['code'].lower() or int(str(account.get('balance', '0x0')), 0) != 0 or \
            int(str(account.get('nonce', '0x0')), 0) != 0:
        raise SystemExit('the execution genesis emitter table is not the manifest\'s')
    return section


def local_genesis_hash(gen, *, transport=None):
    """The block-0 hash of the generation's own finalized execution genesis (network/genesis.json), derived offline by `dnb-tool
    execution-genesis` after validating the file as the B1 origin of network/full-shard-conf.json, b1-profile.json and trust-base.json."""
    run = tools if transport is None else transport
    out = run(gen, 'dnb-tool', 'execution-genesis', '--genesis', '/gen/network/genesis.json', '--full-shard-conf', '/gen/network/full-shard-conf.json',
              '--b1-profile', '/gen/network/b1-profile.json', '--trust-base', '/gen/network/trust-base.json', capture=True).strip().lower()
    if not re.fullmatch(r'0x[0-9a-f]{64}', out):
        raise SystemExit(f'dnb-tool execution-genesis did not print a block hash: {out[:200]!r}')
    return out


# The dedicated bridge deployer's keystore (bft-core#1355): selected here, never by a manifest field.
BRIDGE_DEPLOYER_KEYS = 'bridge-deployer-secrets'


def signer_address(gen, keys, *, transport=None):
    """The address the mounted keystore `keys` signs as, derived from the key itself."""
    run = tools if transport is None else transport
    return run(gen, 'cast', 'wallet', 'address', '--keystore', f'/gen/{keys}/keystore.json', '--password-file', f'/gen/{keys}/password',
               capture=True).strip().lower()


def bound_deployer(gen, receipts_rule, *, transport=None):
    """The authenticated plan's deployer and the keystore that signs for it: the signing account must be the planned one."""
    deployer = receipts_rule['native']['deployer'].lower()
    signer = signer_address(gen, BRIDGE_DEPLOYER_KEYS, transport=transport)
    if signer != deployer:
        raise SystemExit(f'the bridge deployer keystore signs as {signer}, not as the authenticated plan\'s deployer {deployer}: refusing to sign')
    return deployer, BRIDGE_DEPLOYER_KEYS


def write_json(path, doc):
    path.write_text(json.dumps(doc, indent=2) + '\n')


def pin_proof_vault(gen, release, erc20=None):
    # The edge and each execution guard already mount the generation's network directory read-only.
    path = gen / 'network' / VAULT_PROOF_CONFIG
    temp = path.with_suffix('.tmp')
    package = release['package']
    vaults = [release['deployment']['contracts']['vault']['address']]
    pins = {'chainId': package['chainId'], 'genesisHash': package['genesisHash'], 'vaults': vaults}
    if erc20:
        pins['factory'] = erc20['factory']
    write_json(temp, pins)
    temp.chmod(0o644)
    temp.replace(path)


def descriptors(gen, manifest, bridge, work):
    """Bind the reviewed rules and the actual immutable node artifacts into P."""
    corpus = REPO / 'testvectors/nb2-continuation-v1.1-supplement/descriptors'
    dest = work / 'public/descriptors'
    dest.mkdir(exist_ok=True)
    native = manifest['artifacts']
    hashes = {}
    tip_descriptors = {'cert-batch-v2', 'primitive-vectors', 'registry-layout', 'semantic-profile'}
    for name in (*DESCRIPTORS, 'semantic-profile'):
        if name in tip_descriptors:
            data = (HERE / f'{name}-tip.json').read_bytes()
        elif name == 'build-index':
            # The exact semantic-profile bytes identify the wallet's wire profile.
            # Bind the pinned source digests separately in the release's build index.
            profile_sources = json.loads((HERE / 'semantic-profile-sources-tip.json').read_bytes())
            if any(hashlib.sha256((REPO / path).read_bytes()).hexdigest() != expected
                   for path, expected in profile_sources.items()):
                raise SystemExit('release build index source digest differs')
            data = (json.dumps({'sources': native['sources'], 'binarySha256': native['binary_sha256'],
                                'nodeImages': native['images'], 'bridgeImage': bridge,
                                'semanticProfileSources': profile_sources}, sort_keys=True) + '\n').encode()
        else:
            data = (corpus / f'{name}.json').read_bytes()
        if name in ('cert-batch-v2', 'rsmt-member-v1', 'execution'):
            descriptor = json.loads(data)
            source = native['sources']['ureth']
            # Preserve the recorded descriptor bytes when the source already matches.
            if name != 'cert-batch-v2' or descriptor['ureth'] != source:
                descriptor['ureth'] = source
                if name == 'execution':
                    descriptor['rules']['Cargo.lock'] = bridge_receipts.RULE_URETH_RELEASES.get(source, RELEASE_URETH_LOCK)
                data = (json.dumps(descriptor, sort_keys=True) + '\n').encode()
        (dest / f'{name}.json').write_bytes(data)
        hashes[name] = digest(data)
    return hashes


def require_nonce(gen, target, deployer, nonce, label):
    for tag in ('latest', 'pending'):
        have = int(rpc(gen, target, 'eth_getTransactionCount', deployer, tag), 16)
        if have != nonce:
            raise SystemExit(f'{label}: the bridge deployer\'s {tag} nonce is {have}, the plan\'s {nonce}: aborting on nonce drift')


def deploy_graph(gen, evidence_bin, manifest, work, bridge, pin, qmax, target, *, network_id, wuct_instances=0):
    reviewed = json.loads((REPO / 'scripts/nb2-t7/pins.json').read_text())
    templates = reviewed['artifactKeccak']
    code = {name: artifact(gen, name, templates[name]) for name in CONTRACT_NAMES}
    registry_hash = code_hash(gen, target, REGISTRY)
    same('native seal registry runtime', registry_hash, reviewed['registryRuntimeKeccak'])
    if int(rpc(gen, target, 'eth_chainId'), 16) != manifest['chain_id']:
        raise SystemExit('execution chain ID differs from generation manifest')
    same('execution genesis', rpc(gen, target, 'eth_getBlockByNumber', '0x0', False)['hash'], manifest['genesis_hash'])

    spacing = seal_spacing(manifest)
    descriptor_hashes = descriptors(gen, manifest, bridge, work)
    fields = [descriptor_hashes[name] for name in DESCRIPTORS]
    profile = descriptor_hashes['semantic-profile']
    nodes = {'registry': {'address': REGISTRY, 'runtimeCodeHash': registry_hash}}
    receipts_rule = authenticated_bridge(gen, manifest, target)
    erc20 = receipts_rule.get('erc20') if receipts_rule else None
    erc20_code = {name: artifact(gen, name, erc20['plan']['artifactKeccak'][name], 'out-nb2-erc20')
                  for name in bridge_receipts.ERC20_TEMPLATES} if erc20 else None
    if receipts_rule:
        # bft-core#1355: the genesis emitter table pins the recovery and the vault at the bridge deployer's planned nonces, and the
        # keystore that signs must be that deployer
        deployer, keys = bound_deployer(gen, receipts_rule)
    elif 'funder_address' not in manifest:
        raise SystemExit('the generation has no funder account (generate.py funder-secrets/): the faucet key is the faucet signer\'s alone')
    else:
        deployer, keys = manifest['funder_address'], 'funder-secrets'
    if receipts_rule:
        require_nonce(gen, target, deployer, 0, 'bridge deployment')
    # On a partial failure there is no safe implicit retry of a creation.
    (work / '.deployment-started').touch(exist_ok=False)

    def deploy(role, name, signature=None, *args):
        encoded = cast(gen, 'abi-encode', signature, *args)[2:] if signature else ''
        planned = receipts_rule['native']['nonces'][name] if receipts_rule else None

        def preflight():
            require_nonce(gen, target, deployer, planned, name)
        receipt = create(gen, code[name] + encoded, name, target=target, keys=keys, nonce=planned,
                         preflight=preflight if receipts_rule else None)
        address = receipt['contractAddress'].lower()
        if receipts_rule and address != receipts_rule['native']['addresses'][name].lower():
            raise SystemExit(f'{name} deployed at {address}, the plan predicts {receipts_rule["native"]["addresses"][name]}')
        block_hash = receipt['blockHash']
        nodes[role] = {'contract': name, 'address': address, 'block': int(receipt['blockNumber'], 16),
                       'blockHash': block_hash, 'transaction': receipt['transactionHash'],
                       'runtimeCodeHash': code_hash(gen, target, address, canonical_block(block_hash)),
                       'creationCodeHash': templates[name][0], 'runtimeTemplateHash': templates[name][1],
                       'constructorArgs': '0x' + encoded}
        return address, nodes[role]['runtimeCodeHash']

    receipts, receipts_hash = deploy('receipts', 'FlatReceipts')
    same('receipt helper runtime', receipts_hash, templates['FlatReceipts'][1])
    lineage, lineage_hash = deploy('lineage', 'FlatLineage', 'f(address)', receipts)
    ordinary, ordinary_hash = deploy('ordinary', 'NativeBridgeVerifier11',
        'f(address,bytes32,bytes32,bytes32)', lineage, lineage_hash, profile, registry_hash)

    # The recovery creation consumes nonce n and the vault consumes n+1.
    latest = int(rpc(gen, target, 'eth_getTransactionCount', deployer, 'latest'), 16)
    pending = int(rpc(gen, target, 'eth_getTransactionCount', deployer, 'pending'), 16)
    if latest != pending:
        raise SystemExit('the deployer has pending transactions')
    predicted = cast(gen, 'compute-address', '--nonce', str(latest + 1), deployer).split()[-1].lower()
    config = json.loads(subprocess.check_output([str(evidence_bin), 'gamma', '-flat', '-network', str(network_id),
        '-root-genesis', pin, '-execution-genesis', manifest['genesis_hash'], '-chain-id', str(manifest['chain_id']),
        '-evm-partition', str(EVM_PARTITION), '-evm-shard', EVM_SHARD, '-aggregator-partition', str(AGG_PARTITION),
        '-vault', predicted, '-verifier', ordinary, '-verifier-code-hash', ordinary_hash, '-profile-hash', profile,
        '-k', '64', '-b', '16', '-qmax', str(qmax)], text=True))
    gamma, domain = config['gamma'], config['domain']
    same('Go Γ domain', digest(bytes.fromhex(gamma[2:])), domain)

    def pin_record(role, address, identity):
        return f'{role:04x}' + address.removeprefix('0x') + identity[2:]

    records = [
        pin_record(1, ordinary, ordinary_hash), pin_record(2, receipts, receipts_hash),
        pin_record(3, '0000000000000000000000000000000000000100', fields[0]),
        pin_record(4, '0000000000000000000000000000000000000102', fields[1]),
        pin_record(5, REGISTRY, hash_fields(gen, 'REGISTRY', registry_hash, fields[2])),
        pin_record(256, lineage, lineage_hash),
    ]
    release = hash_fields(gen, 'RELEASE', *fields)
    pins = hash_fields(gen, 'PINS', release, f'{len(records):04x}', *records)
    salt = '0x' + secrets.token_hex(32)
    recovery, recovery_hash = deploy('recovery', 'NativeBridgeRecovery11',
        'f(bytes,address,bytes32,(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32),bytes32)',
        gamma, ordinary, salt, '(' + ','.join(fields) + ')', pins)
    vault, _ = deploy('vault', 'NativeBridgeVault11', 'f(bytes,address,bytes32,bytes32,uint64)', gamma, recovery, recovery_hash, profile,
                      str(spacing))
    same('vault predicted from the deployer nonce', vault, predicted)
    if receipts_rule:
        pinned = {e['role']: e['address'].lower() for e in receipts_rule['emitters']}
        same('vault pinned by the genesis emitter table', vault, pinned['native-vault'])
        same('recovery pinned by the genesis emitter table', recovery, pinned['native-recovery'])

    result = {'build': 'production', 'fields': config, 'gamma': gamma, 'domain': domain, 'deployer': deployer,
            'contracts': nodes, 'release': release, 'pins': pins, 'pinRecords': ['0x' + r for r in records],
            'salt': salt, 'recoveryGeneration': hash_fields(gen, 'GEN', salt, domain), 'sealSpacing': spacing,
            'descriptors': descriptor_hashes, 'trustPin': pin, 'firstBlock': nodes['receipts']['block'],
            'compiler': {'solc': '0.8.37', 'evm': 'cancun', 'viaIR': True,
                         'optimizerRuns': {'src/nb2/verifier/**': 1, 'default': 200}}}
    if erc20:
        result['erc20'] = deploy_erc20(gen, target, work, manifest, pin, result, erc20, erc20_code, spacing,
                                       network_id=network_id, wuct_instances=wuct_instances)
    return result


def code_hash(gen, target, address, at='latest'):
    code = rpc(gen, target, 'eth_getCode', address, at)
    if code == '0x':
        raise SystemExit(f'{target.url} has no code at {address}')
    return keccak(gen, bytes.fromhex(code[2:]))


def canonical_block(block_hash):
    return {'blockHash': block_hash, 'requireCanonical': True}


def wait_finalized(gen, target, height):
    for _ in range(120):
        head = rpc(gen, target, 'eth_getBlockByNumber', 'finalized', False)
        if head and int(head['number'], 16) >= height:
            return head
        time.sleep(1)
    raise SystemExit(f'{target} did not finalize bridge deployment block {height}')


def activation_event(receipt, factory, topics):
    matches = [log for log in receipt.get('logs', [])
               if log['address'].lower() == factory and [topic.lower() for topic in log['topics']] == topics]
    if len(matches) != 1 or matches[0].get('removed'):
        raise SystemExit('ERC20 activation receipt must contain exactly one matching factory event')
    return matches[0]


def prior_activation(gen, target, factory, topics, first_block, repeat):
    """Find the event for a successful, logless repeat without skipping its planned nonce."""
    last_block = int(repeat['blockNumber'], 16)
    logs = []
    for start in range(first_block, last_block + 1, 10_000):
        logs.extend(rpc(gen, target, 'eth_getLogs', {'address': factory, 'topics': topics,
                        'fromBlock': hex(start), 'toBlock': hex(min(start + 9_999, last_block))}))
    if len(logs) != 1 or logs[0].get('removed'):
        raise SystemExit('ERC20 repeat must have exactly one prior factory activation')
    event = logs[0]
    height = int(event['blockNumber'], 16)
    if not first_block <= height <= last_block or event['transactionHash'].lower() == repeat['transactionHash'].lower():
        raise SystemExit('ERC20 factory activation is outside the prior activation window')
    wait_finalized(gen, target, last_block)
    block = rpc(gen, target, 'eth_getBlockByNumber', hex(last_block), False)
    same('ERC20 repeat canonical block', (block or {}).get('hash'), repeat['blockHash'])
    block = rpc(gen, target, 'eth_getBlockByNumber', hex(height), False)
    same('ERC20 prior activation canonical block', (block or {}).get('hash'), event['blockHash'])
    receipt = rpc(gen, target, 'eth_getTransactionReceipt', event['transactionHash'])
    if not receipt or receipt.get('status') != '0x1':
        raise SystemExit('ERC20 prior activation is missing its successful canonical receipt')
    same('ERC20 prior activation receipt block', receipt['blockHash'], event['blockHash'])
    same('ERC20 prior activation receipt height', receipt['blockNumber'], event['blockNumber'])
    same('ERC20 prior activation receipt transaction', receipt['transactionHash'], event['transactionHash'])
    log = activation_event(receipt, factory, topics)
    if any(log[key] != event[key] for key in ('address', 'topics', 'data', 'logIndex')):
        raise SystemExit('ERC20 prior activation event differs from its canonical receipt')
    return receipt, log


def deploy_erc20(gen, target, work, manifest, pin, native, graph, code, spacing, *, network_id, wuct_instances):
    dest = work / 'public/descriptors'
    profile_bytes = tools(gen, 'cat', f'{NBP}/protocol/profile-erc20.json', capture=True).encode()
    profile = digest(profile_bytes)
    (dest / 'semantic-profile-erc20.json').write_bytes(profile_bytes)
    templates = graph['plan']['artifactKeccak']
    build = {'nativeBuildIndex': native['descriptors']['build-index'], 'artifactKeccak': templates,
             'wallet': json.loads((HERE.parent / 'pins.json').read_text())['native-bridge-plugins']}
    build_bytes = (json.dumps(build, sort_keys=True) + '\n').encode()
    (dest / 'erc20-build-index.json').write_bytes(build_bytes)
    fields = [digest(build_bytes) if name == 'build-index' else native['descriptors'][name] for name in DESCRIPTORS]
    nodes = {}
    deployer = native['deployer']

    def deploy(name, address, nonce, signature=None, *args):
        abi = cast(gen, 'abi-encode', signature, *args)[2:] if signature else ''
        receipt = create(gen, code[name] + abi, name, target=target, nonce=nonce, keys=BRIDGE_DEPLOYER_KEYS,
                         preflight=lambda: require_nonce(gen, target, deployer, nonce, name))
        same(f'{name} planned CREATE address', receipt['contractAddress'], address)
        node = {'runtimeCodeHash': code_hash(gen, target, address, canonical_block(receipt['blockHash'])),
                'address': address, 'block': int(receipt['blockNumber'], 16), 'blockHash': receipt['blockHash'],
                'transaction': receipt['transactionHash'], 'constructorArgs': '0x' + abi}
        return node

    def part(name, signature, *args):
        node = deploy(name, graph['addresses'][name], graph['nonces'][name], signature, *args)
        nodes[name] = node
        return node['address'], node['runtimeCodeHash']

    lineage, lineage_hash = part('ERC20FlatLineage', 'f(address)', native['contracts']['receipts']['address'])
    ordinary, ordinary_hash = part('ERC20BridgeVerifier', 'f(address,bytes32,bytes32,bytes32)',
                                  lineage, lineage_hash, profile, native['contracts']['registry']['runtimeCodeHash'])
    salt = '0x' + secrets.token_hex(32)
    vault_template, recovery_template = templates['ERC20BridgeVault'][0], templates['ERC20BridgeRecovery'][0]
    factory, factory_hash = part(
        'ERC20BridgeFactory',
        'f((uint16,bytes32,bytes32,uint32,bytes,uint32,uint144),(address,bytes32,bytes32,bytes32,bytes32,bytes32,(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32),uint64))',
        f'({network_id},{pin},{manifest["genesis_hash"]},{EVM_PARTITION},{EVM_SHARD},{AGG_PARTITION},{ERC20_QMAX})',
        f'({ordinary},{ordinary_hash},{profile},{salt},{vault_template},{recovery_template},({",".join(fields)}),{spacing})',
    )
    same('ERC20 factory seal spacing', factory_spacing(gen, target, factory), str(spacing))
    assets = {}
    first = graph['nonces']['ERC20BridgeFactory'] + 1
    children = []
    for i in range(wuct_instances):
        token = bridge_receipts.create_address(deployer, first + i)
        plan = bridge_receipts.factory_pair(graph, token)
        children.append((token, {**plan, 'tokenNonce': first + i, 'activationNonce': first + wuct_instances + i}))
    for token, plan in children:
        nodes[token] = deploy('WUCT', token, plan['tokenNonce'])
        same('immutable WUCT runtime', nodes[token]['runtimeCodeHash'], templates['WUCT'][1])
    event = cast(gen, 'keccak', 'ERC20Activated(address,address,address,bytes32,bytes32,bytes32)').lower()
    for token, plan in children:
        nonce = plan['activationNonce']
        label = f'activate WUCT {token}'
        receipt = send(gen, (factory, 'activate(address,bytes,bytes)', token, code['ERC20BridgeVault'], code['ERC20BridgeRecovery']),
                       label, target=target, nonce=nonce, keys=BRIDGE_DEPLOYER_KEYS,
                       preflight=lambda: require_nonce(gen, target, deployer, nonce, label))
        topics = [event, *('0x' + '00' * 12 + address[2:] for address in (token, plan['vault'], plan['recovery']))]
        if receipt['logs']:
            log = activation_event(receipt, factory, topics)
        else:
            receipt, log = prior_activation(gen, target, factory, topics, nodes[token]['block'], receipt)
        at = canonical_block(receipt['blockHash'])
        if not re.fullmatch(r'0x[0-9a-fA-F]{192}', log['data']):
            raise SystemExit('ERC20 activation differs from the predicted pair')
        words = ['0x' + log['data'][i:i+64].lower() for i in range(2, 194, 64)]
        cfg_call = cast(gen, 'sig', 'config()')
        gamma = cast(gen, 'abi-decode', 'config()(bytes)', rpc(gen, target, 'eth_call', {'to': plan['vault'], 'data': cfg_call}, at))
        same('ERC20 activation domain', words[0], digest(bytes.fromhex(gamma[2:])))
        for i, role in enumerate(('vault', 'recovery'), 1):
            same(f'ERC20 {role} activation runtime', code_hash(gen, target, plan[role], at), words[i])
        assets[token] = {**plan, 'gamma': gamma, 'domain': words[0], 'vaultRuntimeHash': words[1], 'recoveryRuntimeHash': words[2],
                         'activationTx': receipt['transactionHash'], 'block': int(receipt['blockNumber'], 16), 'blockHash': receipt['blockHash']}
    return {'fundingQualified': False, 'factory': factory, 'factoryRuntimeHash': factory_hash, 'generation': salt, 'sealSpacing': spacing,
            'nodes': nodes, 'assets': assets, 'block': max([nodes['ERC20BridgeFactory']['block'], *(asset['block'] for asset in assets.values())]),
            'semanticProfile': profile}


def factory_spacing(gen, target, factory, at='latest'):
    raw = rpc(gen, target, 'eth_call', {'to': factory, 'data': cast(gen, 'sig', 'SEAL_SPACING()')}, at)
    return cast(gen, 'abi-decode', 'SEAL_SPACING()(uint64)', raw).split()[0]


def verify_erc20(gen, target, head, graph, planned, deployer):
    at = canonical_block(head['hash'])
    factory = graph['nodes']['ERC20BridgeFactory']
    same('finalized ERC20 factory address', factory['address'], planned['factory'])
    same('factory address in deployment evidence', graph['factory'], factory['address'])
    same('factory runtime in deployment evidence', graph['factoryRuntimeHash'], factory['runtimeCodeHash'])
    block = rpc(gen, target, 'eth_getBlockByNumber', hex(factory['block']), False)
    same('ERC20 factory finalized creation block', block['hash'], factory['blockHash'])
    tx = rpc(gen, target, 'eth_getTransactionByHash', factory['transaction'])
    receipt = rpc(gen, target, 'eth_getTransactionReceipt', factory['transaction'])
    if (tx['to'] is not None or int(tx['nonce'], 16) != planned['nonces']['ERC20BridgeFactory'] or
            receipt['status'] != '0x1'):
        raise SystemExit('ERC20 factory deployment is not the successful pinned CREATE')
    same('ERC20 factory deployer', tx['from'], deployer)
    same('ERC20 factory creation transaction block', tx['blockHash'], factory['blockHash'])
    same('ERC20 factory creation receipt block', receipt['blockHash'], factory['blockHash'])
    same('ERC20 factory creation receipt address', receipt['contractAddress'], planned['factory'])
    code = artifact(gen, 'ERC20BridgeFactory', planned['plan']['artifactKeccak']['ERC20BridgeFactory'], 'out-nb2-erc20')
    same('ERC20 factory creation and constructor inputs', tx['input'], code + factory['constructorArgs'][2:])
    same('ERC20 finalized factory seal spacing', factory_spacing(gen, target, graph['factory'], at), str(graph['sealSpacing']))
    for node in graph['nodes'].values():
        same('ERC20 finalized creation runtime', code_hash(gen, target, node['address'], at), node['runtimeCodeHash'])
    for token, asset in graph['assets'].items():
        block = rpc(gen, target, 'eth_getBlockByNumber', hex(asset['block']), False)
        same('ERC20 finalized activation block', block['hash'], asset['blockHash'])
        pair = bridge_receipts.factory_pair(planned, token)
        for role, value in bridge_receipts.CHILD_ROLES.items():
            same(f'ERC20 finalized {role} address', asset[role], pair[role])
            same(f'ERC20 finalized {role} runtime', code_hash(gen, target, asset[role], at), asset[f'{role}RuntimeHash'])
            word = rpc(gen, target, 'eth_getStorageAt', graph['factory'], bridge_receipts.child_role_slot(asset[role]), at)
            same(f'ERC20 finalized {role} registry word', word, f'0x{value:064x}')


def verify_graph(gen, record, head, target=ETH):
    at = canonical_block(head['hash'])
    finalized = int(head['number'], 16)
    nodes = record['contracts']
    for role, node in nodes.items():
        if 'transaction' in node:
            if node['block'] > finalized:
                raise SystemExit(f'{target} {role} creation is above finalized block {finalized}')
            creation = rpc(gen, target, 'eth_getBlockByNumber', hex(node['block']), False)
            same(f'{target} {role} canonical creation block', (creation or {}).get('hash'), node['blockHash'])
        same(f'{target} {role} runtime', code_hash(gen, target, node['address'], at), node['runtimeCodeHash'])
    if 'sealSpacing' in record:
        vault = nodes['vault']
        tx = rpc(gen, target, 'eth_getTransactionByHash', vault['transaction'])
        args = vault['constructorArgs'][2:].lower()
        if (not tx or tx.get('to') is not None or tx.get('blockHash') != vault['blockHash'] or
                not tx['input'].lower().endswith(args)):
            raise SystemExit(f'{target} native vault constructor differs from the finalized creation transaction')
        initcode = bytes.fromhex(tx['input'][2:-len(args)])
        same(f'{target} native vault creation code', keccak(gen, initcode), vault['creationCodeHash'])
    address = lambda role: nodes[role]['address']
    runtime = lambda role: nodes[role]['runtimeCodeHash']
    profile = record['descriptors']['semantic-profile']
    hooks = {'LINEAGE()(address)': address('lineage'), 'LINEAGE_HASH()(bytes32)': runtime('lineage'),
             'RECEIPTS()(address)': address('receipts'), 'RECEIPTS_HASH()(bytes32)': runtime('receipts'),
             'REGISTRY_HASH()(bytes32)': runtime('registry')}
    checks = {
        'lineage': {'RECEIPTS()(address)': address('receipts'), 'RECEIPTS_HASH()(bytes32)': runtime('receipts')},
        'ordinary': {**hooks, 'PROFILE_HASH()(bytes32)': profile},
        'recovery': {**hooks, 'ORDINARY()(address)': address('ordinary'), 'ORDINARY_HASH()(bytes32)': runtime('ordinary'),
                     'VAULT()(address)': address('vault'), 'DOMAIN()(bytes32)': record['domain'],
                     'PINS()(bytes32)': record['pins'], 'GENERATION()(bytes32)': record['recoveryGeneration']},
        'vault': {'config()(bytes)': record['gamma'], 'domain()(bytes32)': record['domain'],
                  'RECOVERY()(address)': address('recovery'), 'RECOVERY_RUNTIME()(bytes32)': runtime('recovery'),
                  'RECOVERY_PINS()(bytes32)': record['pins'], 'RECOVERY_GENERATION()(bytes32)': record['recoveryGeneration']},
    }
    for role, getters in checks.items():
        for getter, value in getters.items():
            signature = getter[:getter.index(')') + 1]
            data = cast(gen, 'sig', signature)
            raw = rpc(gen, target, 'eth_call', {'to': address(role), 'data': data}, at)
            same(f'{target.url} {role} {getter}', cast(gen, 'abi-decode', getter, raw), value)


def run_deployment(gen, evidence_bin, qmax, output, *, wuct_instances=0):
    manifest = json.loads((gen / 'manifest.json').read_text())
    if not manifest.get('utb'):
        raise SystemExit('NB2 v1.1 requires a UTB generation')
    if wuct_instances and not manifest.get('bridge_receipts'):
        raise SystemExit('--wuct-instances requires a generation with the pinned v2 factory')
    source = manifest['artifacts']['sources']['ureth']
    if manifest.get('bridge_receipts'):
        # a generation with the bridge-receipt rule runs a ureth release that carries it; its descriptors name that release
        if source not in bridge_receipts.RULE_URETH_RELEASES:
            raise SystemExit('generation ureth is not a reviewed release with the bridge-receipt rule')
    # The reviewed #129 merge has the exact execution tree of the pre-merge release. The #137 merge keeps its execution
    # sources; its execution descriptor names its own Cargo.lock (bridge_receipts.RULE_URETH_RELEASES).
    elif source not in (RELEASE_URETH, '06434a3e0cd20d912c768dd52e55710717892f81', 'c05f8082f2b0d31c9a1fe9226e3d5a647bad6b53',
                        '8758f1cb2a41424fdbb5b5e9f2d47148b04d9f89', 'c810e615ba0ca62d3ba42b4656ac69c93471af6b',
                        '0ec4f30eca74258ac50e0ede7b6c902f997097c0', '28fdd458dbaa4e65294fb161afacaa1f0a5edcda',
                        '4deacd8dc3fac2c89dc415ac67b32b2d83af75dc', '33926ff1b7fd0f67c093a94aef5bb88abbb96ab3',
                        'd5ab7e4dda2e4766f1605602cf90d5c04ba8ac6d'):
        raise SystemExit('generation ureth is outside the reviewed NB2 native descriptors')
    profile = json.loads((gen / 'network/b1-profile.json').read_bytes())
    if type(profile.get('executionRevision')) is not int or profile['executionRevision'] != 2:
        raise SystemExit('NB2 imported-tip semantics require B1 execution revision 2')
    network_id = json.loads((gen / 'network/trust-base.json').read_bytes()).get('networkId')
    profile_network = profile.get('network')
    if type(network_id) is not int or not 0 < network_id <= 0xffff:
        raise SystemExit('NB2 requires a valid trust-base network ID')
    if type(profile_network) is not int or profile_network != network_id:
        raise SystemExit('NB2 trust-base network ID differs from the B1 profile')
    if not evidence_bin.is_file() or not os.access(evidence_bin, os.X_OK):
        raise SystemExit('nb2-evidence must be an executable file')
    if not 0 < qmax < 2 ** 144:
        raise SystemExit('Qmax must be positive and below 2^144')
    bridge = image(gen)
    vr_pos = release_nb2.is_vr_package(manifest)
    services = release_nb2.active_services(gen, vr_pos=vr_pos)
    limits = release_nb2.admission(gen, manifest, bridge, services)
    sources = limits[0]
    interval = release_nb2.certified_interval(gen, manifest)
    pins = json.loads((HERE.parent / 'pins.json').read_text())
    for name in ('contracts', 'native-bridge-plugins'):
        same(f'bridge image {name} pin', sources.get(name), pins[name])
    same('bridge dnb-tool bft pin', sources.get('bft'), manifest['artifacts']['sources']['bft'])
    targets = [execution_rpc(gen, f'ureth{i}', services[f'ureth{i}'], vr_pos=vr_pos) for i in range(1, manifest['validators'] + 1)]
    record_image(gen, bridge)
    tools(gen, 'dnb-tool', 'trust-bundle', '--trust-base', '/gen/network/trust-base.json',
          '--out', '/work/nb2/public/trust-base.bundle.cbor', '--out-pin', '/work/nb2/public/trust-base.genesis.entryid')
    pin = '0x' + (output / 'public/trust-base.genesis.entryid').read_text().strip().removeprefix('0x')
    same('trust bundle genesis', pin, '0x' + manifest['utb']['genesis_id'].removeprefix('0x'))
    record = deploy_graph(gen, evidence_bin, manifest, output, bridge, pin, qmax, targets[0],
                          network_id=network_id, wuct_instances=wuct_instances)
    record['certifiedBlockInterval'] = interval
    record['walletRevision'] = sources['native-bridge-plugins']
    record_path = output / 'deployment.json'
    write_json(record_path, record)
    checkpoints = []
    for i, target in enumerate(targets, 1):
        genesis = rpc(gen, target, 'eth_getBlockByNumber', '0x0', False)
        same(f'ureth{i} execution genesis', genesis['hash'], manifest['genesis_hash'])
        # Wait for each paired validator to see the vault creation before comparing its graph.
        block = record['erc20']['block'] if 'erc20' in record else record['contracts']['vault']['block']
        head = wait_finalized(gen, target, block)
        verify_graph(gen, record, head, target)
        if 'erc20' in record:
            verify_erc20(gen, target, head, record['erc20'], manifest['bridge_receipts']['erc20'], record['deployer'])
        checkpoint = {'validator': i, 'blockHash': head['hash'], 'blockNumber': int(head['number'], 16)}
        checkpoints.append(checkpoint)
        print(f'ureth{i}: verified five contracts and native registry at finalized block '
              f'{checkpoint["blockNumber"]} ({checkpoint["blockHash"]})', flush=True)
    if 'erc20' in record:
        for asset in record['erc20']['assets'].values():
            asset['childRoles'] = dict(bridge_receipts.CHILD_ROLES)
    record['readbackCheckpoints'] = checkpoints
    record['executionGenesis'] = manifest['genesis_hash']
    write_json(record_path, record)
    doc = release_nb2.build(gen, {k: v for k, v in record.items() if k != 'erc20'}, bridge, services, limits=limits)
    path = output / 'public/nb2-release.json'
    temp = path.with_suffix('.tmp')
    write_json(temp, doc)
    erc20 = record.get('erc20')
    if erc20:
        hashes = manifest['bridge_receipts']['erc20']['plan']['artifactKeccak']
        for filename, (contract, _) in bridge_receipts.ISSUER_INITCODE_FILES.items():
            code = artifact(gen, contract, hashes[contract], 'out-nb2-erc20')
            destination = output / 'public' / filename
            staged_code = destination.with_suffix('.tmp')
            staged_code.write_text(code + '\n')
            staged_code.replace(destination)
        erc20_path = output / 'public/erc20-deployment.json'
        staged = erc20_path.with_suffix('.tmp')
        write_json(staged, {**erc20, 'chainId': manifest['chain_id'], 'executionGenesis': manifest['genesis_hash'],
                            'rootPin': pin, 'emitterDigest': manifest['bridge_receipts']['pins']['digest'],
                            'certifiedBlockInterval': interval,
                            'readbackCheckpoints': checkpoints})
        staged.replace(erc20_path)
    pin_proof_vault(gen, doc, erc20)
    temp.replace(path)
    if os.getuid() == 0:
        subprocess.run(['chown', '-R', '10001:10001', str(gen / 'bridge')], check=True)
    print(json.dumps({'release': str(path), 'domain': record['domain'],
                      'contracts': {role: node['address'] for role, node in record['contracts'].items()}}))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('generation', type=Path)
    p.add_argument('--nb2-evidence', type=Path, required=True,
                   help='build from this checkout with go build ./scripts/nb2-evidence')
    p.add_argument('--qmax', type=int, default=NATIVE_QMAX_DEFAULT, help='native UCT vault liability cap')
    p.add_argument('--wuct-instances', type=int, default=0,
                   help='sample WUCT tokens to deploy and activate after genesis (default 0)')
    a = p.parse_args()
    if a.wuct_instances < 0:
        p.error('--wuct-instances must be nonnegative')
    gen = a.generation.resolve()
    output = gen / 'bridge/nb2'
    (output / 'public').mkdir(parents=True, exist_ok=True)
    with (output / '.deploy.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit('another NB2 deployment is active for this generation') from None
        if (output / '.deployment-started').exists() or (output / 'deployment.json').exists():
            raise SystemExit('this generation already attempted an NB2 deployment; use a fresh generation')
        run_deployment(gen, a.nb2_evidence.resolve(), a.qmax, output, wuct_instances=a.wuct_instances)


if __name__ == '__main__':
    main()
