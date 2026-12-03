"""Build the wallet release for one checked NB2 v1.1 generation."""
import hashlib
import json
import math
import os
import re
import subprocess
from pathlib import Path

# deploy_nb2 imports this directory directly. test_package loads this file by path.
import sys
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import admission_envelopes as b1_admission


HERE = Path(__file__).resolve().parent
TESTNET = HERE.parent.parent
ARTIFACTS = TESTNET / 'artifacts'
REPO = HERE.parents[3]
T7 = REPO / 'docs/design/nb2-t7-qualification-evidence.json'
PROVISIONAL = 'testnet-provisional'
MAX_CALL_GAS = 24_000_000
CALLDATA_BYTES = 393_216
NBP = '/opt/bridge/native-bridge-plugins'

# L_max, the wallets' pinned encoded-transaction limit (spec section 4.3; owner-question default 512 KiB, fallback 128 KiB). It must lie within
# every limit of the path: each validator's pool (--txpool.max-tx-input-bytes, set by the B1 profile's ureth flags: 4 MiB at this bft pin, twice
# the protocol 6/7 envelope) and the gateway's eth_sendRawTransaction body (2 L_max + 64 KiB, section 12.7).
L_MAX = 512 << 10
GAS_RESERVE = 500_000   # spec section 12.4, fixed by #1098
RETURN_RESERVE_SEGMENTS = 64   # spec section 12.5 default (PARAM, #1105)
# The wallet must verify this total lag, including the tip source's own lag.
OBSERVATION_LAG_BLOCKS = 1
WALLET_FRESHNESS_CHECK = 'certified-tip-ancestry-v1'
# Add only reviewed wallet revisions that enforce freshness and height deadlines for both assets.
SETTLEMENT_WALLET_REVISIONS: frozenset[str] = frozenset({
    'fa36acffcf0c54a82ca3c0ad29a3c841fe9f9b4c',  # native-bridge-plugins#116
    '3260341a41fee0db864cd2c900d267559a98986d',  # native-bridge-plugins#117
    'f5e8b370ab57f40cb7d5d1128eaefc9f41d85148',  # native-bridge-plugins#118
    '7dccd090ce8f0950bbd0f1bf255b273c38a5889f',  # native-bridge-plugins#119
    'c415a013037db9cf78ad5ca2eb0e0cc93d68586b',  # native-bridge-plugins#122
    '7586560bd9d79aa2d1eb413134cefb2757b470e4',  # native-bridge-plugins#123
    'f153a9914c12d12382bef8de5a6da62908b86a3c',  # native-bridge-plugins#124
})
PACED_NATIVE_TEST = 'paced-native-test-v1'
# Populate with the reviewed Part A merge revision alongside bridge/pins.json.
PACED_NATIVE_TEST_WALLET_REVISIONS: frozenset[str] = frozenset()
STATE_READ_ONLY = False   # the lanes use seal receipts (section 12.2); a plain state() read is not evidence here
# ureth flags that would stop a gateway node serving the wallet evidence (section 12.7 "Retention"): any of them makes the manifest refuse
NOT_PROOF_SOURCE = ('--unicity.no-proof-source', '--unicity.companion-retention-depth', '--prune.receipts.distance', '--prune.receipts.before',
                    '--prune.receiptslogfilter', '--prune.bodies.distance', '--prune.bodies.pre-merge', '--full')


def flag(command, name):
    """The value of NAME in a container command, as `NAME VALUE` or `NAME=VALUE` (the B1 profile's ureth flags); the last one counts, as clap's."""
    found = None
    for i, w in enumerate(command):
        if w == name and i + 1 < len(command):
            found = command[i + 1]
        elif w.startswith(name + '='):
            found = w.split('=', 1)[1]
    return found


def gateway_limits():
    text = (TESTNET / 'gateway.py').read_text()
    pick = lambda k: int(eval(re.search(rf'^{k} = ([^#\n]+)', text, re.M).group(1), {}))   # noqa: E731 (literal constants and shifts only)
    return {k: pick(k) for k in ('MAX_BODY', 'MAX_RAW_TX_BODY', 'AGG_MAX_BODY', 'LOG_BLOCK_RANGE', 'MAX_RESULT_BYTES', 'LARGE_SLOTS')}


def driver_cmd(gen, *args, env_file=None, extra=()):
    """The docker command of one driver run (driver.ts) in the bridge tools image: GENERATION/bridge at /work, this directory at
    tests/live/nb2lane of the image's plug-in checkout (read-only), on the validators network, as the tools user."""
    from deploy_bridge import image, validators_network
    envs = ['--env-file', str(env_file)] if env_file else []
    return ['docker', 'run', '--rm', '--read-only', '--network', validators_network(gen), '--user', '10001:10001', *envs, '-e', 'HOME=/tmp/home', *extra,
            '--tmpfs', '/tmp', '-v', f'{gen / "bridge"}:/work', '-v', f'{HERE}:{NBP}/tests/live/nb2lane:ro', '-w', NBP, image(gen),
            'npx', '--no-install', 'tsx', 'tests/live/nb2lane/driver.ts', *args]


def wallet_cmd(gen, cwd, *args, env_file=None):
    """The docker command of one reference-wallet command (native-bridge-plugins wallet/nb2-wallet.ts, bft-core#1107) in the bridge tools image, as
    a wallet developer runs it: from the working directory CWD (a directory of GENERATION/bridge, at /work), on the validators network, as the tools
    user, its key from the environment file. The wallet is the image's own plug-in checkout's: nothing of this directory is mounted."""
    from deploy_bridge import image, validators_network
    envs = ['--env-file', str(env_file)] if env_file else []
    return ['docker', 'run', '--rm', '--read-only', '--network', validators_network(gen), '--user', '10001:10001', *envs, '-e', 'HOME=/tmp/home',
            '--tmpfs', '/tmp', '-v', f'{gen / "bridge"}:/work', '-w', cwd, image(gen),
            'node', f'{NBP}/node_modules/.bin/tsx', f'{NBP}/wallet/nb2-wallet.ts', *args]


def driver(gen, *args, env_file=None):
    if os.getuid() == 0:
        subprocess.run(['chown', '-R', '10001:10001', str(gen / 'bridge')], check=True)
    out = subprocess.run(driver_cmd(gen, *args, env_file=env_file), text=True, capture_output=True)
    if out.returncode != 0:
        raise SystemExit(f'driver {args[0]} failed:\n{out.stdout[-3000:]}\n{out.stderr[-3000:]}')
    return out.stdout


# The exact keys generate.py's topology() writes for an execution client (and joiner.py clones). VR replaces `networks` with the matching pod's
# `network_mode`. A service with any other key is refused so the manifest never has to resolve Compose inheritance or merging.
URETH_KEYS = frozenset({'cap_drop', 'cpus', 'entrypoint', 'image', 'logging', 'mem_limit', 'networks', 'pids_limit', 'read_only', 'restart', 'security_opt',
                        'stop_grace_period', 'tmpfs', 'volumes'})
URETH_POD_KEYS = (URETH_KEYS - {'networks'}) | {'network_mode'}
URETH_SERVICE = re.compile(r'^ureth\d+$')


# Compose's interpolation (compose-go template): `$$` is an escaped `$`, `$NAME` and `${...}` are substituted (names case-insensitive); any other `$`
# is left as written. A string Compose would render differently from its text is not judged.
COMPOSE_REWRITES = re.compile(r'\$(?:\$|\{|[_A-Za-z])')


def key_preflight():
    """The ureth key preflight wrapper's head exactly as generate.py and joiner.py write it (ureth_key.entrypoint, bft-core#1148): /bin/sh -c PREFLIGHT
    ureth, then ureth's own argv. PREFLIGHT is written unescaped; it is accepted only while Compose leaves it as written (its one `$` is "$@")."""
    import sys
    if str(TESTNET) not in sys.path:
        sys.path.insert(0, str(TESTNET))
    import ureth_key
    head = ureth_key.entrypoint([])
    if COMPOSE_REWRITES.search(ureth_key.PREFLIGHT):
        raise SystemExit('ureth_key.PREFLIGHT holds text Compose would interpolate: the manifest cannot judge the generated entrypoint (refused)')
    return head


def is_vr_package(package):
    return (package.get('pos') or {}).get('profile') == 'vr-pos16'


def execution_pod(name, service, *, vr_pos):
    """Validate the execution service's generated shape for the manifest's profile and identify its network holder, if any."""
    keys = URETH_POD_KEYS if vr_pos else URETH_KEYS
    if not isinstance(service, dict) or set(service) != keys:
        extra = sorted(set(service) - keys) if isinstance(service, dict) else []
        missing = sorted(keys - set(service)) if isinstance(service, dict) else []
        layout = 'VR pod' if vr_pos else 'plain'
        raise SystemExit(f'{name} is not the generated service form for the {layout} layout (extra keys {extra}, missing {missing}): refused')
    if vr_pos:
        pod = 'pod' + name.removeprefix('ureth')
        if not URETH_SERVICE.fullmatch(name) or service['network_mode'] != 'service:' + pod:
            raise SystemExit(f'{name} must use network_mode service:{pod}: refused')
        return pod
    return None


def effective_argv(name, service, *, vr_pos):
    """The arguments SERVICE runs with, in the forms generate.py writes: exactly its keys, `entrypoint` a list of plain strings, behind
    the node key preflight (key_preflight: exactly ureth_key's text, stripped) or bare. Anything else is refused, so Compose is never emulated: no extends
    or command, no string entrypoint, no other argument holding `$`, a backslash or a quote (a `$$` too: Compose would render it `$`)."""
    pod = execution_pod(name, service, vr_pos=vr_pos)
    ep = service['entrypoint']
    if not isinstance(ep, list) or not all(isinstance(x, str) for x in ep):
        raise SystemExit(f'{name}\'s entrypoint is not a list of strings ({type(ep).__name__}): refused')
    head = key_preflight()
    if ep[:len(head)] == head:
        ep = ep[len(head):]
        if not ep:
            raise SystemExit(f'{name}\'s entrypoint is the key preflight with no command after it (refused)')
    elif ep[:2] == head[:2]:
        raise SystemExit(f'{name}\'s entrypoint is a shell wrapper other than the generated key preflight (ureth_key.entrypoint): refused')
    odd = [x for x in ep if any(c in x for c in '$\\\'"')]
    if odd:
        raise SystemExit(f'{name}\'s entrypoint has arguments Compose would rewrite (interpolation, escapes or quotes): {odd[:3]} (refused)')
    if '--http' not in ep:
        raise SystemExit(f'{name} must enable the execution RPC with --http: refused')
    if pod and (flag(ep, '--http.addr'), flag(ep, '--http.port')) != ('127.0.0.1', '8545'):
        raise SystemExit(f'{name} must serve the VR execution RPC on pod loopback port 8545: refused')
    return list(ep)


def active_services(gen, *, vr_pos):
    """Every execution-client service of the generation's Compose files: compose.yaml, and every override beside it (compose*.json/yaml: the joiner and
    restore overrides handoff_ops.compose_files selects, the install-epoch ones, the protocol 6/7 bridge overlay). Only the joiner override may add an
    execution client (the joiner's clone of a genesis one, a new name); no override may touch one the base defines, and no other override may define
    one at all: Compose would merge them, and the manifest judges whole generated services only. A VR pod must be defined beside its execution
    service, with its validator-network alias. An override cannot change a pod already judged."""
    import sys
    if str(TESTNET) not in sys.path:
        sys.path.insert(0, str(TESTNET))
    import handoff_ops
    gen = Path(gen)
    base = json.loads((gen / 'compose.yaml').read_text()).get('services', {})
    out = {}
    pods = set()

    def add(name, service, siblings):
        pod = execution_pod(name, service, vr_pos=vr_pos)
        if pod:
            if siblings is not base and pod in base:
                raise SystemExit(f'the joiner overrides {pod}, an existing network holder (refused)')
            holder = siblings.get(pod)
            networks = holder.get('networks') if isinstance(holder, dict) else None
            validators = networks.get('validators') if isinstance(networks, dict) else None
            aliases = validators.get('aliases') if isinstance(validators, dict) else None
            if not isinstance(aliases, list) or name not in aliases or 'network_mode' in holder or 'extends' in holder:
                raise SystemExit(f'{name} requires {pod} in the same Compose file with its validators network alias: refused')
            pods.add(pod)
        out[name] = service

    for name, service in base.items():
        if URETH_SERVICE.fullmatch(name):
            add(name, service, base)
    overrides = sorted((p for p in gen.iterdir() if p.is_file() and p.name.startswith('compose') and p.name != 'compose.yaml' and p.suffix in ('.json', '.yaml', '.yml')),
                       key=lambda p: (p.name != handoff_ops.JOINER_OVERRIDE, p.name))   # the joiner override first, as compose_files orders it
    for path in overrides:
        try:
            services = json.loads(path.read_text()).get('services', {})
        except ValueError:
            raise SystemExit(f'{path.name} is not the generated JSON form: the manifest cannot judge it (refused)')
        if not isinstance(services, dict):
            raise SystemExit(f'{path.name}: services is not a mapping')
        overridden = pods.intersection(services)
        if overridden:
            pod = min(overridden)
            raise SystemExit(f'{path.name} overrides {pod}, the network holder of an execution client (refused)')
        for name, svc in services.items():
            if not URETH_SERVICE.fullmatch(name):
                continue
            if name in out:
                raise SystemExit(f'{path.name} overrides {name}, which an earlier file defines: an override may not alter an execution client (refused)')
            if path.name != handoff_ops.JOINER_OVERRIDE:
                raise SystemExit(f'{path.name} defines {name}: only the joiner override adds an execution client (refused)')
            add(name, svc, services)
    return out


def validator_pins(name, command, b1):
    """One validator's execution client as the manifest requires it: a full proof source (none of NOT_PROOF_SOURCE, in either flag form), a pinned pool
    byte limit at or above L_max, and the pool gas cap at the profile's ordinary capacity. Returns (pool bytes, pool gas)."""
    bad = [f for f in NOT_PROOF_SOURCE if any(w == f or w.startswith(f + '=') for w in command)]
    if bad:
        raise SystemExit(f'{name} is not a full proof source ({", ".join(bad)}): wallets could not fetch their evidence from it')
    pool, pool_gas = flag(command, '--txpool.max-tx-input-bytes'), flag(command, '--txpool.max-tx-gas')
    if pool is None:
        raise SystemExit(f'{name} runs without --txpool.max-tx-input-bytes: its pool\'s encoded-transaction limit is reth\'s default, not pinned')
    if int(pool) < L_MAX:
        raise SystemExit(f'{name}\'s pool admits {pool} encoded bytes, below L_max {L_MAX}')
    if pool_gas is None or int(pool_gas) != b1['ordinaryCapacity']:
        raise SystemExit(f'{name} runs --txpool.max-tx-gas {pool_gas}, not the profile\'s ordinary capacity {b1["ordinaryCapacity"]}')
    return int(pool), int(pool_gas)


def admission(gen, package, image_id, services):
    images = json.loads((ARTIFACTS / 'bridge-images.json').read_text())
    if images['images']['bridge'] != image_id:
        raise SystemExit(f'artifacts/bridge-images.json records {images["images"]["bridge"]}, but the deploy ran {image_id}')
    profile_bytes = (gen / 'network/b1-profile.json').read_bytes()
    b1 = json.loads(profile_bytes)
    vr_pos = is_vr_package(package)
    per = {}
    for i in range(1, package['validators'] + 1):
        if not isinstance(services.get(f'ureth{i}'), dict):
            raise SystemExit(f'compose.yaml has no ureth{i}: the manifest describes every validator\'s pool')
    for name in sorted(services, key=lambda n: int(n[5:])):
        per[name] = validator_pins(name, effective_argv(name, services[name], vr_pos=vr_pos), b1)
    if len(set(per.values())) != 1:
        raise SystemExit(f'the validators\' pools differ ({per}): one admission policy per deployment')
    pool, pool_gas = next(iter(per.values()))
    gw = gateway_limits()
    if gw['MAX_RAW_TX_BODY'] < 2 * L_MAX + (64 << 10):
        raise SystemExit(f'the gateway\'s eth_sendRawTransaction body bound {gw["MAX_RAW_TX_BODY"]} is below 2 L_max + 64 KiB')
    return images['sources'], profile_bytes, b1, pool, pool_gas, gw, ', '.join(per)


def envelopes():
    """Quote disposable test value from the T7 samples, with explicit margins."""
    evidence = T7.read_bytes()
    generations = json.loads(evidence)['generations']
    cases = {
        'transfer-600': generations['qualification-archive-costs']['costs']['transfer-600'],
        'split-20': generations['qualification-costs']['costs']['split-20'],
    }
    workloads = {}
    for name, sample in cases.items():
        workloads[name] = {
            'includedTransactions': sample['transactions'], 'includedGas': str(sample['gas']),
            'maxIncludedCallGas': str(sample['maxIncludedGas']),
            'budgetTransactions': math.ceil(sample['transactions'] * 3 / 2),
            'budgetGas': str(math.ceil(sample['gas'] * 3 / 2)),
        }
    fee = {
        'status': PROVISIONAL, 'sourceSha256': hashlib.sha256(evidence).hexdigest(),
        'source': 'docs/design/nb2-t7-qualification-evidence.json',
        'gasMarginPercent': 50, 'transactionMarginPercent': 50,
        'atMaxFeePerGasWei': '1000000000', 'workloads': workloads,
    }
    for item in workloads.values():
        item['budgetWeiAtReferenceFee'] = str(int(item['budgetGas']) * int(fee['atMaxFeePerGasWei']))

    sample = generations['qualification-loaded']['sealingSample']
    p99 = 2 * max(sample['proofMs']['99'], *(x['receiptMs']['99'] for x in cases.values()))
    progress = max(x['budgetTransactions'] for x in workloads.values()) * p99
    backlog = {
        'duringProgress': str(math.ceil(progress * sample['peakSeals'] / sample['peakWindowMs'])),
        'peakSeals': str(sample['peakSeals']), 'elapsedMs': str(sample['peakWindowMs']),
        'receiptP99Ms': str(p99), 'advancePeakSeals': '1', 'finalInclusionMs': str(p99),
        'finalPeakSeals': '1', 'qualifiedForMs': str(sample['firstToLastSealMs']),
    }
    peak = {'status': PROVISIONAL, 'sourceSha256': fee['sourceSha256'], 'sample': sample,
            'timingMarginPercent': 100, 'arrivalMarginSealsPerCall': 1, 'backlog': backlog}

    execution = str(math.ceil(max(x['maxIncludedGas'] for x in cases.values()) * 3 / 2))
    def range_of(entry, operations, pages, gaps, opening):
        return {'minReceiptBytes': 0, 'max': {'entry': entry, 'calldataBytes': CALLDATA_BYTES,
                'operations': operations, 'pages': pages, 'gaps': gaps, 'receiptBytes': 65536,
                'openingBytes': opening}, 'execution': execution}
    ranges = [range_of('run', n, 32, 0, 131072) for n in range(1, 17)]
    ranges += [range_of('advanceGaps', 0, 0, n, 0) for n in range(1, 129)]
    ranges += [range_of('redeemRecovered', 0, 0, n, 0) for n in range(129)]
    ordinary = [{'maxEvidenceBytes': 65536, 'maxOperations': 16, 'maxGaps': '128', 'execution': execution}]
    return fee, peak, ranges, ordinary


def admission_envelopes(package, record, sources, profile_digest, ingress, ranges, ordinary, qualification=None, measurements=None,
                        *, seal_spacing_blocks):
    from bridge_receipts import digest as emitter_digest
    rule = package.get('bridge_receipts') or {}
    rule_pins = rule.get('pins', {})
    entries = [(row['address'].lower(), row['role']) for row in rule.get('emitters', [])]
    nodes = record['contracts']
    erc20 = record.get('erc20')
    kind = 'erc20' if erc20 else 'native'
    required = {(nodes[role]['address'].lower(), f'{kind}-{role}') for role in ('vault', 'recovery')}
    if erc20:
        required.add((erc20['factory'].lower(), 'erc20-factory'))
    protected = bool(entries and rule_pins.get('notBeforeUcTime') == 0 and required.issubset(entries) and
                     emitter_digest(entries) == rule_pins.get('digest'))
    binding = b1_admission.binding_of(genesis=package['genesis_hash'], gamma=record['gamma'], vault_runtime=nodes['vault']['runtimeCodeHash'],
        verifier_runtime=nodes.get('ordinary', {}).get('runtimeCodeHash'), recovery_runtime=nodes['recovery']['runtimeCodeHash'],
        recovery_pins=record['pins'], profile=record['descriptors']['semantic-profile'], block_policy=profile_digest,
        receipt_rule=rule_pins.get('release'), emitter_digest=rule_pins.get('digest'), wallet_revision=sources.get('native-bridge-plugins'),
        seal_spacing_blocks=seal_spacing_blocks, ingress=ingress, ranges=ranges, ordinary=ordinary,
        token=erc20 and erc20['token'], token_runtime=erc20 and erc20['tokenRuntime'])
    return b1_admission.build(binding, qualification, ranges=ranges, ordinary=ordinary, protected=protected, measurements=measurements)


def certified_interval(gen, package):
    """Verify the interval against the packaged PDR and the effective shard launch commands."""
    interval = (package.get('evm_block') or {}).get('certification')
    if not interval:
        return None
    from handoff_ops import load_compose
    from vr_genesis import REQUIRE_CERTIFIED_BLOCK_INTERVAL

    t7_scripts = str(REPO / 'scripts/nb2-t7')
    if t7_scripts not in sys.path:
        sys.path.insert(0, t7_scripts)
    from seal_spacing import duration_ms

    name = 'full-shard-conf.json'
    config = gen / 'network' / name
    if not config.is_file() or not (gen / 'compose.yaml').is_file():
        return None
    pdr = config.read_bytes()
    value = (json.loads(pdr).get('partitionParams') or {}).get('min_certified_block_interval')
    if value is None:
        return None
    try:
        minimum_ms = duration_ms(value)
    except (TypeError, ValueError):
        raise SystemExit('invalid certified block interval in the generation shard configuration') from None
    if minimum_ms == 0:
        return None
    rev = package['artifacts']['sources'].get('bft')
    image = package['artifacts']['images'].get('node')
    if (hashlib.sha256(pdr).hexdigest() != package.get('config_sha256', {}).get(name) or
            type(interval.get('minimum_ms')) is not int or
            interval != {'policy': 'v1', 'minimum_ms': minimum_ms, 'ubft_revision': rev, 'shard_image': image} or
            not rev or not image):
        raise SystemExit('certified block interval differs from the generation shard configuration or artifact pins')
    services = load_compose(gen)['services']
    names = {name for name in services if re.fullmatch(r'shard[1-9][0-9]*', name)}
    if not {f'shard{i}' for i in range(1, package['validators'] + 1)}.issubset(names):
        return None
    for name in names:
        service = services[name]
        command = service.get('entrypoint')
        if (service.get('image') != image or not isinstance(command, list) or
                not all(isinstance(arg, str) for arg in command) or command[:2] != ['ubft', 'shard-node'] or
                command[2:3] not in (['run'], ['restore']) or
                REQUIRE_CERTIFIED_BLOCK_INTERVAL not in command or
                any(arg.startswith(REQUIRE_CERTIFIED_BLOCK_INTERVAL + '=') for arg in command) or
                flag(command, '--full-shard-conf') != '/network/full-shard-conf.json' or
                './network:/network:ro' not in service.get('volumes', ()) or
                'extends' in service or 'command' in service):
            return None
    return {'policy': 'v1', 'minimumMs': int(minimum_ms), 'ubftRevision': rev, 'shardImage': image}


def seal_spacing(package):
    """Missing spacing in a generation manifest denotes a historical unpaced deployment."""
    value = (package.get('nb2') or {}).get('seal_spacing_blocks', 0)
    if type(value) is not int or not 0 <= value < 2 ** 64:
        raise SystemExit('generation nb2.seal_spacing_blocks must be a uint64')
    return value


def deployment_spacing(package, record):
    """Read the factory activation evidence or the finalized native vault constructor."""
    erc20 = record.get('erc20')
    evidence = erc20['activationPins'] if erc20 else record
    if erc20 and evidence.get('fundingQualified') is not False:
        raise SystemExit('ERC20 release requires funding-disabled deployment evidence')
    spacing = evidence.get('sealSpacing', 0)
    if (type(spacing) is not int or spacing != seal_spacing(package) or
            ('seal_spacing_blocks' in (package.get('nb2') or {}) and 'sealSpacing' not in evidence)):
        raise SystemExit('verified vault or factory seal spacing differs from the generation')
    if not erc20:
        args = record['contracts']['vault'].get('constructorArgs', '')
        # Five ABI head words. The first is the offset to Gamma and the last is the spacing.
        has_spacing_word = isinstance(args, str) and args[2:66].lower() == f'{160:064x}'
        if ('sealSpacing' in record or has_spacing_word) and (
                not has_spacing_word or not re.fullmatch(r'0x[0-9a-fA-F]{384,}', args) or int(args[258:322], 16) != spacing):
            raise SystemExit('native vault deployment does not verify seal spacing')
    return spacing


def vault_deployment_pins(package, record, spacing):
    """Keep immutable spacing with the identity of the vault that was read back."""
    genesis = package['genesis_hash']
    if record.get('executionGenesis', genesis) != genesis:
        raise SystemExit('vault deployment record has a different execution genesis')
    vault = record['contracts']['vault']
    return {'executionGenesis': genesis, 'vaultAddress': vault['address'],
            'vaultRuntimeCodeHash': vault['runtimeCodeHash'], 'sealSpacingBlocks': spacing}


def block_rate(gen, package, record, sources=None, settlement_evidence=None, *, paced_native_test=False):
    """The pinned premises of the all-payer seal arrival bound (contracts#114, bft-core#1421).

    With the certified block interval v1 at I ms, at most one certified block unseen at the starting snapshot and vault seal spacing L,
    B(t) = 1 + ceil(t / I) blocks, so any (L - 1) I ms hold at most one seal per vault: arrivals {burst 0, (L - 1) I ms, 1}. A generation
    without all three premises has no authenticated arrival bound."""
    spacing = deployment_spacing(package, record)
    interval = certified_interval(gen, package)
    rate = {'sealSpacingBlocks': spacing, 'observationLagBlocks': None,
            'certifiedBlockInterval': interval, 'observationFreshness': None, 'finalSettlement': None, 'sealArrivals': None}
    if settlement_evidence is None:
        return rate
    # L = 11 and the d <= 1 check below satisfy the wallet's L >= d + 5 admission rule.
    if spacing != 11 or not interval or interval['minimumMs'] != 1000 or interval != record.get('certifiedBlockInterval'):
        raise SystemExit('qualified arrivals are not implied by the deployment seal spacing and certified block interval')

    evidence, verified_digest = settlement_evidence
    if not b1_admission.word(verified_digest) or '0x' + hashlib.sha256(evidence).hexdigest() != verified_digest:
        raise SystemExit('settlement policy evidence differs from its independently reviewed digest')
    review = json.loads(evidence)
    if not isinstance(review, dict):
        raise SystemExit('settlement policy evidence must be an object')
    freshness = review.get('observationFreshness') or {}
    final = review.get('finalSettlement') or {}
    erc20 = record.get('erc20')
    wallet = record.get('buildIndices', {}).get('erc20', {}).get('wallet') if erc20 else record.get('walletRevision')
    if (review.get('schema') != 'unicity-nb2-settlement-policy-v1' or review.get('genesis') != package['genesis_hash'] or
            not isinstance(freshness, dict) or set(freshness) != {'tipSourcePolicySha256', 'maxTipLagBlocks', 'walletCheck', 'walletRevision'} or
            not b1_admission.word(freshness.get('tipSourcePolicySha256')) or
            not b1_admission.integer(freshness.get('maxTipLagBlocks'), 0, OBSERVATION_LAG_BLOCKS) or
            freshness.get('walletCheck') != WALLET_FRESHNESS_CHECK or
            not re.fullmatch(r'[0-9a-f]{40}', wallet or '') or freshness.get('walletRevision') != wallet or
            wallet != (sources or {}).get('native-bridge-plugins') or
            not isinstance(final, dict) or set(final) != {'inclusionBlocksAfterEligibility', 'paidBlocksAfterEligibility', 'maxCertifiedBlockIntervalMs'} or
            not b1_admission.integer(final.get('inclusionBlocksAfterEligibility'), 1, 1) or
            not b1_admission.integer(final.get('paidBlocksAfterEligibility'), 2, 2) or
            not b1_admission.integer(final.get('maxCertifiedBlockIntervalMs'), 1000)):
        raise SystemExit('settlement policy must verify the live tip lag, pinned wallet freshness check and E+1/E+2 height deadlines')
    approved_wallets = PACED_NATIVE_TEST_WALLET_REVISIONS if paced_native_test else SETTLEMENT_WALLET_REVISIONS
    if wallet not in approved_wallets:
        raise SystemExit('pinned wallet revision is not approved for NB2 settlement qualification')
    rate.update(observationLagBlocks=OBSERVATION_LAG_BLOCKS, observationFreshness=freshness, finalSettlement=final,
                sealArrivals={'burst': 0, 'periodMs': (spacing - OBSERVATION_LAG_BLOCKS) * interval['minimumMs'], 'perPeriod': 1})
    return rate


def bind_settlement(fee, peak, rate, package, profile_bytes):
    """Verify qualification against the deployment and bind the policy the wallet must enforce."""
    bounds = peak.get('bounds')
    if bounds is None:
        return
    offered = bounds['arrivals']
    implied = rate['sealArrivals']
    if (implied is None or offered['burst'] < implied['burst'] or offered['perPeriod'] < implied['perPeriod'] or
            offered['periodMs'] > implied['periodMs']):
        raise SystemExit('qualified arrivals are not implied by the deployment seal spacing, certified block interval and verified freshness policy')
    final = rate['finalSettlement']
    payment_ms = (rate['sealSpacingBlocks'] + final['paidBlocksAfterEligibility']) * final['maxCertifiedBlockIntervalMs']
    if not payment_ms <= bounds['finalMs'] <= bounds['serviceHorizonMs']:
        raise SystemExit('qualified final settlement time does not cover the payment height within the service horizon')
    f = fee['bounds']
    if f['baseFeeRule'] != 'd2-deployment-bound':
        raise SystemExit('paced settlement qualification requires d2-deployment-bound fees')
    interval = rate['certifiedBlockInterval']['minimumMs']
    horizon = bounds['serviceHorizonMs']
    fee_curve = f['maxBlocksInWindow']
    blocks = OBSERVATION_LAG_BLOCKS + (horizon + interval - 1) // interval
    if (f['maxTimeMs'] < horizon or f['maxBlocks'] < blocks or fee_curve['burst'] < OBSERVATION_LAG_BLOCKS or
            fee_curve['perPeriod'] < 1 or fee_curve['periodMs'] > interval):
        raise SystemExit('qualified fees do not cover the certified blocks in the service horizon')
    ref = f['erc20Reference']
    b1_admission.verify_d2_profile(profile_bytes, package.get('config_sha256', {}).get('b1-profile.json'))
    if ref['throughBlock'] - ref['block'] < blocks:
        raise SystemExit('D2 qualification does not cover the certified blocks in the service horizon')
    binding = {**fee['binding'], 'blockRateSha256': b1_admission.digest(rate)}
    fee['binding'] = peak['binding'] = binding


def peer_signed_limit(gen, package, services):
    # The pinned ETH capability enforces the message limit after decoding the frame.
    # Leave room for the packet ID and request/response RLP framing around a single transaction.
    default = 10 * 1024 * 1024
    caps = [int(flag(effective_argv(name, service, vr_pos=is_vr_package(package)), '--eth-max-message-size') or default)
            for name, service in services.items()]
    if not caps or min(caps) <= 64:
        raise SystemExit('missing usable ETH peer message ceiling')
    return min(caps) - 64


def build(gen, record, image_id, services, *, limits=None, qualification=None, settlement_evidence=None):
    package = json.loads((gen / 'manifest.json').read_text())
    sources, profile_bytes, b1, pool, pool_gas, gw, validators = limits or admission(gen, package, image_id, services)
    rate = block_rate(gen, package, record, sources, settlement_evidence if qualification is not None else None)
    vault, recovery = (record['contracts'][role] for role in ('vault', 'recovery'))
    gas = min(b1['ordinaryCapacity'], MAX_CALL_GAS)
    peer = peer_signed_limit(gen, package, services)
    signed = min(L_MAX, pool, peer, (gw['MAX_RAW_TX_BODY'] - (64 << 10)) // 2)
    fee, peak, ranges, ordinary = envelopes()
    backlog = peak['backlog']
    if package.get('bridge_receipts') or qualification is not None:
        if qualification is not None:
            ranges, ordinary = qualification.get('ranges'), qualification.get('ordinaryRanges')
        limits_bound = {'gas': gas, 'calldataBytes': CALLDATA_BYTES, 'signedBytes': signed, 'peerSignedBytes': peer,
                        'frameBytes': b1_admission.MAX_FRAME}
        fee, peak = admission_envelopes(package, record, sources, '0x' + hashlib.sha256(profile_bytes).hexdigest(), limits_bound,
            ranges, ordinary, qualification, {'sealing': peak['sample'], 'backlog': backlog, 'workloads': fee['workloads']},
            seal_spacing_blocks=rate['sealSpacingBlocks'])
        bind_settlement(fee, peak, rate, package, profile_bytes)
    return {
        'schema': 'unicity-nb2-release', 'version': '1.1', 'status': PROVISIONAL, 'realValueAuthorized': False,
        'package': {'generation': package['generation'], 'chainId': package['chain_id'], 'genesisHash': package['genesis_hash'],
                    'validators': package['validators'], 'sources': package['artifacts']['sources'], 'images': package['artifacts']['images']},
        'bridge': {'image': image_id, 'sources': sources},
        'deployment': record,
        'profile': {'semanticProfileHash': record['descriptors']['semantic-profile'], 'b1ProfileSha256': hashlib.sha256(profile_bytes).hexdigest(),
                    **({'specification': fee['binding']['specification']} if 'binding' in fee else {})},
        'trust': {'bundle': 'trust-base.bundle.cbor', 'genesisEntryId': record['trustPin'], 'freshnessMs': 15 * 60_000,
                  'refresh': 'GET /api/v1/trustbases on the gateway'},
        'pins': {'gamma': record['gamma'], 'build': record['build'], **vault_deployment_pins(package, record, rate['sealSpacingBlocks']),
                 'maxEncodedTxBytes': signed, 'userGasLimit': str(gas), 'gasReserve': str(GAS_RESERVE),
                 'returnReserveSegments': RETURN_RESERVE_SEGMENTS, 'deploymentBlock': vault['block'], 'stateReadOnly': STATE_READ_ONLY,
                 **({'erc20': record['erc20']['activationPins']} if 'erc20' in record else {})},
        'recovery': {'status': PROVISIONAL, 'salt': record['salt'], 'address': recovery['address'],
                     'runtimeHash': recovery['runtimeCodeHash'], 'pins': record['pins'], 'ranges': ranges,
                     'ordinaryRanges': ordinary, 'backlog': backlog},
        'feeEnvelope': fee, 'peakWindowEnvelope': peak, 'blockRate': rate,
        'limits': {
            'maxEncodedTxBytes': {'value': signed, 'source': 'minimum of reference, pool, RPC and peer limits'},
            'peerMaxSignedTxBytes': {'value': peer, 'source': 'minimum ETH message size minus packet framing'},
            'poolMaxTxInputBytes': {'value': pool, 'source': f'Compose ureth flags of every validator ({validators})'},
            'poolMaxTxGas': {'value': pool_gas, 'source': 'Compose --txpool.max-tx-gas and the B1 ordinary capacity'},
            'gatewayMaxRawTxBytes': {'value': (gw['MAX_RAW_TX_BODY'] - (64 << 10)) // 2, 'source': 'gateway.py MAX_RAW_TX_BODY minus hex framing'},
            'userGasLimit': {'value': gas, 'source': 'minimum of B1 ordinaryCapacity and NB2 v1.1 per-call gas ceiling'},
            'blockGasLimit': {'value': b1['maxGas'], 'source': 'network/b1-profile.json maxGas'},
            'calldataBytes': {'value': CALLDATA_BYTES, 'source': 'NB2 v1.1 cold-call calldata cap'},
            'gasReserve': {'value': GAS_RESERVE, 'source': 'NB2 v1.1 seal reserve'},
            'returnReserveSegments': {'value': RETURN_RESERVE_SEGMENTS, 'source': 'NB2 v1.1 recovery reserve'},
            'gatewayMaxBodyBytes': {'value': gw['MAX_BODY'], 'source': 'gateway.py MAX_BODY'},
            'gatewayMaxRawTxBodyBytes': {'value': gw['MAX_RAW_TX_BODY'], 'source': 'gateway.py MAX_RAW_TX_BODY'},
            'gatewayLargeSlots': {'value': gw['LARGE_SLOTS'], 'source': 'gateway.py LARGE_SLOTS'},
            'gatewayLogBlockRange': {'value': gw['LOG_BLOCK_RANGE'], 'source': 'gateway.py LOG_BLOCK_RANGE'},
            'gatewayMaxResultBytes': {'value': gw['MAX_RESULT_BYTES'], 'source': 'gateway.py MAX_RESULT_BYTES'},
            'gatewayAggregatorMaxBodyBytes': {'value': gw['AGG_MAX_BODY'], 'source': 'gateway.py AGG_MAX_BODY'},
            'retention': {'value': {'proofSource': True, 'companions': 'life of the deployment', 'receipts': 'life of the deployment',
                                    'logs': 'life of the deployment'},
                          'source': f'Compose proof-source configuration on every validator ({validators})'},
        },
    }
