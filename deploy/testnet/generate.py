#!/usr/bin/env python3
"""Fresh disposable genesis and N-validator Compose package; never reuses a home."""
import compose_guard
import docker_guard
import argparse
from contextlib import ExitStack
import atexit
from decimal import Decimal, InvalidOperation
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

import operator_rpc
import pos
import network_ids
import root_keys
import bridge_receipts
import ureth_key
import utb_protocol
import vr_dev_keys
import vr_genesis
from ci_images import pinned_image_refs

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
# the public testnet's Compose project prefix: a generation whose basename matches it selects the public project with -p
PUBLIC_PROJECT_RE = re.compile(r'tn-public[a-z0-9._-]*')


def output_target(out, *, public_project_name=False):
    """The resolved output path, after every naming rule this generator enforces, or ValueError. Shared with reset.py: a reset validates the
    replacement with the same rules before it tears anything down (bft-core#1589 review 4).

    The Compose project every call selects (-p) is the output's basename, so a tn-public* basename would start — and a later teardown would
    remove — the public testnet, from whatever directory the caller resolved to. The guard is here, in the generator, so it holds for every
    caller and before the first Compose call. The published testnet is generated with --public-project-name, which records that this is the
    public project on purpose. A generation inside another generation is refused too: the nested directory's basename would be the project, so
    one generation could select (and a down -v remove) a subdirectory of another."""
    out = Path(out).resolve()
    if not re.fullmatch(r'tn-[a-z0-9][a-z0-9_-]*', out.name):
        raise ValueError('generation directory name must be tn- followed by lowercase letters/digits/dashes')
    if PUBLIC_PROJECT_RE.fullmatch(out.name) and not public_project_name:
        raise ValueError('--out names the public Compose project (tn-public*): pass --public-project-name only when generating the published testnet')
    if public_project_name and not PUBLIC_PROJECT_RE.fullmatch(out.name):
        raise ValueError('--public-project-name needs a tn-public* --out: it records that the public project is generated on purpose')
    if re.fullmatch(r'tn-[a-z0-9][a-z0-9_-]*', out.parent.name):
        raise ValueError(f'output {out} is inside the generation {out.parent.name}: a generation is a direct child of the generations root, and '
                         f'its project is its own name, not a subdirectory\'s')
    return out
PINS = json.loads((HERE / 'pins.json').read_text())
FEE = '0x00000000000000000000000000000000000000fe'

# The testnet profile's churn budget (owner decision 19, docs/design/h3-evm-assignment.md): D <= 1/2, the full normalized weight distance between consecutive
# committees. A small committee needs it: replacing one of four equal-weight validators is D = 1/2 (the DEV default, 1/4, admits none). The strict-third turnover
# and the two-thirds overlap gates still apply, so two of four are refused. It is committed in the EVM shard configuration at genesis
# (rootchain/consensus/storage ContinuityPolicy reads continuity_max_distance as "num/den").
EVM_CONTINUITY_MAX_DISTANCE = '1/2'

# How much historical state a VR lane's execution client keeps provable, and with it every validator container that later joins the lane: the
# value and its reasoning live in vr_genesis.py, beside the vector it is part of (#1321).
EVM_PROOF_WINDOW = vr_genesis.EVM_PROOF_WINDOW

# The one B1 profile (`ubft engine-api b1-profile`) is the source of the registry genesis (permanent layout, format 2), the ureth --unicity.* bindings and the shard
# nodes' Update admission, exactly as scripts/dnb-devnet.sh and the Q3 lanes use it. W_cert is the lanes' value.
# B (epochs one block may install) and the P85 evidence/hold windows; certificate age no longer expires, so there is no W_cert.
MAX_EPOCHS, DELTA_EV, DELTA_HOLD = 2, 16, 17

# The faucet (faucet/README.md): one claim pays FAUCET_PAYOUT UCT; the faucet account starts with FAUCET_BALANCE UCT (keygen's default too). 200 UCT covers a
# demo wallet's 100 UCT bond plus gas (owner decision 2026-11-12); 50,000 UCT is 250 claims, five days at 50 a day.
FAUCET_PAYOUT, FAUCET_BALANCE, FAUCET_DAILY_CLAIMS = '200', '50000', 50
# The funder account (funder-secrets/, host-private like faucet-secrets/): every transfer the package's tools make (rehearse.py and its stages, handoff_drive.py and
# remote_entity.py owner top-ups and joins, the bridge deployment and smoke). The faucet key belongs to the eth-faucet signer alone: a transaction from it
# anywhere else leaves the signer's nonce stale (bft-core#1287). 5,000 UCT: a full rehearsal spends about 450 (the PoS joins bond 300, the owners' gas
# top-ups about 20, the NB2 driver keys 75, the load and the deployments well under 1), a laptop join 102 (one bond unit and gas), so a public generation
# has room for about 40 joins besides.
FUNDER_BALANCE = '5000'
# Separate gas accounts for the automatic genesis election participants, funded once in genesis.
PARTICIPANT_GAS_WEI = 10 * 10**18
# The bridge deployer (bridge-deployer-secrets/, host-private): the one account that creates the NB2 graph (and an ERC20 factory), from nonce 0
# under bridge_receipts.NATIVE_NONCES, so the genesis emitter table of the bridge-receipt rule (bft-core#1355) pins the vault and the recovery
# before genesis. No other tool may send from it: a spent nonce makes deploy_nb2.py refuse the generation. 100 UCT covers the creations.
BRIDGE_DEPLOYER_BALANCE = '100'
# NB2 vault seal spacing L (contracts#114): a payout that would close a segment needs block.number - lastSealBlock >= L. With the certified
# block interval v1 at 1 s and at most one certified block unseen at the starting snapshot, B(t) = 1 + ceil(t / 1 s), so L = B(10 s) = 11 gives
# at most one seal per vault in any 10 s (briefs: all-payer arrival bound). A generation without the interval has no B(t), so it stays unpaced.
NB2_SEAL_SPACING = 11
NB2_SPACING_INTERVAL_MS = 1000


def nb2_spacing(requested, certified_interval_flags):
    """The seal spacing of a new generation: L = 11 when it enforces a certified block interval of at least 1 s, 0 (off) otherwise."""
    interval_ms = int(certified_interval_flags[1].removesuffix('ms')) if certified_interval_flags else 0
    if requested is None:
        return NB2_SEAL_SPACING if interval_ms >= NB2_SPACING_INTERVAL_MS else 0
    if not 0 <= requested < 2**64:
        raise ValueError('--nb2-seal-spacing must be a uint64')
    if requested and not interval_ms:
        raise ValueError('--nb2-seal-spacing needs the certified block interval: without it no block-rate bound backs the spacing')
    return requested
# The two bridged networks whose gateway address a service trusts as its proxy: the faucet guard trusts the faucet network's gateway, the RPC gateway and the
# lock-proof endpoint trust the edge network's (the address the host's nginx reaches published ports from). Docker refuses a second network on a subnet in
# use, also by a stopped generation's networks, so two generations on one host need different subnets (--faucet-subnet, --edge-subnet).
DEFAULT_SUBNETS = {'faucet': '172.30.88.0/24', 'edge': '172.30.89.0/24'}
# The root nodes' CPU quota. 2, not 0.5: a root's per-round work grows with the epoch count (every handoff adds an epoch), and on tn-pos-staging-20261113 (a
# handoff every ~8 min) the roots ran at their 0.5 quota with 34 % of cgroup periods throttled at 34 epochs, while the EVM slowed from 0.62 to 0.15 blocks/s.
# The install restart recreates a root from compose.yaml (compose.install-epoch-N.json sets no limits), so the quota holds across handoffs.
ROOT_CPUS = 2.0
# Trial value (to be settled by measurement): the VR generations' T_ack, `ubft root-node run --vr-recovery-after`, in canonical root progress units
# (about one per root round, about 2 rounds/s: ~2 minutes; the mainnet trial value is 1200). One value per generation: every compose root gets it here and the release
# manifest ('vr_recovery_after') carries the same constant to the off-host validator container (consensus.TestnetVRRecoveryAfter).
TESTNET_VR_RECOVERY_AFTER = 240
# Preserve the legacy build target outside governed genesis. Revision 4
# derives the certified minimum from the target and T2 from both waits.
BLOCK_INTERVAL_MS = 10000
GOVERNED_BLOCK_INTERVAL_MS = {1: 1000, 2: 8000}
# The T2 of a shard without a block interval: what every lane and earlier generation used.
BASE_T2_MS = 5000
ROOT_BLOCK_RATE_MS = 900   # the roots' --block-rate default (consensus.BlockRate); the package does not change it
# Election thresholds are independent of --block-rate and shard pacing.
VR_POS_CADENCE_ROUNDS, VR_POS_CADENCE_SECONDS = vr_genesis.POS_CADENCE
FOLLOWER_AWAIT_CAP_MS = 5000   # shardnode.DefaultAwaitTimeout, the cap of a follower's wait for its leader's block

# The host loopback ports the package publishes. --port-offset adds to all of them; keep the offset a multiple of the lane slot stride (1000) so the
# published ports stay clear of the lane ports (scripts/lib/lane-slot.sh).
HOST_PORTS = {'rpc': 8545, 'faucet': 8088, 'prometheus': 9090}
P2P_PORTS = {'root': (8000, 26662), 'shard': (9000, 28111)}
STORAGE_ALERTS = 'validator-storage-alerts.yml'


def check_port_offset(value):
    if not 0 <= value <= 20000 or max(HOST_PORTS.values()) + value > 65535:
        raise SystemExit(f'--port-offset {value}: must be 0..20000 (and keep every published port below 65536)')
    return value


def min_t2_ms(interval_ms, root_block_rate_ms=ROOT_BLOCK_RATE_MS):
    """shardnode.MinT2ForBlockInterval in milliseconds: T2 >= interval + min(T2/2, 5 s) + one root round, solved for T2 (0 without an interval)."""
    if interval_ms <= 0: return 0
    t2 = 2 * (interval_ms + root_block_rate_ms)
    return t2 if t2 // 2 <= FOLLOWER_AWAIT_CAP_MS else interval_ms + FOLLOWER_AWAIT_CAP_MS + root_block_rate_ms

def t2_for_block_interval(interval_ms):
    """The EVM shard conf's T2 (ms) for a block interval: the base T2, or the minimum `shard-node run` accepts with a quarter more as margin, rounded up to whole
    seconds (10 s -> 20 s). A larger T2 also means a silent leader's round times out later: 20 s instead of 5 s at the testnet's interval."""
    if interval_ms < 0: raise ValueError(f'--block-interval-ms must not be negative, got {interval_ms}')
    need = min_t2_ms(interval_ms) * 5 // 4
    return max(BASE_T2_MS, -(-need // 1000) * 1000)

def certified_pacing(ubft, target_ms, minimum_ms, *, utb_rule):
    default_ms = max(target_ms, 1000) if utb_protocol.derived(utb_rule) else 1000
    flags = vr_genesis.certified_block_interval_flags(ubft, minimum_ms, default_ms=default_ms)
    certified_ms = int(flags[1].removesuffix('ms')) if flags else 0
    return flags, t2_for_block_interval(max(target_ms, certified_ms))


def block_interval_flags(interval_ms):
    """The shard node's `--target-block-interval` argument; none without an interval, so a fast package's command line is exactly the earlier one."""
    return ['--target-block-interval', f'{interval_ms}ms'] if interval_ms else []

def uct_wei(text, what):
    """Wei of a decimal number of UCT (18 decimals), exactly: '200' -> 200 * 10**18. Refuses anything else."""
    if not isinstance(text, str) or not re.fullmatch(r'[0-9]+(\.[0-9]+)?', text): raise ValueError(f'{what} must be a decimal number of UCT, got {text!r}')
    try: wei = Decimal(text) * 10**18
    except InvalidOperation: raise ValueError(f'{what} must be a decimal number of UCT, got {text!r}')
    if wei <= 0 or wei != wei.to_integral_value(): raise ValueError(f'{what} must be positive with at most 18 decimals, got {text!r}')
    return int(wei)

def faucet_settings(payout, balance, daily_claims, per_ip=False):
    """The faucet's settings, checked before any key exists: the network.json values (payout, its two-payout reserve, the daily cap, the per-IP limit) and the
    faucet account's genesis balance in wei. The balance must pay at least one day's cap above the reserve."""
    payout_wei, balance_wei = uct_wei(payout, '--faucet-payout'), uct_wei(balance, '--faucet-balance')
    if not 1 <= daily_claims <= 10000: raise ValueError(f'--faucet-daily-claims must be 1..10000, got {daily_claims}')
    reserve = 2 * payout_wei
    if balance_wei < reserve + daily_claims * payout_wei:
        raise ValueError(f'--faucet-balance {balance} UCT does not cover one day of claims ({daily_claims} x {payout} UCT) above the reserve of two payouts')
    return {'network': {'payout': payout, 'minimum_balance_wei': reserve, 'daily_claims': daily_claims, 'limit_per_ip': bool(per_ip)}, 'balance_wei': balance_wei}

def bridged_subnets(faucet=DEFAULT_SUBNETS['faucet'], edge=DEFAULT_SUBNETS['edge']):
    """{'faucet': {'subnet', 'gateway'}, 'edge': {...}}: private IPv4 networks of /16../28 that do not overlap, each gateway its first host address."""
    out = {}
    for name, text in (('faucet', faucet), ('edge', edge)):
        try: net = ipaddress.ip_network(text, strict=True)
        except ValueError as e: raise ValueError(f'--{name}-subnet {text!r}: {e}')
        if net.version != 4 or not net.is_private or not 16 <= net.prefixlen <= 28:
            raise ValueError(f'--{name}-subnet {text!r} must be a private IPv4 network of /16 to /28')
        out[name] = {'subnet': str(net), 'gateway': str(net.network_address + 1)}
    if ipaddress.ip_network(out['faucet']['subnet']).overlaps(ipaddress.ip_network(out['edge']['subnet'])):
        raise ValueError('--faucet-subnet and --edge-subnet overlap')
    return out

def subnet_conflicts(wanted, existing):
    """[(our network, docker network, its subnet)] for each of WANTED's subnets that overlaps one in EXISTING ({docker network name: [subnets]})."""
    return [(name, other, sub) for name, n in wanted.items() for other, subs in sorted(existing.items()) for sub in subs
            if ipaddress.ip_network(sub, strict=False).version == 4 and ipaddress.ip_network(n['subnet']).overlaps(ipaddress.ip_network(sub, strict=False))]

def docker_subnets():
    """{network name: [its IPAM subnets]} of every Docker network on this host, running or not (a stopped generation's networks still hold theirs).
    Read through deploy/testnet/docker_guard.py, the one door for the network subcommand (bft-core#1623)."""
    return {n['Name']: [c['Subnet'] for c in ((n.get('IPAM') or {}).get('Config') or []) if c.get('Subnet')]
            for n in docker_guard.networks()}

def ureth_flags_of(profile_output):
    """The `ureth flags:` line `engine-api b1-profile` prints: the bindings that pin the paired client to the profile."""
    lines = [l.split(':', 1)[1].split() for l in profile_output.splitlines() if l.startswith('ureth flags:')]
    if len(lines) != 1 or not lines[0]: raise ValueError('b1-profile printed no single "ureth flags:" line')
    return lines[0]

def genesis_commitment(genesis):
    """The registry's genesisCommitment word of a finalized EVM genesis: alloc[registry].storage[keccak256("unicity.seal-registry/genesisCommitment")]. The paired
    client needs it as --unicity.genesis-commitment (the lanes pass it the same way, scripts/lib/reth-pin.sh urethB1GenesisCommitment): `b1-profile` does not print it."""
    slot = subprocess.run(['cast', 'keccak', 'unicity.seal-registry/genesisCommitment'], check=True, text=True, capture_output=True).stdout.strip().lower()
    alloc = {k.lower().removeprefix('0x'): v for k, v in genesis['alloc'].items()}
    storage = {k.lower(): v for k, v in alloc[pos.REGISTRY.lower().removeprefix('0x')]['storage'].items()}
    word = storage.get(slot)
    if not word or int(word, 16) == 0:
        raise ValueError('genesisCommitment is not set in the registry storage of the finalized genesis')
    return '0x' + word.lower().removeprefix('0x').rjust(64, '0')

def funded_base_genesis(chain_id, max_gas, alloc, entropy):
    """The standard genesis the registry is allocated into: the lanes' chain configuration, the profile's block gas limit and the package's funding."""
    return {'config': {'chainId': chain_id, 'homesteadBlock': 0, 'eip150Block': 0, 'eip155Block': 0, 'eip158Block': 0, 'byzantiumBlock': 0,
        'constantinopleBlock': 0, 'petersburgBlock': 0, 'istanbulBlock': 0, 'berlinBlock': 0, 'londonBlock': 0, 'mergeNetsplitBlock': 0,
        'shanghaiTime': 0, 'cancunTime': 0, 'terminalTotalDifficulty': 0, 'terminalTotalDifficultyPassed': True},
        'nonce': '0x0', 'timestamp': '0x0', 'extraData': '0x' + entropy, 'gasLimit': hex(max_gas), 'difficulty': '0x0',
        'mixHash': '0x' + '00' * 32, 'coinbase': '0x' + '00' * 20, 'baseFeePerGas': '0x3b9aca00', 'alloc': alloc}

def evm_partition_params(chain_id):
    return f'proof_type=exec,chain_id={chain_id},continuity_max_distance={EVM_CONTINUITY_MAX_DISTANCE}'

# The one aggregator (owner decision 40): aggregator-go, partition 7 (the protocol constant every aggregator-go verifier requires) as one full-range shard, a single instance without high availability, its state in MongoDB.
AGGREGATOR_PORT, AGGREGATOR_BFT_PORT = 8080, 9200   # in validator 1's namespace beside its root (8000, 8002), shard node (9000, 9101) and metrics relay (9102)
# aggregator-go needs MongoDB as a replica set (transactions and change streams): one member, initiated by the healthcheck on its first run.
MONGO_REPLICA_SET = "try { quit(rs.status().myState === 1 ? 0 : 1) } catch (e) { rs.initiate({_id: 'rs0', members: [{_id: 0, host: 'mongo:27017'}]}); quit(1) }"

UTB_AGGREGATORS=('integration','upstream')

def image_sources_error(records, variant):
    """None when the image records were built from the pins of the aggregator VARIANT, else the refusal text (also used by reset.py before it tears anything down)."""
    expected = dict(PINS)
    if variant == 'upstream': expected['aggregator-go'] = PINS['aggregator-go-upstream']
    if records['sources'] != expected:
        return 'image source pins differ'+(' (build-images.py --aggregator-variant upstream for the upstream-facing aggregator)' if variant == 'upstream' else '')
    if records.get('images', {}).get('mongo', PINS['mongo']) not in pinned_image_refs(PINS['mongo']):
        return 'images.json MongoDB reference does not match the MongoDB pin'
    return None


def load_image_records(a, error):
    """The image records a run requires: {} for a --prepare-only pre-pass (that pass derives the pin the package is then built for, so it runs
    before the images exist), else the records of --images, checked against the pins. `error` prints a refusal the way argparse does."""
    if a.prepare_only:
        return {}
    records = json.loads(a.images.read_text())
    sources = image_sources_error(records, a.utb_aggregator)
    if sources:
        error(sources)
    if any(not re.fullmatch(r'sha256:[0-9a-f]{64}', records['images'].get(k, '')) for k in ('node','guard','signer','rpc')):
        error('images must be immutable local image IDs from build-images.py')
    return records

def require_pinned_bft_tools(ubft, b1genesis):
    for tool in (ubft, b1genesis):
        version = subprocess.check_output(['go', 'version', '-m', str(tool)], text=True, timeout=30)
        if 'vcs.revision='+PINS['bft'] not in version or 'vcs.modified=true' in version:
            raise ValueError(f'{Path(tool).name} must be built from clean pinned BFT source')


def build_checkpoint_voting_generations(ubft):
    """The checkpoint-voting build allowlist the pinned ubft reports (0x-prefixed UTB genesis entry IDs, allowlist order)."""
    report = json.loads(subprocess.check_output([str(ubft), 'build-info', '--json'], text=True, timeout=60, stdin=subprocess.DEVNULL))
    return report['checkpointVotingGenerations']

def image_checkpoint_voting_generations(image):
    """The allowlist of the ubft inside the node image (its entrypoint is ubft): what actually ships, whatever the host --ubft is."""
    out = subprocess.check_output(['docker', 'run', '--rm', '--network', 'none', image, 'build-info', '--json'],
                                  text=True, timeout=120, stdin=subprocess.DEVNULL)
    return json.loads(out)['checkpointVotingGenerations']

def shipped_checkpoint_voting_generations(records, ubft, host_permitted, image_permitted):
    """The allowlist of the exact ubft that ships, or SystemExit on any mismatch. `image_permitted` is the node image's own report
    (None in an offline validation, whose fixture images run nothing). The host --ubft must be the recorded binary (its sha256 in
    images.json), and the recorded, the host and the image allowlists must all agree."""
    recorded = records.get('checkpoint_voting_generations', [])
    if host_permitted != recorded:
        raise SystemExit(f'--ubft reports checkpoint-voting generations {host_permitted}, images.json records {recorded}: use the ubft the images were built with')
    if image_permitted is None:
        return recorded
    if image_permitted != recorded:
        raise SystemExit(f'the node image\'s ubft reports checkpoint-voting generations {image_permitted}, images.json records {recorded}')
    want = records.get('binary_sha256', {}).get('ubft')
    if want != hashlib.sha256(Path(ubft).read_bytes()).hexdigest():
        raise SystemExit('--ubft is not the binary recorded in images.json (binary_sha256.ubft): use the ubft the images were built with')
    return image_permitted

KEY_PREPASS = 'key-prepass.json'


def scrub_keys_dir(home, validators):
    """Keep the node homes and any unconsumed pre-pass claim."""
    keep = {KEY_PREPASS, network_ids.RESERVATION_MARKER, *(f'{kind}{i}' for i in range(1, validators + 1) for kind in ('root', 'evm'))}
    if home.is_dir():
        for entry in home.iterdir():
            if entry.name in keep: continue
            if entry.is_dir() and not entry.is_symlink(): shutil.rmtree(entry, ignore_errors=True)
            else: entry.unlink(missing_ok=True)

def check_checkpoint_voting(utb_pin, requested, permitted):
    """Fail closed in both directions. A generation built for a checkpoint-voting trial passes the generation's UTB genesis entry ID as
    `requested`; its pinned ubft must permit exactly that one, and the generation must be it. A generation made without `requested` may
    only use a build that permits nothing (a production build), so a production `ubft` can never start a checkpoint-started voter."""
    if requested is not None:
        if utb_pin != requested:
            raise SystemExit(f'the generation\'s UTB genesis id {utb_pin} is not the allowlisted {requested}: this package build admits '
                             'checkpoint-started voting only in the generation it was built for')
        if permitted != [requested]:
            raise SystemExit(f'the pinned ubft admits checkpoint-started voting in {permitted}, not exactly {requested}: rebuild the package '
                             f'with build-images.py --checkpoint-voting-generation {requested}')
    elif permitted:
        raise SystemExit(f'the pinned ubft admits checkpoint-started voting in {permitted}: a generation made without '
                         '--checkpoint-voting-generation cannot run such a package build')

def aggregator_environment(root_boot, rpc_bind, utb=None, utb_aggregator='integration', network_id=network_ids.PUBLIC_NETWORK_ID):
    """aggregator-go reads its configuration from the environment. One full-range shard runs SHARDING_MODE=standalone with BFT (aggregator-go refuses
    bft-shard mode for the empty shard ID, scripts/lib/agg-lib.sh). Its signing key is the shard-node key file; BFT_RPC_ADDRESS is root 1's operator
    endpoint, which serves the trust bases of later root epochs and is loopback-only: hence the aggregator shares validator 1's namespace."""
    return {'PORT':str(AGGREGATOR_PORT),'HOST':'0.0.0.0','ENABLE_DOCS':'false','ENABLE_CORS':'false',
        'MONGODB_URI':'mongodb://mongo:27017/?replicaSet=rs0','MONGODB_DATABASE':'aggregator','MONGODB_MAX_POOL_SIZE':'20',
        'DISABLE_HIGH_AVAILABILITY':'true','USE_REDIS_FOR_COMMITMENTS':'false','SMT_BACKEND':'memory','SHARDING_MODE':'standalone',
        'LOG_LEVEL':'info','LOG_FORMAT':'json','SIGNING_KEY_FILE':'/state/keys.json',
        'BFT_ENABLED':'true','BFT_ADDRESS':'/ip4/0.0.0.0/tcp/%d'%AGGREGATOR_BFT_PORT,'BFT_ANNOUNCE_ADDRESSES':'/dns4/aggregator/tcp/%d'%AGGREGATOR_BFT_PORT,
        'BFT_BOOTSTRAP_ADDRESSES':root_boot,'BFT_RPC_ADDRESS':'http://'+operator_rpc.listen(rpc_bind,operator_rpc.ROOT_PORT),
        'BFT_SHARD_CONF_FILE':'/network/aggregator-conf.json','BFT_TRUST_BASE_FILES':'/network/trust-base.json',
        # the newest shard configuration after a live validator-registry change, with its certificate, on the aggregator's own writable mount: a restart resumes from it
        'BFT_SHARD_CONF_CHECKPOINT_FILE':AGGREGATOR_CONF_DIR+'/shard-conf-checkpoint.json',
        # the integration aggregator's UTB mode (enabled by the pin; the genesis entry file is the fresh chain's history; its own append-only store). In this mode it uses neither the V1
        # trust-base files nor root REST for authority: the history it verifies and routes from comes from the roots (V3 attachments and GetTrustBase)
        **(utb_aggregator_environment(utb,utb_aggregator,network_id) if utb else {})}

UTB_BUNDLE_FILE = '/network/utb-bundle.cbor'

def utb_aggregator_environment(pin, variant, network_id=network_ids.PUBLIC_NETWORK_ID):
    """The aggregator's side of the UTB profile. The integration aggregator (ristik/aggregator-go integration/enshrined-evm) starts from the genesis entry and keeps its own append-only
    store. The upstream-facing aggregator (Mongo trust-base history, the fork's main) starts from a tagged BUNDLE (here the one-entry bundle of the genesis, pin passed separately) and
    the network it expects; its history is the durable tail in its own MongoDB. The two read the same names with different meaning (owner-questions Q25): each is configured explicitly."""
    if variant == 'upstream':
        return {'UTB_BUNDLE_FILE':UTB_BUNDLE_FILE,'UTB_GENESIS_ID':pin,'UTB_EXPECTED_NETWORK':str(network_id)}
    if variant == 'integration':
        return {'UTB_GENESIS_FILE':UTB_GENESIS_FILE,'UTB_GENESIS_ID':pin,'UTB_ENTRIES_DB':UTB_AGGREGATOR_DIR+'/utb-entries.db'}
    raise ValueError('unknown UTB aggregator variant '+repr(variant))

def immutable(compose):
    """A generated compose document, refused if any service names its image by a tag (bft-core#1092): a tag can be moved by a later build, which
    leaves this generation's image dangling and deletable. Images are named by ID (sha256:...) or by a digest-pinned reference."""
    import imagetag
    mutable = imagetag.mutable_images(compose)
    if mutable:
        raise SystemExit(f'refusing a compose file whose services {", ".join(mutable)} name a mutable image tag: use the image IDs of build-images.py')
    return compose


def write(path, obj):
    path.write_text(json.dumps(obj, indent=2) + '\n')


def write_monitoring(out, validators):
    monitoring = out/'monitoring'
    monitoring.mkdir()
    shutil.copyfile(HERE/'monitoring'/STORAGE_ALERTS, monitoring/STORAGE_ALERTS)
    liveness = monitoring/'liveness'
    liveness.mkdir()
    for name in ('liveness_watch.py', 'handoff_ops.py', 'operator_rpc.py', 'utb_protocol.py', 'compose_guard.py'):
        shutil.copyfile(HERE/name, liveness/name)
    # The relay serves the root and shard metrics without exposing their loopback operator listeners.
    targets = [{'targets':[f'pod{i}:9102'],'labels':{'validator':str(i)}} for i in range(1, validators+1)]
    jobs = [{'job_name':job,'metrics_path':f'/{job}/metrics','static_configs':targets} for job in ('root','shard')]
    jobs.append({'job_name':'rpc','static_configs':[{'targets':['rpc:9090']}]})
    write(monitoring/'prometheus.json', {'global':{'scrape_interval':'15s'},
        'rule_files':['/etc/prometheus/alerts.json',f'/etc/prometheus/{STORAGE_ALERTS}'],'scrape_configs':jobs})
    write(monitoring/'alerts.json', {'groups':[{'name':'testnet','rules':[
        {'alert':'TestnetTargetDown','expr':'up == 0','for':'1m','labels':{'severity':'page'},'annotations':{'summary':'Testnet target unavailable; contact duty operator'}},
        {'alert':'TestnetRPCFailures','expr':'increase(tn_rpc_upstream_errors_total[5m]) > 0','labels':{'severity':'warning'},'annotations':{'summary':'RPC identity or upstream failures'}}]}]})


UTB_GENESIS_FILE = '/network/utb-genesis.cbor'   # the mounted genesis entry; the pin below is passed separately, never read from it at runtime
UTB_ENTRIES_DB = '/state/utb-entries.db'
AGGREGATOR_CONF_DIR = '/shardconf'   # the aggregator's writable checkpoint mount (./aggregator-conf)
UTB_AGGREGATOR_DIR = '/utb'   # the aggregator's own writable store (its /state is the read-only key mount)

def utb_node_flags(pin, protocol_pin=None):
    """The signed trust-base entry (UTB) profile of a root or shard node: the genesis entry, its EntryID as the separately recorded pin, and the node's own entries store on its persistent
    volume (the root's /state and the shard's /state are the entity's validatorN/root and validatorN/evm). Empty without a pin: the package is then exactly the one without UTB."""
    if not pin: return []
    if not re.fullmatch(r'0x[0-9a-f]{64}', pin): raise ValueError('the UTB genesis EntryID must be 0x followed by 64 lowercase hex digits')
    return ['--utb-genesis', UTB_GENESIS_FILE, '--utb-genesis-id', pin, '--utb-entries-db', UTB_ENTRIES_DB,
            *utb_protocol.flag(protocol_pin)]

def authority_services(compose, n):
    """The n authority service definitions of a compose dictionary."""
    return {i: compose['services'][f'authority{i}'] for i in range(1, n+1)}


def participant_alloc(directory, count, new_key=vr_dev_keys.cast_new_key):
    alloc = {}
    for i in range(1, count + 1):
        home = directory / f'validator{i}' / 'participant'
        home.mkdir(mode=0o700)
        (home / 'authority').mkdir(mode=0o700)
        (home / 'operator').mkdir(mode=0o700)
        key = new_key()
        if key['address'] in alloc:
            raise ValueError('participant gas payer was generated twice')
        vr_dev_keys.write_exclusive(home / 'operator/payer.key', key['privateKey'] + '\n', 0o600)
        alloc[key['address']] = {'balance': str(PARTICIPANT_GAS_WEI)}
    return alloc

def check_slot3_bidders(a, target):
    """Test branch only. Never fund these accounts in an ordinary package."""
    if (a.utb_rule != utb_protocol.GOVERNED_GENESIS or not a.vr_pos or not a.first_generation
            or a.quality_profile != 1 or a.port_offset != 3000 or a.rpc_bind != '127.0.0.1'
            or a.public_project_name or a.public_p2p_ip or a.public_rpc_url
            or target != Path(f'/srv/testnet/tn-regen13-dev4-vote-{a.chain_id}')):
        raise ValueError('--private-slot3-bidders requires the private slot 3 trial')


def slot3_bidders(out, alloc, new_key=vr_dev_keys.cast_new_key):
    """Two standalone ordinary accounts, without custody or validator roles."""
    directory = out / 'private-bidders'
    directory.mkdir(mode=0o700)
    bidders = {}
    seen = {address.lower().removeprefix('0x') for address in alloc}
    for role, units in [('larger', 4), ('replacement', 3)]:
        key = new_key()
        address = key['address'].lower()
        if not re.fullmatch('0x[0-9a-f]{40}', address) or address[2:] in seen:
            raise ValueError('invalid or duplicate bidder address')
        seen.add(address[2:])
        vr_dev_keys.write_exclusive(directory / f'{role}.key', key['privateKey'] + '\n', 0o600)
        balance = units * vr_genesis.POS_BOND_UNIT + 100 * 10**18
        alloc[address] = {'balance': str(balance)}
        bidders[role] = dict(address=address, bond_units=units, balance_wei=str(balance))
    return bidders


def check_slot3_alloc(genesis, bidders):
    accounts = {k.lower().removeprefix('0x'): v for k, v in genesis['alloc'].items()}
    for role, item in bidders.items():
        account = accounts[item['address'][2:]]
        if (int(str(account['balance']), 0) != int(item['balance_wei'])
                or int(str(account.get('nonce', 0)), 0) != 0
                or account.get('code') not in (None, '', '0x') or account.get('storage')):
            raise ValueError(f'wrong genesis allocation for {role} bidder')


def check_authorities_unchanged(boot, final, n):
    """The final compose must define exactly the authority services the generation started (bft-core#1091; astra on #1090: the whole service, image,
    entrypoint, command, environment and mounts alike, not only its arguments): an authority is never recreated, so anything only the final compose
    states is something the running authorities do not have. It does not attest the contents of the mounted files or the running containers."""
    started, written = authority_services(boot, n), authority_services(final, n)
    for i in range(1, n+1):
        if started[i].get('network_mode') == f'service:pod{i}':
            holder = f'pod{i}'
            if boot['services'][holder] != final['services'][holder]:
                raise RuntimeError(f'{holder} owns the authority namespace and must match the boot Compose definition')
        if started[i] != written[i]:
            keys = sorted(k for k in set(started[i]) | set(written[i]) if started[i].get(k) != written[i].get(k))
            raise RuntimeError(f'authority{i} was started with another service definition than the final compose names (differs in {keys}): an authority is '
                               'never recreated, so everything it is started with must be known when it is first started')

def check_shipped_ureth_flags(compose, path, n):
    """#1321: every genesis ureth ends with exactly the chain-bound vector the release ships to later validators (ureth-flags.txt)."""
    shipped = path.read_text().split()
    for i in range(1, n+1):
        entry = compose['services'][f'ureth{i}']['entrypoint']
        if entry[-len(shipped):] != shipped:
            raise RuntimeError(f'ureth{i} does not run the shipped ureth-flags.txt vector: {entry[-len(shipped):]} != {shipped}')


def topology(out, n, ids, images, captcha, ureth_flags=(), max_gas=30000000, with_pos=False, rpc_bind=operator_rpc.DEFAULT_BIND, utb=None, utb_aggregator='integration', *, network_id=network_ids.PUBLIC_NETWORK_ID,
             payout=FAUCET_PAYOUT, subnets=None, root_cpus=ROOT_CPUS, block_interval_ms=0, port_offset=0,
             vr_pos=False, vr_authority_follow=None, vr_paired_activation=None, captcha_secret_file='./faucet-secrets/hcaptcha-secret', public_p2p_ip=None,
             ureth_peers=None, require_certified_block_interval=False, utb_protocol_pin=None, vr_standing=False, vr_recovery_after=TESTNET_VR_RECOVERY_AFTER, governed_genesis=False):
    """JSON is a YAML subset, accepted directly by Docker Compose. `utb`: the pinned EntryID of the UTB genesis entry (0x..), or None for the package without the signed history.
    `payout`: the faucet signer's payout per claim (UCT, network.json's). `subnets`: bridged_subnets(), the faucet and edge networks. `root_cpus`: each root's CPU quota.
    `block_interval_ms`: the shard nodes' --target-block-interval (0: none). `port_offset`: added to every host-published port (HOST_PORTS), so
    generations co-hosted on one machine do not collide (the lane slot scheme, scripts/lane-slot.sh); the container ports do not change.
    `ureth_peers`: {i: devp2p node id} of the execution clients (ureth_key.node_ids), or None while the keys do not exist yet (the boot compose
    starts only the authorities): each ureth then trusts every other one, so pending transactions gossip among them (bft-core#1362)."""
    subnets = subnets or bridged_subnets()
    services = {}
    def service(name, image, command, mounts=(), memory='256m', cpu=0.5, networks=None, pod=None, **extra):
        # `pod`: the service joins the network namespace of that holder (network_mode), so it has no networks or DNS name of its own
        attach = {'network_mode':'service:'+pod} if pod else {'networks':networks or ['validators']}
        services[name] = dict(image=image, entrypoint=command, volumes=list(mounts), **attach, restart='unless-stopped',
            mem_limit=memory, cpus=cpu, pids_limit=128, read_only=True,
            cap_drop=['ALL'], security_opt=['no-new-privileges:true'],
            stop_grace_period='60s', tmpfs=['/tmp:size=64m,mode=1777'], logging={'driver': 'json-file', 'options': {'max-size':'10m', 'max-file':'3'}}, **extra)
    node = images['node']
    network = './network:/network:ro'
    root_boot = ','.join('/dns4/root%d/tcp/8000/p2p/%s' % (i, ids['root'][i-1]) for i in range(1,n+1))
    for i in range(1, n+1):
        auth = './validator%d/auth:/authority' % i
        # the shard node reaches its authority's CLIENT endpoint only: the operator socket and credential (which authorize registrations and
        # standing consent) stay in the authority directory, which the shard container does not mount. It writes its own notes: the client
        # directory is writable, and in VR mode it leaves the note that it can vote (shard-replayed.json) in the possession-proof directory,
        # the one the root reads (cli shardReplayedPaths: "pop" beside "client")
        client = './validator%d/auth/client:/authority/client' % i
        shard_auth = [client] + (['./validator%d/auth/pop:/authority/pop' % i] if vr_pos else [])
        evm = './validator%d/evm:/state' % i
        common = ['--trust-base', '/network/trust-base.json']
        execution = '127.0.0.1' if vr_pos else f'ureth{i}'
        root_flags = pos.root_flags(i) if with_pos else ['--genesis-identities','/network/genesis-identities.json']
        root_mounts = ['./validator%d/root:/state'%i, network, './validator%d/jwt:/jwt:ro'%i]
        authority_flags = []
        if vr_pos:
            # Only the possession-proof endpoint and its own credential reach the root.
            root_mounts.append(f'./validator{i}/auth/pop:/pop:ro')
            root_flags += ['--vr-recovery-after', str(vr_recovery_after),
                '--vr-deployment', '/network/vr-deployment.json', '--pos-evm-rpc', f'http://{execution}:8545',
                '--vr-evm-authority-socket', '/pop/pop.sock', '--vr-evm-authority-credential', '/pop/pop.cred',
                '--vr-shard-rpc', f'http://{operator_rpc.listen(rpc_bind, operator_rpc.SHARD_PORT)}',
                '--utb-bundle-address', '127.0.0.1:8011']
            # --vr-generation: the authority waits in the pre-genesis mode for fence.json, which provisions its activation fence and the execution
            # source its P85 pin is verified against (#1222); without it the fence file was never read
            authority_flags = ['--pop-socket', '/authority/pop/pop.sock', '--pop-credential', '/authority/pop/pop.cred',
                '--fence-provision-file', '/authority/fence.json', '--vr-generation', '--require-pos-policy']
            if vr_authority_follow:
                authority_flags += ['--follow-root-activations', vr_authority_follow,
                                    '--follow-client-credential', '/authority/client/client.cred']
            if vr_standing:
                # revision 4: the standing deployment the EVM key signs genesis standing consent under, pinned for the authority's lifetime
                authority_flags += ['--registration-policy', '/authority/registration-policy.json']
        # One network namespace per validator ENTITY for its root and its shard node: the operator endpoints of both accept loopback peers only, so the existing
        # q3-readiness (which needs both) runs inside the entity's namespace. The holder owns the namespace and the DNS names, so recreating a root (the install
        # restart) or restarting the shard does not take the namespace down. Different entities stay in different namespaces; the authority (unix sockets), the
        # execution client and every other service keep their own.
        holder = {'validators':{'aliases':['root%d'%i,'shard%d'%i]}}
        if i == 1: holder = {'validators':{'aliases':['root1','shard1','aggregator']},'aggregator':{}}   # the aggregator's namespace, the only way to its MongoDB
        if vr_pos: holder['validators']['aliases'].append(f'ureth{i}')
        if public_p2p_ip:
            # Docker publishes through an external bridge. Keep the services' private DNS and listeners on the existing networks.
            holder['p2p'] = {}
        service('pod%d'%i, node, ['sleep','infinity'], memory='16m', cpu=0.05, networks=holder, init=True)   # sleep as PID 1 would ignore SIGTERM
        if vr_pos:
            service(f'evm-rpc{i}', images['rpc'], ['python3','-u','gateway.py'], [network],
                memory='128m', pod=f'pod{i}', environment={'TN_LOCAL_EXECUTION_ALIAS':f'ureth{i}'})
            service(f'participant{i}', node,
                ['python3', '-u', '/network/vr-participant.py', operator_rpc.listen(rpc_bind, operator_rpc.ROOT_PORT)],
                [f'./validator{i}/participant:/participant', f'./validator{i}/auth:/participant/authority:ro',
                 './manifest.json:/generation.json:ro', network],
                memory='128m', cpu=0.25, pod=f'pod{i}', init=True,
                environment={'UBFT_HOME': '/participant'}, depends_on=[f'authority{i}', f'root{i}', f'ureth{i}'])
        service('metrics%d'%i, images['rpc'], ['python3','-u','metrics_relay.py'], memory='64m', cpu=0.1, pod='pod%d'%i,
            environment={'ROOT_RPC':operator_rpc.listen(rpc_bind,operator_rpc.ROOT_PORT),'SHARD_RPC':operator_rpc.listen(rpc_bind,operator_rpc.SHARD_PORT)})
        service('root%d'%i, node, ['ubft','root-node','run','--home','/state','--address','/ip4/0.0.0.0/tcp/8000',
            '--bootnodes', ','.join('/dns4/root%d/tcp/8000/p2p/%s' % (j,ids['root'][j-1]) for j in range(1,n+1) if j!=i),
            '--profile-3','--q3-lane','--b1-registry'] + root_flags + [
            '--shard-conf','/network/full-shard-conf.json','--shard-conf','/network/aggregator-conf.json',
            '--rpc-server-address',operator_rpc.listen(rpc_bind,operator_rpc.ROOT_PORT),'--metrics','prometheus'] + utb_node_flags(utb, utb_protocol_pin) + common,
            # Root history and signing journals need room for mapped pages and restart recovery (#1709).
            root_mounts, memory='6g', memswap_limit='8g', cpu=root_cpus, pod='pod%d'%i)
        service('authority%d'%i, node, ['ubft','signing-authority','run','--home','/authority',
            '--client-socket','/authority/client/client.sock','--operator-socket','/authority/operator.sock',
            '--operator-credential','/authority/operator.cred','--authority-id','paired-evm-%d'%i,
            '--node-id',ids['evm'][i-1],'--network-id',str(network_id),'--partition-id','8','--shard-id','0x80',
            '--shard-epoch','0','--root-epoch','1'] + common
            # bft-core#1085: the authority verifies every activation itself from the generation's genesis trust base (advance-with-proof); the
            # operator-trusted advance-epoch is then refused (a recovery policy needs --recovery-unchecked-advance)
            + ['--lineage-genesis-trust-base','/network/trust-base.json'] + (['--lineage-utb-genesis'] if utb else [])
            + utb_protocol.flag(utb_protocol_pin, utb_protocol.AUTHORITY_FLAG) + authority_flags,
            [auth,network], pod=f'pod{i}' if vr_pos else None)
        # A new authority process has a new key. Never auto-restart this lifetime.
        services['authority%d'%i]['restart']='no'
        # bft-core#1148: the devp2p node key is made once (ureth_key.create) in the entity's ureth-key/, read-only here, never in the data directory a
        # cold restore empties; the preflight refuses to start without it, so reth never makes a new one
        execution_bind='127.0.0.1' if vr_pos else '0.0.0.0'
        service('ureth%d'%i, node, ureth_key.entrypoint(['unicity-reth','node','--chain','/network/genesis.json','--datadir','/state','--p2p-secret-key',ureth_key.PATH,
            '--authrpc.jwtsecret','/jwt/jwt.hex','--authrpc.addr',execution_bind,'--authrpc.port','8551',
            '--http','--http.addr',execution_bind,'--http.port','8545','--http.api','eth,net,web3,debug',   # the paired shard reads debug_getRawHeader for the parent registry witness
            *([f'--rpc.eth-proof-window={EVM_PROOF_WINDOW}', f'--prune.account-history.distance={EVM_PROOF_WINDOW}',
               f'--prune.storage-history.distance={EVM_PROOF_WINDOW}'] if vr_pos else ['--rpc.eth-proof-window','64']), '--disable-discovery','--ipcdisable',
            # bft-core#1362: ureth's transaction gossip connects trusted peers only (ristik/ureth#34); without them every pool is an island and a
            # transaction sent to one execution client is mined only in a round that client's own shard node leads. The service names resolve on the
            # validators network (the pod's alias under --vr-pos); the devp2p port is not published.
            *(['--trusted-peers', ureth_key.trusted_peers(ureth_peers, i)] if ureth_peers and n > 1 else []),
            '--log.file.max-files','0',   # no log file: the root filesystem is read-only (reth wants $HOME/.cache/reth/logs) and Docker's json-file driver already rotates stdout
            *vr_genesis.ureth_runtime_flags(ureth_flags, max_gas)]),   # the vector ureth-flags.txt ships to every later validator (#1321)
            ['./validator%d/ureth:/state'%i,ureth_key.mount(i),'./validator%d/jwt:/jwt:ro'%i,network], memory='1536m',cpu=1.0,
            pod=f'pod{i}' if vr_pos else None)
        peers = root_boot + ''.join(',/dns4/shard%d/tcp/9000/p2p/%s'%(j,ids['evm'][j-1]) for j in range(1,n+1) if j!=i)
        service('shard%d'%i, node, ['ubft','shard-node','run','--home','/state','--executor','engine-api',
            '--address','/ip4/0.0.0.0/tcp/9000','--bootnodes',peers,
            '--full-shard-conf','/network/full-shard-conf.json','--genesis','/network/genesis.json',
            '--engine-url',f'http://{execution}:8551','--eth-url',f'http://{execution}:8545',
            '--jwt-secret','/jwt/jwt.hex','--engine-fee-collector',FEE,'--b1-profile','/network/b1-profile.json','--q3-lane',
            '--execution-journal','/state/execution-journal.db','--archive-store','/archive',
            '--archive-prune','--archive-public-reads','--journal-candidates','256','--trust-history-profile-2','--rpc-server-address',operator_rpc.listen(rpc_bind,operator_rpc.SHARD_PORT),'--metrics','prometheus',
            '--signing-authority-socket','/authority/client/client.sock','--signing-authority-credential','/authority/client/client.cred']
            + (['--paired-activation-rpc', vr_paired_activation] if vr_pos and vr_paired_activation else [])
            + (['--quality-genesis-identities', '/network/genesis-identities.json'] if governed_genesis else [])
            + ([vr_genesis.REQUIRE_CERTIFIED_BLOCK_INTERVAL] if require_certified_block_interval else [])
            + block_interval_flags(block_interval_ms) + utb_node_flags(utb, utb_protocol_pin) + common,   # no --archive-replica: the node derives its replicas from the shard's validators (the next three in peer-ID order, any two make a block durable)
            [evm,*shard_auth,network,'./validator%d/jwt:/jwt:ro'%i,'./validator%d/archive:/archive'%i],memory='2048m',cpu=1.5,pod='pod%d'%i)
        if public_p2p_ip:
            published = []
            for role, (target, first) in P2P_PORTS.items():
                port = first + i - 1 + port_offset
                published.append(f'{public_p2p_ip}:{port}:{target}/tcp')
                services[f'{role}{i}']['entrypoint'] += ['--announce-addresses', f'/ip4/{public_p2p_ip}/tcp/{port}']
            services[f'pod{i}']['ports'] = published
        # 2 GiB / 1.5 CPU, not 512 MiB / 0.75 (#1018): the cgroup also pays the kernel's dentry/inode cache of the per-block archive tree (about 490 MiB of 512 MiB
        # after 25 h on staging), and at 512 MiB the shards swapped until the round deadlines failed. The journal bound is the shard node's default 256 again, not 32 (#1019).
        # Go's cgo runtime aborts when pthread_create fails, and at low limits this reproduces the crash of bft-core #905, after which a restore refuses to restart, by design, on the
        # journal it left. 31 restores peaked at 32 to 80 and none reached the old limit of 128, so that the real crashes hit it is inferred, and what spiked is not known.
        services['shard%d'%i]['pids_limit']=512
    # The aggregator's signing key stays in its private key file (aggregator/keys.json, read-only mount): nothing secret is in its environment or this manifest.
    # mongod runs directly as the package UID (the image's entrypoint would switch users, which cap_drop ALL forbids); /tmp is the writable HOME of mongosh.
    # It has no authentication: it is reachable only on its own internal network, which only validator 1's namespace (the aggregator's) joins.
    service('mongo',images.get('mongo', PINS['mongo']),['mongod','--replSet','rs0','--bind_ip_all','--port','27017','--dbpath','/data/db','--wiredTigerCacheSizeGB','0.25'],
        ['./mongo:/data/db'],memory='768m',cpu=0.5,networks=['aggregator'],user='10001:10001',environment={'HOME':'/tmp'},
        healthcheck={'test':['CMD','mongosh','--quiet','--eval',MONGO_REPLICA_SET],'interval':'10s','timeout':'10s','retries':12,'start_period':'20s'})
    services['mongo']['pids_limit']=256   # mongod runs ~85 threads idle, plus one per connection (the aggregator's pool is 20)
    services['mongo']['tmpfs'].append('/data/configdb:size=1m,mode=1777')   # the image declares it a volume: unused here, and no anonymous volume per recreate
    services['mongo']['stop_grace_period']='30s'   # a clean mongod shutdown before backup.py archives the stopped generation
    service('aggregator',node,['aggregator'],['./aggregator:/state:ro',network,'./aggregator-conf:'+AGGREGATOR_CONF_DIR]+(['./aggregator-utb:'+UTB_AGGREGATOR_DIR] if utb and utb_aggregator == 'integration' else []),memory='512m',cpu=0.75,pod='pod1',
        environment=aggregator_environment(root_boot,rpc_bind,utb,utb_aggregator,network_id),depends_on={'mongo':{'condition':'service_healthy'}})
    service('rpc',images['rpc'],['python3','-u','gateway.py'],[network],memory='128m',networks=['validators','edge'],environment={'TRUSTED_PROXY_IP':subnets['edge']['gateway']},
        ports=[f"127.0.0.1:{HOST_PORTS['rpc']+port_offset}:8545"],healthcheck={'test':['CMD','python3','-c',"import urllib.request; urllib.request.urlopen('http://127.0.0.1:8545/healthz', timeout=10)"],'interval':'30s','timeout':'12s','retries':3})
    service('relay',images['guard'],['python3','-u','-m','faucet.relay'],['./network/network.json:/config/network.json:ro'],memory='128m',networks=['validators','faucet'])
    service('signer',images['signer'],['/bin/sh','/app/backend-entrypoint.sh'],memory='512m',networks=['faucet'],
        environment={'WEB3_PROVIDER':'http://relay:8545','HCAPTCHA_SITEKEY':captcha,'FAUCET_PAYOUT':payout},secrets=['faucet_keystore','faucet_password','hcaptcha_secret'])
    service('faucet',images['guard'],['python3','-u','-m','faucet.gateway'],['./network/network.json:/config/network.json:ro','./claims:/state'],
        memory='128m',networks=['faucet'],ports=[f"127.0.0.1:{HOST_PORTS['faucet']+port_offset}:8080"],depends_on=['signer'])
    service('prometheus','prom/prometheus:v3.2.1@sha256:6927e0919a144aa7616fd0137d4816816d42f6b816de3af269ab065250859a62',
        ['/bin/prometheus','--config.file=/etc/prometheus/prometheus.json','--storage.tsdb.path=/prometheus','--storage.tsdb.retention.time=7d','--storage.tsdb.retention.size=1GB'],
        ['./monitoring/prometheus.json:/etc/prometheus/prometheus.json:ro','./monitoring/alerts.json:/etc/prometheus/alerts.json:ro',
         f'./monitoring/{STORAGE_ALERTS}:/etc/prometheus/{STORAGE_ALERTS}:ro','./metrics:/prometheus'],
        memory='256m',networks=['validators','faucet'],user='10001:10001',ports=[f"127.0.0.1:{HOST_PORTS['prometheus']+port_offset}:9090"])
    return {'name':out.name,'services':services,
        'networks':{**({'p2p':{}} if public_p2p_ip else {}), 'validators':{'internal':True},'aggregator':{'internal':True},'faucet':{'ipam':{'config':[dict(subnets['faucet'])]}},'edge':{'ipam':{'config':[dict(subnets['edge'])]}}},
        'secrets':{'faucet_keystore':{'file':'./faucet-secrets/keystore.json'},'faucet_password':{'file':'./faucet-secrets/password'},
                   'hcaptcha_secret':{'file':str(captcha_secret_file)}}}

def wallet_rpc_url(url, chain_id):
    endpoint = urlsplit(url)
    path = f'/rpc/{chain_id}'
    if (endpoint.scheme not in ('http', 'https') or not endpoint.hostname or endpoint.username is not None
            or endpoint.query or endpoint.fragment or endpoint.path.rstrip('/') not in ('', '/rpc', path)
            or any(c.isspace() for c in url) or '\\' in url):
        raise ValueError(f'--public-rpc-url must be an HTTP(S) origin, /rpc, or {path}')
    return endpoint._replace(path=path).geturl()


def build_parser(require_all=True):
    """The generator's command line, in one place. A caller that needs one option resolved exactly as the generator resolves it — reset.py, which
    must know the directory the run will write before it tears anything down — builds the same parser with `require_all=False` and lets argparse
    decide, instead of reading the arguments itself (bft-core#1589 review 6: a second reader disagreed with this one on `--ou tn-two`)."""
    p=argparse.ArgumentParser(description=__doc__)
    out=p.add_argument('--out',type=Path)
    p.add_argument('--public-project-name',action='store_true',help='allow a tn-public* --out: the published testnet is generated this way, on purpose. Every other caller must use a tn-cp-live* name, because the Compose project (-p) is the output directory\'s basename')
    p.add_argument('--validators',type=int,default=4)
    p.add_argument('--chain-id',type=int,default=31337)
    p.add_argument('--ubft',type=Path,default=REPO/'build/ubft')
    p.add_argument('--b1genesis',type=Path,default=REPO/'build/b1genesis',help='scripts/b1genesis built from the pinned BFT source: independent regeneration of the genesis registry')
    p.add_argument('--keygen',type=Path,default=REPO/'build/tn-keygen')
    p.add_argument('--images',type=Path,default=HERE/'artifacts/images.json')
    p.add_argument('--export-execution-fixture',action='store_true',help='write only the verified public governed execution inputs to a new private sibling directory')
    p.add_argument('--offline-ureth',type=Path,help='check governed genesis by initializing the pinned host in a temporary database')
    p.add_argument('--offline-validation',action='store_true',help='native ceremony with fixture images; output CANNOT be deployed')
    p.add_argument('--keys-dir',type=Path,help='keep the root and shard node homes here (mode 0700). A --prepare-only pass starts with fresh keys, and only the named generation may consume them with --checkpoint-voting-generation. Delete this directory once the generation is live')
    p.add_argument('--prepare-only',action='store_true',help='derive the node keys, the trust base and the UTB genesis id, write them under --out, and stop before the EVM genesis and any container. The pin pre-pass of a build-time allowlisted package: build the images for that pin, then generate for real with the same --keys-dir')
    p.add_argument('--prepare-for',type=Path,help='the final generation path whose keys --prepare-only is making. The final --out must resolve to this path')
    p.add_argument('--checkpoint-voting-generation',metavar='0xUTBGENESIS',help='the generation this package build admits checkpoint-started voting in (the UTB genesis entry ID the build allowlist names): the generation being made must be exactly it, and the pinned ubft must permit exactly it and no other')
    p.add_argument('--pos',action='store_true',help='the proof-of-stake profile: the contracts genesis (custody, election, evidence) in the EVM genesis, the roots on the P85 flags')
    p.add_argument('--private-slot3-bidders', action='store_true', help='fund two standalone EOAs for the private slot 3 trial only')
    p.add_argument('--quality-profile',type=int,choices=(1,2),help='governed validator quality profile (testnet or production)')
    p.add_argument('--quality-genesis-units',help='governed genesis full stake in whole bond units per validator, comma separated')
    p.add_argument('--vr-pos',action='store_true',help='VR/P85 with the #1215 sixteen-seat profile, four genesis validators and UTB')
    p.add_argument('--vr-weighted-rehearsal',action='store_true',help='select target seven for a private standing-consent rehearsal, with four genesis validators and one lot per identity')
    p.add_argument('--vr-recovery-after',type=int,default=TESTNET_VR_RECOVERY_AFTER,help=f'VR: the generation\'s T_ack, every root\'s `--vr-recovery-after` and the '
                   f'release manifest\'s vr_recovery_after (default {TESTNET_VR_RECOVERY_AFTER}, a trial value; 0 turns the automatic exact recovery off, as the '
                   'manual vr-exactk-recover stage requires: its operator request must find the one recovery unused)')
    p.add_argument('--vr-fresh-measurement',dest='fresh_measurement',type=Path,help='independent #1215 hook measurement for the pinned release')
    p.add_argument('--vr-freeze-commit-release-digest',help='genesis release digest for root Freeze/Commit expiry (epoch 1)')
    p.add_argument('--pos-contracts',type=Path,help='a clean unicity-pos-contracts checkout at the pinned commit (needs forge on PATH)')
    p.add_argument('--rpc-bind',default=operator_rpc.DEFAULT_BIND,help='bind address of the root and shard operator RPC listeners; loopback only (default 127.0.0.1): they have no authentication')
    p.add_argument('--pos-weights',default=None,help='proof-of-stake genesis weights, comma separated, one per validator (default all 1; the genesis rules accept only 1, see pos.genesis_weights)')
    p.add_argument('--pos-lots',type=int,default=None,help='rehearsal only: the election\'s lMax (bond lots per identity; package default 1). Above 1 a seated identity can bond a second lot, which is the only way this profile reaches unequal weights through a real election; it changes the measured election and hook caps, so a generation made with it is not the release package profile')
    p.add_argument('--hook-record-gas',type=int,default=None,help=f'the b1-profile per-record hook reservation (default {pos.HOOK_RECORD_GAS}, measured at the package caps). A higher lMax costs more per record: the cold recovery record grows with the lots, so a generation with --pos-lots above 1 must name the reservation its own measurement admits')
    p.add_argument('--pos-cadence-rounds',type=int,
        help=f'election cadence in ordinary root rounds (default {VR_POS_CADENCE_ROUNDS} with --vr-pos, {pos.CADENCE_ROUNDS} with --pos)')
    p.add_argument('--pos-cadence-seconds',type=int,
        help=f'election cadence in certified UC seconds (default {VR_POS_CADENCE_SECONDS} with --vr-pos, {pos.CADENCE_SECONDS} with --pos)')
    p.add_argument('--utb',action=argparse.BooleanOptionalAction,default=True,help='the signed trust-base entry (UTB) profile, ON by default: the roots produce and serve the signed history, shard nodes and the aggregator verify it from the genesis entry pinned in the manifest. --no-utb is the escape hatch for the package without it (old tests)')
    utb_protocol.add_rule_args(p)
    p.add_argument('--utb-aggregator',choices=UTB_AGGREGATORS,default='integration',help='with --utb: which aggregator the images carry (build-images.py --aggregator-variant): the integration aggregator (genesis entry file, own store) or the upstream-facing one (one-entry bundle, expected network, history in its MongoDB)')
    p.add_argument('--port-offset',type=int,default=0,help='added to every host-published port (RPC 8545, faucet 8088, Prometheus 9090) so a second generation can run on the same host; default 0: unchanged. Lane slot N uses 1000*N (scripts/lane-slot.sh); tooling then needs TN_PUBLIC_RPC and TN_FAUCET set to the shifted ports')
    p.add_argument('--prior-generation',action='append',default=[],type=Path,metavar='PATH',
                   help='an earlier root history this generation must not share a root key with (#1297, D5 section 2.1), repeatable: the verified UTB '
                        'history keys of the prior generation (`ubft trust-base utb-verify --keys-out`, every epoch, joins and rotations included; '
                        'required), and its published retired-root-keys.json or generation directory/manifest. The new keys are checked against them '
                        'and the union is published as network/retired-root-keys.json, which joiner, enrollment and rotation tooling refuses')
    p.add_argument('--first-generation',action='store_true',help='there is no earlier root history: start the retired-key inventory empty (otherwise '
                   '--prior-generation with the prior generation\'s UTB history keys is required)')
    sitekey=p.add_argument('--captcha-sitekey')
    secret=p.add_argument('--captcha-secret-file',type=Path)
    p.add_argument('--public-p2p-ip', type=ipaddress.IPv4Address,
        help='public IPv4 assigned to this Docker host; publish and announce only VR root and shard P2P')
    p.add_argument('--public-rpc-url',help='public RPC origin or /rpc URL, advertised to wallets as /rpc/<chain-id>')
    p.add_argument('--faucet-payout',default=FAUCET_PAYOUT,help=f'UCT per faucet claim, decimal (default {FAUCET_PAYOUT}): the signer\'s payout and the guard\'s check of it')
    p.add_argument('--faucet-balance',default=FAUCET_BALANCE,help=f'the faucet account\'s genesis balance, UCT, decimal (default {FAUCET_BALANCE})')
    p.add_argument('--funder-balance',default=FUNDER_BALANCE,help=f'the funder account\'s genesis balance, UCT, decimal (default {FUNDER_BALANCE}): it pays every transfer of the package\'s tools, so the faucet key stays the signer\'s alone')
    p.add_argument('--faucet-daily-claims',type=int,default=FAUCET_DAILY_CLAIMS,help=f'claims in any 24 hours (default {FAUCET_DAILY_CLAIMS})')
    p.add_argument('--faucet-per-ip-limit',action='store_true',help='also one claim per client IP per 24 hours (off by default: clients behind one NAT would share a claim)')
    p.add_argument('--faucet-subnet',default=DEFAULT_SUBNETS['faucet'],help=f'the faucet network (default {DEFAULT_SUBNETS["faucet"]}); its first address is the guard\'s trusted proxy')
    p.add_argument('--block-interval-ms', type=int, help='EVM build target in ms (governed test 1000, main 8000, otherwise 10000; 0 disables build pacing). Shard T2 covers both waits')
    p.add_argument('--min-certified-block-interval-ms', type=int, help='minimum time between certified EVM blocks (defaults to 1000 ms, or the target if larger on revision 4; 0 disables the signing wait)')
    p.add_argument('--nb2-seal-spacing', type=int, help='minimum execution blocks between NB2 vault seals, fixed in the native vault and the ERC20 factory at '
                   f'deployment (default {NB2_SEAL_SPACING} with the certified block interval enabled, otherwise 0; 0 disables it)')
    p.add_argument('--root-cpus',type=float,default=ROOT_CPUS,help=f'each root node\'s CPU quota (default {ROOT_CPUS}; 0.25..8)')
    p.add_argument('--bridge-receipt-rule',action=argparse.BooleanOptionalAction,default=None,help='the bridge-receipt limit v2 (bft-core#1457, '
                   f'{bridge_receipts.MAX_RECEIPT_BYTES} B), latched at genesis with the NB2 emitters of a dedicated deployer pinned: needs --vr-pos and a '
                   'package ureth pin with the rule (bridge_receipts.RULE_URETH_RELEASES); on by default for --vr-pos')
    p.add_argument('--edge-subnet',default=DEFAULT_SUBNETS['edge'],help=f'the edge network (default {DEFAULT_SUBNETS["edge"]}); its first address is the RPC gateway\'s and the lock-proof endpoint\'s trusted proxy')
    if require_all:   # a caller that only resolves --out (reset.py) does not have to supply the ceremony's other inputs
        out.required = sitekey.required = secret.required = True
    return p


def apply_timing_defaults(a):
    """Select EVM pacing and registry clocks independently, preserving explicit overrides."""
    governed = a.utb_rule == utb_protocol.GOVERNED_GENESIS
    if a.block_interval_ms is None:
        a.block_interval_ms = GOVERNED_BLOCK_INTERVAL_MS[a.quality_profile] if governed else BLOCK_INTERVAL_MS
    if a.pos_cadence_rounds is None:
        a.pos_cadence_rounds = (600 if a.quality_profile == 1 else 302400) if governed else (VR_POS_CADENCE_ROUNDS if a.vr_pos else pos.CADENCE_ROUNDS)
    if a.pos_cadence_seconds is None:
        a.pos_cadence_seconds = (1200 if a.quality_profile == 1 else 604800) if governed else (VR_POS_CADENCE_SECONDS if a.vr_pos else pos.CADENCE_SECONDS)


def main():
    p=build_parser()
    a=p.parse_args()
    # sudo's secure_path can exclude the operator's installed Foundry.
    # Limit the override to the VR ceremony, after system programs.
    if a.vr_pos and os.environ.get('FOUNDRY_BIN'):
        directory = Path(os.environ['FOUNDRY_BIN'])
        if not directory.is_absolute() or not (directory / 'forge').is_file():
            p.error('FOUNDRY_BIN must be an absolute Foundry bin directory')
        os.environ['PATH'] += os.pathsep + str(directory)
    governed = a.utb_rule == utb_protocol.GOVERNED_GENESIS
    if a.export_execution_fixture and (not a.offline_ureth or a.public_project_name):
        p.error('--export-execution-fixture requires private offline host validation')
    if a.offline_ureth and not (governed and a.offline_validation and not a.prepare_only):
        p.error('--offline-ureth requires a full offline governed ceremony')
    if governed:
        if not a.vr_pos or not a.utb or a.quality_profile is None or not 4 <= a.validators <= 16:
            p.error('--governed-genesis needs VR PoS, UTB, an explicit quality profile and 4..16 validators')
        unit_text = a.quality_genesis_units or ','.join(['1'] * a.validators)
        units = unit_text.split(',')
        if len(units) != a.validators or any(not re.fullmatch(r'[1-9][0-9]{0,38}', u) for u in units):
            p.error('--quality-genesis-units needs one positive whole bond-unit amount per validator')
        a.quality_principals = [int(u) * vr_genesis.POS_BOND_UNIT for u in units]
        if any(principal >= 2**128 for principal in a.quality_principals):
            p.error('each governed genesis principal must fit one custody lot')
    elif a.quality_profile is not None or a.quality_genesis_units is not None:
        p.error('quality inputs require --governed-genesis')
    else:
        a.quality_principals = None
    if a.vr_weighted_rehearsal:
        if not a.vr_pos or a.utb_rule != utb_protocol.SUCCESSOR_DERIVATION or a.public_project_name:
            p.error('--vr-weighted-rehearsal needs a private generation with --vr-pos and --successor-derivation')
        try:
            out = output_target(a.out)
        except ValueError as error:
            p.error(str(error))
        if not vr_genesis.weighted_rehearsal_name(out.name):
            p.error('--vr-weighted-rehearsal needs a dedicated tn-cp-live-1511-* generation')
        if a.port_offset not in vr_genesis.WEIGHTED_REHEARSAL_OFFSETS:
            p.error('--vr-weighted-rehearsal needs private slot 1 or 3 (--port-offset 1000 or 3000)')
        if a.public_p2p_ip is not None or a.public_rpc_url is not None:
            p.error('--vr-weighted-rehearsal forbids --public-p2p-ip and --public-rpc-url')
        try: operator_rpc.check_bind(a.rpc_bind)
        except operator_rpc.BindError as e: p.error(str(e))
    if a.vr_recovery_after<0: p.error('--vr-recovery-after must be >= 0')
    if a.pos and utb_protocol.derived(a.utb_rule):
        p.error('revision 4 requires --vr-pos for standing consent; standalone --pos is unsupported')
    apply_timing_defaults(a)
    if a.vr_pos:
        try:
            vr_genesis.check_election_cadence(a.pos_cadence_rounds, a.pos_cadence_seconds)
        except vr_genesis.VRGenesisError as e:
            p.error(str(e))
    if a.vr_freeze_commit_release_digest is not None and not a.vr_pos:
        p.error('--vr-freeze-commit-release-digest requires --vr-pos')
    if a.checkpoint_voting_generation is not None and not re.fullmatch(r'0x[0-9a-f]{64}', a.checkpoint_voting_generation):
        p.error('--checkpoint-voting-generation must be 0x followed by 64 lowercase hex digits')
    if a.checkpoint_voting_generation is not None and not a.utb:
        p.error('--checkpoint-voting-generation names a UTB genesis entry ID: it needs the UTB profile')
    if a.prepare_only:
        if not a.keys_dir: p.error('--prepare-only needs --keys-dir: the pin is derived from the keys it keeps')
        if not a.utb: p.error('--prepare-only derives the UTB genesis id: it needs the UTB profile (the default)')
        if not a.prepare_for: p.error('--prepare-only needs --prepare-for with the final generation path')
    elif a.prepare_for:
        p.error('--prepare-for is only for --prepare-only')
    if a.vr_freeze_commit_release_digest is not None:
        try:
            vr_genesis.check_freeze_commit_ureth(PINS['ureth'])
        except vr_genesis.VRGenesisError as e:
            p.error(str(e))
    if not 0.25 <= a.root_cpus <= 8: p.error(f'--root-cpus must be 0.25..8, got {a.root_cpus}')
    if not 0 <= a.block_interval_ms <= 60000: p.error(f'--block-interval-ms must be 0..60000, got {a.block_interval_ms}')
    try:
        faucet=faucet_settings(a.faucet_payout,a.faucet_balance,a.faucet_daily_claims,a.faucet_per_ip_limit)
        funder_wei=uct_wei(a.funder_balance,'--funder-balance')
        subnets=bridged_subnets(a.faucet_subnet,a.edge_subnet)
        public_rpc = wallet_rpc_url(a.public_rpc_url, a.chain_id) if a.public_rpc_url is not None else None
    except ValueError as e: p.error(str(e))
    if a.public_p2p_ip and (not a.vr_pos or not a.public_p2p_ip.is_global or a.public_p2p_ip.is_multicast):
        p.error('--public-p2p-ip requires --vr-pos and a globally routable unicast IPv4 address on the host')
    if a.pos and a.pos_contracts is None: p.error('--pos needs --pos-contracts')
    if a.bridge_receipt_rule is None: a.bridge_receipt_rule = a.vr_pos
    if a.bridge_receipt_rule and not a.vr_pos: p.error('--bridge-receipt-rule needs --vr-pos: the rule is latched in VR')
    if a.bridge_receipt_rule and PINS['ureth'] not in bridge_receipts.RULE_URETH_RELEASES:
        p.error(f'--bridge-receipt-rule needs a package ureth pin with the rule (one of {sorted(bridge_receipts.RULE_URETH_RELEASES)}), not {PINS["ureth"]}')
    if a.bridge_receipt_rule:
        try:
            erc20_build = json.loads(bridge_receipts.ERC20_BUILD.read_text())
            bridge_receipts.factory_plan(erc20_build, '0x' + '01' * 20)
        except (OSError, ValueError, bridge_receipts.BridgeReceiptsError) as e:
            p.error(f'invalid pinned ERC20 factory build: {e}')
    if a.vr_pos:
        if a.pos or a.pos_weights is not None or (not governed and a.validators != 4) or not a.utb or not a.pos_contracts or not a.fresh_measurement:
            p.error('--vr-pos needs four validators, UTB, --pos-contracts and --vr-fresh-measurement; it excludes --pos and --pos-weights')
        # a successor-derivation generation is a standing-consent one (revision 4): its VR core is the standing build, measured on its own
        a.measurement = HERE / ('measurements/vr-hook-pos16-standing.json' if utb_protocol.derived(a.utb_rule) else 'measurements/vr-hook-pos16.json')
        if vr_genesis.git_commit(a.pos_contracts) != PINS['vr-contracts']:
            p.error('--pos-contracts must be a clean checkout at the package pin')
        if a.fresh_measurement.resolve() == a.measurement or not a.fresh_measurement.is_file():
            p.error('--vr-fresh-measurement must be the independent measurement, not the recorded profile pin')
        secret = a.captcha_secret_file.absolute()
        secret_stat = secret.lstat()
        if not stat.S_ISREG(secret_stat.st_mode) or (not a.offline_validation and
                (secret_stat.st_uid != 10001 or stat.S_IMODE(secret_stat.st_mode) != 0o400)):
            p.error('mount a regular captcha secret owned by UID 10001 with mode 0400')
    else:
        secret = './faucet-secrets/hcaptcha-secret'
    if not a.vr_weighted_rehearsal:
        try: operator_rpc.check_bind(a.rpc_bind)
        except operator_rpc.BindError as e: p.error(str(e))
    if a.pos_weights is not None and not a.pos: p.error('--pos-weights needs --pos')
    weights=None
    if a.pos:
        try: weights=pos.genesis_weights(a.validators,None if a.pos_weights is None else a.pos_weights.split(','))   # refused before any key is generated
        except (pos.PosError,ValueError) as e: p.error(str(e))
    caps=(pos.CAPS[0],a.pos_lots or pos.CAPS[1],pos.CAPS[2])
    if a.pos_lots is not None and not a.pos: p.error('--pos-lots needs --pos')
    if a.pos_lots is not None and not 1 <= a.pos_lots <= 8: p.error(f'--pos-lots must be 1..8 (the contracts\' lot ceilings), got {a.pos_lots}')
    if (a.pos_lots or 1) > 1 and a.hook_record_gas is None: p.error('--pos-lots above 1 changes the worst hook record (the cold recovery applies an exposure per incumbent member per lot): measure script/measure-hook-gas.sh 16 L 6 recovery at the new caps and pass --hook-record-gas, at least the measurement plus a quarter')
    if a.hook_record_gas is not None and not a.pos: p.error('--hook-record-gas needs --pos')
    if a.pos and a.validators > caps[2]:   # the hook gas and the election were measured for at most nMax members: more genesis identities are outside what the guard checked
        p.error(f'--pos with {a.validators} validators: the caps (vMax,lMax,nMax = {",".join(map(str,caps))}) cover at most {caps[2]} genesis identities; the hook-gas guard measured nothing above that')
    if not 3 <= a.validators <= 16:
        p.error(f'validators must be 3..16, got {a.validators}: the registry admits at most 16 committee members and a genesis with more fails')
    if not 0 < a.chain_id < 2**53:
        p.error('chain ID must be 1..2^53-1')
    if not a.vr_weighted_rehearsal:
        try:
            out=output_target(a.out, public_project_name=a.public_project_name)
        except ValueError as error:
            p.error(str(error))
    if out.exists(): p.error('output exists: choose a new generation directory')
    target = out
    if a.prepare_only:
        try:
            target = output_target(a.prepare_for, public_project_name=compose_guard.is_public(a.prepare_for.resolve().name))
        except ValueError as error:
            p.error(f'--prepare-for: {error}')
        if target == out or target.exists():
            p.error('--prepare-for must be an unused generation path distinct from the pre-pass output')
    if a.private_slot3_bidders:
        try:
            check_slot3_bidders(a, target)
        except ValueError as error:
            p.error(str(error))
    if a.checkpoint_voting_generation and not a.keys_dir:
        p.error('--checkpoint-voting-generation needs --keys-dir from the generation\'s pre-pass')
    # the earlier root histories, read before any key exists (an unreadable or keyless prior manifest is refused, never skipped)
    retired=set()
    if a.first_generation and a.prior_generation:
        p.error('--first-generation and --prior-generation contradict each other')
    if not a.first_generation and not any(root_keys.is_history(prior) for prior in a.prior_generation):
        p.error('the retired-key inventory needs the prior generation\'s signed UTB history: --prior-generation <utb-verify --keys-out file> '
                '(plus its published retired-root-keys.json), or --first-generation when there is no earlier root history')
    try:
        for prior in a.prior_generation:
            retired|=root_keys.load(prior)
    except (OSError,ValueError,KeyError,root_keys.RetiredKeyError) as error:
        p.error(f'--prior-generation: {error}')
    ubft=str(a.ubft.resolve())
    try:
        require_pinned_bft_tools(ubft, a.b1genesis.resolve())
        a.utb_rule = utb_protocol.fresh_rule(a.utb, a.utb_rule, offline=a.offline_validation)
        if a.utb_rule:
            utb_protocol.require_binary(ubft, a.utb_rule)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        p.error(str(error))
    quality_weights = []
    if governed:
        import governed_artifacts as artifacts
        try:
            artifacts.checked_inputs(PINS)
            conversion = json.loads(subprocess.check_output([ubft, 'vr-genesis', 'quality-votes',
                '--principals', ','.join(map(str, a.quality_principals)), '--bond-unit', str(vr_genesis.POS_BOND_UNIT)], text=True, timeout=30))
            quality_weights = conversion['votes']
        except (ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
            p.error(f'governed genesis weights: {error}')
    records=load_image_records(a, p.error)
    if a.utb_aggregator != 'integration' and not a.utb: p.error('--utb-aggregator needs --utb')
    if a.vr_pos and not a.offline_validation and not a.prepare_only:
        participant_runtime = subprocess.run(['docker', 'run', '--rm', '--network', 'none', '--entrypoint', 'python3',
                                              records['images']['node'], '--version'], stdin=subprocess.DEVNULL, capture_output=True)
        if participant_runtime.returncode:
            p.error('the node image has no participant runtime: rebuild it with build-images.py')
    if a.block_interval_ms and '--target-block-interval' not in subprocess.run([ubft,'shard-node','run','--help'],capture_output=True,text=True).stdout:
        p.error('the pinned ubft has no shard-node run --target-block-interval (bft-core#1167): bump pins.json past it, or pass --block-interval-ms 0')
    try:
        certified_interval_flags, shard_t2_ms = certified_pacing(
            ubft, a.block_interval_ms, a.min_certified_block_interval_ms, utb_rule=a.utb_rule)
    except vr_genesis.VRGenesisError as e:
        p.error(str(e))
    shard_conf_protocol = [a.utb_rule] if utb_protocol.derived(a.utb_rule) else []
    try:
        nb2_seal_spacing=nb2_spacing(a.nb2_seal_spacing,certified_interval_flags)
    except ValueError as e:
        p.error(str(e))
    vr_authority_follow = None
    vr_paired_activation = None
    if a.vr_pos:
        shard_help = subprocess.check_output([ubft, 'shard-node', 'run', '--help'], text=True)
        if '--paired-activation-rpc' in shard_help:
            vr_paired_activation = 'http://' + operator_rpc.listen(a.rpc_bind, operator_rpc.ROOT_PORT)
        authority_help = subprocess.check_output([ubft, 'signing-authority', 'run', '--help'], text=True)
        if '--follow-root-activations' in authority_help:
            vr_authority_follow = 'http://' + operator_rpc.listen(a.rpc_bind, operator_rpc.ROOT_PORT)
    if not a.offline_validation and not a.prepare_only:
        if os.geteuid()!=0: p.error('live generation must run as root on Linux to assign UID 10001 ownership')
        subprocess.run(['docker','info'],check=True,stdout=subprocess.DEVNULL)
        for image in records['images'].values():
            subprocess.run(['docker','image','inspect',image],check=True,stdout=subprocess.DEVNULL)
        # before any key: compose would fail only at `up`, after the authorities hold their keys in memory (the 2026-11-12 dev generation hit this)
        clash=subnet_conflicts(subnets,docker_subnets())
        if clash: p.error('subnet in use: '+'; '.join(f'--{ours}-subnet overlaps Docker network {other} ({sub})' for ours,other,sub in clash)+'. Choose free subnets, or remove that (stopped) generation\'s network.')
    public_networks = set()
    try:
        public_keys = root_keys.public_generation_hashes(
            {compose_guard.DEFAULT_ROOT.resolve(), compose_guard.root(), target.parent}, compose_guard.is_public, ubft, public_networks)
    except (OSError, root_keys.RetiredKeyError) as error:
        p.error(str(error))
    os.umask(0o077)
    processes=[]
    with tempfile.TemporaryDirectory(prefix='tn-',dir='/tmp') as tmp, ExitStack() as reservations:
        # --keys-dir keeps the node homes (the identities the trust base and the UTB genesis derive from) across a
        # --prepare-only pin pre-pass and the real generation, so a package built after the pre-pass can carry the pin's
        # allowlist and still generate the same generation. Without it the homes live in this temporary directory only.
        home = a.keys_dir.resolve() if a.keys_dir else Path(tmp)
        if a.keys_dir and any((p / 'compose.yaml').is_file() or (p / 'manifest.json').is_file() for p in (home, *home.parents)):
            p.error('--keys-dir must be outside an existing generation')
        home.mkdir(parents=True, exist_ok=True)
        home.chmod(0o700)
        prepass = home / KEY_PREPASS
        key_scope = {'generation': str(target), 'chain_id': a.chain_id, 'validators': a.validators}
        prepared = None
        if a.keys_dir:
            homes = [home/f'{kind}{i}'/'keys.json' for i in range(1,a.validators+1) for kind in ('root','evm')]
            present = [h.exists() for h in homes]
            if any(present) and not all(present):
                p.error(f'--keys-dir {home} holds some node homes but not all {len(homes)}: remove it and run the pre-pass again')
            if a.prepare_only:
                if any(home.iterdir()):
                    p.error('--prepare-only needs an empty --keys-dir for fresh node homes')
                try:
                    prepass.touch(exist_ok=False, mode=0o600)
                except FileExistsError:
                    p.error('--prepare-only needs an unclaimed --keys-dir')
            elif a.checkpoint_voting_generation:
                try:
                    prepared = json.loads(prepass.read_text())
                except (OSError, ValueError):
                    p.error('--checkpoint-voting-generation needs the completed pre-pass in --keys-dir')
                if not all(present) or not isinstance(prepared, dict) or not isinstance(prepared.get('scope'), dict) or \
                        prepared.get('utb_genesis_id') != a.checkpoint_voting_generation:
                    p.error('--keys-dir pre-pass belongs to a different generation, or its node homes are incomplete')
            elif any(home.iterdir()):
                p.error(f'--keys-dir {home} must be empty unless consuming the generation\'s pre-pass')
            scrub_keys_dir(home, a.validators)
            if not a.prepare_only: atexit.register(scrub_keys_dir, home, a.validators)   # a failed run keeps no faucet, funder or deployer key, and can be retried
        claimed = prepared['scope'].get('network_id') if prepared is not None else None
        if prepared is not None and prepared['scope'] != {**key_scope, 'network_id': claimed}:
            p.error('--keys-dir pre-pass belongs to a different generation')
        try:
            network_id = reservations.enter_context(network_ids.reserve(target, home, public_networks,
                                                        claimed=claimed, resuming=prepared is not None))
        except (OSError, ValueError, KeyError) as error:
            p.error(str(error))
        key_scope['network_id'] = network_id
        def cli(*args):
            return subprocess.check_output([ubft,*map(str,args)],text=True)
        try:
            roots=[]; evms=[]
            for i in range(1,a.validators+1):
                for kind in ('root','evm'):
                    if not (home/f'{kind}{i}'/'keys.json').exists():
                        cli('root-node' if kind=='root' else 'shard-node','init','--home',home/f'{kind}{i}','--generate')
                roots += [cli('node-id','--home',home/f'root{i}').strip().splitlines()[-1]]
                evms += [cli('node-id','--home',home/f'evm{i}').strip().splitlines()[-1]]
            try:
                root_signing = [root_keys.home_signing_key(home / f'root{i}') for i in range(1, a.validators+1)]
                root_keys.check_fresh(root_signing, public_keys, 'generate: locally published root history')
                root_keys.check_fresh(root_signing, retired, 'generate')
            except (OSError, ValueError, KeyError, root_keys.RetiredKeyError) as error:
                p.error(str(error))
            root_identities = root_keys.manifest_entries(roots, root_signing)
            if prepared is not None:
                if prepared.get('roots') != root_identities:
                    p.error('--keys-dir root identities changed since the pre-pass')
                # Claim the one allowed use before signing or starting any
                # authority, even when two callers read the same receipt.
                try:
                    prepass.unlink()
                except FileNotFoundError:
                    p.error('--keys-dir pre-pass has already been consumed')
            cli('trust-base','generate','--home',home,'--epoch','1','--epoch-start','1','--network-id',str(network_id),
                *(['--root-weights', ','.join(map(str, quality_weights))] if governed else []),
                *sum((['--node-info',home/f'root{i}/node-info.json'] for i in range(1,a.validators+1)),[]))
            for i in range(1,a.validators+1):
                cli('trust-base','sign','--home',home/f'root{i}','--trust-base',home/'trust-base.json')
            out.mkdir(parents=True)
            (out/'network').mkdir()
            shutil.copy2(home/'trust-base.json',out/'network/trust-base.json')
            root_keys.write(out/'network',retired | public_keys)
            utb_pin = protocol_pin = None
            if a.utb:
                # The pin is the EntryID of the genesis entry derived from THIS trust base at generation time, recorded in the manifest and passed to every process as its own
                # argument; no process derives its trust from the file it validates. The tool's --check recomputes the manifest from the files.
                utb_dir = out/'network'
                manifest_flags = [a.utb_rule]
                text=cli('trust-base','utb-manifest','--trust-base',utb_dir/'trust-base.json','--out-dir',utb_dir,'--relative-paths',*manifest_flags)
                found=re.search(r'^utb genesis id +(0x[0-9a-f]{64})$',text,re.M)
                if not found: raise RuntimeError('the manifest tool printed no UTB genesis id:\n'+text)
                utb_pin=found.group(1)
                cli('trust-base','utb-manifest','--check',utb_dir/utb_protocol.MANIFEST)
                root_genesis = json.loads((utb_dir/utb_protocol.MANIFEST).read_bytes())['derived']['rootGenesisId']
                protocol_pin = utb_protocol.manifest_pin(utb_dir/utb_protocol.MANIFEST, utb_pin, a.utb_rule)
                (out/'network/utb-genesis.id').write_text(utb_pin+'\n')
                if a.utb_aggregator == 'upstream':
                    # the one-entry release bundle (the genesis, tagged and verified against the pin) from the tool that owns the format; the aggregator's history is its MongoDB
                    (home/'utb').mkdir(exist_ok=True)
                    cli('trust-base','utb-export','--utb-genesis',utb_dir/'utb-genesis.cbor','--utb-genesis-id',utb_pin,'--utb-entries-db',home/'utb/export.db','--out',home/'utb/utb-bundle.cbor')
                    cli('trust-base','utb-verify','--bundle',home/'utb/utb-bundle.cbor','--utb-genesis-id',utb_pin)
                    shutil.copy2(home/'utb/utb-bundle.cbor',out/'network/utb-bundle.cbor')
                else:
                    (out/'aggregator-utb').mkdir()   # the aggregator's append-only history store (its other mount is read-only)
            # The build-time allowlist is the testnet package's voting trial: the package is built for exactly one
            # generation, and this generation must be that one. Both directions fail closed, so a production build (empty
            # allowlist) can never start a checkpoint-started voter and an allowlisted build cannot run another generation.
            host_permitted = build_checkpoint_voting_generations(ubft)
            # a pre-pass runs before the images exist; a real generation checks the ubft the node image ships
            if a.prepare_only: permitted = host_permitted
            else: permitted = shipped_checkpoint_voting_generations(records, ubft, host_permitted,
                                  None if a.offline_validation else image_checkpoint_voting_generations(records['images']['node']))
            check_checkpoint_voting(utb_pin, a.checkpoint_voting_generation, permitted)
            if a.prepare_only:
                pin = {'network_id':network_id,'utb_genesis_id':utb_pin,'utb_genesis_sha256':hashlib.sha256((out/'network/utb-genesis.cbor').read_bytes()).hexdigest(),
                       'protocol_config_id':protocol_pin,
                       'retired_root_keys_sha256':hashlib.sha256((out/'network'/root_keys.FILE).read_bytes()).hexdigest()}
                write(out/'utb-pin.json',pin)
                write(prepass, {'scope': key_scope, 'roots': root_identities, 'utb_genesis_id': utb_pin})
                print(json.dumps(pin,indent=2))
                print(f'UTB pin pre-pass only: node keys are in {home}; the EVM genesis and the containers were not started')
                return 0
            (out/'aggregator-conf').mkdir()   # the aggregator's shard configuration checkpoint (its /state is read-only)
            cli('shard-node','init','--home',out/'aggregator','--generate')
            for i in range(1,a.validators+1):
                (out/f'validator{i}').mkdir()
                auth=out/f'validator{i}/auth'; auth.mkdir(); (auth/'client').mkdir()
                cli('signing-authority','credential','--out',auth/'operator.cred')
                if a.vr_pos:
                    (auth/'pop').mkdir()
                    cli('signing-authority','credential','--out',auth/'pop/pop.cred')
                    # the fail-stop marker (as the validator container writes it): this directory never runs a second authority lifetime;
                    # `ubft validator recover` requires it in the lost authority's preserved directory (#1286)
                    (auth/'lifetime').write_text('fail-stop\n')
            vr_standing = a.vr_pos and utb_protocol.derived(a.utb_rule)
            standing_sample = None
            if vr_standing:
                # #1511 Part C: every genesis seat's EVM key signs its standing statement inside its authority, under a standing deployment the
                # authority pins at start; the custody and election it names are constants of the contracts build, read from a sample deployment
                standing_sample = vr_genesis.pos_sample_deployment(a.pos_contracts.resolve(), home / 'standing-sample')
                for i in range(1, a.validators+1):
                    write(out/f'validator{i}/auth/registration-policy.json', vr_genesis.standing_policy(out.name, a.chain_id, network_id, root_genesis,
                        standing_sample['custody'], standing_sample['election']))
            # the authorities are started from THIS compose and never recreated (their keys exist only in their memory): every argument their
            # entrypoint takes, the UTB lineage pin included, must be known here already (bft-core#1091: started without --lineage-utb-genesis,
            # every authority of a --utb generation refused the first activation); main() checks the final compose names the same entrypoints
            topology_options=dict(network_id=network_id,utb=utb_pin,utb_aggregator=a.utb_aggregator,payout=a.faucet_payout,subnets=subnets,
                utb_protocol_pin=protocol_pin,vr_standing=vr_standing,governed_genesis=governed,
                require_certified_block_interval=bool(certified_interval_flags),
                root_cpus=a.root_cpus,port_offset=check_port_offset(a.port_offset),block_interval_ms=a.block_interval_ms,
                vr_pos=a.vr_pos,vr_recovery_after=a.vr_recovery_after,vr_authority_follow=vr_authority_follow,vr_paired_activation=vr_paired_activation,captcha_secret_file=secret,public_p2p_ip=a.public_p2p_ip)
            boot=immutable(topology(out,a.validators,{'root':roots,'evm':evms},records['images'],a.captcha_sitekey,**topology_options))
            utb_protocol.check_compose(boot, protocol_pin, a.validators)
            write(out/'compose.yaml',boot)
            def authority(i,*args):
                auth=out/f'validator{i}/auth'
                if a.offline_validation:
                    return cli('signing-authority',*args)
                translated=[str(x).replace(str(auth),'/authority').replace(str(home/'full-shard-conf.json'),'/network/full-shard-conf.json') for x in args]
                return compose_guard.exec_output(out, f'authority{i}', ('ubft','signing-authority',*translated), check=True,
                                                 stderr=subprocess.STDOUT, public=a.public_project_name)
            if not a.offline_validation:
                # Host-generated private files must be readable by the image's UID.
                # Run generator as root on Linux, then all containers remain unprivileged.
                for path in [out,*out.rglob('*')]: os.chown(path,10001,10001)
                compose_guard.run(out, 'up', '-d', *[f'authority{i}' for i in range(1,a.validators+1)], check=True,
                                  public=a.public_project_name)
            for i in range(1,a.validators+1):
                auth=out/f'validator{i}/auth'
                if a.offline_validation:
                    log=open(auth/'enrollment.log','w')
                    vr_flags=['--pop-socket',str(auth/'pop/pop.sock'),'--pop-credential',str(auth/'pop/pop.cred'),
                        '--fence-provision-file',str(auth/'fence.json'),'--lineage-genesis-trust-base',str(home/'trust-base.json'),
                        '--lineage-utb-genesis','--vr-generation','--require-pos-policy'] if a.vr_pos else []
                    if protocol_pin is not None and not a.vr_pos:
                        vr_flags += ['--lineage-genesis-trust-base', str(home/'trust-base.json'), '--lineage-utb-genesis']
                    if vr_standing:
                        vr_flags += ['--registration-policy', str(auth/'registration-policy.json')]
                    proc=subprocess.Popen([ubft,'signing-authority','run','--home',str(auth),
                        '--client-socket',str(auth/'client' / 'client.sock'),'--operator-socket',str(auth/'operator.sock'),
                        '--operator-credential',str(auth/'operator.cred'),'--authority-id',f'paired-evm-{i}',
                        '--node-id',evms[i-1],'--network-id',str(network_id),'--partition-id','8','--shard-id','0x80',
                        '--shard-epoch','0','--root-epoch','1','--trust-base',str(home/'trust-base.json'),*vr_flags,
                        *utb_protocol.flag(protocol_pin, utb_protocol.AUTHORITY_FLAG)],stdout=log,stderr=log)
                    processes.append((proc,log))
                for _ in range(100):
                    try:
                        authority(i,'node-info','--operator-socket',auth/'operator.sock',
                            '--operator-credential',auth/'operator.cred','--out',auth/'node-info.json')
                        break
                    except subprocess.CalledProcessError:
                        time.sleep(.1)
                else: raise RuntimeError('authority startup timeout')
            measurement=json.loads(a.measurement.read_text()) if a.vr_pos else None
            partition_params=(vr_genesis.partition_params(a.chain_id,measurement,a.vr_freeze_commit_release_digest)
                              if measurement else evm_partition_params(a.chain_id))
            bridge=None
            if a.bridge_receipt_rule:
                # the emitter table is fixed before the shard configuration: its digest is a PDR parameter the roots seed their schedule from
                deployer_alloc=json.loads(subprocess.check_output([str(a.keygen.resolve()),str(home/'bridge-deployer-secrets'),
                    str(uct_wei(BRIDGE_DEPLOYER_BALANCE,'bridge deployer balance'))],text=True))
                if len(deployer_alloc)!=1: raise SystemExit('keygen did not make one bridge deployer account')
                native=bridge_receipts.native_plan(next(iter(deployer_alloc)))
                erc20=bridge_receipts.factory_plan(erc20_build,native['deployer'])
                emitters=bridge_receipts.emitters(native,erc20)
                pins={'release':bridge_receipts.release_digest(PINS['ureth']),'notBeforeUcTime':0,'digest':bridge_receipts.digest(emitters)}
                bridge={'rule':bridge_receipts.RULE_NAME,'ruleId':bridge_receipts.rule_id(),'limitBytes':bridge_receipts.MAX_RECEIPT_BYTES,'pins':pins,
                        'table':bridge_receipts.TABLE,'emitters':[{'address':e,'role':r} for e,r in emitters],'native':native,'erc20':erc20,
                        'keys':'bridge-deployer-secrets','alloc':deployer_alloc}
                partition_params=','.join([partition_params,*bridge_receipts.partition_params(pins)])
            if governed:
                partition_params += f',validator_coupling=true,validator_quality_profile={a.quality_profile},validator_quality_bond_unit={vr_genesis.POS_BOND_UNIT}'
            cli('shard-conf','generate','--home',home,'--network-id',str(network_id),'--partition-id','8','--partition-type-id','8',
                '--shard-id','0x80','--epoch-start','1','--t2-timeout',str(shard_t2_ms),'--partition-params',partition_params,
                *certified_interval_flags, *shard_conf_protocol,
                *(['--validator-weights', ','.join(map(str, quality_weights))] if governed else []),
                *sum((['--node-info',out/f'validator{i}/auth/node-info.json'] for i in range(1,a.validators+1)),[]))
            # One B1 profile, then a genesis allocated from it (permanent registry layout), funded with the package's random faucet and unique entropy.
            trust=home/'trust-base.json'
            genesis=None
            vr_info=None
            if a.pos:
                # The first pass runs on the base configuration (the full one does not exist yet): provisional, its id is replaced after the reconciling finalization.
                genesis=pos.Genesis(home,ubft,a.pos_contracts.resolve(),REPO,out.name,a.chain_id,tuple(map(int,EVM_CONTINUITY_MAX_DISTANCE.split('/'))),(a.pos_cadence_rounds,a.pos_cadence_seconds),caps)
                genesis.check_tools(PINS['contracts'])
                # Owner, withdrawal and payee keys for every genesis identity, generated here and never shipped in network/ (the addresses are in pos-plan.json).
                owners=json.loads(subprocess.check_output([str(a.keygen.resolve()),'owners',str(home/'pos-owner-keys'),str(a.validators)],text=True))
                genesis.plan(trust,home/'shard-conf-8_0.json',owners,weights)
                genesis.prepare(home/'shard-conf-8_0.json',provisional=True)
            profile_args=['--vr-hook-measurement',a.measurement] if a.vr_pos else (
                pos.profile_args(genesis.deployment,{'election':genesis.dir/'elect-measurement.json','hook':genesis.dir/'hook-measurement.jsonl'},caps=caps,hook_record_gas=a.hook_record_gas or pos.HOOK_RECORD_GAS) if genesis else [])
            profile_out=cli('engine-api','b1-profile','--shard-conf',home/'shard-conf-8_0.json','--trust-base',trust,'--max-epochs-per-update',MAX_EPOCHS,'--delta-ev',DELTA_EV,'--delta-hold',DELTA_HOLD,'--out',home/'b1-profile.json',*profile_args)
            if genesis: print(genesis.check_hook_gas(home/'b1-profile.json'))
            flags=ureth_flags_of(profile_out)
            profile=json.loads((home/'b1-profile.json').read_text())
            max_gas=int(profile['maxGas'])
            start_time=profile['genesisUcTime']
            alloc=json.loads(subprocess.check_output([str(a.keygen.resolve()),str(home/'faucet-secrets'),str(faucet['balance_wei'])],text=True))
            if [v.get('balance') for v in alloc.values()] != [str(faucet['balance_wei'])]: raise SystemExit('keygen did not fund the faucet account with --faucet-balance')
            faucet_address=next(iter(alloc))
            funder_alloc=json.loads(subprocess.check_output([str(a.keygen.resolve()),str(home/'funder-secrets'),str(funder_wei)],text=True))
            if [v.get('balance') for v in funder_alloc.values()] != [str(funder_wei)] or set(funder_alloc) & set(alloc):
                raise SystemExit('keygen did not fund a separate funder account with --funder-balance')
            funder_address=next(iter(funder_alloc))
            alloc={**alloc,**funder_alloc}
            if bridge:
                if set(bridge['alloc'])&set(alloc): raise SystemExit('the bridge deployer collides with a funded account')
                alloc={**alloc,**bridge['alloc']}
            if a.vr_pos:
                participant_accounts = participant_alloc(out, a.validators)
                if participant_accounts.keys() & alloc.keys():
                    raise ValueError('a participant gas payer collides with a funded account')
                alloc.update(participant_accounts)
                shutil.copy2(HERE / 'vr_participant.py', out / 'network/vr-participant.py')
            bidders = slot3_bidders(out, alloc) if a.private_slot3_bidders else {}
            funded=funded_base_genesis(a.chain_id,max_gas,alloc,secrets.token_hex(32))
            write(home/'funded.json',funded)
            if genesis:
                # The id of the custody genesis is the FULL configuration's: finalize once without the PoS accounts, take the id from that configuration, then add the accounts.
                cli('engine-api','genesis','--shard-conf',home/'shard-conf-8_0.json','--trust-base',trust,'--b1-profile',home/'b1-profile.json',
                    '--alloc-source',home/'funded.json','--out',genesis.dir/'reconcile-genesis.json','--full-shard-conf',genesis.dir/'reconcile-full-shard-conf.json',
                    '--identities-out',genesis.dir/'reconcile-b1-identities.json')
                genesis.reconcile(genesis.dir/'reconcile-full-shard-conf.json')
                funded=json.loads((home/'funded.json').read_text())
                write(home/'funded.json',pos.merge_alloc(funded,json.loads((genesis.dir/'genesis/alloc.json').read_text())))
            def standing_evm(requests):
                """Each authority's EVM key signs the genesis statement of its own seat: the operator authorizes exactly that offer (a policy
                reload), then asks for the signature with the typed request; the proof files are the authorities' answers."""
                offers=json.loads(Path(requests).read_text())
                proofs=[]
                for i in range(1,a.validators+1):
                    auth=out/f'validator{i}/auth'
                    write(auth/'registration-policy.json', vr_genesis.standing_policy(out.name, a.chain_id, network_id, root_genesis,
                        standing_sample['custody'], standing_sample['election'], vr_genesis.standing_authorizations(offers, evms[i-1])))
                    shutil.copy2(requests, auth/'standing-requests.json')
                    if not a.offline_validation:
                        for path in (auth/'registration-policy.json', auth/'standing-requests.json'): os.chown(path,10001,10001)
                    operator=['--operator-socket',auth/'operator.sock','--operator-credential',auth/'operator.cred']
                    authority(i,'registration-policy',*operator,'--policy',auth/'registration-policy.json')
                    authority(i,'sign-standing',*operator,'--requests',auth/'standing-requests.json','--out',auth/'standing-proof.json')
                    proofs.append(auth/'standing-proof.json')
                return proofs
            if a.vr_pos:
                identity, flags, vr_info=vr_genesis.compose_pos_genesis(a,ubft=ubft,home=home,network=out/'network',
                    generation=out.name,roots=roots,evms=evms,root_genesis=root_genesis,funded=funded,flags=flags,bridge=bridge,
                    standing={'deployment': home/'standing-sample/out/deployment.json', 'sign_evm': standing_evm} if vr_standing else None)
            else:
                identity=cli('engine-api','genesis','--shard-conf',home/'shard-conf-8_0.json','--trust-base',trust,'--b1-profile',home/'b1-profile.json',
                    '--alloc-source',home/'funded.json','--out',home/'genesis.json','--full-shard-conf',home/'full-shard-conf.json',
                    '--identities-out',home/'b1-identities.json')
            print(identity)
            # The roots' committee identity records (a JSON array, what `root-node run --genesis-identities` takes): the PoA genesis committee, root i delegated
            # to EVM validator i, as scripts/lib/h3-lib.sh makes them. b1-identities.json is the B1 identity document (an object) the bridge deployment is checked against.
            if genesis:
                genesis.verify(home/'full-shard-conf.json',genesis.dir/'reconcile-full-shard-conf.json')
            if not a.vr_pos:
                write(home/'genesis-bindings.json',[{'rootNodeId':roots[i],'evmNodeId':evms[i]} for i in range(a.validators)])
                cli('genesis-identities','generate','--trust-base',trust,'--shard-conf',home/'full-shard-conf.json','--bindings',home/'genesis-bindings.json',
                    '--out',home/'genesis-identities.json')
            # The deployed registry must be exactly what the pinned source regenerates from the profile, the trust base and the base shard configuration.
            verified=subprocess.run([str(a.b1genesis.resolve()),'--verify',str(home/'genesis.json'),'--profile',str(home/'b1-profile.json'),
                '--root-genesis',str(trust),'--shard-conf',str(home/'full-shard-conf.json')],text=True,capture_output=True)
            if verified.returncode!=0 or 'the deployed registry account matches the regeneration' not in verified.stdout:
                raise RuntimeError('b1genesis --verify: the genesis registry differs from its regeneration\n'+verified.stdout+verified.stderr)
            if bidders:
                check_slot3_alloc(json.loads((home/'genesis.json').read_bytes()), bidders)
            print(verified.stdout)
            block=re.search(r'block hash:\s+(?:0x)?([a-fA-F0-9]{64})',identity).group(1)
            shutil.copy2(home/'full-shard-conf.json',out/'network/full-shard-conf.json')
            if a.vr_pos:
                shutil.copy2(home/'b1-profile.json',out/'network/b1-profile.json')
                if not a.offline_validation: os.chown(out/'network/b1-profile.json',10001,10001)
                vr_ids={row['evmNodeId']: ident for ident,row in enumerate(json.loads((home/'genesis-identities.json').read_text()),1)}
                for i, evm_id in enumerate(evms, 1):
                    (out / f'validator{i}/participant/member').write_text(f'{vr_ids[evm_id]}\n')
            if not a.offline_validation: os.chown(out/'network/full-shard-conf.json',10001,10001)
            for i in range(1,a.validators+1):
                auth=out/f'validator{i}/auth'
                authority(i,'complete-enrollment','--operator-socket',auth/'operator.sock','--operator-credential',auth/'operator.cred','--shard-conf',home/'full-shard-conf.json')
                authority(i,'replace-session','--operator-socket',auth/'operator.sock','--operator-credential',auth/'operator.cred','--out',auth/'client' / 'client.cred')
                if a.vr_pos:
                    profile_path=home/'b1-profile.json' if a.offline_validation else '/network/b1-profile.json'
                    evm_url='http://127.0.0.1:8545' if not a.offline_validation else 'http://127.0.0.1:1'
                    write(auth/'fence.tmp',{'b1Profile':str(profile_path),'activationSourceUrl':evm_url,'executionGenesisHash':'0x'+block})
                    write(auth/'pos-policy.json',{'network':vr_genesis.dev_network_word(out.name),'chainId':a.chain_id,
                        'election':vr_info['election'],'ids':[vr_ids[evms[i-1]]]})
                    if not a.offline_validation:
                        for name in ('fence.tmp','pos-policy.json'): os.chown(auth/name,10001,10001)
                    (auth/'fence.tmp').replace(auth/'fence.json')
                    authority(i,'pos-policy','--operator-socket',auth/'operator.sock','--operator-credential',auth/'operator.cred',
                        '--policy',auth/'pos-policy.json')
        finally:
            for proc,log in processes:
                proc.terminate()
            for proc,log in processes:
                try: proc.wait(timeout=15)
                except subprocess.TimeoutExpired: proc.kill(); proc.wait()
                log.close()
        (home/'agg-conf').mkdir()
        # No proof_type: aggregator-go sends no SMT consistency proof, and the root's aggregator_rsmt_v1 verifier would refuse every nonempty request
        # (docs/operations/dnb/stage2-live-round-trip.md finding 2). The root checks the aggregator's signature only, as in the DN-B lanes (README).
        cli('shard-conf','generate','--home',home/'agg-conf','--network-id',str(network_id),'--partition-id','7','--partition-type-id','7',
            '--shard-id','0x80','--epoch','0','--epoch-start','1','--t2-timeout','5000','--node-info',out/'aggregator/node-info.json')
        # The PoS roots take pos-genesis-identities.json instead (the two flags exclude each other): the PoA records are not shipped beside them.
        for name in ('trust-base.json','full-shard-conf.json','genesis.json','b1-profile.json','b1-identities.json')+(() if genesis else ('genesis-identities.json',)):
            shutil.copy2(home/name,out/'network'/name)
        if genesis:
            # What the roots start with, and what an operator needs to run `pos-relayer verify-genesis` again on the shipped files.
            write(out/'network/pos-deployment.json',pos.deployment_of(genesis.deployment,json.loads((home/'b1-profile.json').read_text())))
            for name,src in (('pos-genesis-identities.json','genesis-identities.json'),('pos-plan.json','plan.json'),('pos-contracts-genesis.json','contracts-genesis.json')):
                shutil.copy2(genesis.dir/src,out/'network'/name)
            (out/'network/pos-genesis-assignment.txt').write_text(genesis.assignment+'\n')
            genesis.alloc_code_hashes(json.loads((home/'genesis.json').read_text()))
        if vr_info:
            (out/'network/pos-genesis-assignment.txt').write_text(vr_info['genesis_assignment']+'\n')
        shutil.copy2(home/'agg-conf/shard-conf-7_0.json',out/'network/aggregator-conf.json')
        for i in range(1,a.validators+1):
            val=out/f'validator{i}'
            for kind in ('root','evm'):
                src=home/f'{kind}{i}'
                for sock in src.glob('*.sock'): sock.unlink()
                shutil.move(str(src),val/kind)
            for kind in ('ureth','archive','jwt'): (val/kind).mkdir()
            (val/'jwt/jwt.hex').write_text(secrets.token_hex(32)+'\n')
            ureth_key.create(val/ureth_key.DIR)   # the execution client's devp2p node key, once (bft-core#1148); chowned with the rest below
        shutil.move(str(home/'faucet-secrets'),out/'faucet-secrets')
        shutil.move(str(home/'funder-secrets'),out/'funder-secrets')   # private host material like faucet-secrets, never mounted by a service
        if bridge: shutil.move(str(home/'bridge-deployer-secrets'),out/'bridge-deployer-secrets')   # private, like funder-secrets
        if genesis: shutil.move(str(home/'pos-owner-keys'),out/'pos-owner-keys')   # private host material, like faucet-secrets: not mounted, not in network/
        if vr_info: shutil.move(str(home/'dev-keys'),out/'vr-owner-keys')
        else: shutil.copy2(a.captcha_secret_file,out/'faucet-secrets/hcaptcha-secret')
        (out/'claims').mkdir()
        (out/'mongo').mkdir()
        (out/'metrics').mkdir()
        write_monitoring(out, a.validators)
        network=json.loads((HERE/'faucet/network.example.json').read_text())
        network.update(chain_id=a.chain_id,genesis_hash='0x'+block,funding_address=faucet_address,
            validator_rpc_urls=[f'http://ureth{i}:8545' for i in range(1,a.validators+1)],captcha_sitekey=a.captcha_sitekey,
            trusted_proxy_ip=subnets['faucet']['gateway'],**faucet['network'])
        if public_rpc: network['public_rpc_url']=public_rpc
        write(out/'network/network.json',network)
        if not vr_info: flags=[*flags,'--unicity.genesis-commitment='+genesis_commitment(json.loads((home/'genesis.json').read_text()))]
        final=immutable(topology(out,a.validators,{'root':roots,'evm':evms},records['images'],a.captcha_sitekey,flags,max_gas,bool(genesis),a.rpc_bind,
                                 ureth_peers=ureth_key.node_ids(out,a.validators),**topology_options))
        check_authorities_unchanged(boot,final,a.validators)
        utb_protocol.check_compose(final, protocol_pin, a.validators)
        if vr_info: check_shipped_ureth_flags(final,out/'network/ureth-flags.txt',a.validators)
        write(out/'compose.yaml',final)
        network_files = list((out/'network').glob('*.json'))
        if vr_info:
            network_files.extend(out/'network'/name for name in ('ureth-flags.txt', 'fee-collector.txt', 'vr-participant.py'))
        if governed:
            net = out / 'network'
            inputs = (net, a.pos_contracts.resolve(), records['sources'], '0x'+block, network_files + [net/'utb-genesis.cbor'])
            evidence = artifacts.manifest(*inputs)
            if a.offline_validation and evidence != artifacts.manifest(*inputs):
                raise ValueError('non-reproducible governed manifest')
            if a.offline_ureth:
                artifacts.verify_host(a.offline_ureth, PINS['ureth'], net/'genesis.json', '0x'+block)
                print('ureth init matches the Go genesis hash')
            (net / artifacts.FILE).write_bytes(evidence)
            network_files.append(net / artifacts.FILE)
            print('governed manifest sha256', hashlib.sha256(evidence).hexdigest())
        manifest={'offline_validation_only':a.offline_validation,'generation':out.name,'chain_id':a.chain_id,'network_id':network_id,'genesis_hash':'0x'+block,'validators':a.validators,'operator_rpc':{'bind':a.rpc_bind,'root_port':operator_rpc.ROOT_PORT,'shard_port':operator_rpc.SHARD_PORT},
            'genesis_uc_time':start_time,
            'faucet_address':faucet_address, 'funder_address':funder_address, 'artifacts':records,
            'bridge_receipts':({k:v for k,v in bridge.items() if k!='alloc'} if bridge else None),
            'faucet':{**faucet['network'],'genesis_balance_wei':str(faucet['balance_wei'])},'funder':{'genesis_balance_wei':str(funder_wei),'keys':'funder-secrets'},'networks':subnets,'root_cpus':a.root_cpus,
            'evm_block':{'interval_ms':a.block_interval_ms,'t2_ms':shard_t2_ms},
            **({'vr_recovery_after':a.vr_recovery_after} if vr_info else {}),
            # the package build's checkpoint-voting allowlist this generation was made for (#1589): a run refuses a generation that records none
            **({'checkpoint_voting_generation':a.checkpoint_voting_generation} if a.checkpoint_voting_generation else {}),
            'utb':({'genesis_id':utb_pin,'genesis_sha256':hashlib.sha256((out/'network/utb-genesis.cbor').read_bytes()).hexdigest(),'genesis_file':'network/utb-genesis.cbor',
                    'aggregator':a.utb_aggregator,
                    **({'protocol_config_id':protocol_pin, 'protocol_revision':utb_protocol.TUPLES[a.utb_rule][0],
                        **({'quorum_profile':utb_protocol.PROFILES[a.utb_rule]} if governed else {})}
                       if protocol_pin is not None else {}),
                    **({'bundle_file':'network/utb-bundle.cbor','bundle_sha256':hashlib.sha256((out/'network/utb-bundle.cbor').read_bytes()).hexdigest(),'expected_network':network_id}
                       if a.utb_aggregator == 'upstream' else {'aggregator_store':'aggregator-utb'})} if utb_pin else None),
            'pos':vr_info or ({'genesis_assignment':genesis.assignment,'first_pass_assignment':genesis.first,'custody':genesis.deployment['custody'],'election':genesis.deployment['election'],
                    'rewardPool':genesis.deployment['rewardPool'],
                    'contracts':PINS['contracts'],'owner_keys':'pos-owner-keys','cadence_rounds':a.pos_cadence_rounds,'cadence_seconds':a.pos_cadence_seconds} if genesis else None),
            'authority_status':{str(i):json.loads(authority(i,'status','--operator-socket',out/f'validator{i}/auth/operator.sock','--operator-credential',out/f'validator{i}/auth/operator.cred')) for i in range(1,a.validators+1)} if not a.offline_validation else {},
            'root_signing_keys':root_identities,
            'config_sha256':{f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in network_files}}
        # deploy_nb2.py reads the spacing from here. A manifest without it predates the rule, and its vaults are deployed unpaced.
        manifest['nb2']={'seal_spacing_blocks':nb2_seal_spacing}
        if public_rpc:
            manifest['rpc_url'] = public_rpc
        if certified_interval_flags:
            manifest['evm_block']['certification'] = {
                'policy': 'v1', 'minimum_ms': int(certified_interval_flags[1].removesuffix('ms')),
                'ubft_revision': records['sources']['bft'], 'shard_image': records['images']['node']}
        if bidders:
            manifest['private_bidders'] = bidders
            for role, item in bidders.items():
                print(f"Verified bidder {role} {item['address']} balance_wei={item['balance_wei']}")
        write(out/'manifest.json',manifest)
        print(json.dumps(manifest,indent=2))
        print(f"Certified genesis start {start_time} ({time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(start_time))})")
        if a.offline_validation:
            # Refuse accidental up: this ceremony's in-memory keys have been destroyed.
            compose=json.loads((out/'compose.yaml').read_text())
            for svc in compose['services'].values(): svc['profiles']=['OFFLINE-VALIDATION-DO-NOT-START']
            write(out/'compose.yaml',compose)
            if a.export_execution_fixture:
                print('execution fixture', artifacts.export_execution(out, manifest['config_sha256']))
            print('OFFLINE VALIDATION ONLY: authority keys destroyed; cannot deploy these artifacts.')
        else:
            for path in [out,*out.rglob('*')]:
                if not path.is_socket(): os.chown(path,10001,10001)
            print(f'Authorities are live and enrolled. Do NOT restart them. Start remaining services with python3 deploy/testnet/start_generation.py {out}')

if __name__=='__main__': main()
