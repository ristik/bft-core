"""Carry a generation's UTB protocol tuple from its checked genesis manifest."""
import hashlib
import json
import re
import subprocess

MANIFEST = 'utb-manifest.json'
NODE_FLAG = '--utb-protocol-config-id'
AUTHORITY_FLAG = '--lineage-protocol-config-id'
FINAL_HANDOFF = '--final-handoff-endorsement'
SUCCESSOR_DERIVATION = '--successor-derivation'
GOVERNED_GENESIS = '--governed-genesis'
QUALITY_REQUIRED = 'VR contracts with quality rules require governed genesis (for testnet use --governed-genesis --quality-profile 1)'
# Fresh codec-4 networks use the order authenticated by the pinned binary.
CODEC4_ORDER = 'root-reputation-v3'
# (protocol revision, vote codec, signing scheme) from the runtime's manifest.
TUPLES = {FINAL_HANDOFF: (3, 4, 2), SUCCESSOR_DERIVATION: (5, 4, 2), GOVERNED_GENESIS: (5, 4, 2)}
# The quorum profile a manifest names: revision 5 has checkpoint commitments with standing consent, and an older tuple names none. Revision 4, whose
# registry handoffs took three root blocks, is refused.
PROFILES = {FINAL_HANDOFF: None, SUCCESSOR_DERIVATION: 'D3-checkpoint-consent-v2', GOVERNED_GENESIS: 'D3-checkpoint-quality-v1'}


def add_rule_args(parser):
    rules = parser.add_mutually_exclusive_group()
    rules.add_argument(FINAL_HANDOFF, dest='utb_rule', action='store_const', const=FINAL_HANDOFF,
                       help='endorse the next trust-base entry after handoff finality (revision 3, vote codec 4)')
    rules.add_argument(SUCCESSOR_DERIVATION, dest='utb_rule', action='store_const', const=SUCCESSOR_DERIVATION,
                       help='derive and check the successor before committing the handoff (revision 5, vote codec 4)')

    rules.add_argument(GOVERNED_GENESIS, dest='utb_rule', action='store_const', const=GOVERNED_GENESIS,
                       help='weighted domain-bound genesis and reputation v3 with revision-5 handoffs')


def derived(rule):
    return rule in (SUCCESSOR_DERIVATION, GOVERNED_GENESIS)


def fresh_rule(utb, rule, *, offline):
    if not utb:
        if rule:
            raise ValueError(f'{rule} needs --utb')
        return None
    if not offline and CODEC4_ORDER != 'root-reputation-v3':
        raise ValueError('fresh UTB networks require ubft and the matching root-reputation-v3 package pin')
    return rule or FINAL_HANDOFF


def require_binary(ubft, rule):
    commands = ((('trust-base', 'utb-manifest'), rule),
                (('root-node', 'run'), NODE_FLAG), (('shard-node', 'run'), NODE_FLAG),
                (('shard-node', 'restore'), NODE_FLAG), (('seed', 'restore-pin'), NODE_FLAG),
                (('signing-authority', 'run'), AUTHORITY_FLAG), (('validator', 'exit'), '--check-stop'))
    if derived(rule):
        commands += ((('seed', 'fetch'), NODE_FLAG), (('seed', 'publish'), NODE_FLAG),
                     (('shard-conf', 'generate'), rule))
    for path, required in commands:
        output = subprocess.check_output([ubft, *path, '--help'], text=True, timeout=30)
        if not re.search(r'^\s*' + re.escape(required) + r'(?:\s|$)', output, re.MULTILINE):
            raise ValueError(f'the pinned ubft lacks {" ".join(path)} {required}')
        if path == ('trust-base', 'utb-manifest') and CODEC4_ORDER not in output:
            raise ValueError(f'fresh UTB networks require ubft and the matching {CODEC4_ORDER} package pin')
        if path == ('trust-base', 'utb-manifest') and derived(rule) and f'protocol revision {TUPLES[rule][0]}' not in output:
            raise ValueError(f'the pinned ubft is not of protocol revision {TUPLES[rule][0]}, which a network with a validator registry requires')


def _cbor(value):
    """The canonical CBOR of the tuple's values (unsigned integers, byte and text strings, arrays): the encoding of q3format's config identity."""
    def head(major, n):
        if n < 24:
            return bytes([major << 5 | n])
        for extra, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
            if n < 1 << (8 * width):
                return bytes([major << 5 | extra]) + n.to_bytes(width, 'big')
        raise ValueError('CBOR length out of range')
    if type(value) is int and value >= 0:
        return head(0, value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        return head(3, len(value.encode())) + value.encode()
    if isinstance(value, list):
        return head(4, len(value)) + b''.join(map(_cbor, value))
    raise TypeError(type(value))


def config_id(revision, network, root_genesis, signing_scheme, vote_codec, quorum_profile):
    """The identity of the protocol tuple (q3format ProtocolConfig.Identity), so a manifest's label and its ID are checked as one tuple: a retired
    identity under a current label is refused here and not only by the Go manifest check (#1572)."""
    genesis = bytes.fromhex(root_genesis.removeprefix('0x'))
    if len(genesis) != 32:
        raise ValueError('UTB manifest root genesis id is not 32 bytes')
    tuple_ = [revision, network, genesis, signing_scheme, vote_codec, quorum_profile or 'D3', CODEC4_ORDER, 'mirrored-root-v1', 'unit-v1']
    return '0x' + hashlib.sha256(_cbor(['UNICITY_Q3_PROTOCOL_CONFIG', tuple_])).hexdigest()


def manifest_pin(path, genesis_id, rule):
    manifest = json.loads(path.read_bytes())
    derived = manifest['derived']
    got = tuple(derived.get(key) for key in ('protocolRevision', 'voteCodec', 'signingScheme'))
    pin = derived.get('protocolConfigId')
    if got != TUPLES[rule] or any(type(value) is not int for value in got):
        raise ValueError(f'UTB manifest protocol tuple {got!r} differs from the selected tuple {TUPLES[rule]!r}')
    if derived.get('quorumProfile') != PROFILES[rule]:
        raise ValueError(f'UTB manifest quorum profile {derived.get("quorumProfile")!r} differs from the selected tuple\'s {PROFILES[rule]!r}')
    if (derived.get('utbGenesisEntryId') != genesis_id or not isinstance(pin, str) or
            not re.fullmatch(r'0x[0-9a-f]{64}', pin)):
        raise ValueError('invalid UTB manifest identity for this genesis')
    network, root_genesis = manifest.get('inputs', {}).get('networkId'), derived.get('rootGenesisId')
    if type(network) is not int or not isinstance(root_genesis, str) or pin != config_id(got[0], network, root_genesis, got[2], got[1], PROFILES[rule]):
        raise ValueError('UTB manifest protocolConfigId is not the identity of the tuple it names')
    return pin


def generation_rule(utb):
    if 'protocol_config_id' not in utb:
        if utb:
            raise ValueError('generation UTB requires a protocol config pin')
        return None
    revision = utb.get('protocol_revision', TUPLES[FINAL_HANDOFF][0])  # existing revision 3 releases
    if revision == 4:
        raise ValueError('the generation is of protocol revision 4, whose validator handoffs take three root blocks: use the package it was made with')
    if 'quorum_profile' in utb:
        if revision != TUPLES[GOVERNED_GENESIS][0] or utb['quorum_profile'] != PROFILES[GOVERNED_GENESIS]:
            raise ValueError('unsupported explicit quorum profile')
        return GOVERNED_GENESIS
    for rule in (FINAL_HANDOFF, SUCCESSOR_DERIVATION):
        if type(revision) is int and revision == TUPLES[rule][0]:
            return rule
    raise ValueError(f'unsupported generation UTB protocol revision {revision!r}')


def check_vr_quality(network, utb):
    """Check the deployment and plan independently of the installed ubft version."""
    deployment = network / 'deployment.json'
    if not deployment.is_file():
        return
    report = json.loads(deployment.read_bytes())
    if not (report.get('qualityProfile') or report.get('qualityFacet0') or report.get('views')):
        return
    plan = network / 'vr-input.json'
    if generation_rule(utb or {}) != GOVERNED_GENESIS or not plan.is_file():
        raise ValueError(QUALITY_REQUIRED)
    profile = json.loads(plan.read_bytes()).get('qualityProfile')
    if type(profile) is not int or profile not in (1, 2) or profile != report.get('qualityProfile'):
        raise ValueError(QUALITY_REQUIRED)


def check_freeze_commit_expiry(network, utb):
    """A governed generation carries the automatic end of a stuck handover: the genesis EVM shard configuration's entry that makes the
    roots latch freeze-commit-expiry-v1-n24. Its digest is advisory and not compared."""
    if generation_rule(utb or {}) != GOVERNED_GENESIS:
        return
    conf = network / 'full-shard-conf.json'
    params = json.loads(conf.read_bytes()).get('partitionParams', {}) if conf.is_file() else {}
    if not params.get('genesis_freeze_commit_expiry_release_digest'):
        raise ValueError('this governed generation lacks the rule freeze-commit-expiry-v1-n24: a handover that is frozen and not '
                         'committed would not end by itself')


def generation_pin(network, utb, *, config_sha256=None):
    utb = utb or {}
    rule = generation_rule(utb)
    expected = utb.get('protocol_config_id')
    path = network / MANIFEST
    if path.is_file() and rule is None:
        raise ValueError(f'{MANIFEST} requires a pinned UTB generation')
    if utb and config_sha256 is not None:
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != config_sha256.get(MANIFEST):
            raise ValueError(f'{MANIFEST} is missing or differs from config_sha256')
    pin = manifest_pin(path, utb.get('genesis_id'), rule) if path.is_file() else None
    if expected != pin or (rule is not None and pin is None):
        raise ValueError('generation UTB protocol pin differs from its UTB manifest')
    return pin


def check_manifest(ubft, network):
    path = network / MANIFEST
    manifest = json.loads(path.read_bytes())
    for section, key, name in (('inputs', 'trustBaseFile', 'trust-base.json'),
                               ('derived', 'utbGenesisFile', 'utb-genesis.cbor')):
        if manifest[section].get(key) != name or (network/name).is_symlink():
            raise ValueError(f'UTB manifest must refer to the packaged {name}')
    subprocess.run([str(ubft), 'trust-base', 'utb-manifest', '--check', str(path)],
                   check=True, stdin=subprocess.DEVNULL, timeout=30)


def flag(pin, name=NODE_FLAG):
    return [name, pin] if pin is not None else []


def flag_values(entry, name):
    values = []
    for i, arg in enumerate(entry):
        if arg == name:
            values.append(entry[i + 1] if i + 1 < len(entry) else None)
        elif arg.startswith(name + '='):
            values.append(arg.removeprefix(name + '='))
    return values


def check_compose(compose, pin, validators):
    """Reject absent, repeated or conflicting tuple flags before starting Compose."""
    services = compose['services']
    roles = {'root': 'root-node', 'shard': 'shard-node', 'authority': 'signing-authority'}
    if pin is not None:
        required = {f'{role}{i}' for role in roles for i in range(1, validators + 1)}
        if missing := required - services.keys():
            raise ValueError(f'missing UTB services: {", ".join(sorted(missing))}')
    for service, spec in services.items():
        entry = spec.get('entrypoint') or []
        if isinstance(entry, str):
            if pin is not None:
                raise ValueError(f'{service}: expected an argument list for UTB protocol checking')
            continue
        entry = list(map(str, entry))
        expected = roles.get(service.rstrip('0123456789'))
        role = entry[1] if len(entry) >= 3 and entry[2] in ('run', 'restore') else None
        if pin is not None and expected:
            if role != expected or entry[0] != 'ubft' or spec.get('command'):
                raise ValueError(f'{service}: expected a complete ubft {expected} entrypoint without a command override')
        node = [pin] if role in ('root-node', 'shard-node') and pin is not None else []
        authority = [pin] if role == 'signing-authority' and pin is not None else []
        if flag_values(entry, NODE_FLAG) != node or flag_values(entry, AUTHORITY_FLAG) != authority:
            raise ValueError(f'{service}: mixed or missing UTB protocol config pin')
