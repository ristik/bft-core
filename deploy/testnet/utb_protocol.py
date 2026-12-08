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
# (protocol revision, vote codec, signing scheme) from the runtime's manifest.
TUPLES = {None: (3, 3, 2), FINAL_HANDOFF: (3, 4, 2), SUCCESSOR_DERIVATION: (4, 4, 2)}
# The quorum profile a manifest names: revision 4 exists only as the amended tuple (checkpoint commitments with standing consent); a manifest of the
# pre-amendment revision 4 ("D3", omitted) is refused, and an older tuple names none.
PROFILES = {None: None, FINAL_HANDOFF: None, SUCCESSOR_DERIVATION: 'D3-checkpoint-consent-v1'}


def add_rule_args(parser):
    rules = parser.add_mutually_exclusive_group()
    rules.add_argument(FINAL_HANDOFF, dest='utb_rule', action='store_const', const=FINAL_HANDOFF,
                       help='endorse the next trust-base entry after handoff finality (revision 3, vote codec 4)')
    rules.add_argument(SUCCESSOR_DERIVATION, dest='utb_rule', action='store_const', const=SUCCESSOR_DERIVATION,
                       help='derive and check the successor before committing the handoff (revision 4, vote codec 4)')


def require_binary(ubft, rule):
    commands = ((('trust-base', 'utb-manifest'), rule),
                (('root-node', 'run'), NODE_FLAG), (('shard-node', 'run'), NODE_FLAG),
                (('shard-node', 'restore'), NODE_FLAG), (('seed', 'restore-pin'), NODE_FLAG),
                (('signing-authority', 'run'), AUTHORITY_FLAG), (('validator', 'exit'), '--check-stop'))
    if rule == SUCCESSOR_DERIVATION:
        commands += ((('seed', 'fetch'), NODE_FLAG), (('seed', 'publish'), NODE_FLAG),
                     (('shard-conf', 'generate'), SUCCESSOR_DERIVATION))
    for path, required in commands:
        output = subprocess.check_output([ubft, *path, '--help'], text=True, timeout=30)
        if not re.search(r'^\s*' + re.escape(required) + r'(?:\s|$)', output, re.MULTILINE):
            raise ValueError(f'the pinned ubft lacks {" ".join(path)} {required}')


def manifest_pin(path, genesis_id, rule):
    derived = json.loads(path.read_bytes())['derived']
    got = tuple(derived.get(key) for key in ('protocolRevision', 'voteCodec', 'signingScheme'))
    pin = derived.get('protocolConfigId')
    if got != TUPLES[rule] or any(type(value) is not int for value in got):
        raise ValueError(f'UTB manifest protocol tuple {got!r} differs from the selected tuple {TUPLES[rule]!r}')
    if derived.get('quorumProfile') != PROFILES[rule]:
        raise ValueError(f'UTB manifest quorum profile {derived.get("quorumProfile")!r} differs from the selected tuple\'s {PROFILES[rule]!r}')
    if (derived.get('utbGenesisEntryId') != genesis_id or not isinstance(pin, str) or
            not re.fullmatch(r'0x[0-9a-f]{64}', pin)):
        raise ValueError('invalid UTB manifest identity for this genesis')
    return pin if rule is not None else None


def generation_rule(utb):
    if 'protocol_config_id' not in utb:
        if 'protocol_revision' in utb:
            raise ValueError('generation UTB protocol revision requires a protocol config pin')
        return None
    revision = utb.get('protocol_revision', TUPLES[FINAL_HANDOFF][0])  # existing revision 3 releases
    for rule in (FINAL_HANDOFF, SUCCESSOR_DERIVATION):
        if type(revision) is int and revision == TUPLES[rule][0]:
            return rule
    raise ValueError(f'unsupported generation UTB protocol revision {revision!r}')


def generation_pin(network, utb, *, config_sha256=None):
    utb = utb or {}
    rule = generation_rule(utb)
    expected = utb.get('protocol_config_id')
    path = network / MANIFEST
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
