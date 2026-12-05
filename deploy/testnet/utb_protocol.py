"""Carry a generation's UTB protocol tuple from its checked genesis manifest."""
import json
import re
import subprocess

MANIFEST = 'utb-manifest.json'
NODE_FLAG = '--utb-protocol-config-id'
AUTHORITY_FLAG = '--lineage-protocol-config-id'


def require_binary(ubft):
    commands = ((('trust-base', 'utb-manifest'), '--final-handoff-endorsement'),
                (('root-node', 'run'), NODE_FLAG), (('shard-node', 'run'), NODE_FLAG),
                (('shard-node', 'restore'), NODE_FLAG), (('seed', 'restore-pin'), NODE_FLAG),
                (('signing-authority', 'run'), AUTHORITY_FLAG), (('validator', 'exit'), '--check-stop'))
    for path, required in commands:
        if required not in subprocess.check_output([ubft, *path, '--help'], text=True, timeout=30):
            raise ValueError(f'the pinned ubft lacks {" ".join(path)} {required}')


def manifest_pin(path, genesis_id):
    derived = json.loads(path.read_bytes())['derived']
    if derived.get('voteCodec') != 4:
        return None
    pin = derived.get('protocolConfigId')
    if (derived.get('protocolRevision') != 3 or derived.get('utbGenesisEntryId') != genesis_id or
            not isinstance(pin, str) or not re.fullmatch(r'0x[0-9a-f]{64}', pin)):
        raise ValueError('invalid final-handoff UTB manifest for this genesis')
    return pin


def generation_pin(network, utb):
    utb = utb or {}
    expected = utb.get('protocol_config_id')
    path = network / MANIFEST
    pin = manifest_pin(path, utb.get('genesis_id')) if path.is_file() else None
    if expected != pin or ('protocol_config_id' in utb and pin is None):
        raise ValueError('generation UTB protocol pin differs from its UTB manifest')
    return pin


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
        if pin is not None and expected and (role != expected or entry[0] != 'ubft'):
            raise ValueError(f'{service}: expected a ubft {expected} entrypoint')
        node = [pin] if role in ('root-node', 'shard-node') and pin is not None else []
        authority = [pin] if role == 'signing-authority' and pin is not None else []
        if flag_values(entry, NODE_FLAG) != node or flag_values(entry, AUTHORITY_FLAG) != authority:
            raise ValueError(f'{service}: mixed or missing UTB protocol config pin')
