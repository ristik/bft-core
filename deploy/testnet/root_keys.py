"""Root signing keys are specific to one root history (#1297, astra's review: D5 section 2.1).

Post-term evidence charges a quorum seal from its signed bytes alone. Those bytes bind the network N but not the root genesis, so a seal one root key
signed in another root history that shares N would be chargeable here. A validator must therefore sign every root history (every reset generation)
with a fresh consensus key, including when it joins later and when it rotates. This module holds the guard:

- a generation's manifest records its genesis root signing keys (`root_signing_keys`: node id, compressed key, key hash);
- the retired inventory is cumulative and comes from the prior generation's signed history: `ubft trust-base utb-verify --keys-out` writes every
  epoch's root signing keys of the verified UTB history (so the keys that joined or rotated after genesis are in it), and the prior generation's
  own published list carries everything retired before it;
- `generate.py` refuses to run without that history (`--prior-generation <keys file>`) unless `--first-generation` says there is none, and
  publishes the union as `network/retired-root-keys.json`;
- generation, joiner, enrollment and rotation tooling refuse a root key whose hash is in that list (`check_fresh`).

The key hash is keccak256 of the 33-byte compressed key: the root key hash custody and the validator registry store. Stdlib only.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess
import tempfile

import compose_guard
import handoff_ops
import operator_rpc
import utb_protocol
from evm_keys import keccak256, public_point

FORMAT = 'unicity-retired-root-keys/1'
HISTORY_FORMAT = 'unicity-utb-root-keys/1'   # `ubft trust-base utb-verify --keys-out`
FILE = 'retired-root-keys.json'   # under the generation's network/ directory

# Query the running root in its own network namespace. The request uses the
# configured loopback listener without a proxy or redirect.
EPOCH_PROBE = """
import http.client
import sys

host, port = sys.argv[1:]
conn = http.client.HTTPConnection(host, int(port), timeout=12)
conn.request('POST', '/api/v1/q3/status', b'{}', {'Content-Type': 'application/json'})
response = conn.getresponse()
if response.status != 200:
    raise SystemExit(f'root status HTTP {response.status}')
body = response.read((1 << 20) + 1)
if len(body) > 1 << 20:
    raise SystemExit('root status exceeds the response limit')
sys.stdout.buffer.write(body)
"""


class RetiredKeyError(Exception):
    pass


def key_bytes(key):
    """The 33-byte compressed key from hex (with or without 0x) or bytes."""
    raw = bytes.fromhex(key[2:] if key.startswith('0x') else key) if isinstance(key, str) else bytes(key)
    if len(raw) != 33 or raw[0] not in (2, 3):
        raise ValueError(f'not a compressed secp256k1 key: {raw.hex()[:20]}...')
    return raw


def key_hash(key):
    return '0x' + keccak256(key_bytes(key)).hex()


def node_info_key(path):
    """The signing key a root node's node-info.json names."""
    return json.loads(Path(path).read_text())['sigKey']


def home_signing_key(home):
    """Derive the public key from the actual key file before trusting node-info."""
    try:
        data = json.loads((home / 'keys.json').read_text())
        key = data['sigKey']
        secret = key['privateKey'].removeprefix('0x')
        if key['algorithm'] != 'secp256k1' or not re.fullmatch(r'[0-9a-fA-F]{64}', secret):
            raise ValueError
        x, y = public_point(int(secret, 16))
    except (AttributeError, KeyError, TypeError, ValueError):
        raise RetiredKeyError(f'{home / "keys.json"}: malformed root signing key') from None
    pub = bytes([2 + (y & 1)]) + x.to_bytes(32, 'big')
    try:
        advertised = key_bytes(node_info_key(home / 'node-info.json'))
    except (AttributeError, KeyError, TypeError, ValueError):
        raise RetiredKeyError(f'{home / "node-info.json"}: malformed root signing public key') from None
    if pub != advertised:
        raise RetiredKeyError(f'{home}: root signing key does not match node-info')
    return pub


def public_generation_hashes(directories, is_public, ubft, networks):
    """Collect each local public generation's verified current and retired keys."""
    protected = set()
    for path in directories:
        try:
            generations = list(path.iterdir())
        except FileNotFoundError:
            continue
        for gen in generations:
            if not is_public(gen.name):
                continue
            try:
                if stat.S_ISDIR(gen.stat().st_mode):
                    keys, network = current_generation_hashes(gen, ubft)
                    protected.update(keys)
                    networks.add(network)
            except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, subprocess.SubprocessError,
                    compose_guard.Refused, RetiredKeyError) as error:
                raise RetiredKeyError(f'public root key inventory for {gen}: cannot prove completeness: {error}') from error
    return protected


def pinned_public_file(path, digests):
    raw = path.read_bytes()
    if path.name in digests and hashlib.sha256(raw).hexdigest() != digests[path.name]:
        raise RetiredKeyError(f'{path} differs from its manifest digest')
    return raw


def current_generation_hashes(gen, ubft, *, export=None, expected_pin=None):
    manifest = json.loads((gen / 'manifest.json').read_bytes())
    if manifest.get('generation') != gen.name:
        raise RetiredKeyError('the live manifest belongs to a different generation')
    digests = manifest.get('config_sha256', {})
    net = gen / 'network'
    try:
        retired = read_list_text(pinned_public_file(net / FILE, digests), net / FILE)
    except FileNotFoundError:
        if FILE in digests:
            raise RetiredKeyError(f'{net / FILE}: the pinned retired list is unavailable') from None
        # A generation made before this list existed has no such digest.
        retired = set()
    if any(not re.fullmatch(r'0x[0-9a-f]{64}', key) for key in retired):
        raise RetiredKeyError(f'{net / FILE}: malformed retired public-key fingerprint')

    pin = (manifest.get('utb') or {}).get('genesis_id')
    if expected_pin is not None and pin != expected_pin:
        raise RetiredKeyError('the generation differs from the authenticated genesis pin')
    if not isinstance(pin, str) or not re.fullmatch(r'0x[0-9a-f]{64}', pin) or utb_protocol.MANIFEST not in digests:
        raise RetiredKeyError('the live manifest lacks pinned UTB and root genesis identities')
    protocol = json.loads(pinned_public_file(net / utb_protocol.MANIFEST, digests))
    genesis = protocol['derived']['rootGenesisId']
    if protocol['derived']['utbGenesisEntryId'] != pin or not re.fullmatch(r'0x[0-9a-f]{64}', genesis):
        raise RetiredKeyError('the UTB manifest identities do not match the live manifest')
    network = protocol['inputs']['networkId']
    epochs = verified_public_history(gen, ubft, pin, network, export=export)
    keys = {key_bytes(key) for epoch in epochs for key in epoch['keys']}
    committee = {key_bytes(key) for key in epochs[-1]['keys']}
    covered_epoch = epochs[-1]['epoch']
    latest = latest_installed_epoch(gen, manifest, network, genesis, keys, committee)
    if covered_epoch < latest:
        raise RetiredKeyError(f'verified UTB history ends at epoch {covered_epoch}, latest installed epoch is {latest}')
    named_genesis = {key_hash(entry['key']) for entry in manifest.get('root_signing_keys', ())}
    return retired | {key_hash(key) for key in keys} | named_genesis, network


def verified_public_history(gen, ubft, pin, network, *, export=None):
    # Read the signed pages through this generation's loopback-published gateway.
    # Verify against the live manifest pin instead of trusting an exported JSON list.
    ports = compose_guard.load(gen / 'compose.yaml')['services']['rpc']['ports']
    gateway = re.fullmatch(r'127\.0\.0\.1:([1-9][0-9]{0,4}):8545', ports[0]) if len(ports) == 1 else None
    if gateway is None or int(gateway[1]) > 65535:
        raise RetiredKeyError('cannot identify the public generation\'s loopback UTB gateway')
    with tempfile.TemporaryDirectory() as work:
        output = Path(work) / 'public-root-keys.json'
        if export is not None:
            output = export / 'history-keys.json'
        bundle = ['--save-bundle', str(export / 'history.cbor')] if export is not None else []
        try:
            subprocess.run([ubft, '--home', work, 'trust-base', 'utb-verify',
                            '--url', f'http://127.0.0.1:{gateway[1]}', '--forwarded-for', '127.0.0.1',
                            '--utb-genesis-id', pin, '--keys-out', str(output), *bundle],
                           check=True, stdin=subprocess.DEVNULL, capture_output=True, timeout=90)
        except subprocess.SubprocessError as error:
            raise RetiredKeyError(f'utb-verify failed while reading the signed public history ({type(error).__name__})') from error
        history = json.loads(output.read_bytes())
    if history['format'] != HISTORY_FORMAT or history['genesisId'] != pin or history['networkId'] != network:
        raise RetiredKeyError('verified history does not match the public generation')
    epochs = history['epochs']
    if not epochs or any(type(e['epoch']) is not int or e['epoch'] != i or not e['keys'] for i, e in enumerate(epochs, 1)):
        raise RetiredKeyError('verified history does not contain every epoch from genesis')
    return epochs


def latest_installed_epoch(gen, manifest, network, genesis, keys, committee):
    # The gateway may serve a valid prefix while roots have already installed a
    # successor. Read the actual roots, including any configured joiner.
    overrides = {p.name: p for p in gen.iterdir()}
    extra_files = [overrides[name] for name in (handoff_ops.JOINER_OVERRIDE, handoff_ops.RESTORE_OVERRIDE,
                                               handoff_ops.RECOVER_OVERRIDE) if name in overrides]
    env = compose_guard.env()
    env.pop('DOCKER_CONTEXT', None)
    env['DOCKER_HOST'] = 'unix:///var/run/docker.sock'
    controls = dict(public=True, extra_files=extra_files, env=env, timeout=25)
    services = json.loads(compose_guard.output(gen, 'config', '--format', 'json', **controls))['services']
    roots = {name: data for name, data in services.items() if re.fullmatch(r'root[1-9][0-9]*', name)}
    validators = manifest['validators']
    if type(validators) is not int or not 1 <= validators <= len(roots) or not all(
            f'root{i}' in roots for i in range(1, validators + 1)):
        raise RetiredKeyError('the installed root roster is incomplete')

    def stopped(root):
        # A failed RPC, timeout or Docker error is not evidence of retirement.
        raw = compose_guard.output(gen, 'ps', '--all', '--format', 'json', root, **controls)
        if not raw.strip():
            return False
        row = json.loads(raw)
        if isinstance(row, list):
            if len(row) != 1:
                return False
            row = row[0]
        return row['Service'] == root and row['State'] == 'exited'

    def require_retired(root):
        # Service numbers follow validator directories, not staking IDs or committee order.
        i = int(root[4:])
        info = json.loads((gen / f'validator{i}/root/node-info.json').read_bytes())
        key = key_bytes(info['sigKey'])
        if i <= validators:
            entries = [e for e in manifest['root_signing_keys'] if e['validator'] == i]
            if len(entries) != 1 or entries[0]['node_id'] != info['nodeId'] or key_bytes(entries[0]['key']) != key:
                raise RetiredKeyError(f'{root} is stopped and its public identity does not match the manifest')
        if key not in keys:
            raise RetiredKeyError(f'{root} is stopped and its signing key is absent from verified history')
        if key in committee:
            raise RetiredKeyError(f'{root} is stopped but still a member of the latest verified committee')

    def installed(item):
        root, service = item
        host, port = operator_rpc.address_of(service['entrypoint']).split(':')
        operator_rpc.check_bind(host)
        try:
            raw = compose_guard.exec_output(gen, root, ['python3', '-B', '-c', EPOCH_PROBE, host, port], **controls)
        except subprocess.SubprocessError as error:
            if isinstance(error, subprocess.CalledProcessError) and stopped(root):
                require_retired(root)
                return None
            raise RetiredKeyError(f'{root} did not provide its installed epoch ({type(error).__name__})') from error
        status = json.loads(raw)
        if status['network'] != network or status['genesis'] != genesis.removeprefix('0x'):
            raise RetiredKeyError(f'{root} is reporting another root history')
        switch = status.get('switch') or {}
        epochs = [status['activeEpoch'], *(switch[field] for field in ('epoch', 'target', 'declined') if field in switch)]
        if any(type(epoch) is not int or epoch < 0 for epoch in epochs) or epochs[0] == 0:
            raise RetiredKeyError(f'{root} did not report its installed epoch')
        return max(epochs)

    with ThreadPoolExecutor(max_workers=min(len(roots), 8)) as pool:
        replies = [epoch for epoch in pool.map(installed, roots.items()) if epoch is not None]
    if not replies:
        raise RetiredKeyError('no public root provided its installed epoch')
    return max(replies)


def manifest_entries(node_ids, keys):
    """The manifest's `root_signing_keys`: one entry per genesis validator, in validator order."""
    return [{'validator': i, 'node_id': n, 'key': '0x' + key_bytes(k).hex(), 'key_hash': key_hash(k)} for i, (n, k) in enumerate(zip(node_ids, keys), 1)]


def read_list_text(text, name):
    doc = json.loads(text)
    if doc.get('format') != FORMAT or not isinstance(doc.get('keyHashes'), list):
        raise RetiredKeyError(f'{name}: not a {FORMAT} list')
    return {h.lower() for h in doc['keyHashes']}


def read_list(path):
    return read_list_text(Path(path).read_text(), path)


def is_history(source):
    """Whether `source` is a verified UTB history keys file (the authoritative inventory of the keys that signed for a root history)."""
    p = Path(source)
    if not p.is_file():
        return False
    try:
        return json.loads(p.read_text()).get('format') == HISTORY_FORMAT
    except (ValueError, AttributeError):
        return False


def history_of(path):
    """(genesisId, last epoch) of a verified UTB history keys file."""
    doc = json.loads(Path(path).read_text())
    epochs = [int(e['epoch']) for e in doc.get('epochs') or []]
    return (doc.get('genesisId') or '').lower(), max(epochs) if epochs else 0


def generation_epoch(generation):
    """The newest root epoch a generation directory holds a trust base for: network/trust-base.json is epoch 1, every installed handoff
    writes network/handoff/trust-base-epoch<N>.json."""
    net = Path(generation) / 'network'
    found = [int(m.group(1)) for f in (net / 'handoff').glob('trust-base-epoch*.json') if (m := re.fullmatch(r'trust-base-epoch(\d+)\.json', f.name))]
    return max(found + [1])


def generation_pin(generation):
    """The trusted root-genesis pin of a generation: its network/utb-genesis.id, else its manifest's utb.genesis_id; None when neither names one."""
    gen = Path(generation)
    pin_file = gen / 'network' / 'utb-genesis.id'
    pin = pin_file.read_text().strip().lower() if pin_file.is_file() else ''
    if not pin and (gen / 'manifest.json').is_file():
        pin = str((json.loads((gen / 'manifest.json').read_text()).get('utb') or {}).get('genesis_id') or '').strip().lower()
    return pin if re.fullmatch(r'0x[0-9a-f]{64}', pin) else None


def bind_to_generation(histories, generation):
    """Refuse an inventory that is not the generation's own complete history: no trusted root-genesis pin to bind it to, a history of another
    root genesis (a stale export of an earlier reset), or one that ends before the generation's newest installed epoch (a truncated
    `utb-verify --url` read). Returns the error text, or None."""
    gen = Path(generation)
    pin = generation_pin(gen)
    if pin is None:
        return (f'{gen.name} names no root-genesis pin (network/utb-genesis.id, or the manifest\'s utb.genesis_id): the history cannot be bound '
                f'to it; nothing is deleted')
    want = generation_epoch(gen)
    for h in histories:
        gid, last = history_of(h)
        if gid == pin and last >= want:
            return None
    return (f'no --prior-generation history is {gen.name}\'s own complete one: it needs genesisId {pin} and epochs through {want} '
            f'(the newest trust base the generation holds); export it again from the running generation')


def load(source):
    """The retired key hashes a prior source names: a verified UTB history keys file (every epoch's root signing keys), a generation directory
    (its manifest's root keys and its own published list), a manifest.json, or a published list file. A source that names no root key is refused:
    a guard fed an unreadable or keyless manifest would pass everything."""
    p = Path(source)
    if p.is_dir():
        out = load(p / 'manifest.json')
        if (p / 'network' / FILE).is_file():
            out |= read_list(p / 'network' / FILE)
        return out
    doc = json.loads(p.read_text())
    if doc.get('format') == FORMAT:
        return read_list(p)
    if doc.get('format') == HISTORY_FORMAT:
        keys = {key_hash(k) for e in doc.get('epochs') or [] for k in e.get('keys') or []}
        if not keys:
            raise RetiredKeyError(f'{source}: the UTB history names no root keys')
        return keys
    entries = doc.get('root_signing_keys')
    if not entries:
        raise RetiredKeyError(f'{source}: the manifest records no root signing keys (made before #1297): pass its retired-root-keys list or its keys instead')
    out = {key_hash(e['key']) for e in entries}
    lst = p.parent / 'network' / FILE
    if lst.is_file():
        out |= read_list(lst)
    return out


def write(network_dir, hashes):
    Path(network_dir, FILE).write_text(json.dumps({'format': FORMAT, 'keyHashes': sorted(hashes)}, indent=1) + '\n')


def published(generation):
    """The retired key hashes a generation publishes (empty for a generation made before the list existed)."""
    p = Path(generation) / 'network' / FILE
    return read_list(p) if p.is_file() else set()


def check_fresh(keys, retired, what):
    """Refuse any root key whose hash is in `retired`."""
    bad = sorted(key_hash(k) for k in keys if key_hash(k) in retired)
    if bad:
        raise RetiredKeyError(f'{what}: root signing key(s) {", ".join(bad)} belong to an earlier root history (retired-root-keys) or to '
                              'another validator; a root key is specific to one root history and one validator: make a fresh key (D5 section 2.1)')


def check_generation(generation, key, what):
    """A joiner's, enrollee's or rotated root key against the generation's published list and its genesis validators' keys."""
    gen = Path(generation)
    retired = published(gen)
    manifest = gen / 'manifest.json'
    if manifest.is_file():
        retired |= {key_hash(e['key']) for e in json.loads(manifest.read_text()).get('root_signing_keys') or []}
    check_fresh([key], retired, what)


def export_history(gen, ubft, pin, out, *, public):
    """Publish the same verified history that was checked against every installed root."""
    compose_guard.project_of(gen, public=public, require_root=True)
    if not public:
        raise RetiredKeyError('history export requires a public generation and --public')
    if out.exists() or gen in out.parents:
        raise RetiredKeyError('choose a fresh output directory outside the generation')
    with tempfile.TemporaryDirectory(dir=out.parent) as work:
        staged = Path(work) / 'history'
        staged.mkdir(mode=0o700)
        keys, _ = current_generation_hashes(gen, ubft, export=staged, expected_pin=pin)
        write(staged, keys)
        staged.rename(out)


def main():
    parser = argparse.ArgumentParser(description='Verify and save the complete signed history before retirement.')
    parser.add_argument('generation', type=Path)
    parser.add_argument('--public', action='store_true', help='select a public generation under the generations root')
    parser.add_argument('--ubft', type=Path, required=True)
    parser.add_argument('--utb-genesis-id', required=True, help='the independently verified genesis EntryID')
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    try:
        export_history(args.generation.resolve(), str(args.ubft.resolve()), args.utb_genesis_id,
                       args.out.resolve(), public=args.public)
    except (OSError, ValueError, KeyError, compose_guard.Refused, RetiredKeyError) as error:
        parser.error(str(error))


if __name__ == '__main__':
    main()
