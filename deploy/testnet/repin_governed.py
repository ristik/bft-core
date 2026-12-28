"""Refresh the provisional release from clean, reviewed checkouts."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
PIN_FILE = HERE / 'pins.json'
CORPUS = ('cases.json', 'manifest.json', 'vectors.json')
VR_FIXTURES = ('vr-hook.json', 'vr-hook-pos.json', 'vr-hook-pos-standing.json')
# This node's fixture table predates the genesis artifact export. The paired
# contracts revision changes only the wrapper and the reverse fixture pin.
GENESIS_ARTIFACT_PAIR = (
    '623217adca7f170ebadd64021eaee1151ad8e9df',
    '7479f3d947995ce047017ea89dcdde716d8b80e8',
    'fec4c39d20943ce490b0df66c97ad3ab90861ed3',
)
CALIBRATIONS = ('bridge/nb2/issuer-calibration-v1.json', 'bridge/nb2/issuer-calibration-batches-v1.json',
                'bridge/nb2/issuer-calibration-wide-v1.json')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(repo, *args):
    return subprocess.check_output(['git', '-C', repo, *args], text=True).strip()


def head(repo):
    try:
        if git(repo, 'status', '--porcelain'):
            raise ValueError(f'{repo} must be a clean checkout')
        return git(repo, 'rev-parse', 'HEAD')
    except (OSError, subprocess.CalledProcessError) as error:
        raise ValueError(f'cannot read pinned checkout {repo}') from error


def package_inputs():
    return [HERE / 'vr-hook-measurement.json', *sorted((HERE / 'measurements').glob('*.json')),
            *sorted((HERE / 'bridge/nb2').glob('*-tip.json')), HERE / 'bridge/pins.json',
            *(HERE / name for name in CALIBRATIONS)]


def release(bft, contracts, ureth):
    commits = {'bft': head(bft), 'vr-contracts': head(contracts), 'ureth': head(ureth)}
    host = ureth / 'crates/unicity/execution/testdata'
    seal = bft / 'evm/registry/artifact/quality-seal-registry.json'
    shared = [(seal, contracts / 'artifacts/seal-registry.json'), (seal, host / seal.name)]
    shared.extend((bft / 'core/continuity/testdata/validator_quality' / name,
                   host / 'validator_quality' / name) for name in CORPUS)
    # The development checkout can already target a later contracts revision.
    table = bft / 'xrepo/fixtures.json'
    try:
        fixtures = json.loads(table.read_text())
        commit = fixtures['contracts']['commit']
        rows = fixtures['fixtures']
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise ValueError(f'cannot read pinned fixture table {table}') from error
    pair = (commits['bft'], commit, commits['vr-contracts'])
    if commit != commits['vr-contracts'] and pair != GENESIS_ARTIFACT_PAIR:
        raise ValueError(f'{table} names contracts {commit}, expected vr-contracts {commits["vr-contracts"]}')
    for row in rows:
        shared.extend((bft / name, contracts / row['contracts']) for name in row['bftCore'])
    for left, right in shared:
        if left.read_bytes() != right.read_bytes():
            raise ValueError(f'fixture mismatch between {left} and {right}')
    files = {str(left.relative_to(bft)): sha(left) for left, _ in shared}
    for name in VR_FIXTURES:
        if (host / name).read_bytes() != (contracts / 'test/vr/fixtures' / name).read_bytes():
            raise ValueError(f'ureth and contracts disagree on {name}')
    for path in (host / 'quality-hook.json', ureth / 'Cargo.lock', host / 'pair-binding-vectors.json',
                 *(host / name for name in VR_FIXTURES)):
        files['ureth/' + str(path.relative_to(ureth))] = sha(path)
    for path in package_inputs():
        files[str(path.relative_to(REPO))] = sha(path)
    return {'commits': commits, 'sha256': files}


def check_calibrations(data, changes):
    """Hash the files as they will be written, including a same-tree host repin."""
    for name in CALIBRATIONS:
        path = HERE / name
        raw = changes[path].encode() if path in changes else path.read_bytes()
        if json.loads(raw)['scope']['ureth'] != data['commits']['ureth']:
            raise ValueError(f'stale issuer calibration scope in {path}')
        data['sha256'][str(path.relative_to(REPO))] = hashlib.sha256(raw).hexdigest()


def repin_issuer_contracts(contracts, selected, changes):
    """Carry the measurements forward only for the same bridge build."""
    bridge = json.loads((HERE / 'bridge/pins.json').read_text())['contracts']
    for name in CALIBRATIONS:
        path = HERE / name
        text = changes.get(path, path.read_text())
        old = json.loads(text)['scope']['contracts']
        if old == bridge:
            continue
        if bridge != selected or git(contracts, 'diff', '--name-only', '--ignore-submodules=none', old, bridge,
                                     '--', 'src', 'lib', 'artifacts', 'foundry.toml', 'remappings.txt',
                                     'script/nb2', 'script/nb2-erc20/generate.py', ':!src/issuer/README.md'):
            raise ValueError(f'issuer calibration requires a new bridge measurement in {path}')
        if text.count(old) != 1:
            raise ValueError(f'check bridge admission in {path}')
        changes[path] = text.replace(old, bridge)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('bft', 'contracts', 'ureth'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    data = release(args.bft, args.contracts, args.ureth)
    pins = json.loads(PIN_FILE.read_text())
    new = data['commits']
    changes = {}
    if new['ureth'] != pins['ureth']:
        # A merge may change the SHA. Never carry an admission decision over
        # a change to the host without an explicit code and measurement review.
        for path in ('Cargo.lock', 'Cargo.toml', 'crates', 'bin/unicity-reth'):
            if git(args.ureth, 'diff', '--name-only', pins['ureth'], 'HEAD', '--', path):
                raise ValueError(f'ureth {path} changed, review host and measurements first')
        for name in ('bridge_receipts.py', 'vr_genesis.py', *CALIBRATIONS):
            path = HERE / name
            text = path.read_text()
            if text.count(pins['ureth']) != 1:
                raise ValueError(f'check host admission in {path}')
            changes[path] = text.replace(pins['ureth'], new['ureth'])
    repin_issuer_contracts(args.contracts, new['vr-contracts'], changes)
    check_calibrations(data, changes)
    changes[PIN_FILE] = json.dumps({**pins, **new}, indent=2) + '\n'
    changes[HERE / 'governed-inputs.json'] = json.dumps(data, sort_keys=True, indent=2) + '\n'
    for path, text in changes.items():
        if args.check:
            if path.read_text() != text:
                raise ValueError(f'stale package input {path}')
        else:
            path.write_text(text)


if __name__ == '__main__':
    main()
