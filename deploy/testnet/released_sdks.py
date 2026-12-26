"""Run the same released clients on either side of the second handoff.

The release publishes network/trust-base.json as release/trust-base.json.
The gateway serves signed history in CBOR. Verify that history independently
to establish the epoch, without converting it into an SDK trust base.
"""
import json
from pathlib import Path
import re
import subprocess
import urllib.error
import urllib.request

import checkpoint_live_gate
import compose_guard
from bridge.deploy_bridge import validators_network

CLIENTS = Path(__file__).parent / 'sdk-clients'
GATEWAY = 'http://rpc:8545/aggregator'


def rust_checksum():
    # The Rust tag names this crate, but a tag alone is not a registry release.
    url = 'https://index.crates.io/un/ic/unicity-token'
    try:
        with urllib.request.urlopen(url, timeout=20) as index:
            for line in index:
                release = json.loads(line)
                if release['vers'] == '3.0.1':
                    return release['cksum']
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise
    return None


def client(r, lang, epoch, previous):
    out = r.evidence / f'epoch-{epoch}'
    iid = out / f'{lang}.iid'
    if previous is None:
        if lang == 'rust':
            checksum = rust_checksum()
            if not checksum:
                return {'unavailable': 'unicity-token 3.0.1 absent from crates.io'}
        with (out / f'{lang}-build.log').open('w') as log:
            subprocess.run(['docker', 'build', '--iidfile', str(iid), '--target', lang,
                            '-f', str(CLIENTS / 'released/Dockerfile'), str(CLIENTS)],
                           stdout=log, stderr=subprocess.STDOUT, check=True, timeout=600)
        if lang == 'rust':
            lock = subprocess.check_output(['docker', 'run', '--rm', '--network', 'none',
                                            '--entrypoint', 'cat', iid.read_text().strip(),
                                            '/client/Cargo.lock'], text=True, timeout=30)
            (out / 'Cargo.lock').write_text(lock)
            # Cargo emits these consecutive fields for a registry package.
            entry = ('name = "unicity-token"\nversion = "3.0.1"\n'
                     'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                     f'checksum = "{checksum}"')
            if entry not in lock:
                raise ValueError('Cargo did not lock the published 3.0.1 checksum')
    elif previous.get('unavailable'):
        return previous
    else:
        iid.write_text((r.evidence / f'epoch-{epoch - 1}' / iid.name).read_text())
    image = iid.read_text().strip()
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', image):
        raise ValueError('expected a Docker image ID')
    base = r.gen / 'network/trust-base.json'
    args = ['docker', 'run', '--rm', '--read-only', '--network', validators_network(r.gen),
            '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
            '--user', '10001:10001', '--tmpfs', '/tmp', '-e', 'HOME=/tmp',
            '-v', f'{base}:/trust-base.json:ro', image, GATEWAY, str(epoch)]
    if previous and previous.get('token'):
        args.append(previous['token'])
    run = subprocess.run(args, text=True, capture_output=True, timeout=240)
    (out / f'{lang}.stderr.log').write_text(run.stderr)
    run.check_returncode()
    return json.loads(run.stdout)


def run(r):
    project = compose_guard.project_of(r.gen)
    if project == 'tn-bridge-pos':
        r.expect(r.chain_id == 31337 and r.rpc_host == '127.0.0.1:8545',
                 'the hosted bridge rehearsal uses its own gateway')
    else:
        checkpoint_live_gate.require_private_gateway(r.gen, r)
    genesis = r.utb_genesis_epoch()
    epoch = r.target
    r.expect(bool(r.manifest.get('pos') and r.manifest.get('utb') and r.ubft),
             'released clients need PoS, signed history and --ubft')
    r.expect(epoch in (genesis + 1, genesis + 2), 'use the epochs around the second handoff')
    before = epoch == genesis + 1
    out = r.evidence / f'epoch-{epoch}'
    out.mkdir(parents=True, exist_ok=True)
    pin = r.manifest['utb']['genesis_id']
    r.vr_wait_epoch()

    def reached_epoch():
        tip, _, _ = r.utb_history(f'released-{epoch}', pin, wait=True)
        return tip if tip >= epoch else None

    r.wait('the verified gateway history reaches the target epoch', reached_epoch, 180)
    prior = None
    if not before:
        prior = json.loads((r.evidence / f'epoch-{epoch - 1}' / 'results.json').read_text())
        r.expect(prior['pin'] == pin and prior['epoch'] == epoch - 1,
                 'the first observation belongs to this generation')
    results = {}
    for lang in ('js', 'java', 'rust'):
        try:
            previous = None if before else prior['clients'][lang]
            result = client(r, lang, epoch, previous)
            if not before and not previous.get('token'):
                result['reverifyError'] = 'no verified token from the previous epoch'
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            result = {'error': str(error)}
        result['pass'] = bool(result.get('token') and result.get('mint') == result.get('transfer') == str(epoch)
                              and (before or (previous.get('pass') and result.get('reverified') is True)))
        results[lang] = result
        r.say(f'  {lang} 3.0.1 {json.dumps({k: v for k, v in result.items() if k != "token"})}')
    evidence = {'pin': pin, 'epoch': epoch, 'trustInput': 'release/trust-base.json (genesis)', 'clients': results}
    (out / 'results.json').write_text(json.dumps(evidence, indent=2) + '\n')
    r.expect(all(r.root_epoch(i) == epoch for i in range(1, r.n + 1)),
             'all roots still certify at the target epoch', str(epoch))
    # Keep the second observation even if no client could certify a token in the first.
    if not before:
        failed = [lang for lang, result in results.items() if not result['pass']]
        r.expect(not failed, 'released clients verified both transfers and reverified the earlier token',
                 'failed: ' + ', '.join(failed) if failed else '')
