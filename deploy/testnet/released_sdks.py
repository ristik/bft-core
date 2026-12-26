"""Run the same released clients on either side of the second handoff.

The release publishes network/trust-base.json as release/trust-base.json.
The gateway serves signed history in CBOR. Verify that history independently
to establish the epoch, without converting it into an SDK trust base.
"""
import json
from pathlib import Path
import subprocess
import urllib.error
import urllib.request

from bridge.deploy_bridge import validators_network

CLIENTS = Path(__file__).parent / 'sdk-clients'
GATEWAY = 'http://rpc:8545/aggregator'


def rust_publication():
    # The Rust tag names this crate, but a tag alone is not a registry release.
    url = 'https://index.crates.io/un/ic/unicity-token'
    try:
        with urllib.request.urlopen(url, timeout=20) as index:
            if any(json.loads(line)['vers'] == '3.0.1' for line in index):
                raise ValueError('unicity-token 3.0.1 published: pin its checksum and add the Rust client')
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise
    return {'error': 'unicity-token 3.0.1 absent from crates.io'}


def client(r, lang, epoch, previous):
    out = r.evidence / f'epoch-{epoch}'
    iid = out / f'{lang}.iid'
    if previous is None:
        with (out / f'{lang}-build.log').open('w') as log:
            subprocess.run(['docker', 'build', '--iidfile', str(iid), '--target', lang,
                            '-f', str(CLIENTS / 'released/Dockerfile'), str(CLIENTS)],
                           stdout=log, stderr=subprocess.STDOUT, check=True, timeout=600)
    else:
        iid.write_text((r.evidence / f'epoch-{epoch - 1}' / iid.name).read_text())
    base = r.gen / 'network/trust-base.json'
    args = ['docker', 'run', '--rm', '--read-only', '--network', validators_network(r.gen),
            '--user', '10001:10001', '--tmpfs', '/tmp', '-e', 'HOME=/tmp',
            '-v', f'{base}:/trust-base.json:ro', iid.read_text().strip(), GATEWAY, str(epoch)]
    if previous and previous.get('token'):
        args.append(previous['token'])
    run = subprocess.run(args, text=True, capture_output=True, timeout=240)
    (out / f'{lang}.stderr.log').write_text(run.stderr)
    run.check_returncode()
    return json.loads(run.stdout)


def run(r):
    genesis = r.utb_genesis_epoch()
    epoch = r.target
    r.expect(bool(r.manifest.get('pos') and r.manifest.get('utb') and r.ubft),
             'released clients need PoS, signed history and --ubft')
    r.expect(epoch in (genesis + 1, genesis + 2), 'use the epochs around the second handoff')
    before = epoch == genesis + 1
    out = r.evidence / f'epoch-{epoch}'
    out.mkdir(parents=True, exist_ok=True)
    pin = r.manifest['utb']['genesis_id']
    tip, _, _ = r.utb_history(f'released-{epoch}', pin, wait=True)
    r.expect(tip >= epoch, 'the verified gateway history reaches the target epoch', str(tip))
    results = {}
    for lang in ('js', 'java', 'rust'):
        try:
            if lang == 'rust':
                result = rust_publication()
            else:
                previous = None if before else results_before(r, lang, epoch)
                result = client(r, lang, epoch, previous)
                if not before and not previous.get('token'):
                    result['reverifyError'] = 'no verified token from the previous epoch'
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            result = {'error': str(error)}
        results[lang] = result
        r.say(f'  {lang} 3.0.1 {json.dumps({k: v for k, v in result.items() if k != "token"})}')
    (out / 'results.json').write_text(json.dumps({'pin': pin, 'epoch': epoch, 'clients': results}, indent=2) + '\n')
    r.expect(all(r.root_epoch(i) == epoch for i in range(1, r.n + 1)),
             'all roots still certify at the target epoch', str(epoch))
    # Keep the second observation even if no client could certify a token in the first.
    if not before:
        for lang, result in results.items():
            r.expect(result.get('token') and result.get('reverified') is True
                     and result.get('mint') == result.get('transfer') == str(epoch),
                     f'{lang} verified both transfers and reverified the earlier token')


def results_before(r, lang, epoch):
    prior = json.loads((r.evidence / f'epoch-{epoch - 1}' / 'results.json').read_text())
    r.expect(prior['pin'] == r.manifest['utb']['genesis_id'] and prior['epoch'] == epoch - 1,
             'the first observation belongs to this generation')
    return prior['clients'][lang]
