#!/usr/bin/env python3
"""Run the pinned reference-wallet smoke through a disposable generation's gateway."""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from deploy_nb2 import NBP, cast, cast_failure_reasons, execution_rpc
from release_nb2 import HERE, TESTNET, active_services, is_vr_package
from deploy_bridge import image, validators_network
from publish_admission import issuer_network


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('generation', type=Path)
    p.add_argument('--evidence', required=True, type=Path)
    p.add_argument('--phase', choices=('all', 'mint', 'return', 'issuer'), default='all')
    a = p.parse_args()
    gen = a.generation.resolve()
    output = a.evidence.resolve()
    output.mkdir(parents=True, exist_ok=True)
    work = gen / 'bridge/nb2/wallet-smoke-private'
    work.mkdir(exist_ok=True, mode=0o700)
    if os.getuid() == 0:
        subprocess.run(['chown', '10001:10001', str(work)], check=True)
    rpc = 'http://rpc:8545'
    manifest = json.loads((gen / 'manifest.json').read_text())
    vr_pos = is_vr_package(manifest)
    services = active_services(gen, vr_pos=vr_pos)
    authority = execution_rpc(gen, 'ureth1', services['ureth1'], vr_pos=vr_pos)
    network = authority.network or validators_network(gen)
    release_sha256 = hashlib.sha256((gen / 'bridge/nb2/public/nb2-release.json').read_bytes()).hexdigest()
    command = [
        'docker', 'run', '--rm', '--read-only', '--network', network, '--user', '10001:10001',
        '-e', 'HOME=/tmp/home', '--tmpfs', '/tmp', '-v', f'{gen / "bridge"}:/work', '-w', NBP,
    ]
    tools_image = image(gen)
    script = 'tests/live/nb2lane/smoke.ts'

    def run(phase, *args):
        # Stage only the smoke module so the unprivileged tools user can read it from a private checkout.
        with TemporaryDirectory(prefix='nb2-wallet-smoke-') as staged:
            fixture = Path(staged) / 'smoke.ts'
            shutil.copyfile(HERE / fixture.name, fixture)
            fixture.chmod(0o644)
            return subprocess.check_output([
                *command, '-v', f'{fixture}:{NBP}/{script}:ro', tools_image, 'npx', '--no-install', 'tsx',
                script, phase, '/work/nb2/wallet-smoke-private', rpc, authority.url, release_sha256, *args,
            ], text=True).strip()

    if a.phase == 'issuer':
        public = gen / 'bridge/nb2/public'
        native = json.loads((public / 'nb2-release.json').read_bytes())
        calibration = HERE / 'issuer-calibration-batches-v1.json'
        inputs = json.loads((TESTNET / 'governed-inputs.json').read_bytes())
        digest = inputs['sha256'][f'deploy/testnet/bridge/nb2/{calibration.name}']
        profile = issuer_network(gen, native, calibration.read_bytes(), digest)
        shutil.copyfile(gen / 'network/b1-profile.json', public / 'b1-profile.json')
        raw = json.dumps(profile, sort_keys=True).encode()
        (public / 'issuer-network-batches.json').write_bytes(raw)
        result = run('issuer', hashlib.sha256(raw).hexdigest())
        (output / 'issuer.json').write_text(result + '\n')
        print(result, flush=True)

    if a.phase in ('all', 'mint'):
        key_address = run('key')
        # The generation's funder keystore signs a plain, bounded funding transfer. Only
        # the test wallet uses the fresh private key created inside the container.
        if int(cast(gen, 'balance', '--rpc-url', rpc, key_address)) == 0:
            gas_price = cast(gen, 'gas-price', '--rpc-url', rpc)
            try:
                funding = cast(gen, 'send', '--rpc-url', rpc, '--keystore', '/gen/funder-secrets/keystore.json',
                               '--password-file', '/gen/funder-secrets/password', '--legacy', '--gas-price', gas_price,
                               '--gas-limit', '21000', '--value', '2000000000000000000', '--json', key_address)
            except subprocess.CalledProcessError as exc:
                raise SystemExit('test-wallet funding failed: ' + ' | '.join(cast_failure_reasons(exc))) from None
            receipt = json.loads(funding)
            if receipt.get('status') not in ('0x1', '1', 1):
                raise SystemExit('wallet funding transaction failed')
            (output / 'funding.json').write_text(funding + '\n')
        (output / 'mint.json').write_text(run('mint') + '\n')
    if a.phase in ('all', 'return'):
        (output / 'returns.json').write_text(run('return') + '\n')


if __name__ == '__main__':
    main()
