#!/usr/bin/env python3
"""Run the pinned reference-wallet smoke through a disposable generation's gateway."""
import argparse
import fcntl
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory, mkdtemp

from deploy_nb2 import NBP, cast, cast_failure_reasons, execution_rpc
from release_nb2 import HERE, TESTNET, active_services, is_vr_package
from deploy_bridge import image, validators_network
from publish_admission import issuer_network
import docker_guard


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('generation', type=Path)
    p.add_argument('--evidence', required=True, type=Path)
    p.add_argument('--phase', choices=('all', 'mint', 'return', 'issuer', 'wuct', 'restore', 'peak'), default='all')
    p.add_argument('--asset', choices=('native', 'issuer', 'both'), default='both')
    p.add_argument('--transfers', type=int, default=48)
    p.add_argument('--splits', type=int, default=0)
    p.add_argument('--wait-seals', type=int, default=1)
    a = p.parse_args()
    if not (0 <= a.transfers <= 600 and 0 <= a.splits <= 20 and a.transfers + 2 * a.splits <= 602):
        p.error('lineage exceeds the wallet limits')
    if a.wait_seals < 1 or (a.wait_seals != 1 and a.phase != 'peak'):
        p.error('use a positive seal count with peak')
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
    if a.phase == 'wuct' and (not vr_pos or gen.name != 'tn-bridge-pos' or manifest['chain_id'] != 31337):
        p.error('WUCT fixtures require the disposable governed bridge generation')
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

    def run(phase, *args, directory=work, timeout=900):
        # Stage only the smoke modules for the unprivileged tools user.
        with TemporaryDirectory(prefix='nb2-wallet-smoke-') as staged:
            Path(staged).chmod(0o755)
            for name in ('smoke.ts', 'lineage.ts', 'meter.ts', 'proof.ts', 'pressure.ts', 'seal_load.ts', 'wuct.ts', 'wuct-books.ts'):
                fixture = Path(staged) / name
                shutil.copyfile(HERE / name, fixture)
                fixture.chmod(0o644)
            name = f'nb2-smoke-{secrets.token_hex(8)}'
            try:
                return subprocess.check_output([
                    *command, '--name', name, *docker_guard.label_args('nb2-smoke'),
                    '-v', f'{staged}:{NBP}/tests/live/nb2lane:ro', tools_image, 'npx', '--no-install', 'tsx',
                    script, phase, f'/work/{directory.relative_to(gen / "bridge")}', rpc, authority.url, release_sha256, *args,
                ], text=True, timeout=timeout).strip()
            except subprocess.TimeoutExpired:
                docker_guard.kill(name, owner='nb2-smoke', timeout=30)
                raise

    def issuer_profile():
        public = gen / 'bridge/nb2/public'
        native = json.loads((public / 'nb2-release.json').read_bytes())
        calibration = HERE / 'issuer-calibration-batches-v1.json'
        inputs = json.loads((TESTNET / 'governed-inputs.json').read_bytes())
        digest = inputs['sha256'][f'deploy/testnet/bridge/nb2/{calibration.name}']
        profile = issuer_network(gen, native, calibration.read_bytes(), digest)
        shutil.copyfile(gen / 'network/b1-profile.json', public / 'b1-profile.json')
        raw = json.dumps(profile, sort_keys=True).encode()
        (public / 'issuer-network-batches.json').write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()

    def fund(key_address, amount, file):
        if int(cast(gen, 'balance', '--rpc-url', rpc, key_address)) != 0:
            return
        gas_price = cast(gen, 'gas-price', '--rpc-url', rpc)
        try:
            funding = cast(gen, 'send', '--rpc-url', rpc, '--keystore', '/gen/funder-secrets/keystore.json',
                           '--password-file', '/gen/funder-secrets/password', '--legacy', '--gas-price', gas_price,
                           '--gas-limit', '21000', '--value', str(amount), '--json', key_address)
        except subprocess.CalledProcessError as exc:
            raise SystemExit('test-wallet funding failed: ' + ' | '.join(cast_failure_reasons(exc))) from None
        receipt = json.loads(funding)
        if receipt.get('status') not in ('0x1', '1', 1):
            raise SystemExit('wallet funding transaction failed')
        (output / file).write_text(funding + '\n')

    if a.phase == 'wuct':
        directory = Path(mkdtemp(prefix='wuct-', dir=work))
        if os.getuid() == 0:
            os.chown(directory, 10001, 10001)
        fund(run('key', directory=directory), 20 * 10**18, 'wuct-funding.json')
        result = run('wuct', directory=directory)
        (output / 'wuct.json').write_text(result + '\n')
        print(result, flush=True)

    if a.phase == 'issuer':
        result = run('issuer', issuer_profile())
        (output / 'issuer.json').write_text(result + '\n')
        print(result, flush=True)

    if a.phase in ('all', 'mint'):
        fund(run('key'), 2 * 10**18, 'funding.json')
        (output / 'mint.json').write_text(run('mint') + '\n')
    if a.phase in ('all', 'return'):
        (output / 'returns.json').write_text(run('return') + '\n')

    if a.phase in ('restore', 'peak'):
        assets = ('native', 'issuer') if a.asset == 'both' else (a.asset,)
        for asset in assets:
            name = f'{a.phase}-{asset}'
            directory = Path(mkdtemp(prefix=name + '-', dir=work))
            if os.getuid() == 0:
                os.chown(directory, 10001, 10001)
            profile = issuer_profile() if asset == 'issuer' else '-'

            def invoke(step, role):
                timeout = 2400 if a.wait_seals > 1 or a.transfers > 48 else 900
                if step == 'relay' and asset == 'issuer' and a.transfers == 600 and a.splits == 1:
                    timeout = 4800
                return run(step, profile, asset, a.phase, role, str(a.transfers), str(a.splits), str(a.wait_seals),
                           directory=directory, timeout=timeout)

            def step(command, role):
                started = time.monotonic()
                try:
                    result = json.loads(invoke(command, role))
                finally:
                    payment = directory / 'payment.json'
                    if command in ('relay', 'checkpoint') and payment.is_file():
                        shutil.copyfile(payment, output / f'{name}-payment.json')
                result['elapsedMs'] = round((time.monotonic() - started) * 1000)
                (output / f'{name}-{command}.json').write_text(json.dumps(result) + '\n')
                return result

            started = time.monotonic()
            roles = ['holder', 'relay'] if a.phase == 'restore' else ['holder', 'relay', 'pressure', 'checkpoint']
            # The asset lanes have independent vaults and payers, but share one funding nonce.
            with (work / 'funding.lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                for role in roles:
                    fund(invoke('key', role), 20 * 10**18, f'{name}-{role}-funding.json')
            burn = step('prepare', 'holder')
            checkpoint = pressure = None
            if a.phase == 'peak':
                with ThreadPoolExecutor(max_workers=1) as pool:
                    load = pool.submit(step, 'pressure', 'pressure')
                    try:
                        deadline = time.monotonic() + 180 + 45 * (a.wait_seals - 1)
                        while not (directory / 'sealed').exists():
                            if load.done():
                                load.result()
                                raise RuntimeError('load finished before the requested seals')
                            if time.monotonic() > deadline:
                                raise TimeoutError('offline seal count not reached')
                            time.sleep(0.5)
                        checkpoint = step('checkpoint', 'checkpoint')
                        payout = step('relay', 'relay')
                    finally:
                        (directory / 'stop').touch()
                    pressure = load.result()
            else:
                payout = step('relay', 'relay')
            rows = (checkpoint['rows'] if checkpoint else []) + payout['rows']
            if len(rows) < 2 or not any(row['complete'] for row in rows):
                raise RuntimeError('expected multiple transactions and a certified Complete')
            if len({row['tx'] for row in rows}) != len(rows):
                raise RuntimeError('duplicate transaction in the recovery report')
            actual = sum(int(row['feeWei']) for row in rows)
            if actual > int(burn['quotedFee']):
                raise RuntimeError('recovery exceeded the quoted reserve')
            summary = {'stage': a.phase, 'asset': asset, 'amount': burn['amount'], 'paid': payout['paid'],
                       'transfers': a.transfers, 'splits': a.splits, 'waitSeals': a.wait_seals,
                       'reserveWei': burn['quotedFee'], 'actualFeeWei': str(actual),
                       'transactions': len(rows), 'signedBytes': sum(row['signedBytes'] for row in rows),
                       'gas': sum(int(row['gasUsed']) for row in rows), 'seals': len(payout['seals']),
                       'pressureTransactions': len(pressure['rows']) + pressure['retries'] if pressure else 0,
                       'pressureRetries': pressure['retries'] if pressure else 0,
                       'durationMs': round((time.monotonic() - started) * 1000)}
            (output / f'{name}.json').write_text(json.dumps(summary) + '\n')
            print(json.dumps(summary), flush=True)


if __name__ == '__main__':
    main()
