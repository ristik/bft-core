"""Start the generated faucet and relay services with a local guard image."""

import compose_guard
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import generate


def smoke(image):
    with tempfile.TemporaryDirectory(prefix='faucet-smoke-') as tmp:
        root = Path(tmp)
        ids = {'root': ['fixture-root'], 'evm': ['fixture-evm']}
        images = {'guard': image, 'node': image, 'rpc': image, 'signer': image}
        generated = generate.topology(root, 1, ids, images, 'fixture-site')
        services = {name: generated['services'][name] for name in ('faucet', 'relay')}
        # Keep the generated commands and mounts. The fixture has no signer, validators or public port.
        services['faucet'].pop('depends_on')
        services['faucet'].pop('ports')
        compose = {
            'name': generated['name'],
            'services': services,
            'networks': {name: {'internal': True} for name in ('faucet', 'validators')},
        }
        (root / 'compose.json').write_text(json.dumps(compose))
        (root / 'network').mkdir()
        (root / 'claims').mkdir()
        (root / 'claims').chmod(0o777)  # The guard image runs as uid 10001.
        config = json.loads((generate.HERE / 'faucet/network.example.json').read_text())
        config.update(genesis_hash='0x' + '12' * 32, funding_address='0x' + '34' * 20, captcha_sitekey='fixture-site')
        (root / 'network/network.json').write_text(json.dumps(config))
        # the fixture's own project as a ready-to-run call: -p pinned, and the cleared environment travels with the argv
        cmd, child_env = compose_guard.plain_command(root, file='compose.json')
        probes = {
            'faucet': ('import json, urllib.request; '
                       'data = json.load(urllib.request.urlopen("http://127.0.0.1:8080/api/network", timeout=2)); '
                       f'assert data["genesis_hash"] == {config["genesis_hash"]!r}'),
            'relay': 'import socket; socket.create_connection(("127.0.0.1", 8545), timeout=2).close()',
        }
        try:
            subprocess.run(cmd + ['up', '-d', '--pull', 'never'], cwd=root, check=True, timeout=30, env=child_env)
            deadline = time.monotonic() + 15
            for name, probe in probes.items():
                while True:
                    result = subprocess.run(cmd + ['exec', '-T', name, 'python3', '-c', probe],
                                            capture_output=True, text=True, cwd=root, timeout=8, env=child_env)
                    if result.returncode == 0:
                        break
                    if time.monotonic() >= deadline:
                        raise RuntimeError(f'{name} failed startup probe: {result.stderr.strip()}')
                    time.sleep(0.5)
        except Exception:
            subprocess.run(cmd + ['logs', '--no-color', '--tail', '20'], cwd=root, timeout=10, env=child_env)
            raise
        finally:
            subprocess.run(cmd + ['down', '--timeout', '2'], cwd=root, check=True, timeout=25, env=child_env)


if __name__ == '__main__':
    smoke(sys.argv[1])
