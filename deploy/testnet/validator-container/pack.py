#!/usr/bin/env python3
"""Make the checksummed docker-load bundle beside the immutable chain release."""
import argparse
import gzip
import json
import re
from pathlib import Path
import shutil
import subprocess
import tempfile

from load import digest, verify_archive


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('image')
    cli.add_argument('peers', type=Path)
    cli.add_argument('source_release', type=Path)
    cli.add_argument('out', type=Path)
    a = cli.parse_args()
    inspect = subprocess.check_output(['docker','image','inspect',a.image])
    image, = json.loads(inspect)
    if (image['Os'], image['Architecture']) != ('linux','amd64'):
        cli.error('expected the linux/amd64 validator image')
    if a.out.exists():
        cli.error('output already exists')
    image_cat = ['docker', 'run', '--rm', '--network', 'none', '--entrypoint', '/bin/cat', image['Id']]
    release_lock = json.loads(subprocess.check_output([*image_cat, '/opt/validator/release-lock.json']))
    release_digest = digest(a.source_release/'SHA256SUMS')
    genesis_id = (a.source_release/'utb-genesis.id').read_text().strip()
    if release_digest != release_lock['sha256sums'] or genesis_id != release_lock['utb_genesis_id']:
        cli.error('source release differs from the validator image lock')
    network = json.loads((a.source_release/'manifest.json').read_bytes())
    chain, genesis = network['chain_id'], network['genesis_hash']
    if (type(chain) is not int or chain <= 0 or not re.fullmatch(r'0x[0-9a-f]{64}', genesis) or
            json.loads((a.source_release/'genesis.json').read_bytes())['config']['chainId'] != chain):
        cli.error('source release has an invalid chain ID or execution genesis')
    with tempfile.TemporaryDirectory(prefix='.validator-image-', dir=a.out.parent) as temp:
        stage = Path(temp)/'bundle'
        stage.mkdir()
        shutil.copyfile(Path(__file__).with_name('load.py'), stage/'load.py')
        for name in ('root-peers.txt','shard-peers.txt'):
            shutil.copyfile(a.peers/name, stage/name)
        # Export the exact executable built into the image for operators deploying on the host.
        handoff = stage/'handoff-ubft'
        labels = image['Config'].get('Labels') or {}
        revision = labels.get('org.unicity.handoff-ubft.revision', '')
        if not re.fullmatch(r'[0-9a-f]{40}', revision):
            cli.error('the validator image has no reviewed handoff-ubft revision')
        with handoff.open('wb') as file:
            subprocess.run([*image_cat, '/usr/local/bin/handoff-ubft'], stdout=file, check=True)
        handoff_digest = digest(handoff)
        if labels.get('org.unicity.handoff-ubft.sha256') != handoff_digest:
            cli.error('handoff-ubft differs from the image build digest')
        node = release_lock.get('node_build')
        if node and node != {'revision': revision, 'sha256': handoff_digest}:
            cli.error('renewed node differs from the reviewed handoff build')
        tar = stage/'validator-image.tar.gz'
        with subprocess.Popen(['docker','save',image['Id']], stdout=subprocess.PIPE) as child:
            with tar.open('wb') as file, gzip.GzipFile(filename='', mode='wb', fileobj=file, mtime=0) as zipped:
                shutil.copyfileobj(child.stdout, zipped)
            if child.wait() != 0:
                raise RuntimeError('docker save failed')
        manifest = {
            'format':'unicity.validator-container.v1',
            'imageId':image['Id'], 'platform':'linux/amd64',
            'archive':tar.name, 'archiveSha256':digest(tar),
            'handoffUbftRevision':revision, 'handoffUbftSha256':handoff_digest,
            'sourceReleaseSha256':release_digest, 'utbGenesisId':genesis_id,
            'chainId':chain, 'genesisHash':genesis,
        }
        if node:
            manifest['nodeRevision'] = node['revision']
            manifest['nodeSha256'] = node['sha256']
        verify_archive(tar, manifest['imageId'], manifest['platform'])
        (stage/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
        files = sorted(stage.iterdir())
        (stage/'SHA256SUMS').write_text(''.join(f'{digest(path)}  {path.name}\n' for path in files))
        stage.chmod(0o755)
        for path in stage.iterdir():
            path.chmod(0o644)
        stage.rename(a.out)
    print(json.dumps({**manifest,'sha256sums':digest(a.out/'SHA256SUMS')}))


if __name__ == '__main__':
    main()
