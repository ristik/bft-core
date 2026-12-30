#!/usr/bin/env python3
"""Quiesced backup/restore with LIVE signing authorities; never a host-loss recovery."""
import compose_guard
import docker_guard
import argparse
import fcntl
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import tempfile
import tarfile


def compose(generation, *args, public=False):
    # the generation's verified project through compose_guard: an inherited COMPOSE_PROJECT_NAME cannot select another project's services
    return compose_guard.output(generation, *args, check=True, public=public, require_root=public)

SERVICE_RECORD = 'backup-services.json'
RESET_REASON = 'a root may have voted and an older store could let it vote again in the same rounds. Use a fresh reset.'


def stopped_services(generation, rows, services, *, public=False):
    """A stopped container can have run and exited again without any shard signature."""
    stopped = {}
    for row in rows:
        service = row['Service']
        if service.startswith('authority'):
            continue
        # Public container IDs are opaque. Check the public name and owner, then
        # bind the inspected identity to the ID returned by this project's ps.
        name = row['Name'] if public else row['ID']
        ident = docker_guard.owned('container', name, owner=generation.name,
                                   label=docker_guard.COMPOSE_OWNER_LABEL, public=public)
        if public and ident != row['ID']:
            raise ValueError(f'{service} changed during backup. ' + RESET_REASON)
        detail = docker_guard.call('inspect', '--format', '{{.State.Status}} {{.State.StartedAt}}', ident).stdout.split()
        if len(detail) != 2 or detail[0] not in ('exited', 'created', 'dead'):
            raise ValueError(f'cannot confirm {service} is stopped. ' + RESET_REASON)
        stopped[ident] = {'service': service, 'startedAt': detail[1]}
    # The rehearsal never creates the faucet signer. All root stores must be accounted for.
    roots = {name for name in services if re.fullmatch(r'root\d+', name)}
    if not roots or not roots.issubset({entry['service'] for entry in stopped.values()}):
        raise ValueError('missing stopped root container. ' + RESET_REASON)
    return stopped


def status(generation, *, public=False):
    config=json.loads((generation/'compose.yaml').read_text())
    authorities=[name for name in config['services'] if name.startswith('authority')]
    # Include restarting and paused containers. A second authority or a signer
    # that could resume is not a quiesced project.
    text = compose(generation, 'ps', '-a', '--format', 'json', public=public).strip()
    rows = json.loads(text) if text.startswith('[') else [json.loads(line) for line in text.splitlines()]
    active = [(row['Service'], row['State']) for row in rows if row['State'] not in ('exited', 'created', 'dead')]
    if not authorities or sorted(active) != sorted((name, 'running') for name in authorities):
        raise ValueError('keep ALL authorities live and ALL other services stopped before backup/restore')
    result={}
    for name in authorities:
        result[name]=json.loads(compose(generation,'exec','-T',name,'ubft','signing-authority','status',
            '--operator-socket','/authority/operator.sock','--operator-credential','/authority/operator.cred', public=public))
        if not result[name]['enrollmentComplete'] or result[name]['faulted'] or result[name]['keyLost']:
            raise ValueError('authority is not enrolled and healthy: '+name)
    return result, stopped_services(generation, rows, config['services'], public=public)


def extract(archive,generation, *, owner=None):
    if generation.exists(): raise ValueError('restore target must not exist')
    expected=archive.with_suffix(archive.suffix+'.sha256').read_text().strip()
    if hashlib.sha256(archive.read_bytes()).hexdigest()!=expected: raise ValueError('backup digest mismatch')
    with tarfile.open(archive) as tar:
        for member in tar.getmembers():
            name=Path(member.name)
            if name.is_absolute() or '..' in name.parts or name.parts[0]!='generation' or not (member.isfile() or member.isdir()):
                raise ValueError('unsafe archive member')
        generation.mkdir(parents=True,mode=0o700)
        for member in tar.getmembers():
            relative=Path(*Path(member.name).parts[1:])
            target=generation/relative
            if member.isdir(): target.mkdir(exist_ok=True,parents=True)
            else:
                target.parent.mkdir(exist_ok=True,parents=True)
                target.write_bytes(tar.extractfile(member).read())
            target.chmod(member.mode & 0o777)
            if owner is not None:
                os.chown(target, owner.st_uid, owner.st_gid)
    verify_network(generation)


def verify_network(generation):
    manifest=json.loads((generation/'manifest.json').read_text())
    for name,digest in manifest['config_sha256'].items():
        if hashlib.sha256((generation/'network'/name).read_bytes()).hexdigest()!=digest:
            raise ValueError('restored network manifest mismatch: '+name)


def install(live, staged, previous):
    """Keep live authority and network bind mounts, including socket inodes.
    Withdraw compose.yaml during installation so a partial tree cannot start.
    """
    moves = []

    def move(src, dst):
        src.rename(dst)
        moves.append((src, dst))

    # Prepare the complete list before moving anything. Never descend through
    # an operator-supplied link into a different generation.
    entries = []
    for path in staged.iterdir():
        if path.name in ('compose.yaml', 'network'):
            continue
        if re.fullmatch(r'validator\d+', path.name):
            home = live / path.name
            if home.is_symlink() or not (home / 'auth').is_dir() or (home / 'auth').is_symlink():
                raise ValueError(f'missing or unsafe live authority directory in {home}')
            entries.extend(child for child in path.iterdir() if child.name != 'auth')
        else:
            entries.append(path)

    previous.mkdir(mode=0o700)
    try:
        move(live / 'compose.yaml', previous / 'compose.yaml')
        for path in entries:
            relative = path.relative_to(staged)
            target = live / relative
            if target.exists() or target.is_symlink():
                saved = previous / relative
                saved.parent.mkdir(exist_ok=True)
                move(target, saved)
            move(path, target)
        move(previous / 'compose.yaml', live / 'compose.yaml')
    except BaseException:
        for src, dst in reversed(moves):
            dst.rename(src)
        raise


def restore(live, archive, *, public=False):
    if live in archive.parents:
        raise ValueError('backup must be outside the live generation')
    compose_guard.project_of(live, public=public, require_root=True)
    current = status(live, public=public)
    tmp = Path(tempfile.mkdtemp(prefix='.restore-', dir=live.parent))
    try:
        staged = tmp / 'staged'
        # The generator assigns the service UID to the generation. Apply it
        # only to staged files, never recursively to live authority sockets.
        extract(archive, staged, owner=live.stat())
        manifest = json.loads((staged / 'manifest.json').read_text())
        if (manifest.get('offline_validation_only') or manifest.get('generation') != live.name
                or not manifest.get('genesis_hash') or manifest != json.loads((live / 'manifest.json').read_text())):
            raise ValueError('backup does not describe the live generation')
        if compose_guard.load(staged / 'compose.yaml') != compose_guard.load(live / 'compose.yaml'):
            raise ValueError('backup Compose configuration differs from the live project')
        for name in (compose_guard.ROLLING, compose_guard.SNAPSHOT_ROLLING):
            if (live / name).is_file() != (staged / name).is_file() or (
                    (live / name).is_file() and compose_guard.load(live / name) != compose_guard.load(staged / name)):
                raise ValueError('backup rolling images differ from the live project')
        verify_network(live)
        previous = json.loads((staged / 'backup-authorities.json').read_text())
        record = staged / SERVICE_RECORD
        if not record.is_file():
            raise ValueError('backup has no stopped-service record. ' + RESET_REASON)
        stopped = json.loads(record.read_text())
        for authorities, services in (current, status(live, public=public)):
            if services != stopped:
                raise ValueError('services ran or containers changed after the backup. ' + RESET_REASON)
            if authorities != previous:
                raise ValueError('authority lifetime/state advanced since backup: use H6 archive replay, or fresh reset')
        install(live, staged, tmp / 'previous')
    finally:
        # A failed rollback must leave the saved files for manual recovery.
        if (tmp / 'previous/compose.yaml').exists():
            raise RuntimeError(f'restore interrupted: leave services stopped and recover the original files from {tmp}')
        shutil.rmtree(tmp)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['backup','restore'])
    p.add_argument('generation',type=Path)
    p.add_argument('archive',type=Path)
    p.add_argument('--public', action='store_true', help='operate on a public generation under the generations root')
    p.add_argument('--live-generation',type=Path,help='restore in place only: repeat the original directory with surviving authorities')
    a=p.parse_args()
    generation=a.generation.resolve(); archive=a.archive.resolve()
    if a.action == 'restore' and (not a.live_generation or a.live_generation.resolve() != generation):
        p.error('restore in place only: set --live-generation to the target directory')
    try:
        lock = (generation / 'compose.yaml').open('rb')
    except FileNotFoundError:
        p.error('missing compose.yaml. If restore was interrupted, keep services stopped and check .restore-*/previous beside the generation')
    with lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            p.error('another backup or restore holds the generation lock')
        try:
            compose_guard.project_of(generation, public=a.public, require_root=a.public)
            run(a, generation, archive, p)
        except (ValueError, compose_guard.Refused, docker_guard.Refused, docker_guard.DockerError) as exc:
            p.error(str(exc))


def run(a, generation, archive, p):
    if a.action=='backup':
        if archive.exists() or generation in archive.parents:
            p.error('new backup must be outside generation directory')
        manifest=json.loads((generation/'manifest.json').read_text())
        if manifest.get('offline_validation_only'): p.error('offline fixture cannot be backed up as live')
        config=json.loads((generation/'compose.yaml').read_text())
        stopped=[name for name in config['services'] if not name.startswith('authority')]
        if not stopped:
            p.error('no non-authority services to stop')
        compose(generation, 'stop', *stopped, public=a.public)
        authority_status, services = status(generation, public=a.public)
        (generation / SERVICE_RECORD).write_text(json.dumps(services, indent=2) + '\n')
        (generation/'backup-authorities.json').write_text(json.dumps(authority_status,indent=2)+'\n')
        def keep(info):
            # Credentials are not authority keys/state. Do not archive open sockets/locks.
            return None if info.name.endswith(('.sock','.sock.lock')) else info
        with tarfile.open(archive,'w:gz') as tar:
            tar.add(generation,arcname='generation',filter=keep)
        archive.chmod(0o600)
        digest=hashlib.sha256(archive.read_bytes()).hexdigest()
        archive.with_suffix(archive.suffix+'.sha256').write_text(digest+'\n')
        print('Non-authority services stopped; authorities MUST stay live. SHA256:',digest)
    else:
        restore(generation, archive, public=a.public)
        print('Restored in place. Authorities remain live. Start non-authority services ONLY.')

if __name__=='__main__': main()
