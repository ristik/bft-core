"""Reserve private network IDs on this generation host, including across a pin pre-pass."""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import secrets

import compose_guard

# Mainnet, testnet, local/public package, and testnet2 are allocated. Keep the
# private pool in CBOR's one-byte unsigned integer range.
PUBLIC_NETWORK_ID = 3
PRIVATE_POOL = range(5, 24)
RESERVATION_MARKER = '.private-network-reservation'


def _exists(path):
    try:
        Path(path).stat()
    except FileNotFoundError:
        return False
    return True


def _home_token(home):
    try:
        return (Path(home) / RESERVATION_MARKER).read_text().strip()
    except FileNotFoundError:
        return None


@contextmanager
def _locked(directory):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (directory / 'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


@contextmanager
def reserve(target, home, public_networks=(), *, claimed=None, resuming=False, directory=None):
    """Keep a slot until both the output and the pre-pass key home are removed."""
    if compose_guard.is_public(target.name):
        if resuming and claimed != PUBLIC_NETWORK_ID:
            raise ValueError('the pre-pass belongs to a different generation network')
        yield PUBLIC_NETWORK_ID
        return

    if directory is None:
        root = compose_guard.root()
        # Live Compose runs only under the canonical root. Standalone/offline
        # outputs share a separate registry for the current host user.
        directory = (root if target.parent == root else Path('/tmp') / f'unicity-testnet-{os.getuid()}') / '.private-network-ids'
    owner = {'generation': str(target), 'keys': str(home)}
    marker = home / RESERVATION_MARKER
    pool = [number for number in PRIVATE_POOL if number not in public_networks]
    with _locked(directory):
        occupied = {}
        for path in directory.glob('*.json'):
            previous = json.loads(path.read_text())
            # A directory recreated at the same path does not own the pre-pass.
            token = previous.get('token')
            if _exists(previous['generation']) or (token and _home_token(previous['keys']) == token):
                occupied[int(path.stem)] = previous
            else:
                path.unlink()
        if resuming:
            token = _home_token(home)
            if (not token or type(claimed) is not int or claimed not in pool
                    or occupied.get(claimed) != {**owner, 'token': token}):
                raise ValueError('the pre-pass belongs to a different generation network or has no matching reservation')
            number = claimed
        else:
            if any(previous['generation'] == owner['generation'] or previous['keys'] == owner['keys']
                   for previous in occupied.values()):
                raise ValueError(f'{target} already has a private network reservation')
            try:
                number = next(number for number in pool if number not in occupied)
            except StopIteration:
                raise ValueError('the private network pool is exhausted; remove unused generations and their pre-pass homes') from None
            owner['token'] = secrets.token_hex(16)
            marker.write_text(owner['token'] + '\n')
            (directory / f'{number}.json').write_text(json.dumps(owner) + '\n')
    try:
        yield number
    except BaseException:
        if not resuming and not _exists(target):
            with _locked(directory):
                path = directory / f'{number}.json'
                if path.exists() and json.loads(path.read_text()) == owner and not _exists(target):
                    path.unlink()
                    if _home_token(home) == owner['token']:
                        marker.unlink(missing_ok=True)
        raise
