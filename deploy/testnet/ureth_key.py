#!/usr/bin/env python3
"""The execution client's (ureth's) devp2p node key, kept across restarts, recreates and upgrades (bft-core#1148).

ureth holds one key of its own: the secp256k1 devp2p node key, which is its RLPx peer id (the enode the transaction gossip's trusted peers name:
generate.py gives each genesis ureth the others' enodes as --trusted-peers, trusted_peers below, bft-core#1362). Left to
itself reth makes it on its first start as <datadir>/discovery-secret, mode 0644, and makes a NEW one, silently, whenever that file is missing: after a
cold restore or a joiner restore empties the data directory, the node comes back under another identity. So the package makes the key once, when the
entity's directories are made (generate.py, joiner.py prepare, remote_joiner.py init), in the entity's own directory validator<N>/ureth-key/ (0700),
file p2p-secret (0600, the service user's), outside the data directory, and mounts it read-only into ureth<N> only. ureth reads it with
--p2p-secret-key; it cannot rewrite it, and a preflight in the service's entrypoint refuses to start when it is missing or empty, so a lost key is a
visible restart loop with a clear message, never a new identity; so is a symbolic link or an unreadable file. The key is the execution client's alone: no other service mounts it, and it is
not the root's, the shard node's or the signing authority's key.

    python3 ureth_key.py create DIR    make DIR/p2p-secret (DIR is created 0700 if absent); refuses an existing key. Standard library only: the
                                       remote joiner runs it inside a container on the laptop's VM (the key never leaves that volume).
"""
import os
from pathlib import Path
import secrets
import sys

DIR = 'ureth-key'                  # validator<N>/<DIR> on the host
FILE = 'p2p-secret'
MOUNT = '/ureth-key'               # inside ureth<N>, read-only
PATH = f'{MOUNT}/{FILE}'
# secp256k1's group order: a node key is a scalar in [1, N-1]
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

# -L first: -f, -s and -r follow a link, and a link (into the writable /state, say) would let reth write a new key where it points if the target went away
PREFLIGHT = (f'if [ -L {PATH} ] || [ ! -f {PATH} ] || [ ! -s {PATH} ] || [ ! -r {PATH} ]; then echo "ureth: its persistent devp2p node key {PATH}'
             f' (validator<N>/{DIR}/{FILE} of the generation) is missing, empty, unreadable, or not a regular file (a symbolic link is refused);'
             ' refusing to start under a new identity (bft-core#1148). Restore that file from the generation\'s backup; it is never regenerated." >&2;'
             ' exit 78; fi; exec "$@"')


# secp256k1's field prime and generator: the node id (the enode's public key) of a node key, without a third-party module
P = 2**256 - 2**32 - 977
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798, 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
# ureth's devp2p listener inside its container or pod (reth's default --port; discovery stays off)
P2P_PORT = 30303


def node_id(secret_hex):
    """The uncompressed secp256k1 public key (x||y, 128 hex digits) of a node key: its enode's id."""
    def add(a, b):
        if a is None: return b
        if b is None: return a
        if a[0] == b[0] and (a[1] + b[1]) % P == 0: return None
        lam = (3 * a[0] * a[0] * pow(2 * a[1], -1, P)) % P if a == b else ((b[1] - a[1]) * pow(b[0] - a[0], -1, P)) % P
        x = (lam * lam - a[0] - b[0]) % P
        return x, (lam * (a[0] - x) - a[1]) % P
    k, r, q = int(secret_hex, 16), None, G
    if not 0 < k < N:
        raise ValueError('not a secp256k1 node key')
    while k:
        if k & 1: r = add(r, q)
        q, k = add(q, q), k >> 1
    return f'{r[0]:064x}{r[1]:064x}'


def node_ids(generation, n):
    """{i: node id} of the genesis entities 1..n of `generation`, from their validator<i>/ureth-key/p2p-secret."""
    return {i: node_id((Path(generation) / f'validator{i}' / DIR / FILE).read_text().strip()) for i in range(1, n + 1)}


def trusted_peers(ids, i):
    """ureth<i>'s --trusted-peers value: every other genesis execution client by its service name (ristik/bft-core#1362). ureth builds its
    transaction-gossip network with trusted_nodes_only (ristik/ureth#34), so a client without trusted peers has no session at all and a
    transaction stays in the pool it was sent to: it is mined only in a round its own validator leads."""
    return ','.join(f'enode://{ids[j]}@ureth{j}:{P2P_PORT}' for j in sorted(ids) if j != i)


def mount(i):
    """The read-only mount of validator<i>'s key directory into its ureth."""
    return f'./validator{i}/{DIR}:{MOUNT}:ro'


def entrypoint(command):
    """`command` (unicity-reth node ...) behind the preflight: sh -c PREFLIGHT ureth <command...>. The arguments stay a plain list after the 4th word."""
    return ['/bin/sh', '-c', PREFLIGHT, 'ureth', *command]


def new_secret():
    """A fresh node key: 64 lowercase hex digits and no newline (reth parses the whole file as the key)."""
    return f'{1 + secrets.randbelow(N - 1):064x}'


def create(directory, uid=None):
    """Make `directory`/p2p-secret once: the directory 0700, the file 0600 (whatever the umask), owned by `uid` when given. An existing key is refused,
    never replaced: the key is made exactly once per entity."""
    directory = Path(directory)
    directory.mkdir(mode=0o700, exist_ok=True)
    os.chmod(directory, 0o700)
    path = directory / FILE
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, new_secret().encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(path, 0o600)
    if uid is not None:
        for p in (directory, path):
            os.chown(p, uid, uid)
    return path


if __name__ == '__main__':
    if len(sys.argv) != 3 or sys.argv[1] != 'create':
        sys.exit('usage: ureth_key.py create DIR')
    print(create(sys.argv[2]))
