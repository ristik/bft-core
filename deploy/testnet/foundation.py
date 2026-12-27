#!/usr/bin/env python3
"""One-person Foundation rehearsal for a private testnet. Requires ubft on PATH."""

import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time


LABEL = 'testnet only, all five keys held by one person'
ADDRESS = re.compile(r'0x[0-9a-fA-F]{40}')


def write(path, data):
    with path.open('x') as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


def run(*args):
    result = subprocess.run(['ubft', 'governance', *map(str, args)], capture_output=True,
                            text=True, timeout=180, stdin=subprocess.DEVNULL)
    if result.returncode:
        # Never forward a key command's diagnostics.
        if args[0] == 'init-signer':
            raise ValueError('ubft could not create the signer')
        raise ValueError('ubft refused the operation. Check the chain, proposal and saved files.')
    return result.stdout


def init(directory):
    directory = directory.expanduser().resolve()
    for parent in directory.parents:
        if (parent / '.git').exists() or (parent / '.git').is_symlink():
            raise ValueError('choose a directory outside every git work tree')
    directory.mkdir(mode=0o700)
    write(directory / 'README.txt', LABEL + '\n')
    addresses = []
    for slot in range(1, 6):
        key = directory / f'signer-{slot}.key'
        output = run('init-signer', '--key', key)
        matches = re.findall(r'^signer address (0x[0-9a-fA-F]{40})$', output, re.MULTILINE)
        if len(matches) != 1 or key.is_symlink() or key.stat().st_mode & 0o777 != 0o600:
            raise ValueError('invalid signer output or permissions')
        addresses.append(matches[0].lower())
    if len(set(addresses)) != 5 or '0x' + '0' * 40 in addresses:
        raise ValueError('expected five distinct nonzero addresses')
    write(directory / 'signers.txt', ','.join(sorted(addresses)) + '\n')
    write(directory / 'slots.json', json.dumps(addresses) + '\n')
    print(*sorted(addresses), sep='\n')


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    create = sub.add_parser('init', help='create five testnet keys in a new private directory')
    create.add_argument('directory', type=Path)
    args = parser.parse_args()
    if args.command == 'init':
        init(args.directory)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        sys.exit(str(exc))

