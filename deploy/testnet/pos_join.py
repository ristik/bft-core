"""Wallet helpers used by the governed joiner rehearsals."""
import re


def joiner_file(owner_key, root_key, withdrawal, payee, root_node_id, evm_node_id, expiry=2 ** 62):
    """The identity file `pos-relayer tx join` takes. No evmKey: the signing authority holds it (--evm-authority-socket)."""
    return {'ownerKey': owner_key, 'rootKey': root_key, 'withdrawal': withdrawal, 'payee': payee, 'rootNodeId': root_node_id, 'evmNodeId': evm_node_id, 'expiry': expiry}


def new_wallet(r):
    """{'address', 'private_key'} of a fresh key. `cast wallet new` prints them as text ("Address: 0x..", "Private key: 0x..") and, with --json, as an object or a list
    of objects whose key names differ between Foundry versions: the 20-byte and the 32-byte hex strings are read from whatever it prints."""
    text = r.cast_run('wallet', 'new', '--json')
    address = re.search(r'0x[0-9a-fA-F]{40}(?![0-9a-fA-F])', text)
    key = re.search(r'0x[0-9a-fA-F]{64}(?![0-9a-fA-F])', text)
    if not address or not key:
        raise RuntimeError('cast wallet new printed no address and private key')
    return {'address': address.group(0), 'private_key': key.group(0)}
