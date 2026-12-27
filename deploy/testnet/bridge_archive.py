"""Check a restored bridge follower without registering it or changing the committee."""
import hashlib
import json
import os
import re
import subprocess

import governed_rehearsal
import vr_late_joiner


def history(archive):
    """Hash the whole v2 packed record, including the block, receipt list and both UC/TR pairs.

    The canonical archive request ends in the block hash. Its SHA-256 names the file.
    """
    result = {}
    for path in sorted(archive.glob('records/*/v2-*')):
        if not re.fullmatch(r'v2-[0-9a-f]{64}', path.name):
            continue  # only base records, not alternative representations
        packed = path.read_bytes()
        manifest = packed[12:12 + int.from_bytes(packed[8:12], 'big')]
        request = manifest[12:12 + int.from_bytes(manifest[8:12], 'big')]
        if (packed[:8] != b'ARCHPAK1' or manifest[:8] != b'ARCHIVE2' or len(request) < 32
                or hashlib.sha256(manifest[:-32]).digest() != manifest[-32:]
                or path.name != 'v2-' + hashlib.sha256(request).hexdigest()
                or b'consensus-receipts-v2' not in manifest or len(packed) <= len(manifest) + 12):
            raise ValueError(f'invalid packed v2 history at {path.name}')
        block = '0x' + request[-32:].hex()
        if block in result:
            raise ValueError(f'duplicate certified record for {block}')
        result[block] = hashlib.sha256(packed).hexdigest()
    return result


def compare(source, restored):
    if not source:
        raise ValueError('empty source archive')
    for block, digest in source.items():
        if restored.get(block) != digest:
            raise ValueError(f'missing or changed certified record for {block}')


def trust_history(r, index, epoch):
    """Export the stopped shard's own entry store and authenticate it against the genesis pin."""
    pin = r.manifest['utb']['genesis_id']
    store = r.gen / f'validator{index}' / 'evm' / 'utb-entries.db'
    output = r.evidence / f'shard{index}-trust.cbor'
    r.expect(store.is_file(), f'shard {index} has a finalized trust store')
    subprocess.run([str(r.ubft), 'trust-base', 'utb-export', '--utb-genesis', str(r.gen / 'network/utb-genesis.cbor'),
                    '--utb-genesis-id', pin, '--utb-entries-db', str(store), '--out', str(output)],
                   check=True, timeout=60, capture_output=True)
    # Verify both bundles separately. The signed bytes can differ when a different quorum
    # signed the same entry. Compare just the authenticated epoch and EntryID pairs.
    tool = os.environ.get('BRIDGE_HISTORY_TOOL', '/tmp/tn-bridge-history')
    result = subprocess.run([tool, pin, str(output)], check=True, timeout=60, capture_output=True)
    ids = json.loads(result.stdout)
    first = r.utb_genesis_epoch()
    r.expect(set(ids) == {str(e) for e in range(first, epoch + 1)},
             f'shard {index} verifies the full signed history', f'expected epochs {first}..{epoch}, got {list(ids)}')
    return ids


def run(r):
    governed_rehearsal.require_bridge(r)
    source = r.gen / 'validator1' / 'archive'
    before = history(source)
    r.expect(before, 'the source serves receipt-complete records before restore')
    index, epoch = vr_late_joiner.vr_late_joiner(r, archive_only=True)
    restored = r.gen / f'validator{index}' / 'archive'
    receipt = r.funder_send('0x' + '22' * 20, 1)
    block = receipt['blockHash'].lower()

    def continued():
        original, copy = history(source), history(restored)
        if block in original and block in copy and before.keys() <= copy.keys():
            return original, copy

    original, copy = r.wait('both archives serve the newly certified paid block and the pre-restore history',
                            continued, 180, every=3)
    compare(before, original)
    compare(before, copy)
    compare({block: original[block]}, copy)
    r.expect(block not in before, 'a new receipt-complete block extends the restored history', block)
    r.say(f'  {len(before)} certified records and the new paid block agree byte for byte')
    services = ['shard1', f'shard{index}']
    r.compose('stop', *services)
    try:
        trust = trust_history(r, 1, epoch)
        restored_trust = trust_history(r, index, epoch)
        r.expect(trust == restored_trust, 'the restored signed trust history has the same epochs and EntryIDs')
    finally:
        r.compose('start', *services)
    (r.evidence / 'archive-continuity.json').write_text(json.dumps({
        'epoch': epoch, 'restored': index, 'records': before, 'newBlock': block, 'newDigest': copy[block],
        'transaction': receipt['transactionHash'], 'trustEntryIDs': trust,
    }, indent=2))
