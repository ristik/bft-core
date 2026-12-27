"""Build the B1 admission envelope from checked deployment and qualification inputs."""

import hashlib
import json
from pathlib import Path
import re


MAX_GAS = 24_000_000
MAX_CALLDATA = 393_216
MAX_SIGNED = 524_288
MAX_FRAME = 1_048_576
SCHEMA = 'unicity-nb2-admission-v2'
ORDINARY_CAPACITY = 60_000_000
RETIRED_FIELDS = {'feeEnvelope', 'peakWindowEnvelope', 'blockRate'}
BINDING_FIELDS = frozenset({
    'genesis', 'gammaSha256', 'vaultRuntime', 'verifierRuntime', 'recoveryRuntime', 'recoveryPins',
    'profileSha256', 'blockPolicySha256', 'specification', 'calibrationSha256', 'admissionBoundsSha256',
    'receiptRule', 'emitterDigest', 'walletRevision', 'sealSpacingBlocks', 'receiptCodec', 'authorityCodec',
    'token', 'tokenRuntime', 'ingress',
})
BASE_SPEC = 'docs/design/nb2-continuation-v1.1.md'
HOLDER_SPEC = 'docs/design/nb2-continuation-v1.2-holder-terms.md'


def release_specifications():
    sources = json.loads(Path(__file__).with_name('semantic-profile-sources-tip.json').read_bytes())
    return {path: sources[path] for path in (BASE_SPEC, HOLDER_SPEC)}


def digest(value):
    return '0x' + hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()).hexdigest()


def word(value, width=32):
    return isinstance(value, str) and re.fullmatch(r'0x[0-9a-f]{%d}' % (2 * width), value) and int(value, 16) != 0


def integer(value, low, high=2**53-1):
    return type(value) is int and low <= value <= high


def wei(value, low=0, high=2**256-1):
    return isinstance(value, str) and re.fullmatch(r'0|[1-9][0-9]{0,77}', value) and low <= int(value) <= high


def verify_block_profile(profile_bytes, pinned_sha256):
    if profile_bytes is None or '0x' + hashlib.sha256(profile_bytes).hexdigest() != pinned_sha256:
        raise SystemExit('B1 block profile differs from the pinned generation')
    profile = json.loads(profile_bytes)
    if not isinstance(profile, dict):
        raise SystemExit('invalid B1 block profile')
    capacity, maximum, system, forced = (profile.get(k) for k in ('ordinaryCapacity', 'maxGas', 'systemGas', 'forcedGas'))
    if (not integer(capacity, ORDINARY_CAPACITY, ORDINARY_CAPACITY) or not integer(maximum, 1) or
            not integer(system, 1, maximum) or not integer(forced, 0, maximum - system) or
            maximum - system - forced != capacity):
        raise SystemExit('B1 qualification requires 60000000 ordinary gas capacity in the pinned block profile')


def valid_bounds(bounds, erc20):
    limits = {
        'ordinaryAttempts': (0, 1 if erc20 else 64), 'maxRunCalls': (1, 604),
        'advanceBatch': (3, 64) if erc20 else (1, 1024), 'reserveSegments': (1, 1024),
        'settlementRetries': (0, 64), 'maxCalls': (1, 2**53-1), 'maxReplacementsPerNonce': (0, 64),
    }
    return (isinstance(bounds, dict) and bounds.keys() == limits.keys() | {'assetClass', 'evidenceSha256'} and
            bounds['assetClass'] == ('erc20-exact' if erc20 else 'native-eoa') and word(bounds['evidenceSha256']) and
            all(integer(bounds[key], low, high) for key, (low, high) in limits.items()))


def funding_disabled(value):
    if isinstance(value, dict):
        return all(item is False if key in ('realValueAuthorized', 'fundingQualified') else funding_disabled(item)
                   for key, item in value.items())
    return not isinstance(value, list) or all(funding_disabled(item) for item in value)


def valid_ingress(ingress):
    return (isinstance(ingress, dict) and set(ingress) == {'gas', 'calldataBytes', 'signedBytes', 'peerSignedBytes', 'frameBytes'} and
            integer(ingress['gas'], 21001, MAX_GAS) and integer(ingress['calldataBytes'], 68, MAX_CALLDATA) and
            integer(ingress['signedBytes'], 69, MAX_SIGNED) and integer(ingress['peerSignedBytes'], ingress['signedBytes']) and
            integer(ingress['frameBytes'], 70, MAX_FRAME))


def checked_ranges(rows, ingress):
    if not isinstance(rows, list) or not rows:
        return False
    for row in rows:
        if not isinstance(row, dict) or set(row) != {'minReceiptBytes', 'max', 'execution', 'maxGas', 'maxSignedBytes'}:
            return False
        shape = row['max']
        if (not isinstance(shape, dict) or set(shape) != {'entry', 'operations', 'pages', 'gaps', 'calldataBytes', 'receiptBytes', 'openingBytes'} or
                shape['entry'] not in ('run', 'advanceGaps', 'redeemRecovered') or not integer(shape['operations'], 0, 16) or
                not integer(shape['pages'], 0, 32) or not integer(shape['gaps'], 0, 1024) or not integer(shape['calldataBytes'], 68, ingress['calldataBytes']) or
                not integer(shape['receiptBytes'], 0, 26489) or not integer(shape['openingBytes'], 0, MAX_CALLDATA) or
                not integer(row['minReceiptBytes'], 0, shape['receiptBytes']) or not wei(row['execution'], 1) or
                not wei(row['maxGas'], 21001, ingress['gas']) or not integer(row['maxSignedBytes'], 69, ingress['signedBytes'])):
            return False
    return True


def checked_ordinary(rows, ingress):
    return isinstance(rows, list) and all(isinstance(row, dict) and
        set(row) == {'maxEvidenceBytes', 'maxOperations', 'maxGaps', 'execution', 'maxGas', 'maxSignedBytes'} and
        integer(row['maxEvidenceBytes'], 1, ingress['calldataBytes']) and integer(row['maxOperations'], 1, 604) and
        wei(row['maxGaps'], 0, 1024) and wei(row['execution'], 1) and wei(row['maxGas'], 21001, ingress['gas']) and
        integer(row['maxSignedBytes'], 69, ingress['signedBytes']) for row in rows)


def binding_of(*, genesis, gamma, vault_runtime, verifier_runtime, recovery_runtime, recovery_pins, profile,
               block_policy, receipt_rule, emitter_digest, wallet_revision, seal_spacing_blocks, ingress, ranges, ordinary,
               token=None, token_runtime=None):
    return {
        'genesis': genesis, 'gammaSha256': '0x' + hashlib.sha256(bytes.fromhex(gamma.removeprefix('0x'))).hexdigest(),
        'vaultRuntime': vault_runtime, 'verifierRuntime': verifier_runtime, 'recoveryRuntime': recovery_runtime,
        'recoveryPins': recovery_pins, 'profileSha256': profile, 'blockPolicySha256': block_policy,
        'specification': release_specifications(),
        'calibrationSha256': digest({'ranges': ranges, 'ordinaryRanges': ordinary}),
        'receiptRule': receipt_rule, 'emitterDigest': emitter_digest, 'walletRevision': wallet_revision,
        'sealSpacingBlocks': seal_spacing_blocks,
        'receiptCodec': 'cancun-protected-4083', 'authorityCodec': 'b1-16-128-65-256-32',
        'token': token, 'tokenRuntime': token_runtime, 'ingress': ingress,
    }


def covers_required_shapes(rows, batch):
    start = False
    resume = False
    advances, settles = set(), set()
    for row in rows:
        shape = row['max']
        if shape['entry'] == 'run' and shape['operations'] == 1:
            start |= row['minReceiptBytes'] == 0
            resume |= row['minReceiptBytes'] <= 1 and shape['receiptBytes'] == 26489
        if row['minReceiptBytes'] <= 1 and shape['receiptBytes'] == 26489:
            if shape['entry'] == 'advanceGaps':
                advances.add(shape['gaps'])
            elif shape['entry'] == 'redeemRecovered':
                settles.add(shape['gaps'])
    return start and resume and set(range(1, batch + 1)).issubset(advances) and set(range(batch)).issubset(settles)


def execution_bound(work):
    """Successful path gas, with cold cost, peak memory and EIP-150 child forwarding."""
    if not isinstance(work, dict) or set(work) != {'ownGas', 'coldGas', 'memoryWords', 'calls'}:
        return None
    if not all(integer(work[k], 0) for k in ('ownGas', 'coldGas')) or not integer(work['memoryWords'], 0, MAX_FRAME // 32) or not isinstance(work['calls'], list):
        return None
    words = work['memoryWords']
    gas = work['ownGas'] + work['coldGas'] + 3 * words + words * words // 512
    for call in work['calls']:
        if (not isinstance(call, dict) or set(call) != {'overheadGas', 'childGas', 'afterGas', 'peakFrameMemoryWords'} or
                not all(integer(v, 0) for v in call.values()) or call['peakFrameMemoryWords'] > MAX_FRAME // 32):
            return None
        child = call['childGas']
        # Reserve enough to forward child gas and also pay work after it returns.
        gas += call['overheadGas'] + (64 * child + 62) // 63 + call['afterGas']
    return gas


def checked_execution(rows, work):
    return isinstance(work, list) and len(rows) == len(work) and all(
        execution_bound(path) == int(row['execution']) for row, path in zip(rows, work))


def build(binding, qualification, *, ranges, ordinary, protected):
    """Publish bounds only when a reviewed binding covers the exact graph and calibration."""
    bounds = None
    if qualification is not None:
        if (not isinstance(qualification, dict) or set(qualification) != {
                'binding', 'bounds', 'ranges', 'ordinaryRanges', 'runAndGapWork', 'ordinaryWork'}):
            raise SystemExit('invalid B1 qualification fields')
        bounds = qualification['bounds']
    binding = {**binding, 'admissionBoundsSha256': digest(bounds)}
    if qualification is not None:
        erc20 = binding['token'] is not None
        if not protected or digest(qualification['binding']) != digest(binding):
            raise SystemExit('B1 qualification is for another graph or lacks genesis receipt protection')
        if (not all(word(binding[k]) for k in ('genesis', 'gammaSha256', 'vaultRuntime', 'verifierRuntime', 'recoveryRuntime', 'recoveryPins',
                                                'profileSha256', 'blockPolicySha256', 'receiptRule', 'emitterDigest')) or
                not re.fullmatch(r'[0-9a-f]{40}', binding['walletRevision'] or '') or
                (erc20 and not (word(binding['token'], 20) and word(binding['tokenRuntime'])))):
            raise SystemExit('B1 qualification is missing deployment pins')
        if (not valid_bounds(bounds, erc20) or not valid_ingress(binding['ingress']) or not checked_ranges(ranges, binding['ingress']) or
                not checked_ordinary(ordinary, binding['ingress']) or not covers_required_shapes(ranges, bounds['advanceBatch']) or
                not checked_execution(ranges, qualification['runAndGapWork']) or not checked_execution(ordinary, qualification['ordinaryWork']) or
                (erc20 and bool(ordinary) != bool(bounds['ordinaryAttempts'])) or
                (bounds['ordinaryAttempts'] and not ordinary)):
            raise SystemExit('B1 qualification has missing or unsupported admission or call bounds')
    return {'schema': SCHEMA, 'qualification': 'qualified' if qualification is not None else 'unqualified',
            'binding': binding, 'bounds': bounds}
