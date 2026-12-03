"""Build B1 wallet admission envelopes from the checked release and qualification inputs."""

import hashlib
import json
from pathlib import Path
import re


MAX_GAS = 24_000_000
MAX_CALLDATA = 393_216
MAX_SIGNED = 524_288
MAX_FRAME = 1_048_576
MAX_BASE_FEE = 2**62
D2_DENOMINATOR = 8
D2_ORDINARY_CAPACITY = 60_000_000
D2_BASE_FEE_CEILING = 2_000_000
BASE_SPEC = 'docs/design/nb2-continuation-v1.1.md'
HOLDER_SPEC = 'docs/design/nb2-continuation-v1.1-holder-commitment.md'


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


def arrival(bound):
    return isinstance(bound, dict) and integer(bound.get('burst'), 0) and integer(bound.get('periodMs'), 1) and integer(bound.get('perPeriod'), 0)


def verify_d2_profile(profile_bytes, pinned_sha256):
    """Verify the B1 profile bytes used to derive the D2 gas target."""
    if profile_bytes is None or hashlib.sha256(profile_bytes).hexdigest() != pinned_sha256:
        raise SystemExit('D2 block profile differs from the pinned generation')
    profile = json.loads(profile_bytes)
    if not isinstance(profile, dict) or not integer(profile.get('ordinaryCapacity'), D2_ORDINARY_CAPACITY, D2_ORDINARY_CAPACITY):
        raise SystemExit('D2 qualification requires 60000000 ordinary gas capacity in the pinned block profile')


def valid_deployment_fee(fee):
    """Bound each child using the maximum total ordinary gas of its parent."""
    ref = fee.get('erc20Reference')
    if not isinstance(ref, dict) or not word(ref.get('blockHash')):
        return False
    block, end, capacity = (ref.get(k) for k in ('block', 'throughBlock', 'ordinaryGasCapacity'))
    erc20 = fee['assetClass'] == 'erc20-exact'
    if (not integer(block, 0) or not integer(end, block + (1579 if erc20 else 1)) or end - block > 100_000 or
            not integer(capacity, D2_ORDINARY_CAPACITY, D2_ORDINARY_CAPACITY) or not isinstance(ref.get('d2'), list) or not ref['d2'] or
            not wei(ref.get('baseFeeWei'), 1, int(fee['baseFeeCeilingWei'])) or
            not wei(ref.get('liveFeeWei')) or not wei(ref.get('liveTipWei'))):
        return False
    ceiling, tip = int(fee['baseFeeCeilingWei']), int(fee['inclusionTipWei'])
    live_fee, live_tip = int(ref['liveFeeWei']), int(ref['liveTipWei'])
    count = fee['maxReplacementsPerNonce']
    if bool(live_fee) != bool(live_tip) or live_tip > live_fee or (live_fee and count == 0):
        return False
    base, target = int(ref['baseFeeWei']), capacity // 2
    for row in ref['d2']:
        if (not isinstance(row, dict) or not integer(row.get('throughBlock'), block + 1, end) or
                not integer(row.get('maxOrdinaryGas'), 0, capacity) or
                not integer(row.get('denominator'), D2_DENOMINATOR, D2_DENOMINATOR) or
                not wei(row.get('floorWei'), 1, ceiling)):
            return False
        floor = int(row['floorWei'])
        excess = row['maxOrdinaryGas'] - target
        for _ in range(block, row['throughBlock']):
            if excess > 0:
                base += max(1, base * excess // (target * D2_DENOMINATOR))
            base = min(MAX_BASE_FEE, max(base, floor))
            if base > ceiling:
                return False
        block = row['throughBlock']
    if block != end:
        return False
    maximum = max(ceiling + tip, live_fee)
    maximum_tip = max(tip, live_tip)
    for _ in range(count):
        maximum += maximum // 10 + 1
        maximum_tip += maximum_tip // 10 + 1
        if maximum_tip + ceiling > maximum:
            return False
    return maximum < 2**256 and int(fee['replacementFeeCapWei']) == (maximum if count else 0)


def valid_fee(fee, asset):
    return (isinstance(fee, dict) and word(fee.get('evidenceSha256')) and fee.get('assetClass') == asset and
            wei(fee.get('inclusionTipWei'), 1) and wei(fee.get('replacementFeeCapWei')) and integer(fee.get('maxReplacementsPerNonce'), 0, 64) and
            integer(fee.get('maxCalls'), 1) and integer(fee.get('maxBlocks'), 1, 100000) and integer(fee.get('maxTimeMs'), 1) and
            arrival(fee.get('maxBlocksInWindow')) and integer(fee.get('ordinaryAttempts'), 0) and
            ((fee.get('baseFeeRule') == 'd2-protocol-maximum' and fee.get('baseFeeCeilingWei') == str(MAX_BASE_FEE)) or
             (fee.get('baseFeeRule') == 'd2-deployment-bound' and wei(fee.get('baseFeeCeilingWei'), 1, D2_BASE_FEE_CEILING)
              and valid_deployment_fee(fee))))


def valid_peak(peak, erc20):
    return (isinstance(peak, dict) and word(peak.get('evidenceSha256')) and
            all(integer(peak.get(k), 1) for k in ('holderWindowMs', 'observationAgeMs', 'serviceHorizonMs', 'burnMs', 'runMs', 'advanceMs', 'finalMs')) and
            all(integer(peak.get(k), 0) for k in ('restoreMs', 'importMs', 'ordinaryMs', 'refreshMs')) and arrival(peak.get('arrivals')) and
            integer(peak.get('maxRunCalls'), 1, 32 if erc20 else 604) and integer(peak.get('advanceBatch'), 3 if erc20 else 1, 3 if erc20 else 1024))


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


def build(binding, qualification, *, ranges, ordinary, protected, measurements=None):
    """Only a reviewed, exact-graph qualification may supply non-null limits. Samples remain observational."""
    erc20 = binding['token'] is not None
    fee_bounds = peak_bounds = None
    if qualification is not None:
        if not isinstance(qualification, dict) or not protected or digest(qualification.get('binding')) != digest(binding):
            raise SystemExit('B1 qualification is for another graph or lacks genesis receipt protection')
        if (not all(word(binding[k]) for k in ('genesis', 'gammaSha256', 'vaultRuntime', 'verifierRuntime', 'recoveryRuntime', 'recoveryPins',
                                                'profileSha256', 'blockPolicySha256', 'receiptRule', 'emitterDigest')) or
                not re.fullmatch(r'[0-9a-f]{40}', binding['walletRevision'] or '') or
                (erc20 and not (word(binding['token'], 20) and word(binding['tokenRuntime'])))):
            raise SystemExit('B1 qualification is missing deployment pins')
        fee_bounds, peak_bounds = qualification.get('fee'), qualification.get('peak')
        if (not valid_fee(fee_bounds, 'erc20-exact' if erc20 else 'native-eoa') or not valid_peak(peak_bounds, erc20) or
                not checked_ranges(ranges, binding['ingress']) or not checked_ordinary(ordinary, binding['ingress']) or
                not covers_required_shapes(ranges, peak_bounds['advanceBatch']) or
                not checked_execution(ranges, qualification.get('runAndGapWork')) or not checked_execution(ordinary, qualification.get('ordinaryWork')) or
                (erc20 and (fee_bounds['ordinaryAttempts'] != 0 or ordinary)) or (fee_bounds['ordinaryAttempts'] and not ordinary)):
            raise SystemExit('B1 qualification has missing or unsupported call, fee or service bounds')
        if fee_bounds['baseFeeRule'] == 'd2-deployment-bound':
            binding = {**binding, 'admissionBoundsSha256': digest({'fee': fee_bounds, 'peak': peak_bounds})}
    status = 'qualified' if qualification is not None else 'unqualified'
    fee = {'schema': 'unicity-nb2-fee-v1', 'qualification': status, 'binding': binding, 'bounds': fee_bounds}
    peak = {'schema': 'unicity-nb2-peak-v1', 'qualification': status, 'binding': binding, 'bounds': peak_bounds,
            'measurements': measurements}
    return fee, peak
