"""Check the rehearsal calls offline against a built vr-contracts checkout."""
import ast
import json
from pathlib import Path
import subprocess
import sys

from pos_sample import POOL_VIEWS, SELECTORS
from vr_contracts import SEAL_REGISTRY, VR_REGISTRY

HERE = Path(__file__).resolve().parent
# VR's fallback goes through governance and VRViews to the quality facets.
ROLES = {
    SEAL_REGISTRY: ('SealRegistry',),
    VR_REGISTRY: ('ValidatorRegistryPos', 'VRViews', 'QualityHistoryFacet', 'QualityQueueFacet'),
    'custody': ('StakeCustody',),
    'election': ('ElectionPolicy',),
    'rewardPool': ('RewardPool',),
    'evidence': ('Evidence',),
}


def methods(contracts):
    if SEAL_REGISTRY != f'0x{(0xff << 152) | 2:040x}' or VR_REGISTRY != f'0x{(0xff << 152) | 3:040x}':
        raise ValueError('the registry addresses differ from the governed genesis')
    pin = json.loads((HERE / 'pins.json').read_text())['vr-contracts']
    head = subprocess.check_output(['git', '-C', contracts, 'rev-parse', 'HEAD'], text=True).strip()
    if head != pin:
        raise ValueError(f'expected vr-contracts {pin}, got {head}')
    result = {}
    for address, names in ROLES.items():
        result[address] = {}
        for name in names:
            artifact, = (contracts / 'out').glob(f'*.sol/{name}.json')
            result[address].update(json.loads(artifact.read_bytes())['methodIdentifiers'])
    return result


def target(node):
    if isinstance(node, ast.Subscript):
        return ast.literal_eval(node.slice)
    if isinstance(node, ast.Attribute):
        return node.attr
    return {'SEAL_REGISTRY': SEAL_REGISTRY, 'VR_REGISTRY': VR_REGISTRY, 'vr_addr': VR_REGISTRY,
            'pool': 'rewardPool'}.get(node.id, node.id)


def queries(path):
    # Read the address and the signature together at each call site. Cast's
    # decoding suffix is separate from the function selector.
    tree = ast.parse(path.read_text())
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call):
            continue
        name = call.func.attr if isinstance(call.func, ast.Attribute) else getattr(call.func, 'id', '')
        if name in ('view', 'view_text', 'word', 'read', 'call', 'call_at', 'expect_reverts',
                    'address', 'reverts') and len(call.args) >= 2:
            if name == 'call' and isinstance(call.func, ast.Attribute):
                continue  # JSON-RPC, handled below for eth_call
            index = {'call_at': 1, 'reverts': 1, 'expect_reverts': 3}.get(name, 0)
            if path.stem == 'pos_sample' and name == 'view':
                index = 1
            address, signature = call.args[index:index+2]
            if isinstance(signature, ast.Starred):
                continue  # the evidence call, compared with the submitter's own transaction
            if isinstance(signature, ast.Name):
                if signature.id == 'key':  # the pool books
                    for key in POOL_VIEWS:
                        yield call.lineno, target(address), key + '()'
                    continue
                if signature.id == 'request':
                    signature = ast.Constant('requestRetirement(uint64)')
                else:
                    continue  # forwarding an argument to the RPC helper
            text = ast.literal_eval(signature)
            if path.stem == 'pos_sample':
                text += '()'
            yield call.lineno, target(address), text.split(')(')[0].rstrip(')') + ')'
        elif name in ('call', 'ureth', 'rpc') and any(isinstance(arg, ast.Constant) and arg.value == 'eth_call'
                                                       for arg in call.args):
            args = call.args[-1]
            if not isinstance(args, ast.List) or not isinstance(args.elts[0], ast.Dict):
                continue
            request = dict(zip(map(ast.literal_eval, args.elts[0].keys), args.elts[0].values))
            data = request['data']
            if isinstance(data, ast.Call) and isinstance(data.args[1], ast.Constant):
                yield call.lineno, target(request['to']), ast.literal_eval(data.args[1])
            elif isinstance(data, ast.Constant):
                yield call.lineno, target(request['to']), data.value


def sources():
    names = ('rehearse', 'pos_sample', 'governed_join', 'governed_rehearsal', 'governed_outages', 'governed_penalties', 'governed_lost_members',
             'pos_owner', 'recovery_election')
    return [HERE / (name + '.py') for name in names] + sorted(HERE.glob('vr_*.py'))


def check(contracts):
    abi = methods(contracts)
    count = 0
    for path in sources():
        for line, address, signature in queries(path):
            if signature == 'parkedUntil(uint64)' and path.stem in ('vr_reject', 'vr_pop_miss'):
                # Both legacy stages refuse governed elections before any call.
                continue
            methods_at = abi[address]
            if signature.startswith('0x'):
                valid = signature[2:] in methods_at.values()
            else:
                valid = signature in methods_at
                if path.stem == 'pos_sample' and valid:
                    valid = SELECTORS[signature[:-2]] == '0x' + methods_at[signature]
            if not valid:
                raise ValueError(f'{path.name}:{line}: {signature} at {address} is absent from the pinned ABI')
            count += 1
    print(f'{count} rehearsal calls match the pinned ABIs')


if __name__ == '__main__':
    check(Path(sys.argv[1]))
