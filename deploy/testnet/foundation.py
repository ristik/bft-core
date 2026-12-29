#!/usr/bin/env python3
"""One-person Foundation rehearsal for a private testnet. Requires ubft on PATH."""

import argparse
from decimal import Decimal
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time


LABEL = 'testnet only, all five keys held by one person'
ADDRESS = re.compile(r'0x[0-9a-fA-F]{40}')
UBFT_REQUIRED = 'Install the matching ubft with governance list --json and put it on PATH.'
TIMING = ('root-round', 'early-end', 'block-interval', 't2')


def write(path, data):
    with path.open('x') as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


def run(*args):
    # Rate limiting can interrupt a burst of pinned reads. Only retry
    # operations that cannot send a transaction or replace an existing file.
    retryable = args[0] in ('list', 'sign', 'aggregate', 'propose') or args[:2] in (
        ('signers', 'propose'), ('signers', 'approve'))
    for attempt in range(4):
        try:
            result = subprocess.run(['ubft', 'governance', *map(str, args)], capture_output=True,
                                    text=True, timeout=180, stdin=subprocess.DEVNULL)
        except FileNotFoundError:
            raise ValueError(UBFT_REQUIRED) from None
        if not result.returncode or not retryable or '429' not in result.stderr or attempt == 3:
            break
        if '--out' in args and Path(args[args.index('--out') + 1]).exists():
            break
        time.sleep(2 ** attempt)
    if result.returncode:
        # Never forward a key command's diagnostics.
        if args[0] == 'init-signer':
            raise ValueError('ubft could not create the signer')
        # Report only fixed diagnostic categories. Child output can contain private material.
        output = result.stdout + result.stderr
        if args[0] == 'list' and ('unknown flag: --json' in output or 'unknown command' in output):
            raise ValueError(UBFT_REQUIRED)
        if args[:2] == ('propose', 'parameters'):
            # Only the builder's numeric step suggestions may reach the operator.
            for line in result.stderr.splitlines():
                if re.fullmatch(r'  \d+: --root-round \d+ms --early-end \d+ms --block-interval \d+ms --t2 \d+ms', line):
                    print(line, file=sys.stderr)
        reason = next((name for name in ('TooManyPending', 'NotInCommittee', 'TooManyForceRemoves', 'RemovalPending',
                      'DelayNotElapsed', 'StakeValues', 'PreconditionFailed', 'the roots would refuse', 'NotCancellable', 'StaleNonce', 'propose again',
                      'insufficient funds', 'nonce too low', '429', 'timed out', 'timeout')
                       if name.lower() in output.lower()), 'check the chain, proposal and saved files')
        if reason == 'StakeValues':
            reason += (' (use whole vote units, a minimum of at least 10 units and a voting limit '
                       'between the minimum and 4096 units)')
        raise ValueError(f'ubft governance {args[0]} refused: {reason}')
    if args[:2] in (('propose', 'parameters'), ('propose', 'stake-values')):
        return result.stderr + result.stdout
    return result.stdout


def init(directory):
    directory = directory.expanduser().resolve()
    for parent in directory.parents:
        if (parent / '.git').exists() or (parent / '.git').is_symlink():
            raise ValueError('choose a directory outside every git work tree')
    if not shutil.which('ubft'):
        raise ValueError(UBFT_REQUIRED)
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


def read(path):
    return json.loads(path.read_text())


def addresses(directory):
    if directory.is_symlink() or directory.stat().st_mode & 0o777 != 0o700:
        raise ValueError('expected a private Foundation directory')
    if (directory / 'README.txt').read_text().strip() != LABEL:
        raise ValueError('expected the one-person testnet label')
    slots = read(directory / 'slots.json')
    if (len(slots) != 5 or len(set(slots)) != 5 or not all(ADDRESS.fullmatch(a) for a in slots)
            or sorted(slots) != (directory / 'signers.txt').read_text().strip().split(',')):
        raise ValueError('invalid signer set')
    return slots


def pin(args):
    deployment_path = getattr(args, 'deployment', None)
    if args.manifest:
        if args.chain_id or args.registry or args.multisig or deployment_path:
            raise ValueError('use a manifest or all three explicit pins')
        manifest = read(args.manifest)
        pos = manifest['pos']
        if pos['profile'] != 'vr-pos16' or pos['governor_threshold'] != 3:
            raise ValueError('expected governed testnet genesis')
        path = args.manifest.parent / 'deployment.json'
        if not path.exists():
            path = args.manifest.parent / 'network' / 'deployment.json'
        deployment = read(path)
        deployment_path = path
        if deployment['registry'].lower() != pos['registry'].lower():
            raise ValueError('registry mismatch in release')
        args.chain_id, args.registry, args.multisig = manifest['chain_id'], pos['registry'], deployment['governor']
    if not args.chain_id or not all(ADDRESS.fullmatch(a or '') for a in (args.registry, args.multisig)):
        raise ValueError('supply --manifest or --chain-id, --registry and --multisig')
    return ['--rpc', args.rpc, '--registry', args.registry, '--expect-chain-id', str(args.chain_id),
            '--expect-multisig', args.multisig] + (['--deployment', deployment_path] if deployment_path else [])


def live(args, *extra):
    try:
        state = json.loads(run('list', '--json', *args.pins, *extra))
    except json.JSONDecodeError:
        raise ValueError(UBFT_REQUIRED) from None
    if (state['chainId'] != args.chain_id or state['registry'].lower() != args.registry.lower()
            or state['config']['Governor'].lower() != args.multisig.lower()):
        raise ValueError('chain, registry or multisig mismatch')
    return state


def signer_set(state):
    return sorted(a.lower() for a in state['signers'])


def remaining(state, progress, seconds):
    clock = state['clock']
    return max(0, progress - clock['Progress']), max(0, seconds - clock['UcTime'])


def show(state):
    cfg = state['config']
    print('chain', state['chainId'], 'registry', state['registry'], 'multisig', cfg['Governor'])
    print('signers', *state['signers'], 'nonce', state['nonce'])
    print('progress', state['clock']['Progress'], 'UC time', state['clock']['UcTime'],
          'root epoch', cfg['KnownRootEpoch'], 'EVM block', int(state['block'], 16))
    print('committee', *state['committee'], 'limits', cfg['NMin'], cfg['NTarget'], cfg['NMax'])
    print('fees', cfg['FeesCurrent'], 'effective block', cfg['FeesEffectiveBlock'])
    if int(state['block'], 16) < cfg['FeesEffectiveBlock']:
        print('in force now', cfg['FeesPrevious'])
    print('governance delays', cfg['DelayRounds'], 'progress units and', cfg['DelaySeconds'], 'UC seconds')
    if (record := state['timing'])['Version']:
        print('timing in ms', *(f'{k} {v}' for k, v in zip(TIMING, timing_values(record))),
              f"since block {record['FirstBlock']}" if record['ChangeId'] else 'since genesis')
    if stakes := state.get('stakeValues'):
        print('stake values in UCT', 'minimum bond', uct(stakes['MinBond']), 'voting limit', uct(stakes['VotingLimit']),
              'bond unit', uct(stakes['BondUnit']))
    if reward := state.get('reward'):
        rate, pool, p = reward['Rate'], reward['Available'], reward['Pending']
        print('GovernanceParams', reward['Policy'], 'policy', reward['ID'], 'reward', uct(rate),
              'UCT per 1,000 seconds, pool', uct(pool), 'UCT, lasts', pool * 1000 // rate if rate else 'indefinitely',
              'seconds at this rate')
        if p['State']:
            print('reward-' + str(p['Nonce']), ('Queued', 'Scheduled')[p['State'] - 1], uct(rate), '->',
                  uct(p['Rate']), 'UCT per 1,000 seconds, remaining progress and seconds',
                  *remaining(state, p['Progress'], p['Time']))
    for activation in state['activations']:
        print('rule', bytes(activation['RuleId']).hex(), 'epoch', activation['RootEpoch'],
              'not before UC time', activation['NotBeforeUcTime'], 'state', activation['State'])
    if state['nextSigners']:
        print('staged', *state['nextSigners'], 'remaining progress and seconds',
              *remaining(state, state['signerProgress'], state['signerTime']))
    for change in state['changes']:
        print(change['ID'], change['State'], change['Description'], 'remaining progress and seconds',
              *remaining(state, change['NotBeforeProgress'], change['NotBeforeTime']))


def funded_key(rpc, directory, slots):
    import urllib.request
    for slot, address in enumerate(slots, 1):
        request = urllib.request.Request(rpc, headers={'Content-Type': 'application/json'},
            data=json.dumps(dict(jsonrpc='2.0', id=1, method='eth_getBalance', params=[address, 'latest'])).encode())
        with urllib.request.urlopen(request, timeout=15) as result:
            if int(json.load(result)['result'], 16):
                return directory / f'signer-{slot}.key'
    raise ValueError(f'Fund {slots[0]} for transaction fees before continuing.')


def sender(args, state, *, approval=True):
    slots = addresses(args.directory)
    if approval and sorted(slots) != signer_set(state):
        raise ValueError('local signer set differs from the active Foundation')
    return funded_key(args.rpc, args.directory, slots)


def verify_proposal(args, p):
    if (p['chainId'] != args.chain_id or p['registry'].lower() != args.registry.lower()
            or p['multisig'].lower() != args.multisig.lower()):
        raise ValueError('proposal pin mismatch')


def approve(args, path, state, rotation):
    proposal = path / 'proposal.json'
    p = read(proposal)
    verify_proposal(args, p)
    if p['nonce'] != state['nonce']:
        raise ValueError('stale proposal nonce')
    payer = sender(args, state)
    approvals = []
    for slot in range(1, 4):
        out = path / f'approval-{slot}.json'
        if not out.exists():
            command = ['signers', 'approve', '--multisig', args.multisig] if rotation else ['sign']
            run(*command, *args.pins, '--chain-id', args.chain_id, '--proposal', proposal,
                '--signer-key', args.directory / f'signer-{slot}.key', '--out', out)
        approvals.extend(['--approval', out])
    bundle = path / 'bundle.json'
    if not bundle.exists():
        run('aggregate', *args.pins, '--proposal', proposal, *approvals, '--out', bundle)
    if read(bundle)['proposal'] != p:
        raise ValueError('bundle differs from the reviewed proposal')
    if rotation:
        run('signers', 'stage', *args.pins, '--bundle', bundle, '--sender-key', payer, '--data-dir', path)
    else:
        run('execute', *args.pins, '--bundle', bundle, '--sender-key', payer)


def wait_delay(state, progress, seconds):
    left = remaining(state, progress, seconds)
    print('executable at progress', progress, 'and UC time', seconds, 'remaining', *left, flush=True)
    return not any(left)


def timing_values(record):
    return [record['Timing'][k] for k in ('RootRound', 'EarlyEnd', 'BlockInterval', 'T2')]


def verify_effect(state, plan, change):
    cfg = state['config']
    values = plan['values']
    if plan['kind'] == 'parameters':
        record = state['timing']
        if record['ChangeId'] > change['ID']:
            return True  # a later record is in force already
        if record['ChangeId'] != change['ID'] or timing_values(record) != values:
            raise ValueError('chain effect differs from the proposal')
        return int(state['block'], 16) >= record['FirstBlock']
    if plan['kind'] == 'stake-values':
        actual = [state['stakeValues'][k] for k in ('MinBond', 'VotingLimit')]
    elif plan['kind'] == 'committee-limits':
        actual = [cfg[k] for k in ('NMin', 'NTarget', 'NMax')]
    elif plan['kind'] == 'fee-params':
        fees = cfg['FeesCurrent']
        actual = [fees['BaseFeeFloor'], fees['ChangeDenominator'], fees['FeeCollector'].lower()]
        if int(state['block'], 16) < cfg['FeesEffectiveBlock']:
            return False
    elif plan['kind'] == 'force-remove':
        actual = [values[0]] if values[0] not in state['committee'] else []
    else:
        actual = [a['RootEpoch'] for a in state['activations'] if a['ChangeId'] == change['ID'] and a['State'] != 2]
    if actual != values:
        raise ValueError('chain effect differs from the proposal')
    return True


def uct(value):
    return f'{value // 10**18}.{value % 10**18:018d}'.rstrip('0').rstrip('.')


def lookup(args, path):
    proposal = path / 'proposal.json'
    if not path.name.startswith('reward-'):
        state = live(args, '--change', path.name, '--proposal', proposal)
        return state, state['changes'][0]
    state = live(args, '--proposal', proposal)
    reward = state['reward']
    if path.name != 'reward-' + str(read(proposal)['reward']['Nonce']):
        raise ValueError('reward proposal nonce differs from directory')
    p = reward['Pending']
    return state, dict(State=state['rewardStatus'], MatchesProposal=True, Description='reward rate ' + uct(reward['Rate']),
                       ActiveRootEpoch=state['config']['KnownRootEpoch'], NotBeforeProgress=p['Progress'],
                       NotBeforeTime=p['Time'])


def finish(args, path):
    plan = read(path / 'plan.json')
    p = read(path / 'proposal.json')
    verify_proposal(args, p)
    if not (path / 'approved').exists():
        raise ValueError('this proposal has not been approved')
    while True:
        state, change = lookup(args, path)
        if not change['MatchesProposal']:
            raise ValueError('change does not match the reviewed proposal')
        if change['State'] == 'Queued':
            if wait_delay(state, change['NotBeforeProgress'], change['NotBeforeTime']):
                target = ['--reward', path / 'proposal.json'] if p.get('reward') else ['--change', path.name]
                run('execute', *args.pins, *target, '--sender-key', sender(args, state, approval=False))
        elif change['State'] == 'Active':
            if p.get('reward') or verify_effect(state, plan, change):
                if not (path / 'verified').exists():
                    write(path / 'verified', 'Active\n')
                print('verified', path.name, change['Description'], 'at root epoch', change['ActiveRootEpoch'])
                return
        elif change['State'] in ('Cancelled', 'Rejected'):
            if not (path / 'verified').exists():
                write(path / 'verified', change['State'] + '\n')
            print('change', path.name, change['State'])
            return
        elif change['State'] not in ('Scheduled', 'Bound'):
            raise ValueError('change is ' + change['State'])
        if args.once:
            return
        time.sleep(15)


def change(args, state):
    kind = args.kind
    if kind == 'reward-rate':
        if not state.get('reward'):
            raise ValueError('reward-rate requires --manifest or --deployment')
        values, flags, old = [args.rate], ['--rate', args.rate], uct(state['reward']['Rate'])
    elif kind == 'committee-limits':
        values = [args.n_min, args.n_target, args.n_max]
        flags = ['--n-min', values[0], '--n-target', values[1], '--n-max', values[2]]
        old = [state['config'][k] for k in ('NMin', 'NTarget', 'NMax')]
    elif kind == 'fee-params':
        values = [args.base_fee_floor, args.change_denominator, args.fee_collector.lower()]
        flags = ['--base-fee-floor', values[0], '--change-denominator', values[1], '--fee-collector', values[2]]
        fees = state['config']['FeesCurrent']
        old = [fees['BaseFeeFloor'], fees['ChangeDenominator'], fees['FeeCollector']]
    elif kind == 'stake-values':
        if not (stakes := state.get('stakeValues')):
            raise ValueError('this registry has no stake values')
        old = [uct(stakes[k]) for k in ('MinBond', 'VotingLimit')]
        values = [args.min_bond * 10**18, args.voting_limit * 10**18]
        if values == [stakes['MinBond'], stakes['VotingLimit']]:
            raise ValueError('the values are the same')
        flags = ['--min-bond', values[0], '--voting-limit', values[1], '--preview-seats']
        print('minimum bond and voting limit in UCT', old, '->', [args.min_bond, args.voting_limit])
        return ['propose', kind, *flags], dict(kind=kind, values=values, flags=flags)
    elif kind == 'parameters':
        if not state['timing']['Version']:
            raise ValueError('this registry has no timing record')
        old, flags = timing_values(state['timing']), []
        if args.after is not None:
            text = live(args, '--change', args.after)['changes'][0]['Description']
            waiting = re.fullmatch(r'SetParameters\(version=1, rootRound=(\d+), earlyEnd=(\d+), blockInterval=(\d+), t2=(\d+)\)', text)
            if not waiting:
                raise ValueError(f'change {args.after} is not a timing change')
            old, flags = [int(v) for v in waiting.groups()], ['--after', args.after]
        asked = [getattr(args, k.replace('-', '_')) for k in TIMING]
        values = [v if v is not None else o for v, o in zip(asked, old)]
        if values == old:
            raise ValueError('the values are the same')
        for name, value in zip(TIMING, values):
            flags += ['--' + name, f'{value}ms']
        for path in args.shard_conf or ():
            flags += ['--shard-conf', str(path)]
    elif kind == 'force-remove':
        values, flags, old = [args.id], ['--id', args.id], state['committee']
    else:
        values = [args.root_epoch]
        flags = ['--rule', args.rule, '--release-digest', args.release_digest, '--root-epoch', args.root_epoch,
                 '--not-before-in', args.not_before_in]
        old = [a['RootEpoch'] for a in state['activations'] if a['State'] != 2]
    print(kind, old, '->', values)
    return ['propose', kind, *flags], dict(kind=kind, values=values, flags=flags)


def work(args, state, root):
    rotation = args.command == 'replace-signers'
    cancel = args.command == 'cancel'
    if rotation:
        next_set = sorted(addresses(args.new))
        if next_set == signer_set(state):
            print('replacement already active')
            return
        funded_key(args.rpc, args.new, next_set)
        command = ['signers', 'propose']
        for address in next_set:
            command.extend(['--signer', address])
        plan = dict(kind='replace-signers', values=next_set)
        path = root / ('signers-' + str(state['nonce']))
        print('signers', signer_set(state), '->', next_set)
    elif cancel:
        if args.id.startswith('reward-'):
            state, item = lookup(args, root / args.id)
        else:
            state = live(args, '--change', args.id)
            item = state['changes'][0]
        if item['State'] == 'Cancelled':
            print('already cancelled', args.id)
            return
        if item['State'] not in ('Queued', 'Scheduled'):
            raise ValueError('only queued or scheduled changes can be cancelled')
        command = (['propose', 'cancel-reward', '--nonce', args.id[7:]] if args.id.startswith('reward-')
                   else ['propose', 'cancel', '--change', args.id])
        path = root / str(args.id) / 'cancel'
        plan = dict(kind='cancel', values=[args.id])
        print(item['Description'], item['State'], '-> Cancelled')
    else:
        command, plan = change(args, state)
        path = root / ('proposal-' + str(state['nonce']))
    if args.dry_run:
        print(run(*command, *args.pins, '--dry-run'))
        return
    if not rotation and not cancel:
        for folder in root.iterdir():
            if change_id(folder.name) and (folder / 'plan.json').exists():
                if read(folder / 'plan.json') == plan and (folder / 'approved').exists():
                    existing = read(folder / 'proposal.json')
                    verify_proposal(args, existing)
                    if existing['nonce'] == state['nonce'] or existing['nonce'] + 1 == state['nonce']:
                        path = folder
                        break
    if rotation and state['nextSigners']:
        if sorted(a.lower() for a in state['nextSigners']) != next_set:
            raise ValueError('another signer set is staged')
        # Other approvals can consume nonces between staging and applying.
        # Resume the last reviewed rotation with its original transaction journal.
        staged = [p for p in root.iterdir() if re.fullmatch(r'signers-[0-9]+', p.name)
                  and int(p.name[8:]) < state['nonce'] and (p / 'approved').exists()]
        if not staged:
            raise ValueError('missing approved signer proposal')
        path = max(staged, key=lambda p: int(p.name[8:]))
        if read(path / 'proposal.json')['nonce'] != int(path.name[8:]):
            raise ValueError('saved signer proposal nonce differs from directory')
    proposal = path / 'proposal.json'
    saved = path / 'plan.json'
    if saved.exists() and read(saved) != plan:
        raise ValueError('saved plan differs from this request')
    if not proposal.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=path.parent) as temp:
            candidate = Path(temp) / 'proposal.json'
            preview = run(*command, *args.pins, '--out', candidate)
            p = read(candidate)
            verify_proposal(args, p)
            path.mkdir(exist_ok=True)
            if not saved.exists():
                write(saved, json.dumps(plan))
            candidate.rename(proposal)
        write(path / 'preview.txt', preview)
    else:
        p = read(proposal)
        verify_proposal(args, p)
        if not saved.exists():
            raise ValueError('missing plan for saved proposal')
    if not rotation and not cancel and not change_id(path.name):
        target = root / ('reward-' + str(p['reward']['Nonce']) if p.get('reward') else str(p['predictedChangeId']))
        if target.exists():
            raise ValueError('change directory already exists')
        path.rename(target)
        path = target
    if not (path / 'approved').exists():
        if not (path / 'preview.txt').exists():
            # A crash can leave a complete proposal but no preview. Recreate
            # the preview only if the builder produces the exact same call.
            with tempfile.TemporaryDirectory(dir=path) as temp:
                check = Path(temp) / 'proposal.json'
                preview = run(*command, *args.pins, '--out', check)
                if read(check) != p:
                    raise ValueError('the original proposal cannot be reproduced')
                write(path / 'preview.txt', preview)
        print((path / 'preview.txt').read_text())
        if input('Approve and submit? [y/N] ').strip().lower() != 'y':
            return
        write(path / 'approved', p['digest'])
    if (path / 'approved').read_text() != p['digest']:
        raise ValueError('reviewed digest differs')
    if p['nonce'] == state['nonce']:
        approve(args, path, state, rotation)
    elif p['nonce'] + 1 != state['nonce'] and not (rotation and state['nextSigners']):
        raise ValueError('stale proposal nonce')
    if rotation:
        while True:
            state = live(args)
            if signer_set(state) == next_set:
                print('verified replacement signers', *next_set)
                return
            if sorted(a.lower() for a in state['nextSigners'] or []) != next_set:
                raise ValueError('staged signer mismatch')
            if wait_delay(state, state['signerProgress'], state['signerTime']):
                run('signers', 'apply', *args.pins, '--proposal', path / 'proposal.json',
                    '--sender-key', sender(args, state), '--data-dir', path)
            if args.once:
                return
            time.sleep(15)
    elif cancel:
        if lookup(args, path.parent)[1]['State'] != 'Cancelled':
            raise ValueError('cancellation not confirmed')
        print('cancelled', args.id)
    else:
        state, item = lookup(args, path)
        if not item['MatchesProposal']:
            raise ValueError('queued change differs from the proposal')
        print('change', path.name, item['State'])
        wait_delay(state, item['NotBeforeProgress'], item['NotBeforeTime'])


def change_id(text):
    return re.fullmatch(r'(?:reward-)?[1-9][0-9]*', text)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dir', dest='directory', type=Path)
    parser.add_argument('--rpc')
    parser.add_argument('--manifest', type=Path)
    parser.add_argument('--deployment', type=Path)
    parser.add_argument('--chain-id', type=int)
    parser.add_argument('--registry')
    parser.add_argument('--multisig')
    sub = parser.add_subparsers(dest='command', required=True)
    create = sub.add_parser('init')
    create.add_argument('directory', type=Path)
    sub.add_parser('show')
    for name in ('change', 'cancel', 'replace-signers', 'finish'):
        cmd = sub.add_parser(name)
        cmd.add_argument('--once', action='store_true')
        if name != 'finish':
            cmd.add_argument('--dry-run', action='store_true')
        if name in ('finish', 'cancel'):
            cmd.add_argument('id', nargs='?' if name == 'finish' else None)
        if name == 'replace-signers':
            cmd.add_argument('new', type=Path)
        if name == 'change':
            kinds = cmd.add_subparsers(dest='kind', required=True)
            for kind, fields in [('reward-rate', ('rate',)), ('committee-limits', ('n-min', 'n-target', 'n-max')),
                                 ('fee-params', ('base-fee-floor', 'change-denominator', 'fee-collector')),
                                 ('force-remove', ('id',)), ('parameters', ()), ('stake-values', ('min-bond', 'voting-limit')),
                                 ('schedule-activation', ('rule', 'release-digest', 'root-epoch'))]:
                entry = kinds.add_parser(kind)
                entry.add_argument('--dry-run', action='store_true', default=argparse.SUPPRESS)
                for field in fields:
                    entry.add_argument('--' + field, required=True, metavar='UCT' if kind == 'stake-values' else None,
                        type=str if field in ('fee-collector', 'rule', 'release-digest', 'rate') else int)
                if kind == 'schedule-activation':
                    entry.add_argument('--not-before-in', default='2h')
                if kind == 'parameters':
                    for field in TIMING:
                        entry.add_argument('--' + field, type=int, metavar='MS', help='milliseconds (default: as it is)')
                    entry.add_argument('--after', type=int, metavar='CHANGE',
                                       help='start from the values of this timing change, which still waits. Finish that one first')
                    entry.add_argument('--shard-conf', action='append', type=Path, help='another installed shard to check')
    args = parser.parse_args()
    if args.command == 'init':
        return init(args.directory)
    if not args.rpc:
        parser.error('--rpc is required')
    if args.command in ('finish', 'cancel') and args.id is not None and not change_id(args.id):
        parser.error('expected a change number or reward-N')
    if args.command == 'change' and args.kind == 'stake-values':
        if not 0 < args.min_bond <= args.voting_limit:
            parser.error('expected a positive minimum bond and a voting limit at least as large, in UCT')
    if args.command == 'change' and args.kind == 'reward-rate':
        if not re.fullmatch(r'[0-9]+(\.[0-9]{1,18})?', args.rate) or Decimal(args.rate) > 10:
            parser.error('expected 0 to 10 UCT per 1,000 seconds, at most 18 decimal places')
    args.pins = pin(args)
    state = live(args)
    if args.command == 'show':
        return show(state)
    if not args.directory:
        parser.error('--dir is required')
    addresses(args.directory)
    root = args.directory / 'changes'
    root.mkdir(exist_ok=True)
    with (root / '.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.command == 'finish':
            paths = [root / str(args.id)] if args.id is not None else [
                p for p in root.iterdir() if change_id(p.name) and (p / 'approved').exists()
                and not (p / 'verified').exists()]
            for path in sorted(paths, key=lambda p: int(p.name.removeprefix('reward-'))):
                finish(args, path)
        else:
            work(args, live(args), root)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired, EOFError) as exc:
        sys.exit(str(exc))
