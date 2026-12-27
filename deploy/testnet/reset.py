#!/usr/bin/env python3
"""ASSET-LOSING reset. Removes a stopped, generated network and makes a fresh one."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--old',required=True,type=Path)
p.add_argument('--generations-root',type=Path,default=None,help='the directory the old generation is a direct child of (default: '
               'CHECKPOINT_GENERATIONS_ROOT, or /srv/testnet): the Compose project of the teardown is the directory\'s own name, verified under it')
p.add_argument('--lose-all-assets',action='store_true',required=True)
p.add_argument('--disposable',action='store_true',help='the old generation is a disposable one WITHOUT a signed history (made with --no-utb, no root-genesis '
               'pin): the replacement starts a fresh retired-key inventory (generate.py --first-generation). Refused for a generation that has a UTB pin, '
               'whose reset always needs its own verified history (#1297)')
p.add_argument('generator_args',nargs=argparse.REMAINDER)
a=p.parse_args()
old=a.old.resolve()
manifest=json.loads((old/'manifest.json').read_text())
if not manifest.get('genesis_hash') or not (old/'compose.yaml').is_file() or not old.name.startswith('tn-'):
    p.error('old path must be a generated tn-* directory')
args=a.generator_args
if args[:1]==['--']: args=args[1:]
# the image records must be the ones of the profile the replacement is generated with, for EVERY profile (--no-utb needs the integration images):
# generate.py would refuse them only after the teardown. The variant choices are the generator's own.
sys.path.insert(0,str(Path(__file__).resolve().parent))
import compose_guard
import generate
import utb_protocol
# The new generation's directory is resolved by the GENERATOR'S OWN parser, before anything is deleted: `--out=DIR` and every abbreviation
# argparse accepts resolve exactly as the real run resolves them, so this script can never validate one directory and tear the old stack down for
# another (bft-core#1589 review 6). A second --out is refused, and so is any abbreviation that would make the literal word say something else than
# the parser resolves: "the last one wins" is not a choice an operator can read off the command line.
try:
    resolved,unknown=generate.build_parser(require_all=False).parse_known_args(args)
except SystemExit:
    p.error('generate.py does not accept these generator arguments: nothing was torn down')
if unknown: p.error(f'generate.py does not accept these generator arguments: {" ".join(unknown)}')
outs=[arg for arg in args if arg=='--out' or arg.startswith('--out=')]
if len(outs)>1: p.error(f'supply --out once: got {len(outs)} ({", ".join(map(repr,outs))})')
if resolved.out is None: p.error('supply generator --out for a new generation')
if not outs:
    p.error(f'the generator would write {resolved.out} from an abbreviation of --out: spell --out in full')
literal=outs[0].split('=',1)[1] if '=' in outs[0] else args[args.index('--out')+1]
if Path(literal).resolve()!=Path(resolved.out).resolve():
    p.error(f'--out {literal!r} is not the directory the generator would write ({resolved.out}): spell --out once, in full')
new=Path(resolved.out).resolve()
q=argparse.ArgumentParser(add_help=False)
q.add_argument('--images',type=Path,default=generate.HERE/'artifacts/images.json')
q.add_argument('--utb',action=argparse.BooleanOptionalAction,default=True)
q.add_argument('--utb-aggregator',choices=generate.UTB_AGGREGATORS,default='integration')
utb_protocol.add_rule_args(q)
q.add_argument('--ubft', type=Path)
q.add_argument('--b1genesis', type=Path, default=generate.REPO/'build/b1genesis')
known,_=q.parse_known_args(args)
if not known.utb and known.utb_aggregator!='integration': p.error('--utb-aggregator needs --utb')
try:
    old_utb = manifest.get('utb') or {}
    utb_protocol.generation_pin(old/'network', old_utb)
    if known.utb and known.utb_rule is None and (rule := utb_protocol.generation_rule(old_utb)):
        args = [*args, rule]
        known.utb_rule = rule
    generate.check_vr_profile(resolved.vr_pos, known.utb_rule, resolved.quality_profile)
    if known.utb_rule:
        if not known.utb or known.ubft is None:
            p.error(f'{known.utb_rule} needs --utb and --ubft')
        utb_protocol.require_binary(known.ubft.resolve(), known.utb_rule)
        generate.require_pinned_bft_tools(known.ubft.resolve(), known.b1genesis.resolve())
except (ValueError, OSError, KeyError, subprocess.SubprocessError) as err:
    p.error(str(err))
if not known.images.is_file(): p.error(f'image records {known.images} not found')
err=generate.image_sources_error(json.loads(known.images.read_text()),known.utb_aggregator if known.utb else 'integration')
if err: p.error(err)
# #1297: the replacement's retired-key inventory needs the old generation's signed UTB history (every epoch's root keys, joins and rotations
# included): export and verify it BEFORE the teardown (deploy/testnet/README.md, "Retired root keys"); generate.py refuses only after it
import root_keys
priors=[Path(args[i+1]) for i,x in enumerate(args[:-1]) if x=='--prior-generation']
if '--first-generation' in args: p.error('a reset replaces an existing root history: pass its UTB history keys as --prior-generation, not --first-generation')
kept=[]
if a.disposable:
    # a throwaway rehearsal generation with no signed history: nothing can bind an inventory to it, and its keys were made fresh
    if root_keys.generation_pin(old) or manifest.get('utb'):
        p.error('--disposable is only for a generation without a signed history; this one has a root-genesis pin: pass its verified UTB history keys')
    if priors: p.error('--disposable starts a fresh inventory: give no --prior-generation')
    args=args+['--first-generation']
elif not any(root_keys.is_history(x) for x in priors):
    p.error('supply --prior-generation <utb-verify --keys-out file of the old generation> before anything is deleted')
# the history must be THIS generation's, complete through its newest installed epoch (a stale export or a truncated --url read is refused)
why=None if a.disposable else root_keys.bind_to_generation([x for x in priors if root_keys.is_history(x)],old)
if why: p.error(why)
# the old generation's inherited list and its genesis keys are part of the inventory: kept beside it and passed on, never optional
for name,src in (('retired-root-keys.json',old/'network'/root_keys.FILE),('retired-root-signing-keys.json',old/'manifest.json')):
    if a.disposable:
        break
    if src==old/'manifest.json' and not manifest.get('root_signing_keys'):
        continue
    if src.is_file():
        try:
            root_keys.load(src)
        except (ValueError,KeyError,root_keys.RetiredKeyError) as error:
            p.error(f'{src}: {error}')
        kept.append((old.with_suffix('.'+name),src))
args=args+[x for dst,_ in kept for x in ('--prior-generation',str(dst))]
if new.exists() or old==new or old in new.parents or new in old.parents:
    p.error('new generation must be a distinct, nonexistent directory')
# Both targets are validated before anything is destroyed (bft-core#1589 review 4): the old generation's project — the one `down` runs in,
# verified by compose_guard against the directory's own name under the generations root, so no inherited project can point it at another stack —
# and the new output, with the generator's own naming rules, so a reset cannot tear the old stack down and then fail on a name generate.py would
# have refused. CHECKPOINT_GENERATIONS_ROOT moves the root for a host whose generations live elsewhere.
try:
    compose_guard.project_of(old, require_root=True, root_dir=a.generations_root)
except compose_guard.Refused as error:
    p.error(f'--old: {error}')
try:
    generate.output_target(new)
    utb_protocol.fresh_rule(known.utb, known.utb_rule, offline=False)
except ValueError as error:
    p.error(f'new generation: {error}')
snapshots = old / 'snapshot-replica/compose.json'   # its services share the generation's network
compose_guard.run(old, 'down', require_root=True, root_dir=a.generations_root, check=True, timeout=1800,
                  extra_files=[snapshots] if snapshots.is_file() else [])
old.with_suffix('.retired-manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
for dst,src in kept:
    shutil.copyfile(src,dst)
shutil.rmtree(old)
subprocess.run([sys.executable,str(Path(__file__).with_name('generate.py')),*args],check=True)
print('Old balances, transactions and keys destroyed. Publish new wallet/network pins before opening routing.')
