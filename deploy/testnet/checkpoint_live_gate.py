"""Live private qualification of checkpoint-started voting (design section 4, live gate): the signer custody parts.

The rehearsal stages here run on a fresh, private revision-4 VR generation (`generate.py --vr-pos --successor-derivation --utb`) with a
qualification `ubft` built from the same clean source:

    go build \
      -ldflags "-X github.com/unicitynetwork/bft-core/core/rootchain/consensus.checkpointVotingGenerations=<the generation's UTB genesis id>" \
      -o ubft-qual ./cli/ubft

That build permits checkpoint-started signing in this one generation only; its duties prerequisite is the root's own duty reconstruction at
the committed head, as in every build. Only the replacement root and its copy run it; the incumbents,
and every one-off operator command but `gate --enable`, run the generation's production image.

  cp-returning  a host replacement of the last validator: archive of the newest boundary, `root-node checkpoint-import` into a new home,
                `signer-custody import-prepare` there, the old root stopped, `signer-custody export` from its ordinary home, `import`, the gate
                turned on with the qualification build (the production build must refuse), the new home started with --signer-custody. Passes
                when the incumbents' committed certificates carry the returning signer's signature, in its epoch and after the next epoch change.
  cp-twin       a whole-home copy of the running replacement started beside it with both gates on, after the original went on signing: records
                the time to the copy's fault, the conflicting slots of the two journals, the leaders' "equivocating vote" lines and whether the
                original faulted (a conflicting statement of the copy in a certificate the original verified). Passes when the copy faults or
                signs nothing, the chain keeps committing and the epoch keeps changing.
  cp-gate-off   the gate turned off on the stopped replacement: after a restart it signs nothing (no new journal decision, its node id in no
                committed certificate), the journal is kept, and the chain keeps committing and changing epochs with three of four.

What waits for duty reconstruction (#1581) is listed in docs/operations/root-signer-custody.md ("Live qualification").
"""

import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import handoff_ops
from vr_recover import Recovery, utc

NETWORK_ID = 3
STOP_SECONDS = 30
FAULT_LINE = 'signer custody faulted'
EQUIVOCATION_LINE = 'equivocating vote'


class LiveGate:
    def __init__(self, r):
        self.r, self.gen = r, r.gen
        self.i = r.n   # the entity whose host is replaced
        self.rec = Recovery(r, self.i)
        self.compose = self.rec.compose
        self.project = self.compose['name']
        self.image = self.compose['services'][f'root{self.i}']['image']
        self.transport = self.rec.transport
        utb = r.manifest.get('utb') or {}
        self.gid, self.config_id = utb.get('genesis_id'), utb.get('protocol_config_id')
        self.ev = r.evidence / 'checkpoint-live'
        self.ev.mkdir(parents=True, exist_ok=True)
        # the new host's directory: the imported home, its archive copy, the transfer package and the copy of the home (cp-twin)
        self.work = self.gen / f'validator{self.i}' / 'checkpoint-live'
        self.node_id = handoff_ops.DockerTransport(self.gen).root_node_id(self.i)
        self.times = {}

    # --- helpers --------------------------------------------------------------------------------------------------------------------------
    def mark(self, name):
        self.times[name] = time.time()
        self.r.say(f'  [{utc()}] {name}')
        (self.ev / 'times.json').write_text(json.dumps(self.times, indent=1) + '\n')

    def container(self, role):
        return f'{self.project}-root{self.i}-{role}'

    def chown(self, path):
        subprocess.run(['chown', '-R', '10001:10001', str(path)], check=True, timeout=120)

    def ubft(self, *args, qual=False, mounts=(), check=True, timeout=600):
        """A one-off `ubft` in the entity's network namespace as the node user, with the new host's directory at /w."""
        command = ['docker', 'run', '--rm', '--network', f'container:{self.transport.holder(self.i)}', '--user', '10001:10001', '--read-only',
                   '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--tmpfs', '/tmp', '-e', 'HOME=/tmp',
                   '-v', f'{self.work}:/w', '-v', f'{self.gen / "network"}:/network:ro']
        for source, target in mounts:
            command += ['-v', f'{source}:{target}']
        if qual:
            command += ['-v', f'{self.r.qual_ubft}:/qual/ubft:ro', '--entrypoint', '/qual/ubft']
        else:
            command += ['--entrypoint', 'ubft']
        done = subprocess.run(command + [self.image, *map(str, args)], text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout)
        if check and done.returncode:
            raise RuntimeError(f'ubft {" ".join(map(str, args[:3]))}: exit {done.returncode}: {self.r.scrub(done.stderr.strip()[-800:])}')
        return done

    def tool(self, binary, *args, timeout=300):
        done = subprocess.run([str(binary), *map(str, args)], text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout)
        if done.returncode:
            raise RuntimeError(f'{Path(binary).name} {args[0]}: exit {done.returncode}: {self.r.scrub((done.stdout + done.stderr).strip()[-800:])}')
        return done.stdout

    def post(self, url, body=b'{}', timeout=10):
        """POST to a URL inside the entity's namespace (the replacement's or the copy's operator listener)."""
        command = self.transport.command(self.i, '', timeout)
        command[-2] = url
        done = subprocess.run(command, input=body, capture_output=True, timeout=timeout + 30)
        if done.returncode:
            return None, b''
        status, _, payload = done.stdout.partition(b'\n')
        return int(status), payload

    def checkpoint_status(self, port):
        status, body = self.post(f'http://127.0.0.1:{port}/api/v1/checkpoint/status')
        return json.loads(body) if status == 200 else None

    def signers(self, j):
        try:
            status, body = self.transport.post(j, '/api/v1/q3/signers', b'{}')
            return json.loads(body) if status == 200 else None
        except (handoff_ops.HandoffError, ValueError, subprocess.TimeoutExpired):
            return None

    def incumbents(self):
        return [j for j in range(1, self.r.n + 1) if j != self.i]

    def chain_position(self):
        """The highest (epoch, round) of a committed certificate any incumbent serves, and whether the returning signer signed it."""
        best, signed = None, False
        for j in self.incumbents():
            s = self.signers(j)
            if not s:
                continue
            at = (s.get('epoch', 0), s.get('round', 0))
            if best is None or at > best:
                best = at
                signed = any(x.get('nodeId') == self.node_id for x in s.get('signers') or [])
        return best, signed

    def wait_signed(self, what, seconds, after=None):
        """The first committed certificate (above `after`) that carries the returning signer's signature, as an incumbent serves it."""
        def probe():
            at, signed = self.chain_position()
            return at if signed and at and (after is None or at > after) else None
        return self.r.wait(what, probe, seconds, every=2)

    def wait_epoch_after(self, epoch, seconds):
        def probe():
            at, _ = self.chain_position()
            return at if at and at[0] > epoch else None
        return self.r.wait(f'the chain changes epoch after {epoch}', probe, seconds, every=5)

    def wait_progress(self, seconds=120):
        start, _ = self.chain_position()
        self.r.expect(start is not None, 'an incumbent serves its committed certificate')
        at = self.r.wait('the incumbents keep committing', lambda: (p := self.chain_position()[0]) and p > start and p, seconds, every=3)
        return start, at

    def logs(self, name, since=None):
        args = ['docker', 'logs', '--timestamps'] + (['--since', since] if since else []) + [name]
        done = subprocess.run(args, text=True, capture_output=True, timeout=120)
        return done.stdout + done.stderr

    def compose_logs(self, service, since):
        return self.rec.dc('logs', '--no-color', '--timestamps', '--since', since, service, check=False).stdout

    def remove(self, role):
        """Stop and remove one container this stage started (by its exact name)."""
        name = self.container(role)
        subprocess.run(['docker', 'stop', '-t', str(STOP_SECONDS), name], capture_output=True, timeout=STOP_SECONDS + 60)
        (self.ev / f'{role}.log').write_text(self.r.scrub(self.logs(name), True))
        subprocess.run(['docker', 'rm', '-f', name], capture_output=True, timeout=60)

    def stop(self, role):
        name = self.container(role)
        subprocess.run(['docker', 'stop', '-t', str(STOP_SECONDS), name], capture_output=True, timeout=STOP_SECONDS + 60)

    def start(self, role):
        subprocess.run(['docker', 'start', self.container(role)], check=True, capture_output=True, timeout=60)

    def host_home(self):
        """The imported home's directory on the host: the published home is a link to the completed directory beside it, written in the
        importer's view (/w)."""
        link = self.work / 'home'
        target = os.readlink(link) if link.is_symlink() else str(link)
        if target.startswith('/w/'):
            target = str(self.work / target[3:])
        return (link.parent / target).resolve()

    def custody_status(self, home):
        done = self.ubft('root-node', 'signer-custody', 'status', '--home', home, '--decisions')
        return json.loads(done.stdout)

    # --- the archive of the newest boundary -----------------------------------------------------------------------------------------------
    def archive(self):
        """Assemble the newest boundary's archive with the operator commands of docs/operations/root-checkpoint-start.md; returns
        (epoch, entry id, entry file names)."""
        r = self.r
        raw, entries, parts = self.ev / 'raw', self.ev / 'entries', self.ev / 'parts'
        archive = self.work / 'archive'
        for d in (raw, entries, parts):
            shutil.rmtree(d, ignore_errors=True)
            d.mkdir(parents=True)
        at = r.wait('the generation changes epoch at least once (a boundary to start from)',
                    lambda: (p := self.chain_position()[0]) and p[0] >= 2 and p, 1800, every=10)
        # a boundary whose epoch every incumbent runs, a little after the switch
        time.sleep(20)
        epoch = self.chain_position()[0][0]
        r.expect(epoch >= 2, 'the boundary to start from', f'epoch {epoch} (first seen at round {at[1]} of epoch {at[0]})')
        for e in range(2, epoch + 1):
            (raw / f'proof-envelope-{e}.cbor').write_bytes(
                self.rec.fetch('root1', 'q3', 'proof-envelope', '--root-rpc', self.rec.root_rpc, '--epoch', str(e)))
        confs = 0
        for n in range(0, 12):
            try:
                content = self.rec.fetch('root1', 'q3', 'shard-conf', '--root-rpc', self.rec.root_rpc, '--epoch', str(n))
            except subprocess.CalledProcessError:
                continue
            (raw / f'shard-conf-{n}.json').write_bytes(content)
            confs += 1
        r.expect(confs >= 1, 'root 1 served its shard configurations', str(confs))
        # the signed history from a copy of root 1's entry store (a running root holds the file)
        store = self.ev / 'utb-entries.db'
        shutil.copyfile(self.gen / 'validator1/root/utb-entries.db', store)
        bundle = self.ev / 'utb-bundle.cbor'
        bundle.unlink(missing_ok=True)
        self.tool(r.ubft, 'trust-base', 'utb-export', '--utb-entries-db', store, '--utb-genesis', self.gen / 'network/utb-genesis.cbor',
                  '--utb-genesis-id', self.gid, '--out', bundle)
        split = self.tool(r.checkpoint_evidence, 'split', '--bundle', bundle, '--out', entries)
        (self.ev / 'split.out').write_text(split)
        ids = {int(m.group(1)): m.group(2) for m in re.finditer(r'entry epoch=(\d+) file=\S+ bytes=\d+ entryId=(0x[0-9a-f]{64})', split)}
        r.expect(epoch in ids, 'the signed history reaches the boundary', f'epochs {min(ids)}..{max(ids)}, boundary {epoch}')
        entry_id = ids[epoch]
        names = [f'e{n:02d}.cbor' for n in range(1, epoch + 1)]
        built = self.tool(r.checkpoint_evidence, 'build', '--epoch', epoch, '--raw', raw, '--entries', entries, '--out', parts,
                          '--rpc', 'http://' + os.environ.get('TN_PUBLIC_RPC', '127.0.0.1:8545'))
        (self.ev / 'build.out').write_text(built)
        r.expect('library==entry:true independent==entry:true' in built,
                 'the boundary descriptor from the library and from the independent writer equal the entry\'s StateHash', f'epoch {epoch}')
        shutil.rmtree(archive, ignore_errors=True)
        archive.mkdir(parents=True)
        p = parts
        self.tool(r.ubft, 'trust-base', 'checkpoint-export', '--body', p / 'body.cbor', '--commit-proof', p / 'commit-proof.cbor',
                  '--descriptor', p / 'descriptor.cbor', '--entry', p / 'entry.cbor', '--header', p / 'header.rlp', '--input-record', p / 'input-record.cbor',
                  '--shard-conf', p / 'shard-conf.cbor', '--shard-path', p / 'shard-path.cbor', '--tr-hash', (p / 'tr-hash.txt').read_text().strip(),
                  '--unicity-path', p / 'unicity-path.cbor', '--out', archive / 'sidecar.cbor')
        history_dir = self.ev / 'history'
        shutil.rmtree(history_dir, ignore_errors=True)
        history_dir.mkdir()
        for name in names:
            shutil.copyfile(entries / name, history_dir / name)
        self.tool(r.checkpoint_archive, 'history', '--entries', history_dir, '--out', archive / 'history.cbor')
        files = ['sidecar=sidecar.cbor', 'history=history.cbor']
        if epoch == 2:
            shutil.copyfile(raw / 'proof-envelope-2.cbor', archive / 'activation.cbor')
            files.append('activation=activation.cbor')
        else:
            self.tool(r.checkpoint_archive, 'activations', '--dir', raw, '--pattern', 'proof-envelope-%d.cbor', '--from', 2, '--to', epoch,
                      '--out', archive / 'activations')
            files += [f'activation-page={f.name}' for f in sorted(archive.glob('activations-*.cbor'))]
        pos = self.tool(r.checkpoint_archive, 'pos', '--bundle', raw / f'proof-envelope-{epoch}.cbor')
        (self.ev / 'pos.out').write_text(pos)
        m = re.search(r'records epoch \d+ first (\d+) count (\d+)', pos)
        r.expect(m is not None, 'the boundary\'s record position reads', pos.strip()[-200:])
        count = int(m.group(1)) + int(m.group(2))   # the whole prefix through the boundary
        if count:
            db = self.ev / 'rootchain.db'
            shutil.copyfile(self.gen / 'validator1/root/rootchain.db', db)
            pages = archive / 'records'
            pages.mkdir()
            self.tool(r.checkpoint_archive, 'records', '--db', db, '--count', count,
                      '--out', pages / 'records-000.cbor' if count <= 256 else pages)
            files += [f'record-page=records/{f.name}' for f in sorted(pages.glob('records-*.cbor'))]
        export = [r.ubft, 'root-node', 'checkpoint-export', '--dir', archive, '--network', NETWORK_ID, '--utb-genesis-id', self.gid,
                  '--config-id', self.config_id, '--entry-id', entry_id]
        for f in files:
            export += ['--file', f]
        self.tool(*export)
        hist = self.work / 'history'
        shutil.rmtree(hist, ignore_errors=True)
        shutil.copytree(history_dir, hist)
        self.chown(self.work)
        (self.ev / 'archive.json').write_text(json.dumps({'epoch': epoch, 'entryId': entry_id, 'files': files, 'records': count}, indent=1) + '\n')
        self.mark('archive-ready')
        return epoch, entry_id, names

    # --- the replacement root -------------------------------------------------------------------------------------------------------------
    def run_args(self, home, address=None, rpc=None, bundle=None, member=True):
        """The entity's own root command line, with the imported home, its entry store and signer custody."""
        base = list(self.compose['services'][f'root{self.i}']['entrypoint'][1:])
        out, skip = [], 0
        drop = set() if member else {'--vr-evm-authority-socket', '--vr-evm-authority-credential', '--vr-shard-rpc'}
        replace = {'--home': home, '--utb-entries-db': f'{home}/root-utb-entries.db'}
        if address:
            replace['--address'] = address
        if rpc:
            replace['--rpc-server-address'] = rpc
        if bundle:
            replace['--utb-bundle-address'] = bundle
        for k, arg in enumerate(base):
            if skip:
                skip -= 1
                continue
            if arg in drop:
                skip = 1
                continue
            out.append(arg)
            if arg in replace and k + 1 < len(base):
                out.append(replace[arg])
                skip = 1
        return out + ['--signer-custody']

    def launch(self, role, home, **kw):
        member = kw.get('member', True)
        mounts = ['-v', f'{self.work}:/w', '-v', f'{self.gen / "network"}:/network:ro', '-v', f'{self.gen / f"validator{self.i}/jwt"}:/jwt:ro']
        if member:
            mounts += ['-v', f'{self.gen / f"validator{self.i}/auth/pop"}:/pop:ro']
        command = ['docker', 'run', '-d', '--name', self.container(role), '--network', f'container:{self.transport.holder(self.i)}',
                   '--restart', 'no', '--user', '10001:10001', '--read-only', '--tmpfs', '/tmp:size=64m,mode=1777', '--cap-drop', 'ALL',
                   '--security-opt', 'no-new-privileges:true', '--memory', '384m', '--pids-limit', '128', *mounts,
                   '-v', f'{self.r.qual_ubft}:/qual/ubft:ro', '--entrypoint', '/qual/ubft', self.image, 'root-node', 'run',
                   *self.run_args(home, **kw)]
        subprocess.run(command, check=True, capture_output=True, timeout=120)
        self.mark(f'{role}-started')

    # --- stages ---------------------------------------------------------------------------------------------------------------------------
    def returning(self):
        r = self.r
        r.expect(self.gid and self.config_id, 'the generation runs the signed trust-base profile (a UTB genesis id and protocol configuration id)')
        r.expect(bool(r.qual_ubft and r.checkpoint_evidence and r.checkpoint_archive and r.ubft),
                 'the stage has the qualification build (--qual-ubft), --checkpoint-evidence, --checkpoint-archive and --ubft')
        if self.work.exists():
            shutil.rmtree(self.work)
        self.work.mkdir(mode=0o700)
        self.chown(self.work)
        epoch, entry_id, names = self.archive()
        self.ubft('root-node', 'checkpoint-import', '--target-home', '/w/home', '--network', NETWORK_ID, '--utb-genesis-id', self.gid,
                  '--config-id', self.config_id, '--confirmed-entry-id', entry_id, '--archive', '/w/archive',
                  '--genesis', '/network/trust-base.json', '--genesis-entry', '/network/utb-genesis.cbor',
                  '--history', ','.join(f'/w/history/{n}' for n in names),
                  '--shard-conf', '/network/full-shard-conf.json,/network/aggregator-conf.json',
                  '--genesis-identities', '/network/genesis-identities.json', '--vr-deployment', '/network/vr-deployment.json', timeout=1800)
        self.mark('checkpoint-imported')
        dest = self.ubft('root-node', 'signer-custody', 'import-prepare', '--home', '/w/home').stdout.strip()
        r.expect(re.fullmatch(r'0x[0-9a-f]{64}', dest) is not None, 'the new home prepared its one-time receiving key', dest[:18])
        # the old host stops; its ordinary home transfers the key and the signing state and is fenced
        self.rec.dc('stop', '-t', str(STOP_SECONDS), f'root{self.i}')
        self.mark('old-root-stopped')
        old = self.gen / f'validator{self.i}/root'
        exported = self.ubft('root-node', 'signer-custody', 'export', '--home', '/state', '--utb-genesis-id', self.gid,
                             '--utb-genesis', '/network/utb-genesis.cbor', '--utb-entries-db', '/state/utb-entries.db', '--to', dest, '--out', '/w/transfer.pkg', mounts=[(old, '/state')])
        (self.ev / 'export.json').write_text(exported.stdout)
        self.mark('exported')
        # the new host's transport key: the old home's keys.json, from which export removed the consensus key
        home = self.host_home()
        shutil.copyfile(old / 'keys.json', home / 'keys.json')
        os.chmod(home / 'keys.json', 0o600)
        self.chown(home)
        imported = self.ubft('root-node', 'signer-custody', 'import', '--home', '/w/home', '--package', '/w/transfer.pkg',
                             '--utb-genesis-id', self.gid)
        (self.ev / 'import.json').write_text(imported.stdout)
        self.mark('imported')
        refused = self.ubft('root-node', 'signer-custody', 'gate', '--enable', '--home', '/w/home', '--utb-genesis-id', self.gid, check=False)
        r.expect(refused.returncode != 0 and 'does not permit' in refused.stderr,
                 'the production build refuses to turn the gate on in this generation', self.r.scrub(refused.stderr.strip()[-160:]))
        gate = self.ubft('root-node', 'signer-custody', 'gate', '--enable', '--home', '/w/home', '--utb-genesis-id', self.gid, qual=True)
        (self.ev / 'gate-on.json').write_text(gate.stdout)
        self.mark('gate-on')
        start, _ = self.chain_position()
        self.launch('replacement', '/w/home')
        at = self.wait_signed('a committed certificate carries the returning signer\'s signature', 900, after=start)
        self.mark('first-signed-certificate')
        r.expect(True, 'the returning signer votes from the checkpoint-started home',
                 f'epoch {at[0]} round {at[1]}, {self.times["first-signed-certificate"] - self.times["replacement-started"]:.1f} s after start')
        status = self.checkpoint_status(8002)
        (self.ev / 'replacement-status.json').write_text(json.dumps(status, indent=1) + '\n')
        r.expect(status and (status.get('voting') or {}).get('voting') is True, 'the replacement reports its voting gate open',
                 json.dumps((status or {}).get('voting')))
        after = self.wait_epoch_after(at[0], 1500)
        self.mark('epoch-changed')
        signed = self.wait_signed(f'the returning signer signs in epoch {after[0]}', 600, after=(after[0], 0))
        r.expect(True, 'the epoch changed with the returning signer and it signs in the new epoch', f'epoch {signed[0]} round {signed[1]}')

    def twin(self):
        """A whole-home copy of the running replacement, started beside it after the original went on signing."""
        r = self.r
        name = self.container('replacement')
        r.expect(subprocess.run(['docker', 'inspect', name], capture_output=True).returncode == 0, 'cp-returning left the replacement running')
        home = self.host_home()
        copy = self.work / 'twin'
        shutil.rmtree(copy, ignore_errors=True)
        self.stop('replacement')
        self.mark('original-stopped-for-copy')
        shutil.copytree(home, copy, symlinks=True)   # the whole home: fence, journal, root store, entry store, keys
        self.chown(copy)
        self.start('replacement')
        self.mark('original-restarted')
        since = utc()
        # the original signs on, so the copy's marks fall behind what the chain carries
        start, _ = self.chain_position()
        self.wait_signed('the original signs again after the copy was taken', 600, after=start)
        time.sleep(20)
        self.mark('twin-start')
        self.launch('twin', '/w/twin', address='/ip4/0.0.0.0/tcp/8020', rpc='127.0.0.1:8022', bundle='127.0.0.1:8021', member=False)
        twin = self.container('twin')
        fault = None
        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            if FAULT_LINE in self.logs(twin):
                fault = time.time() - self.times['twin-started']
                break
            time.sleep(1)
        self.mark('twin-observed')
        progress = self.wait_progress()
        orig_log, twin_log = self.logs(name, since), self.logs(twin)
        leaders = {j: sum(EQUIVOCATION_LINE in l and self.node_id in l for l in self.compose_logs(f'root{j}', since).splitlines()) for j in self.incumbents()}
        self.remove('twin')
        self.stop('replacement')
        original = self.custody_status('/w/home')
        copied = self.custody_status('/w/twin')
        self.start('replacement')
        (self.ev / 'twin-original-status.json').write_text(json.dumps(original, indent=1) + '\n')
        (self.ev / 'twin-copy-status.json').write_text(json.dumps(copied, indent=1) + '\n')
        a = {(d['kind'], d['epoch'], d['round']): d['statement'] for d in original.get('decisions') or []}
        b = {(d['kind'], d['epoch'], d['round']): d['statement'] for d in copied.get('decisions') or []}
        conflicts = sorted(k for k in a.keys() & b.keys() if a[k] != b[k])
        copy_only = sorted(b.keys() - a.keys())
        twin_signed = sum('signed vote' in l or 'signed timeout vote' in l for l in twin_log.splitlines())
        result = {'timeToFaultSeconds': fault, 'twinSignedLines': twin_signed, 'conflictingSlots': [list(k) for k in conflicts],
                  'copyOnlySlots': [list(k) for k in copy_only], 'originalFaulted': FAULT_LINE in orig_log,
                  'leaderEquivocationLines': leaders, 'progress': [list(progress[0]), list(progress[1])]}
        (self.ev / 'twin.json').write_text(json.dumps(result, indent=1) + '\n')
        r.say('  twin: ' + json.dumps(result))
        r.expect(fault is not None or twin_signed == 0, 'the copy faults, or signs nothing',
                 f'time to fault {fault:.1f} s' if fault is not None else 'no signature')
        r.expect(progress[1] > progress[0], 'the incumbents kept committing while both instances ran', f'{progress[0]} -> {progress[1]}')
        r.expect(True, 'conflicting statements the two journals released', f'{len(conflicts)} slots, {len(copy_only)} decisions only the copy made, '
                 f'original faulted: {result["originalFaulted"]}, leader equivocation lines: {sum(leaders.values())}')

    def gate_off(self):
        r = self.r
        name = self.container('replacement')
        r.expect(subprocess.run(['docker', 'inspect', name], capture_output=True).returncode == 0, 'the replacement exists')
        self.stop('replacement')
        off = self.ubft('root-node', 'signer-custody', 'gate', '--disable', '--home', '/w/home', '--utb-genesis-id', self.gid)
        (self.ev / 'gate-off.json').write_text(off.stdout)
        before = self.custody_status('/w/home')
        self.mark('gate-off')
        start, _ = self.chain_position()
        self.start('replacement')
        epoch_at = self.wait_epoch_after(start[0], 1500)
        self.mark('gate-off-epoch-changed')
        samples, signed = 0, []
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            at, s = self.chain_position()
            samples += 1
            if s and at and at > start:
                signed.append(list(at))
            time.sleep(2)
        status = self.checkpoint_status(8002)
        (self.ev / 'gate-off-status.json').write_text(json.dumps(status, indent=1) + '\n')
        self.stop('replacement')
        after = self.custody_status('/w/home')
        (self.ev / 'gate-off-journal.json').write_text(json.dumps({'before': before, 'after': after}, indent=1) + '\n')
        r.expect((before.get('decisions') or []) == (after.get('decisions') or []), 'with the gate off the journal recorded no decision and kept every one',
                 f'{len(after.get("decisions") or [])} decisions')
        r.expect(not signed, 'no committed certificate carries the fenced signer\'s signature', f'{samples} samples')
        voting = (status or {}).get('voting') or {}
        r.expect(voting.get('voting') is False and voting.get('missing') == 'gate', 'the replacement reports voting closed on the gate', json.dumps(voting))
        r.expect(True, 'the chain changed epoch with the signer fenced', f'epoch {epoch_at[0]} round {epoch_at[1]}')
        self.remove('replacement')

    # --- post-#1581 stages: the replacement keeps voting through outages and activations ----------------------------------------------
    def equivocations(self, since):
        """The incumbents' equivocation lines that name the replacement's identity, since a time."""
        return {j: sum(EQUIVOCATION_LINE in l and self.node_id in l for l in self.compose_logs(f'root{j}', since).splitlines())
                for j in self.incumbents()}

    def require_running(self):
        r = self.r
        r.expect(subprocess.run(['docker', 'inspect', self.container('replacement')], capture_output=True).returncode == 0,
                 'cp-returning left the replacement running')

    def first_vote_after_start(self, what, seconds):
        """Restart-to-first-signed-certificate time of the replacement."""
        start, _ = self.chain_position()
        t0 = time.time()
        at = self.wait_signed(what, seconds, after=start)
        return at, time.time() - t0

    def late_seat(self):
        """One seat late: the replacement is stopped across two epoch changes (three seats keep the chain going), then restarted from its
        own store with no newer archive. It must catch up and vote again without a re-import, with no conflicting statement."""
        r = self.r
        self.require_running()
        since = utc()
        self.stop('replacement')
        self.mark('late-seat-stopped')
        at, _ = self.chain_position()
        first = self.wait_epoch_after(at[0], 1500)
        second = self.wait_epoch_after(first[0], 1500)
        self.mark('late-seat-two-rotations')
        r.expect(True, 'the three incumbents changed epoch twice without the seat', f'epoch {at[0]} -> {first[0]} -> {second[0]}')
        self.start('replacement')
        self.mark('late-seat-restarted')
        signed, latency = self.first_vote_after_start('the late seat votes again from its own store (no newer archive)', 1800)
        self.mark('late-seat-first-signed')
        status = self.checkpoint_status(8002)
        (self.ev / 'late-seat-status.json').write_text(json.dumps(status, indent=1) + '\n')
        eq = self.equivocations(since)
        (self.ev / 'late-seat.json').write_text(json.dumps({'rotations': [list(at), list(first), list(second)], 'signed': list(signed),
                                                            'firstVoteSeconds': latency, 'equivocationLines': eq,
                                                            'recoveryJumps': (status or {}).get('recoveryJumps'),
                                                            'contiguousRound': (status or {}).get('contiguousRound')}, indent=1) + '\n')
        r.expect(sum(eq.values()) == 0, 'no incumbent saw a conflicting statement of the identity', json.dumps(eq))
        r.expect(True, 'the late seat catches up and votes', f'epoch {signed[0]} round {signed[1]}, {latency:.1f} s after the restart')

    def activation_crash(self):
        """A crash at an epoch activation: the replacement is killed (no clean stop) the moment the chain's first certificate of a new epoch
        is seen, and restarted. It must vote in the new epoch, with no conflicting statement and no epoch lockup."""
        r = self.r
        self.require_running()
        since = utc()
        at, _ = self.chain_position()
        new = self.r.wait(f'the next epoch after {at[0]} activates', lambda: (p := self.chain_position()[0]) and p[0] > at[0] and p, 1500, every=1)
        subprocess.run(['docker', 'kill', self.container('replacement')], capture_output=True, timeout=60)
        self.mark('activation-crash-killed')
        progress = self.wait_progress()
        self.start('replacement')
        self.mark('activation-crash-restarted')
        signed, latency = self.first_vote_after_start('the replacement votes again after the crash at the activation', 1200)
        self.mark('activation-crash-first-signed')
        eq = self.equivocations(since)
        (self.ev / 'activation-crash.json').write_text(json.dumps({'killedAt': list(new), 'signed': list(signed), 'firstVoteSeconds': latency,
                                                                  'progress': [list(progress[0]), list(progress[1])], 'equivocationLines': eq},
                                                                 indent=1) + '\n')
        r.expect(progress[1] > progress[0], 'the incumbents kept committing across the crash', f'{progress[0]} -> {progress[1]}')
        r.expect(signed[0] >= new[0], 'the replacement votes in the activated epoch', f'killed at {new}, signed at {signed}')
        r.expect(sum(eq.values()) == 0, 'no incumbent saw a conflicting statement of the identity', json.dumps(eq))
        later = self.wait_epoch_after(signed[0], 1500)
        r.expect(True, 'the next epoch change completes (no lockup)', f'epoch {later[0]} round {later[1]}')

    def reference(self):
        """The checkpoint-started replacement against the full-replay incumbents: the same committed position, the replacement's duties all
        reconstructed at that position, and whether it reached it contiguously or by recovery jumps."""
        r = self.r
        self.require_running()
        samples = []
        for _ in range(10):
            status = self.checkpoint_status(8002) or {}
            at, signed = self.chain_position()
            samples.append({'replacement': [status.get('epoch'), status.get('round')], 'incumbents': list(at) if at else None, 'signed': signed,
                            'contiguousRound': status.get('contiguousRound'), 'recoveryJumps': status.get('recoveryJumps'),
                            'duties': [(d.get('Kind'), d.get('State')) for d in ((status.get('duties') or {}).get('Duties') or [])],
                            'voting': (status.get('voting') or {}).get('voting')})
            time.sleep(6)
        (self.ev / 'reference.json').write_text(json.dumps(samples, indent=1) + '\n')
        last = samples[-1]
        lag = [s['incumbents'][1] - s['replacement'][1] for s in samples
               if s['incumbents'] and s['replacement'][1] is not None and s['incumbents'][0] == s['replacement'][0]]
        r.expect(bool(lag) and max(lag) <= 5, 'the replacement holds the incumbents\' committed position (full-replay reference)', f'round lag {lag}')
        r.expect(all(state == 'reconstructed' for _, state in last['duties']), 'every duty is reconstructed at the head', json.dumps(last['duties']))
        r.expect(last['voting'] is True and any(s['signed'] for s in samples), 'the replacement votes', json.dumps(last))
        r.expect(True, 'how the replacement reached the head', f'contiguous to round {last["contiguousRound"]}, {last["recoveryJumps"]} recovery jumps')


def cp_late_seat(r):
    LiveGate(r).late_seat()


def cp_activation_crash(r):
    LiveGate(r).activation_crash()


def cp_reference(r):
    LiveGate(r).reference()


def cp_returning(r):
    LiveGate(r).returning()


def cp_twin(r):
    LiveGate(r).twin()


def cp_gate_off(r):
    LiveGate(r).gate_off()
