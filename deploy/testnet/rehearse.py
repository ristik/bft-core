#!/usr/bin/env python3
"""Container-package rehearsal of a generated testnet (TN-1: #432, #433, #434, #435).

Drives an already generated and enrolled generation (generate.py ran, the authorities are live) through the checks the package README lists as pending, and
writes the evidence directory it asks for. The same script runs on a GitHub runner (.github/workflows/testnet-rehearsal.yml) and on the real host, so the
runner rehearsal is evidence of the package and never of the host: it proves nothing about capacity, DNS/TLS, real hCaptcha or a second operator.

No third-party service is contacted. The faucet SIGNER is never started (it verifies hCaptcha itself); only the faucet guard runs, and only the requests it
refuses before the signer are sent. A real dispense is host-only. Needs docker compose and foundry's `cast`; run as the user that may read the generation
(host root on Linux, the files belong to UID 10001).
"""
import argparse
import concurrent.futures
import datetime
import hashlib
import http.client
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import generation_ports
import docker_guard
import handoff_ops
import operator_rpc
import recovery_election
import compose_guard
import start_generation
import service_lifecycle
import pos_reject
import pos_sample
import utb_protocol

# How long the survivors may take to mine a transaction while one validator is down (pod_restart). 240 s is what the PoA package (root epoch 1) needs many times over.
# Rotated epochs wait the design's one-stage ceiling for a fault transition (bft-core #886, briefs: 360 s), so a red there means that ceiling was
# exceeded, or a stopped chain: at bft pin 11051123 the slowest of 22 rotated transitions over five runs on one CI runner is 142 s (limit 600 s before, #888). A red between 360
# and 480 s can be the design's two-stage T2-repeat shape, whose ceiling is not settled: the `window` row in evidence/restart-latency.jsonl tags the repeats, so it can be read as that.
# Every rotated run logs the seconds it took, marks anything over SLOW_MINE_SECONDS and samples where the latency settles.
MINE_SECONDS = 240
MINE_SECONDS_ROTATED = 360
SLOW_MINE_SECONDS = 30
# Transactions sent one after another once the first is mined with the validator still down. The first one's time is the fault transition; these show end-to-end receipts
# from then on: the first ones can still be in the adaptation burst, the later ones are past it, and `since_stop` on each row tells them apart. They include the shard's own delay: bft-core #886's p95 <= 6 s is a root-side target and is not what these measure. 12 since the package's bft pin contains #886 (11051123). At an older pin the stopped root keeps its turn in the rotation, a
# sample can wait out its whole limit and the rehearsal would fail on a number it only records: a branch that pins such a commit sets 0.
AFTER_TRANSITION_SAMPLES = 12

# bft-core #886 (epoch-1 note): the PoA pod-restart samples are bimodal (a few seconds, or 25-41 s) and the end-of-run compose logs are of a later generation, so nothing
# says why. The stage therefore keeps the consensus logs of each stop window (below). They are uploaded with the evidence of a PUBLIC repository, so: (1) only the root and
# shard services are read (never an authority or the signer, which hold credentials, and not ureth: the transaction path is timed, not logged); (2) the literal contents of
# every known secret file of the generation are removed from every line; (3) a line that matches a secret pattern is withheld whole; (4) a file is written only if no
# known secret literal is left in it (fail closed: a failed check writes nothing and says so).
CAPTURE_SERVICES = ('root', 'shard')
CAPTURE_MAX_LINES = 6000          # per service and window; the rest is counted, not written
SECRET_LINE = re.compile(r'(?i)(secret|priv(ate)?[ _-]?key|mnemonic|passphrase|password|credential|\.cred\b|keystore|authorization|bearer|api[ _-]?key|\btoken\b|\bseed\b|ciphertext)')
WITHHELD_LINE = '[line withheld: it matches a secret pattern]'
SECRET_FILE = re.compile(r'(?i)(^password$|identity\.json$|secret|\.cred(\.|$)|\.key$|^keys?\.json$|^keystore\.json$|^priv|^jwt)')
SECRET_DIRS = ('faucet-secrets', 'funder-secrets', 'vr-owner-keys', 'auth', 'jwt', 'ureth-key')   # every file in these is a secret (auth and jwt are what the root and shard services mount besides their own state; ureth-key, ureth's node key)


class SecretScanError(Exception):
    """The scan for the generation's secrets could not be completed: nothing derived from the generation's services may be uploaded."""
SECRET_FIELD = re.compile(r'(?i)(priv|secret|password|seed|mnemonic|ciphertext|crypto|owner[_-]?key|evm[_-]?key)')


def _json_secrets(node, out, under_secret=False):
    """The string values of a key file that are private: every string under a field whose name says so (a key file's public fields stay readable in the logs)."""
    if isinstance(node, dict):
        for k, v in node.items():
            _json_secrets(v, out, under_secret or bool(SECRET_FIELD.search(str(k))))
    elif isinstance(node, list):
        for v in node:
            _json_secrets(v, out, under_secret)
    elif isinstance(node, str) and under_secret and len(node) >= 12:
        out.add(node)


def known_secrets(gen):
    """The literal secrets of a generation: whole contents of the files that are secrets by name (faucet-secrets/*, funder-secrets/*, vr-owner-keys/*, validator*/auth credentials and every
    *.key/*.cred), and the private fields of its JSON key files. Shallow walk (depth 4, files under 256 KB): the chain data directories are not entered.
    Fails closed (SecretScanError): no generation directory, a walk error, a file of the secret kind that cannot be read, or a scan that finds nothing (a real generation
    always has its faucet password and Engine JWT, so an empty result means the scan did not see it)."""
    found, root, problems = set(), Path(gen), []
    if not root.is_dir():
        raise SecretScanError(f'{gen} is not a generation directory')
    for dirpath, dirnames, filenames in os.walk(root, onerror=lambda error: problems.append(f'{error.filename}: {error.strerror}')):
        depth = len(Path(dirpath).relative_to(root).parts)
        dirnames[:] = [d for d in dirnames if depth < 4 and d not in ('data', 'db', 'static_files', 'reth', 'ureth-data')]
        in_secret_dir = any(part in SECRET_DIRS for part in Path(dirpath).relative_to(root).parts)
        for name in filenames:
            path = Path(dirpath) / name
            if not (in_secret_dir or SECRET_FILE.search(name)):
                continue
            try:
                if not path.is_file() or path.stat().st_size > 262144:
                    continue   # a socket, a link to nowhere or a large file is not a key file
                text = path.read_text(errors='ignore').strip()
            except OSError as error:
                problems.append(f'{path}: {error.strerror or error}')
                continue
            if name.endswith('.json'):
                try:
                    _json_secrets(json.loads(text), found)
                    continue
                except ValueError:
                    pass
            if len(text) >= 8:
                found.add(text)
                found.update(t for t in re.findall(r'[A-Za-z0-9+/=_.-]{16,}', text))
    if problems:
        raise SecretScanError('; '.join(problems[:5]))
    if root.name.endswith('-restored'):   # its authorities stay mounted from the original generation, which the restore leaves beside it
        found |= known_secrets(root.with_name(root.name[:-len('-restored')]))
    if not found:
        raise SecretScanError(f'no secret found under {gen}')
    return found


def redact_log(text, secrets=()):
    """The lines of `text` with every known secret literal replaced and every line that matches a secret pattern withheld; returns (lines, scrubbed, withheld)."""
    out, scrubbed, withheld = [], 0, 0
    for line in text.splitlines():
        for secret in sorted(secrets, key=len, reverse=True):
            if secret in line:
                line = line.replace(secret, '[redacted]')
                scrubbed += 1
        if SECRET_LINE.search(line):
            out.append(WITHHELD_LINE)
            withheld += 1
        else:
            out.append(line)
    return out, scrubbed, withheld
RESULT_RESERVED, RESULT_ACKNOWLEDGED = 1, 3   # ElectionPolicy.ResultState


PROXY_IPS = ('203.0.113.', '198.51.100.')   # documentation ranges: the client addresses the nginx in front would have set in X-Forwarded-For


COMPOSE_TIMEOUT = 900   # seconds: a stuck Compose call fails the stage instead of blocking it (an `up` that pulls or starts 30 services is the longest)


class Failure(Exception):
    pass


def repeated_certificates(log):
    """The T2 repeats a stop window's shard logs show: a certificate admitted for the shard round of the one before it, at a later root round. It makes a request built
    on the earlier certificate stale, which is the shape of the #886 two-stage bound. Each once, however many shard nodes logged it."""
    last, found = {}, {}
    for line in log.splitlines():
        name, _, text = line.partition('|')
        try:
            entry = json.loads(text)
        except ValueError:
            continue
        if not isinstance(entry, dict) or entry.get('message') != 'certificate admitted':
            continue
        node, seen = name.strip(), (entry.get('round'), entry.get('rootRound'))
        before = last.get(node)
        if before and before[0] == seen[0] and before[1] != seen[1]:
            found.setdefault(seen[1], {'shardRound': seen[0], 'rootRound': seen[1], 'firstRootRound': before[1], 'time': entry.get('time')})
        last[node] = seen
    return [found[k] for k in sorted(found)]


class Rehearsal:
    rpc_host = None   # the gateway this instance reads and funds through, derived in __init__ from the generation

    def __init__(self, generation, evidence, cast):
        self.gen, self.evidence, self.cast = Path(generation).resolve(), Path(evidence), cast
        self.adopt(self.gen)
        self.bind_endpoints()
        self.evidence.mkdir(parents=True, exist_ok=True)
        self.log = (self.evidence / 'rehearsal.log').open('a')
        self.results = []
        self.lifecycle = service_lifecycle.Watch(self)
        self.pods = ()
        self.manual_vr_publication = False
        self.reset_args = {}
        self.ubft = None
        self.restore_pin = None
        self.target = 2   # the root epoch to observe
        self.joiners = set()   # entities started but not yet members of the committee that certifies
        self.checkpoint_evidence = None   # vr-exactk-recover: the checkpoint-evidence helper binary
        self.checkpoint_archive = None   # cp-returning: the checkpoint-archive helper binary
        self.recover_index = None   # vr-pos-recover: the validator whose authority is lost (default: the last)

    def bind_endpoints(self):
        """Bind this rehearsal to the gateway its generation publishes; refuse a missing port or an environment naming another network."""
        self.rpc_host = generation_ports.resolve_port(self.gen, 'rpc')
        self._faucet = None

    @property
    def faucet(self):
        """The faucet guard this generation publishes, derived on first use and refused when its port or environment is wrong."""
        if self._faucet is None:
            self._faucet = generation_ports.resolve_port(self.gen, 'faucet')
        return self._faucet

    def published_gateway(self):
        """The host address this generation publishes its JSON-RPC gateway on."""
        return generation_ports.resolve_port(self.gen, 'rpc')

    def members(self):
        """The entities of the committee that certifies now: every entity but the joiners."""
        return [i for i in range(1, self.n + 1) if i not in self.joiners]

    def evh(self):
        """The evidence directory of the handoff being driven (the second handoff keeps its own, the first one's files have the same names)."""
        path = self.evidence / ('handoff' if self.target == 2 else f'handoff-epoch{self.target}')
        path.mkdir(exist_ok=True)
        return path

    def previous_trust_base(self):
        """The trust base of the epoch the handoff leaves: the genesis one, then the one the previous handoff installed."""
        return self.gen / 'network' / ('trust-base.json' if self.target == 2 else f'handoff/trust-base-epoch{self.target - 1}.json')

    def adopt(self, generation):
        """Work on this generation from now on (a reset gives it another directory and network identity)."""
        self.gen = Path(generation).resolve()
        self.manifest = json.loads((self.gen / 'manifest.json').read_text())
        self.n = self.manifest['validators']
        self.chain_id, self.genesis = self.manifest['chain_id'], self.manifest['genesis_hash'].lower()
        self._last_funding_nonce = None

    @property
    def network_id(self):
        return json.loads((self.gen / 'network/trust-base.json').read_text())['networkId']

    def reset_inventory_args(self, a):
        """(reset.py flags, generator arguments) for the old generation's retired-key inventory (#1297): a generation with a signed history
        supplies its own, the history its aggregator serves, verified against the pinned genesis and exported with --keys-out; a --no-utb
        rehearsal generation has none and is reset as --disposable."""
        utb = self.manifest.get('utb')
        if not utb:
            return ['--disposable'], []
        _, _, bundle = self.utb_history('reset-inventory', utb['genesis_id'])
        keys = self.evh() / 'utb-history-reset-inventory-keys.json'
        run = subprocess.run([a['ubft'], 'trust-base', 'utb-verify', '--bundle', str(bundle), '--utb-genesis-id', utb['genesis_id'], '--keys-out', str(keys)],
                             text=True, capture_output=True)
        self.expect(run.returncode == 0 and keys.is_file(), 'the old generation\'s signed history exports its root keys (the reset inventory)', (run.stdout + run.stderr).strip()[-300:])
        return [], ['--prior-generation', str(keys)]

    def reset_utb_args(self):
        """Keep the old generation's profile while deriving the replacement's own pin."""
        utb = self.manifest.get('utb')
        if not utb:
            return ['--no-utb']
        args = ['--utb', '--utb-aggregator', utb.get('aggregator', 'integration')]
        if rule := utb_protocol.generation_rule(utb):
            args.append(rule)
        return args

    def block_interval_s(self):
        """The generation's EVM block interval in seconds (generate.py --block-interval-ms, bft-core#1167); 0 for a fast package or one from before it."""
        return ((self.manifest.get('evm_block') or {}).get('interval_ms') or 0) / 1000

    # --- recording -------------------------------------------------------------------------------------------------------------
    def scrub(self, text, patterns=False):
        """`text` for the job log: every known secret literal of the generation replaced; with `patterns` (service log tails) also every line that matches a secret pattern
        withheld. Fails closed: if the generation cannot be scanned, or a literal survives, the text is replaced by a notice; never raises. The scan is made once per
        generation directory (a cache keyed by it), not per line."""
        try:
            if getattr(self, '_scrub_gen', None) != getattr(self, 'gen', None):
                self._scrub_secrets, self._scrub_gen = known_secrets(self.gen), self.gen
            secrets = self._scrub_secrets
            lines = redact_log(text, secrets)[0] if patterns else self._literals(text, secrets)   # the driver's own words may contain 'token' or 'credential': only service tails get the patterns
            body = '\n'.join(lines)
            if any(secret in body for secret in secrets):
                return '[output withheld: a known secret literal survived the redaction]'
            return body
        except Exception as error:
            return f'[output withheld: the secret scan failed: {error}]'

    def rescan(self):
        """Scan the generation again at the next `scrub`: a key or credential written after the last scan (a joiner's, a restarted authority's) is a secret from then on.
        Called at the start of every stage and after the stages' own key writes."""
        self._scrub_gen = None

    @staticmethod
    def _literals(text, secrets):
        out = []
        for line in text.splitlines():
            for secret in sorted(secrets, key=len, reverse=True):
                line = line.replace(secret, '[redacted]')
            out.append(line)
        return out

    def say(self, text):
        line = f'{datetime.datetime.now(datetime.timezone.utc).strftime("%H:%M:%SZ")} {self.scrub(text)}'
        print(line, flush=True)
        self.log.write(line + '\n')
        self.log.flush()

    def expect(self, condition, what, detail=''):
        """A Failure's text is scrubbed where `stage` prints and records it, and a passing detail where `say` prints it; a service log tail is passed through `scrub(tail, True)` first."""
        if not condition:
            raise Failure(f'{what}' + (f': {detail}' if detail else ''))
        self.say(f'  ok   {what}' + (f' ({detail})' if detail else ''))

    def stage(self, name, fn):
        self.rescan()
        self.say(f'== {name}')
        watch = getattr(self, 'lifecycle', None)
        token = service_lifecycle.active.set(watch)
        try:
            if watch:
                watch.check(f'before stage {name}')
            fn()
            if watch:
                watch.check(f'after stage {name}')
        except Exception as error:   # a failed stage is recorded as failed, then the run stops: later stages depend on it
            if watch and not watch.failure_reported:
                # A stage can fail on RPC before reaching its normal end.
                # Preserve the lifecycle diagnosis as well as the original error.
                try:
                    watch.check(f'failure of stage {name}')
                except Exception as lifecycle_error:
                    self.say(f'  lifecycle at failure: {lifecycle_error}')
            self.rescan()   # a failure's text is printed after whatever the stage wrote
            self.say(f'FAIL {name}: {error}')
            self.results.append((name, 'FAIL', self.scrub(str(error))))   # result.json is uploaded with the evidence
            raise
        finally:
            service_lifecycle.active.reset(token)
        self.say(f'PASS {name}')
        self.results.append((name, 'PASS', ''))

    # --- docker and RPC --------------------------------------------------------------------------------------------------------
    def check_compose_protocol(self, compose=None):
        utb = self.manifest.get('utb') or {}
        network = self.gen / 'network'
        utb_protocol.check_vr_quality(network, utb)
        pin = utb_protocol.generation_pin(network, utb)
        if compose is None:
            compose = handoff_ops.load_compose(self.gen)
        utb_protocol.check_compose(compose, pin, self.n)
        if utb_protocol.derived(utb_protocol.generation_rule(utb)):
            if self.ubft is None:
                raise ValueError('revision 5 rehearsal startup needs --ubft to verify the UTB manifest')
            utb_protocol.check_manifest(self.ubft, network)

    def compose(self, *args, check=True, timeout=COMPOSE_TIMEOUT):
        """This generation's Compose, through compose_guard (the project pinned, the environment cleared)."""
        if args and args[0] in ('up', 'start', 'restart'):
            self.check_compose_protocol()
        return service_lifecycle.compose_run(self.gen, *args, extra_files=handoff_ops.overrides(self.gen), check=check,
                                 timeout=timeout).stdout

    def services(self):
        return self.compose('config', '--services').split()

    def inner(self, url, method, params=()):
        return self.inner_reply(url, method, params).get('result')

    def inner_reply(self, url, method, params=()):
        """JSON-RPC to a validator's execution client from inside the validator network (the rpc container has python, ureth has no curl)."""
        code = ('import json,sys,urllib.request as u;'
                'r=u.Request(sys.argv[1],json.dumps({"jsonrpc":"2.0","id":1,"method":sys.argv[2],"params":json.loads(sys.argv[3])}).encode(),{"Content-Type":"application/json"});'
                'print(u.urlopen(r,timeout=10).read().decode())')
        out = self.compose('exec', '-T', 'rpc', 'python3', '-c', code, url, method, json.dumps(list(params)))
        return json.loads(out)

    def ureth(self, i, method, params=()):
        return self.inner(f'http://ureth{i}:8545', method, params)

    @staticmethod
    def http(host, method, path, body=None, headers=None, timeout=15):
        """(status, text). A refusal is a status, not an exception; a connection the server closes first is reported as status 0 with the reason."""
        conn = http.client.HTTPConnection(host, timeout=timeout)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            response = conn.getresponse()
            return response.status, response.read().decode(errors='replace')
        except (ConnectionError, http.client.HTTPException, OSError) as error:
            return 0, type(error).__name__
        finally:
            conn.close()

    def rpc(self, body, ip, host=None):
        # the instance's own gateway, read at call time: checkpoint_live_gate.require_private_gateway checks it against the generation and binds
        # it to this instance, so the CLI (this module running as __main__) sends to the gateway it verified, not to an imported copy's
        host = host or self.rpc_host
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        return self.http(host, 'POST', '/', data, {'Content-Type': 'application/json', 'X-Forwarded-For': ip})

    def call(self, method, params=(), ip=PROXY_IPS[0] + '10'):
        for attempt in range(6):
            status, text = self.rpc({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': list(params)}, ip)
            if status != 429 or attempt == 5:
                break
            self.say(f'  {method}: 429 from the per-client limit (20 requests/s, burst 60), waiting 1 s ({attempt + 1}/5)')   # the limit is the package's; a driver that bursts waits for it
            time.sleep(1)
        if status != 200:
            raise Failure(f'{method} through the public gateway: {status} {text}')
        return json.loads(text).get('result')

    def wait(self, what, probe, seconds, every=3):
        deadline = time.monotonic() + seconds
        last = None
        while time.monotonic() < deadline:
            try:
                last = probe()
                if last:
                    return last
            except recovery_election.ScopeConsumed:
                raise
            except Exception as error:   # services start in any order; a probe that raises is "not yet"
                last = error
            time.sleep(every)
        raise Failure(f'{what}: not within {seconds} s (last: {last})')

    def cast_run(self, *args, timeout=120):
        """`cast` output. Bounded like every other call here: a hung cast must fail the step, not outlive the stage's own deadline (#1579)."""
        return subprocess.run([self.cast, *args], check=True, text=True, capture_output=True, timeout=timeout).stdout.strip()

    # --- stages ----------------------------------------------------------------------------------------------------------------
    def up(self):
        self.check_compose_protocol()
        start_generation.check_start(self.gen)
        self.compose('config', '--quiet')
        # every service except the signing authorities (live since generation, never restarted) and the faucet signer (it verifies hCaptcha itself and
        # is the only service that talks to a third party: the host starts it, the rehearsal does not); the faucet guard has no dependency on it
        excluded = ('authority', 'participant') if self.manual_vr_publication else ('authority',)
        start = [s for s in self.services() if not s.startswith(excluded) and s != 'signer']
        self.compose('up', '-d', '--no-deps', *start)
        def missing():
            running = set(self.compose('ps', '--services', '--status', 'running').split())
            return sorted(set(start) - running)
        try:
            self.wait('every started service is running', lambda: not missing(), 120)
        except Failure:
            self.say('  not running: ' + ' '.join(missing()))
            self.say(self.compose('ps', '-a', check=False))
            for name in missing()[:4]:
                self.say(f'--- last log of {name}\n' + self.scrub(self.compose('logs', '--no-color', '--tail', '25', name, check=False), True))
            raise
        running = set(self.compose('ps', '--services', '--status', 'running').split())
        self.expect(True, 'every non-authority service except the signer is running', f'{len(start)} services')
        self.expect('signer' not in running, 'the faucet signer is not running (no third-party call in the rehearsal)')
        head = self.wait('a pinned validator serves a public gateway head',
                         lambda: self.http(self.rpc_host, 'GET', '/healthz')[0] == 200, 600)
        self.expect(head, 'the public gateway is healthy')
        if self.manifest.get('utb') and not self.manifest.get('pos'):
            self.poa_history()

    def poa_history(self):
        """Check the history of this PoA generation, including a replacement after reset."""
        self.expect(bool(self.ubft), 'PoA history verification needs --ubft')
        pin = self.manifest['utb']['genesis_id']
        epoch = self.utb_genesis_epoch()
        tip, entry, _ = self.utb_history(f'poa-{self.gen.name}', pin, wait=True)
        self.expect((tip, entry) == (epoch, pin), 'PoA serves exactly the pinned genesis entry', f'epoch {tip}, tip {entry}')

    def identity(self):
        for i in range(1, self.n + 1):
            chain = int(self.ureth(i, 'eth_chainId'), 16)
            genesis = self.ureth(i, 'eth_getBlockByNumber', ['0x0', False])['hash'].lower()
            self.expect(chain == self.chain_id and genesis == self.genesis, f'validator {i} reports the manifest chain id and block-zero hash', genesis)
        self.expect(int(self.call('eth_chainId'), 16) == self.chain_id, 'the public gateway reports the manifest chain id')

    def first_tx(self):
        to = '0x' + '11' * 20   # an ordinary account (0x..01 is the ecrecover precompile)
        before = int(self.call('eth_getBalance', [to, 'latest']), 16)
        receipt = json.loads(self.send_via_gateway(to))
        self.expect(receipt['status'] == '0x1', 'the funded first transaction succeeded', json.dumps(receipt)[:600])
        for i in range(1, self.n + 1):
            r = self.wait(f'validator {i} has the receipt', lambda i=i: self.ureth(i, 'eth_getTransactionReceipt', [receipt['transactionHash']]), 120)
            self.expect(r['blockHash'] == receipt['blockHash'], f'validator {i} has it in the same block', r['blockHash'])
            self.expect_receipt_balance(to, receipt, before + 1, 'the recipient balance grew by the transferred wei', validator=i)
        self.tx = receipt

    def funder_address(self):
        """The generation's funder account (generate.py: funder-secrets/, manifest funder_address): it signs every transfer the tools make. The faucet key
        is the eth-faucet signer's alone; a transaction from it anywhere else leaves the signer's nonce stale (bft-core#1287)."""
        if 'funder_address' not in self.manifest:
            raise Failure('the generation has no funder account (manifest funder_address, funder-secrets/): the faucet key is the faucet signer\'s alone')
        return self.manifest['funder_address']

    def funder_keys(self):
        """(funder-secrets/ with keystore.json and password, the funder address)."""
        secrets = self.gen / 'funder-secrets'
        if not (secrets / 'keystore.json').is_file():
            raise Failure(f'{secrets} has no keystore.json: the faucet key is the faucet signer\'s alone')
        return secrets, self.funder_address()

    def raw_tx(self, to, nonce, price, value=1):
        secrets, _ = self.funder_keys()
        return self.cast_run('mktx', '--keystore', str(secrets / 'keystore.json'), '--password-file', str(secrets / 'password'), '--legacy', '--nonce', str(nonce),
                             '--gas-price', str(price), '--gas-limit', '21000', '--chain', str(self.chain_id), '--value', str(value), to)

    def send_via_gateway(self, to):
        # cast talks to the public gateway: the gateway only accepts the allow-listed methods, and the generated proxy peer is trusted only with X-Forwarded-For,
        # which cast cannot set: sign offline, then submit through the gateway ourselves
        sender = self.funder_address()
        nonce = int(self.call('eth_getTransactionCount', [sender, 'latest']), 16)
        price = int(self.call('eth_gasPrice'), 16)
        sent = self.call('eth_sendRawTransaction', [self.raw_tx(to, nonce, price)])
        self.say(f'  submitted {sent} (nonce {nonce}, gas price {price})')
        receipt = self.wait('the transaction is mined', lambda: self.call('eth_getTransactionReceipt', [sent]), 180)
        return json.dumps(receipt)

    def gateway_limits(self):
        a, b = PROXY_IPS[0] + '20', PROXY_IPS[1] + '20'
        ok = {'jsonrpc': '2.0', 'id': 1, 'method': 'eth_chainId', 'params': []}
        s, _ = self.rpc(ok, a)
        self.expect(s == 200, 'an allowed method is served')
        for name, method in (('signing', 'eth_sign'), ('admin', 'admin_peers'), ('engine', 'engine_newPayloadV3'), ('debug', 'debug_traceTransaction'), ('accounts', 'eth_accounts')):
            s, _ = self.rpc(dict(ok, method=method), b)
            self.expect(s == 400, f'a {name} method ({method}) is refused', f'status {s}')
        s, _ = self.rpc([ok], b)
        self.expect(s == 400, 'a batch is refused', f'status {s}')
        s, _ = self.rpc(b'{not json', b)
        self.expect(s == 400, 'malformed JSON is refused', f'status {s}')
        s, text = self.rpc(json.dumps(dict(ok, params=['x' * 20000])).encode(), b)
        self.expect(s in (400, 0), 'a body over 16 KiB (an ordinary method) is refused', f'status {s} {text[:40] if s == 0 else ""}')
        s, _ = self.http(self.rpc_host, 'POST', '/other', json.dumps(ok).encode(), {'X-Forwarded-For': b})
        self.expect(s == 400, 'another path is refused', f'status {s}')
        s, _ = self.http(self.rpc_host, 'POST', '/', json.dumps(ok).encode())
        self.expect(s == 400, 'a request without the proxy-set client address is refused', f'status {s}')
        burst = PROXY_IPS[0] + '30'
        # the bucket admits a burst of 60 and then 20/s: 100 requests at once (16 threads, the gateway's 8 workers) end in about 100 d / 8 for a
        # round trip d, 0.6 s at 45 ms (a dozen tokens of refill); only a round trip above about 160 ms would leave none of them refused
        with concurrent.futures.ThreadPoolExecutor(16) as pool:
            statuses = list(pool.map(lambda _: self.rpc(ok, burst)[0], range(100)))
        self.expect(429 in statuses and statuses.count(200) >= 60, 'a burst from one client address is served up to its bucket, then rate limited (burst 60, 20/s per address)',
                    f'{statuses.count(200)}x200 {statuses.count(429)}x429')
        s, _ = self.rpc(ok, PROXY_IPS[1] + '31')
        self.expect(s == 200, 'ordinary requests from other clients are still served during the burst window')
        time.sleep(1.2)
        s, _ = self.rpc(ok, burst)
        self.expect(s == 200, 'the limited client is served again after the window')

    def faucet_guard(self):
        faucet = self.faucet
        self.compose('up', '-d', '--no-deps', 'faucet')
        ip = {'X-Forwarded-For': PROXY_IPS[0] + '40', 'Content-Type': 'application/json'}
        self.wait('the faucet guard answers', lambda: self.http(faucet, 'GET', '/api/network')[0] == 200, 120)
        s, text = self.http(faucet, 'GET', '/api/network')
        pin = json.loads(text)
        self.expect(pin['chain_id'] == self.chain_id and pin['genesis_hash'].lower() == self.genesis, 'the faucet publishes the manifest network pin')

        def claim(body, headers=ip):
            return self.http(faucet, 'POST', '/api/claim', body if isinstance(body, bytes) else json.dumps(body).encode(), headers)
        good = {'address': '0x' + '11' * 20, 'chain_id': self.chain_id, 'genesis_hash': self.genesis}
        for what, body in (('an address that is not hex', dict(good, address='0xnot-an-address')), ('a short address', dict(good, address='0x1234')),
                           ('the zero address', dict(good, address='0x' + '00' * 20)), ('a missing address', {'chain_id': self.chain_id})):
            s, _ = claim(body)
            self.expect(s == 400, f'{what} is refused', f'status {s}')
        s, _ = claim(b'{bad json')
        self.expect(s == 400, 'malformed JSON is refused', f'status {s}')
        s, _ = claim(json.dumps(dict(good, pad='x' * 4096)).encode())
        self.expect(s in (400, 0), 'a body over 2 KiB is refused', f'status {s}')
        s, _ = claim(dict(good, chain_id=self.chain_id + 1))
        self.expect(s == 409, 'a wallet on another chain id gets the wrong-network answer', f'status {s}')
        s, _ = claim(dict(good, genesis_hash='0x' + '22' * 32))
        self.expect(s == 409, 'a wallet pinned to another (reset) genesis gets the wrong-network answer', f'status {s}')
        s, text = claim(good)
        self.expect(s == 400 and 'hCaptcha' in text, 'a claim without a captcha token is refused before any reservation or signer call', f'status {s}')
        running = set(self.compose('ps', '--services', '--status', 'running').split())
        self.expect('signer' not in running, 'the signer was never started: no request reached a third party')
        self.say('  note the duplicate/rate-limited claim (one per address and IP per 24 h) needs a request that passes the captcha: host-only')

    def load(self):
        """Sustained load at the gateway's limits (loadgen.py, the tool the host runs too): 20 signed transfers a second for 20 s from four client addresses (5/s
        each, under the 20/s per-address limit), every accepted transfer must be mined successfully and every validator must agree on the sender's nonce after."""
        (secrets, sender), summary = self.funder_keys(), self.evidence / 'load.json'
        out = subprocess.run([sys.executable, str(Path(__file__).with_name('loadgen.py')), '--rpc', 'http://' + self.rpc_host + '/', '--chain-id', str(self.chain_id),
                              '--sender', sender, '--keystore', str(secrets / 'keystore.json'), '--password-file', str(secrets / 'password'),
                              '--cast', self.cast, '--rate', '20', '--duration', '20', '--ips', '4', '--min-accepted', '350', '--out', str(summary)],
                             text=True, capture_output=True)
        self.say(out.stdout.strip() or out.stderr.strip())
        self.expect(out.returncode == 0, 'the generated load was accepted and every accepted transfer mined successfully', (json.loads(summary.read_text()) if summary.exists() else {}).get('problems', out.stderr[-300:]))
        nonces = {i: self.ureth(i, 'eth_getTransactionCount', [sender, 'latest']) for i in range(1, self.n + 1)}
        self.wait('every validator has the same sender nonce', lambda: len({self.ureth(i, 'eth_getTransactionCount', [sender, 'latest']) for i in range(1, self.n + 1)}) == 1, 120)
        self.expect(True, 'every validator agrees on the sender nonce after the load', str(nonces))

    REGISTRY = '0xff00000000000000000000000000000000000003'

    def view(self, to, signature, *args, block='latest'):
        """A contract view through the public gateway: eth_call with cast-encoded data, decoded by cast. `signature` is cast's 'name(inputs)(outputs)'."""
        return [int(line.split()[0]) for line in self.view_text(to, signature, *args, block=block).splitlines()]

    def view_text(self, to, signature, *args, block='latest'):
        function = signature.split(')(')[0] + ')'
        data = self.cast_run('calldata', function, *args)
        raw = self.call('eth_call', [{'to': to, 'data': data}, block])
        return self.cast_run('abi-decode', signature, raw)

    def pos_smoke(self):
        """OPERATOR.md 5a's smoke, run: the containers started on the PoS genesis, the contracts are there, the election clock ticks and the custody has applied every
        root record. The first start of the packaged PoS genesis (#587's open item); it says nothing about a handoff (that is a later stage)."""
        pos = self.manifest.get('pos')
        self.expect(pos and pos.get('profile') == 'vr-pos16', 'the generation has governed PoS')
        net = self.gen / 'network'
        self.expect((net / 'pos-genesis-assignment.txt').read_text().strip() == pos['genesis_assignment'], 'the shipped genesis assignment id is the manifest one', pos['genesis_assignment'])
        deployment = json.loads((net / 'deployment.json').read_text())
        ids = json.loads(self.view_text(deployment['registry'], 'committeeIds()(uint64[])'))
        self.expect(len(ids) == self.n, f'VR has {self.n} genesis members', str(ids))
        for name, address in (('registry', self.REGISTRY), ('custody', deployment['custody']), ('election', deployment['election'])):
            code = self.call('eth_getCode', [address, 'latest'])
            self.expect(len(code) > 100, f'the {name} contract has code at its genesis address', f'{address} {(len(code) - 2) // 2} bytes')
        first = self.view(self.REGISTRY, 'progress()(uint64)')[0]
        self.say(f'  registry progress {first}')
        later = self.wait('the election clock rises (the registry progress)', lambda: (lambda v: v if v > first else None)(self.view(self.REGISTRY, 'progress()(uint64)')[0]), 240)
        self.expect(later > first, 'the registry progress rises on the running chain', f'{first} -> {later}')
        self.say('  election thresholds (rounds, seconds): ' + ' '.join(map(str, self.view(deployment['election'], 'thresholds()(uint256,uint256)'))))
        def applied():
            count = self.view(self.REGISTRY, 'recordCount()(uint64)')[0]
            return count if count == self.view(deployment['custody'], 'recordCursor()(uint64)')[0] else None
        self.expect(self.wait('the custody has applied every root record', lambda: applied() is not None, 240), 'recordCursor equals recordCount', str(applied()))
        names = [f'{role}{i}' for i in range(1, self.n + 1) for role in ('root', 'shard')]
        logs = self.compose('logs', '--no-color', *names, check=False)
        bad = [line for line in logs.splitlines() if 'AssignmentNotActive' in line or 'revert' in line.lower()]
        self.expect(not bad, 'no revert or AssignmentNotActive in any root or shard log', f'{len(bad)} lines' + (': ' + bad[0][:200] if bad else ''))

    def vr_bridge_rotate(self):
        import governed_rehearsal
        governed_rehearsal.bridge_rotation(self)

    def vr_wait_epoch(self):
        """Observe the automatic handoff without taking over from the VR participants."""
        pos = self.manifest.get('pos') or {}
        self.expect(pos.get('profile') == 'vr-pos16', 'waiting for a VR generation')
        transport = handoff_ops.DockerTransport(self.gen)

        def certified():
            epochs = [self.root_epoch(i, transport) for i in range(1, self.n + 1)]
            if all(epoch == self.target for epoch in epochs) or any(epoch and epoch > self.target for epoch in epochs):
                return epochs
            return None

        epochs = self.wait(f'every root certifies at epoch {self.target}', certified, 2 * pos['cadence_seconds'] + 300, every=10)
        self.expect(epochs == [self.target] * self.n, f'every root certified at epoch {self.target}', str(epochs))

    def vr_pos_advance(self):
        import vr_advance
        vr_advance.advance(self.gen, self.target, self.evh())

    def vr_pos_publish(self):
        """The next election, published by the genesis members' own proofs (vr_recover.py), for a generation without participant containers."""
        import vr_recover
        vr_recover.vr_pos_publish(self)

    def governed_join(self):
        import governed_join
        governed_join.run(self)

    def governed_raise(self):
        import governed_rehearsal
        governed_rehearsal.raise_stake(self)

    def governed_removal(self):
        import governed_rehearsal
        governed_rehearsal.run(self)

    def vr_silent_successor(self):
        import vr_standing_rehearsal
        vr_standing_rehearsal.run(self)

    def vr_exactk_recover(self):
        """Exact-K recovery of a committed, unacknowledged assignment (vr_exactk.py; vrdev build, manual)."""
        import vr_exactk
        # the stage asks for the recovery itself after its stall window: an automatic one would spend the one recovery first (#1576 review)
        self.expect(self.manifest.get('vr_recovery_after') == 0,
                    'the generation runs the automatic exact recovery off (generate.py --vr-recovery-after 0): this stage requests the recovery by hand')
        vr_exactk.vr_exactk_recover(self, self.checkpoint_evidence)

    def vr_exactk_member(self):
        """Exact-K recovery of a committed, unacknowledged assignment whose members differ from K's (vr_exactk_member.py; vrdev build, manual)."""
        import vr_exactk_member
        # as vr-exactk-recover: the stage asks for the recovery itself after its stall window, which is longer than the packaged deadline, so an
        # automatic recovery would spend the one recovery inside the window (#1576)
        self.expect(self.manifest.get('vr_recovery_after') == 0,
                    'the generation runs the automatic exact recovery off (generate.py --vr-recovery-after 0): this stage requests the recovery by hand')
        vr_exactk_member.run(self, self.checkpoint_evidence)

    def vr_exactk_auto(self):
        """Exact-K recovery of a committed, unacknowledged assignment with no operator command: the roots' own policy recovers it once due
        (vr_exactk_auto.py; vrdev build, manual). It needs the automatic recovery on, which the two manual stages above require off."""
        import vr_exactk_auto
        self.expect(isinstance(self.manifest.get('vr_recovery_after'), int) and self.manifest['vr_recovery_after'] > 0,
                    'the generation leaves the automatic exact recovery on (generate.py --vr-recovery-after N, N > 0): this stage never asks for '
                    'the recovery, the roots\' policy makes it', str(self.manifest.get('vr_recovery_after')))
        vr_exactk_auto.run(self, self.checkpoint_evidence)

    def cp_returning(self):
        """Checkpoint live gate: a returning signer after a host replacement (checkpoint_live_gate.py; the allowlisted package build, manual)."""
        import checkpoint_live_gate
        checkpoint_live_gate.cp_returning(self)

    def cp_returning_crossing(self):
        """Checkpoint live gate: cp-returning with the archive's boundary one epoch back, so the first QC jump crosses an epoch boundary on
        purpose (checkpoint_live_gate.py; expected to fail until the epoch-crossing backfill is fixed). Runs instead of cp-returning."""
        import checkpoint_live_gate
        checkpoint_live_gate.cp_returning_crossing(self)

    def cp_twin(self):
        """Checkpoint live gate: the original and a whole-home copy running with both gates on (checkpoint_live_gate.py)."""
        import checkpoint_live_gate
        checkpoint_live_gate.cp_twin(self)

    def cp_timing(self):
        """Checkpoint live gate: the checkpoint-started root's round against the incumbents' over a window (checkpoint_live_gate.py)."""
        import checkpoint_live_gate
        checkpoint_live_gate.cp_timing(self)

    def cp_gate_off(self):
        """Checkpoint live gate: the gate turned off fences every later signature (checkpoint_live_gate.py)."""
        import checkpoint_live_gate
        checkpoint_live_gate.cp_gate_off(self)

    def cp_late_seat(self):
        """Checkpoint live gate: the replacement one seat late across two epoch changes, restarted without a newer archive."""
        import checkpoint_live_gate
        checkpoint_live_gate.cp_late_seat(self)

    def cp_activation_crash(self):
        """Checkpoint live gate: the replacement killed at an epoch activation and restarted."""
        import checkpoint_live_gate
        checkpoint_live_gate.cp_activation_crash(self)

    def cp_reference(self):
        """Checkpoint live gate: the replacement's position and duties against the full-replay incumbents."""
        import checkpoint_live_gate
        checkpoint_live_gate.cp_reference(self)

    def cp_fresh_identity(self):
        """Checkpoint live gate: a fresh fifth identity whose first-use key exists only in a checkpoint-started custody home is enrolled
        through `sign-enrollment`, elected and votes."""
        import checkpoint_live_gate
        checkpoint_live_gate.cp_fresh_identity(self)

    def vr_ack_progress(self):
        """The healthy progress from an election's H to J's acknowledgement, with two supported perturbations (vr_ack_progress.py; manual)."""
        import vr_ack_progress
        vr_ack_progress.run(self)

    def vr_late_joiner(self):
        """#1309: a joiner's shard node restored from an epoch-1 pin after two root handoffs, as the validator container starts it, then restarted (vr_late_joiner.py)."""
        import vr_late_joiner
        vr_late_joiner.vr_late_joiner(self)

    def vr_pop_miss(self):
        """#1319: an incumbent that stops answering its handoff PoP is parked by a certified miss (vr_pop_miss.py)."""
        import vr_pop_miss
        vr_pop_miss.vr_pop_miss(self)

    def vr_joiner_exit(self):
        """#1316: the late joiner's exit: no election transaction after its retirement request, the first claim attempt after maturity succeeds
        (vr_late_joiner.py; waits out custody's 3,600 s time floor)."""
        import vr_late_joiner
        vr_late_joiner.vr_joiner_exit(self)

    def vr_weighted_roster(self):
        import vr_weighted_roster
        vr_weighted_roster.run(self)

    def vr_finalizer(self):
        """#1323: two elections with every member's participation at once, first without the finalizer order (the pre-#1323 race), then with
        it; counts the finalizeCandidate and VR.publish transactions and their reverts (vr_late_joiner.py)."""
        import vr_late_joiner
        vr_late_joiner.vr_finalizer(self)

    def vr_reject(self):
        """#1311: an elected joiner that never sends its handoff PoP; its output expires and the roots reject it themselves (vr_reject.py)."""
        import vr_reject
        vr_reject.vr_reject(self)

    def vr_pos_recover(self):
        """#1286: one genesis validator's authority is lost; the identity recovers in place on a fresh EVM node identity (vr_recover.py)."""
        import vr_recover
        vr_recover.vr_pos_recover(self)

    def funder_send(self, to, wei):
        """A value transfer from the funder account through the public gateway (fund a disposable operator)."""
        sender = self.funder_address()
        # A different peer may still report the nonce of the preceding mined transfer.
        def next_nonce():
            value = int(self.call('eth_getTransactionCount', [sender, 'latest']), 16)
            return value if self._last_funding_nonce is None or value > self._last_funding_nonce else None
        nonce = next_nonce()
        if nonce is None:
            nonce = self.wait('the funder nonce advanced', next_nonce, 120)
        sent = self.call('eth_sendRawTransaction', [self.raw_tx(to, nonce, int(self.call('eth_gasPrice'), 16), wei)])
        receipt = self.wait(f'the funding of {to} is mined', lambda: self.call('eth_getTransactionReceipt', [sent]), 180)
        self.expect(receipt['status'] == '0x1', f'{wei} wei reach {to}', sent)
        self._last_funding_nonce = nonce
        return receipt

    def balance(self, address, *, validator=None):
        raw = self.call('eth_getBalance', [address, 'latest']) if validator is None else self.ureth(validator, 'eth_getBalance', [address, 'latest'])
        return int(raw, 16)

    def wait_receipt_block(self, receipt, validator=1):
        """Wait for a named backend's canonical receipt block before reading its state."""
        number, block_hash = receipt['blockNumber'], receipt['blockHash']
        detail = f'backend=ureth{validator}:8545 block={number} hash={block_hash}'
        block = self.wait(f'{detail} is available',
                          lambda: self.ureth(validator, 'eth_getBlockByNumber', [number, False]), 120)
        self.expect(block['hash'] == block_hash, 'the backend has the receipt block', f'{detail} actualHash={block["hash"]}')
        return detail

    def expect_receipt_balance(self, address, receipt, expected, what, *, validator=1, minimum=False):
        """Wait for coverage, then check the value once at the receipt block."""
        detail = f'{self.wait_receipt_block(receipt, validator)} address={address}'
        raw = self.ureth(validator, 'eth_getBalance', [address, receipt['blockNumber']])
        self.expect(raw is not None, 'the balance backend serves the receipt block state', f'{detail} balance={raw}')
        balance = int(raw, 16)
        self.expect(balance >= expected if minimum else balance == expected, what,
                    f'{detail} balance={balance} expected{" >= " if minimum else "="}{expected}')
        return balance

    def relayer_receipt(self, output, *actions):
        """The successful pos-relayer command prints the hash of every mined transaction."""
        labels = '|'.join(map(re.escape, actions))
        hashes = re.findall(rf'^(?:{labels}): (0x[0-9a-fA-F]{{64}})$', output, re.MULTILINE)
        self.expect(bool(hashes), f'the relayer reported the {labels} transaction hash')
        tx = hashes[-1]
        receipt = self.wait(f'the relayer {labels} receipt', lambda: self.call('eth_getTransactionReceipt', [tx]), 120)
        self.expect(receipt['status'] == '0x1', f'the relayer {labels} succeeded', tx)
        return receipt

    def node_run(self, args, mounts=()):
        """`ubft` (the node image) in a one-shot container on the validators network, with the limits of the package's own services: read-only, no capabilities,
        bounded, uid 10001. `mounts` are 'host:container[:ro]' volumes. Returns the finished process (text stdout and stderr)."""
        compose = handoff_ops.load_compose(self.gen)
        # the network namespace is read through deploy/testnet/docker_guard.py (bft-core#1623): the project's own networks, by its label
        network = [n['Name'] for n in docker_guard.networks(project=compose['name'])
                   if (n.get('Labels') or {}).get('com.docker.compose.network') == 'validators']
        self.expect(len(network) == 1, 'the generation has one validators network', str(network))
        command = ['docker', 'run', '--rm', '--network', network[0], '--user', '10001:10001', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
                   '--memory', '256m', '--pids-limit', '128', '--tmpfs', '/tmp', '-e', 'HOME=/tmp']
        for mount in mounts:
            command += ['-v', mount]
        return subprocess.run(command + [compose['services']['root1']['image'], *args], text=True, capture_output=True)

    def relayer(self, key_file, *args, joiner=False, mounts=()):
        """`ubft pos-relayer tx ...` in a one-shot container (node_run): the public gateway has no X-Forwarded-For from a host client and the relayer sends each
        transaction to every validator (a joiner's pool has no gossip, bft-core#1362), so it talks to the execution clients directly. The key is copied to a directory only uid 10001
        can read, mounted read-only, and removed afterwards. The relayer's own output is returned: (exit status, stderr). With `joiner` the staged file is a `join`
        identity file instead of a sender key; `mounts` are further volumes."""
        staging = Path(tempfile.mkdtemp(prefix='tn-relayer-key-'))
        try:
            key = staging / 'key'
            key.write_text(Path(key_file).read_text())
            for path, mode in ((key, 0o400), (staging, 0o500)):
                os.chown(path, 10001, 10001)
                os.chmod(path, mode)
            urls = ','.join(f'http://ureth{i}:8545' for i in range(1, self.n + 1))
            run = self.node_run(['pos-relayer', 'tx', *args, '--eth-rpc', urls, '--pos-deployment', '/deployment.json', *(('--joiner',) if joiner else ('--sender-key',)), '/key/key'],
                                [f'{staging}:/key:ro', f'{self.gen / "network" / "pos-deployment.json"}:/deployment.json:ro', *mounts])
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        self.say('  relayer ' + ' '.join(args) + f': exit {run.returncode}: ' + ' | '.join(run.stderr.strip().splitlines()[-4:]))
        return run.returncode, run.stderr

    def exec_in(self, service, *command, binary=False, timeout=None):
        run = compose_guard.exec_(self.gen, service, command, extra_files=handoff_ops.overrides(self.gen), check=False,
                                  text=not binary, timeout=timeout)
        if run.returncode:
            stderr = run.stderr if isinstance(run.stderr, str) else run.stderr.decode(errors='replace')
            raise Failure(f'{service}: {" ".join(command[:5])}: exit {run.returncode}: {stderr.strip()[-500:]}')
        return run.stdout

    def successor_shard_epoch(self):
        """The EVM shard configuration epoch the handoff activates: the one after the last installed (the genesis configuration, or a later one a handoff left)."""
        work = self.gen / 'network' / 'handoff'
        installed = max([json.loads((self.gen / 'network' / 'full-shard-conf.json').read_text())['epoch']] + [json.loads(f.read_text())['epoch'] for f in work.glob('shard-conf-*.json')])
        return installed + 1

    _bundle_lock = threading.Lock()   # the drive advances entities in parallel and they share the bundle files

    def activation_bundles(self, after):
        """The roots' activation bundles of epochs after..target (q3/bundle of root 1, which serves every epoch it installed from its journal), each kept
        once as network/handoff/q3-bundle-<N>.cbor for every authority to read. They are evidence, not trust: an authority verifies each one itself
        from its own pin (bft-core#1085), so a bundle written here and a bundle from anywhere else are refused or accepted alike."""
        transport = getattr(self, 'transport', None) or handoff_ops.DockerTransport(self.gen)
        work = self.gen / 'network' / 'handoff'
        files = []
        with self._bundle_lock:
            for epoch in range(int(after) + 1, self.target + 1):
                path = work / f'q3-bundle-{epoch}.cbor'
                if not path.exists():
                    status, body = transport.post(1, '/api/v1/q3/bundle', json.dumps({'epoch': epoch}).encode())
                    self.expect(status == 200, f'root 1 serves the activation bundle of epoch {epoch}', body[:200].decode(errors='replace'))
                    raw = bytes.fromhex(json.loads(body)['bundle'])
                    tmp = path.with_name(f'.{path.name}.tmp')
                    tmp.write_bytes(raw)
                    os.chmod(tmp, 0o644)
                    os.replace(tmp, path)
                files.append(path)
        return files

    def root_epoch(self, i, transport=None):
        """The epoch of root i's committed certificate, or None while it does not answer."""
        transport = transport or handoff_ops.DockerTransport(self.gen)
        try:
            status, body = transport.post(i, '/api/v1/q3/signers', b'{}')
            return json.loads(body).get('epoch') if status == 200 else None
        except (handoff_ops.HandoffError, ValueError):
            return None

    def q3_status(self, i, transport):
        """Root i's q3/status answer, or None while it does not answer."""
        try:
            status, body = transport.post(i, '/api/v1/q3/status', b'{}')
            return json.loads(body) if status == 200 else None
        except (handoff_ops.HandoffError, ValueError):
            return None

    def root_listens(self, i, transport):
        try:
            transport.post(i, '/api/v1/q3/signers', b'{}')
            return True
        except handoff_ops.HandoffError:
            return False

    PID_SAMPLE_SECONDS = 0.25

    def pid_counters(self, container):
        """The container cgroup's pid counters (threads count: a Go thread is a task): (current, peak or None, events max or None), or None when the cgroup is not readable."""
        for base in (Path(f'/sys/fs/cgroup/system.slice/docker-{container}.scope'), Path(f'/sys/fs/cgroup/docker/{container}'), Path(f'/sys/fs/cgroup/pids/docker/{container}')):
            if not (base / 'pids.current').exists():
                continue
            try:
                current = int((base / 'pids.current').read_text())
                peak = int((base / 'pids.peak').read_text()) if (base / 'pids.peak').exists() else None
                events = None
                if (base / 'pids.events').exists():
                    events = int(dict(line.split() for line in (base / 'pids.events').read_text().splitlines()).get('max', 0))
                return current, peak, events
            except (OSError, ValueError):
                return None
        return None

    ABORT_LINES = re.compile(r'SIGABRT|pthread_create|fatal error|runtime/cgo|\bpanic:|out of memory|PC=')

    def observe_restore(self, i, tag, seconds=30):
        """Watch the joiner's restore start for `seconds`: the effective pid limit of its container (docker inspect, not what was asked for), the cgroup's pid counters
        sampled four times a second, and its whole log (the first crash is at the start of it, #905). Returns the record, also appended to restore-repeat.jsonl."""
        container = self.compose('ps', '-q', f'shard{i}', check=False).strip()
        limit = None
        if container:
            inspect = subprocess.run(['docker', 'inspect', '--format', '{{.HostConfig.PidsLimit}}', container], text=True, capture_output=True)
            limit = int(inspect.stdout.strip()) if inspect.returncode == 0 and inspect.stdout.strip().lstrip('-').isdigit() else None
        current_max, peak, events, samples, end = 0, None, 0, 0, time.time() + seconds
        while time.time() < end:
            got = self.pid_counters(container) if container else None
            if got:
                samples += 1
                current_max = max(current_max, got[0])
                peak = max(peak or 0, got[1] or 0) or peak
                events = max(events, got[2] or 0)
            time.sleep(self.PID_SAMPLE_SECONDS)
        running = f'shard{i}' in self.compose('ps', '--status', 'running', '--services').split()
        whole = self.compose('logs', '--no-color', '--timestamps', f'shard{i}', check=False)
        self.keep_redacted(self.evh() / f'joiner-shard-{i}-restore-whole-{tag}.log', whole)
        lines = whole.splitlines()
        record = {'tag': tag, 'pidsLimit': limit, 'running': running, 'samples': samples, 'currentMax': current_max, 'peak': peak, 'eventsMax': events,
                  'peakOrMax': max(current_max, peak or 0), 'pthreadCreateFailed': any('pthread_create failed' in l for l in lines),
                  'freshDirRefusal': any('restore requires a fresh BFT data directory' in l for l in lines),
                  'head': [l[:220] for l in lines if self.ABORT_LINES.search(l)][:6]}
        with (self.evh() / 'restore-repeat.jsonl').open('a') as out:
            out.write(json.dumps(record) + '\n')
        self.say(f'  restore {tag}: limit {limit} peak {record["peakOrMax"]} (current max {current_max}, pids.events max {events}, {samples} samples) {"running" if running else "NOT running"}'
                 + (' PTHREAD_CREATE FAILED' if record['pthreadCreateFailed'] else ''))
        return record

    def expect_restore_running(self, i):
        """The joiner's restore is up after 30 s. Its whole log is kept either way: the first crash is at the start of it, each restart only adds a refusal (#905), and a
        container in a restart loop can read as running at the moment of the look."""
        record = self.observe_restore(i, 'main')
        logs = self.compose('logs', '--no-color', '--tail', '60', f'shard{i}', check=False)
        self.keep_redacted(self.evh() / f'joiner-shard-{i}-restore.log', logs)
        self.say(f'  joiner shard {i} restoring after 30 s: {"running" if record["running"] else "NOT running"}: ' + self.scrub(' | '.join(logs.strip().splitlines()[-3:])[-500:], True))
        self.keep_redacted(self.evh() / f'joiner-shard-{i}-restore-whole.log', self.compose('logs', '--no-color', '--timestamps', f'shard{i}', check=False))
        self.expect(record['running'], f'the joiner\'s shard node {i} runs as a restore under its new session', self.scrub(logs.strip()[-500:], True))

    def restore_joiner(self, i):
        """The joiner's shard node after the Commit. Its staging run left a candidate without the certificates a node needs (run 40087359371: "durable state is damaged or
        untrusted"), and the genesis configuration does not name it: it comes back by RESTORING, as the native lane does: its execution client and node state are emptied,
        the pin (latest certified record, its technical record and the trust history's body id) is read from a survivor's immutable archive, and the node starts as
        `shard-node restore` under its new session. Once it runs it is started again as an ordinary node (a restore refuses a node that has state)."""
        self.expect(bool(self.restore_pin), 'the joiner\'s restore needs --restore-pin (scripts/h4-restore-pin of the pinned source)')
        val = self.gen / f'validator{i}'
        self.compose('stop', f'shard{i}', f'ureth{i}')
        for sub, keep in (('evm', {'keys.json', 'node-info.json'}), ('archive', set()), ('ureth', set())):
            for path in (val / sub).iterdir():
                if path.name not in keep:
                    shutil.rmtree(path) if path.is_dir() else path.unlink()
        self.compose('up', '-d', '--no-deps', f'ureth{i}')
        self.wait(f'the joiner\'s execution client {i} answers', lambda: self.ureth(i, 'eth_blockNumber') is not None, 180)
        # This package runs the Q3 lane, and a Q3 activation is not archived as a handoff bundle, so no survivor's archive ever holds the new epoch's verified-trust body: the tool is
        # told the V3 body id of every activated epoch from the activation records (H4_RESTORE_BODY_IDS, as every lane does; an operator anchor that the restored node checks against
        # its verified history and refuses to start on a mismatch). Before this the stage waited for the archive to "hold" the body, and passed only while the survivors' newest
        # archived record was still of epoch 1 (the pin was then the predecessor's body id, run 40105312249); it failed once an archive had a record of epoch 2 (runs 40091999009,
        # 40101751785, 40105561580: "neither the archive nor H4_RESTORE_BODY_IDS names epoch 2" for two minutes).
        bodies = self.restore_body_ids()
        self.expect(bool(bodies), 'an activation record names the V3 body id the restore is anchored to')
        env = dict(os.environ, H4_RESTORE_BODY_IDS=bodies)
        newest = bodies.split(',')[-1].split('=')[1]
        attempts = []
        survivors = [j for j in range(1, self.n + 1) if j != i]
        def pinned():
            for j in survivors:
                run = subprocess.run([str(self.restore_pin), str(self.gen / f'validator{j}' / 'archive'), str(self.gen / 'network' / 'trust-base.json'), str(val / 'evm' / 'tip')],
                                     text=True, capture_output=True, env=env)
                attempts.append(f'validator {j} archive: exit {run.returncode}: {(run.stdout + run.stderr).strip()[-300:]}')
                # the pin must be a record of the new epoch: an epoch-1 record also pins (its body id is the predecessor's) and would leave the anchor above untested
                if run.returncode == 0 and f'bodyID=0x{newest}' in run.stdout:
                    return run
            return None
        try:
            pin = self.wait('a survivor\'s archive yields a certified record of the new epoch to pin', pinned, 120)
        except Failure:
            pin = None
        (self.evh() / f'joiner-restore-pin-{i}.txt').write_text('\n'.join(attempts) + '\n')
        self.say(f'  restore pin: {len(attempts)} attempt(s): {attempts[-1][:200]}')
        if pin is None:
            pin = subprocess.CompletedProcess([], 1, '', attempts[-1] if attempts else '')
        self.expect(pin.returncode == 0, 'a survivor\'s archive yields the restore pin', (pin.stdout + pin.stderr).strip()[-400:])
        found = re.search(r'bodyID=(0x[0-9a-fA-F]+)', pin.stdout)
        self.expect(bool(found), 'the pin names the trust history\'s body id', pin.stdout.strip()[-300:])
        for name in ('tip.uc.cbor', 'tip.tr.cbor'):
            os.chown(val / 'evm' / name, 10001, 10001)
        services = handoff_ops.load_compose(self.gen)['services']
        entry = list(services[f'shard{i}']['entrypoint'])
        entry[entry.index('run')] = 'restore'
        entry += ['--tip-uc', '/state/tip.uc.cbor', '--tip-tr', '/state/tip.tr.cbor', '--trust-body-id', found.group(1)]
        restore_file = self.gen / handoff_ops.RESTORE_OVERRIDE
        try:
            restore_file.write_text(json.dumps({'services': {f'shard{i}': {'entrypoint': entry}}}, indent=1) + '\n')
            self.compose('up', '-d', '--no-deps', '--force-recreate', f'shard{i}')
            self.expect_restore_running(i)
            survivor = self.wait(f'the joiner\'s execution client {i} catches up with validator 1', lambda: int(self.ureth(i, 'eth_blockNumber'), 16) + 5 >= int(self.ureth(1, 'eth_blockNumber'), 16), 300)
            self.expect(survivor, f'the joiner\'s execution client {i} is at validator 1\'s block')
            # an ordinary node from here on: the restore flags go, the state stays
            restore_file.unlink()
            self.compose('up', '-d', '--no-deps', '--force-recreate', f'shard{i}')
            time.sleep(20)
            running = f'shard{i}' in self.compose('ps', '--status', 'running', '--services').split()
            self.keep_redacted(self.evh() / f'joiner-shard-{i}-run.log', self.compose('logs', '--no-color', '--tail', '60', f'shard{i}', check=False))
            self.expect(running, f'the restored shard node {i} runs again as an ordinary node')
        finally:
            restore_file.unlink(missing_ok=True)   # a failed restore leaves no override behind for the next Compose call

    UTB_VERIFIED = re.compile(r'^ok: epochs (\d+)\.\.(\d+), tip (0x[0-9a-f]{64})$', re.M)

    def utb_page(self, query):
        """(status, bytes) of GET /api/v1/trustbases?query through the public gateway, as a client behind the proxy. The body is binary CBOR: it is never decoded as text."""
        conn = http.client.HTTPConnection(self.rpc_host, timeout=20)
        try:
            conn.request('GET', '/api/v1/trustbases?' + query, headers={'X-Forwarded-For': PROXY_IPS[0] + '10'})
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def utb_verify(self, path, pin):
        """(ok, first epoch, tip epoch, tip EntryID, output) of the pinned ubft's offline verifier on a bundle file: genesis EntryID equals the pin, epochs contiguous, every entry
        linked to its predecessor's EntryID and signed by a quorum of the predecessor (strict), nothing after the tip."""
        try:
            run = subprocess.run([self.ubft, 'trust-base', 'utb-verify', '--bundle', str(path), '--utb-genesis-id', pin], text=True, capture_output=True,
                                 timeout=120)
        except subprocess.TimeoutExpired:
            return False, None, None, None, 'utb-verify did not finish within 120 s'
        found = self.UTB_VERIFIED.search(run.stdout)
        if run.returncode or not found:
            return False, None, None, None, (run.stdout + run.stderr).strip()[-300:]
        return True, int(found.group(1)), int(found.group(2)), found.group(3), run.stdout.strip()

    def utb_genesis_epoch(self):
        """The epoch of the generation's genesis trust base (network/trust-base.json, `epoch`; 1 when the file does not say), the first epoch the served history must start at."""
        try:
            return int(json.loads((self.gen / 'network' / 'trust-base.json').read_text()).get('epoch', 1))
        except (OSError, ValueError, AttributeError):
            return 1

    def utb_history(self, label, pin, snapshot=None, *, wait=False):
        """The aggregator's served history as ONE complete page from the genesis (a bundle: status OK, no cursor), verified offline by `ubft trust-base utb-verify` against the
        pinned genesis EntryID. `snapshot` = (tip epoch, tip EntryID) asks the server to answer for exactly that history (snapshotEnd / snapshotEntryId): an answer that is not
        the held history is refused, so a replay of the same history is idempotent and a conflicting replacement cannot pass. Returns (tip epoch, tip EntryID, file)."""
        query = f'from={self.utb_genesis_epoch()}&maxEntries=64' + (f'&snapshotEnd={snapshot[0]}&snapshotEntryId={snapshot[1]}' if snapshot else '')
        def served():
            status, body = self.utb_page(query)
            return (status, body) if status == 200 and body else None
        # The gateway can be healthy before the aggregator has opened its store.
        status, body = self.wait('the aggregator serves its trust-base history', served, 180) if wait else self.utb_page(query)
        self.expect(status == 200 and len(body) > 0, f'the aggregator serves its history ({label})', f'HTTP {status}, {len(body)} bytes')
        path = self.evh() / f'utb-history-{label}.cbor'
        path.write_bytes(body)
        ok, first, tip, tip_id, out = self.utb_verify(path, pin)
        self.expect(ok, f'the served history verifies offline against the pinned genesis ({label})', out)
        self.expect(first == self.utb_genesis_epoch(), f'the history starts at the genesis epoch ({label})', f'first {first}, genesis {self.utb_genesis_epoch()}')
        if snapshot:
            self.expect((tip, tip_id) == tuple(snapshot), f'the replay answers for exactly the first history ({label})', f'{tip} {tip_id}')
        return tip, tip_id, path

    def utb_live(self):
        """The live UTB source on the package built with --utb (the integration aggregator; the upstream one when its feeder is merged): the aggregator's SERVED history, not its
        log lines, is the evidence. After the handoffs the roots certify at epoch E; the history the aggregator serves must (1) reach at least E (it may be ahead: a finalized
        future entry is allowed, so the tip is NOT compared with the active epoch), (2) verify offline from the pinned genesis EntryID to its tip: one entry per epoch,
        contiguous, each linked to its predecessor and signed by the predecessor's quorum, (3) answer a replay of the same history (snapshot = that tip and EntryID) with the
        same history, so nothing was replaced, (4) be refused when the snapshot names a different EntryID (control: the replay check can fail), and (5) fail the offline
        verifier when one byte is changed (control: the verifier checks). The aggregator's own log is kept as supplementary evidence and must show no refused update and no
        version 1 fallback; how many log lines an epoch produced is not asserted (restarts and replicas replay). Needs the handoffs first and --ubft."""
        utb = self.manifest.get('utb')
        self.expect(utb is not None, 'the generation has the signed trust-base profile (generate.py --utb)')
        self.expect(bool(self.ubft), 'the stage needs --ubft (the offline verifier)')
        pin = utb['genesis_id']
        transport = handoff_ops.DockerTransport(self.gen)
        epoch = self.root_epoch(1, transport)
        self.expect(epoch is not None and epoch >= 2 and all(self.root_epoch(i, transport) == epoch for i in range(1, self.n + 1)), 'every root certifies at the same switched epoch', str(epoch))
        def reached():
            status, body = self.utb_page(f'from={self.utb_genesis_epoch()}&maxEntries=64')
            if status != 200 or not body:
                return None
            probe = self.evh() / 'utb-history-probe.cbor'
            probe.write_bytes(body)
            ok, _, tip, _, _ = self.utb_verify(probe, pin)
            return tip if ok and tip >= epoch else None
        self.wait(f'the aggregator serves a verifying history reaching epoch {epoch}', reached, 180)   # raises Failure on timeout
        tip, tip_id, first_file = self.utb_history('first', pin)
        self.expect(tip >= epoch, 'the verified tip is at least the roots\' epoch', f'tip {tip}, roots {epoch}')
        # replay: the same history again, asked for by its tip and EntryID
        again_tip, again_id, again_file = self.utb_history('replay', pin, (tip, tip_id))
        self.expect((again_tip, again_id) == (tip, tip_id), 'the replay is the same history (same tip epoch and EntryID; a different valid witness of the same EntryID is a replay)')
        # control 1: a snapshot naming another EntryID must not be answered with the history
        wrong = '0x' + ('00' if not tip_id.endswith('00') else '01') * 32
        status, body = self.utb_page(f'from={self.utb_genesis_epoch()}&maxEntries=64&snapshotEnd={tip}&snapshotEntryId={wrong}')
        control = self.evh() / 'utb-history-wrong-snapshot.cbor'
        control.write_bytes(body)
        ok, _, _, control_id, _ = self.utb_verify(control, pin)
        self.expect(not (status == 200 and ok and control_id == tip_id), 'a replay naming another EntryID is not answered with the held history (control)', f'HTTP {status}')
        # control 2: the offline verifier refuses a changed byte
        raw = bytearray(first_file.read_bytes())
        raw[len(raw) // 2] ^= 0x01
        tampered = self.evh() / 'utb-history-tampered.cbor'
        tampered.write_bytes(bytes(raw))
        self.expect(not self.utb_verify(tampered, pin)[0], 'the offline verifier refuses a history with one changed byte (control)')
        # supplementary: the aggregator's own log, kept; refusals and the version 1 fallback are failures
        lines = []
        for raw_line in self.compose('logs', '--no-color', 'aggregator', check=False).splitlines():
            at = raw_line.find('{')
            if at < 0: continue
            try: lines.append(json.loads(raw_line[at:]))
            except ValueError: continue
        refused = [line for line in lines if line.get('msg') in ('dropping an invalid trust-base update',) or 'version 1' in str(line.get('error', ''))]
        self.expect(not refused, 'no trust-base update was refused and no version 1 trust base was consulted', json.dumps(refused)[:300])
        self.keep_redacted(self.evh() / 'utb-live-aggregator.log', '\n'.join(json.dumps(line) for line in lines if 'trust-base' in str(line.get('msg', ''))) + '\n')
        (self.evh() / 'utb-live-steps.json').write_text(json.dumps({'rootsEpoch': epoch, 'tipEpoch': tip, 'tipEntryId': tip_id, 'genesisId': pin, 'aggregator': utb.get('aggregator', 'integration'),
                                                                     'checked': ['verifies offline from the pinned genesis', 'contiguous, one entry per epoch', 'replay answers the same history', 'wrong-snapshot control', 'tampered-byte control']}, indent=1) + '\n')

    def observe(self):
        """The observation sampler (observe.py) as a smoke: four samples five seconds apart (two block intervals on a paced package) on the running generation. It must exit 0 (no alert), write four samples
        with a certified head from every root, and see the certified round move between the first and the last sample. The faucet guard is not sampled: its /healthz
        needs the signer, which a rehearsal does not start. The 24-hour interval is the host's."""
        out = self.evidence / 'observe'
        run = subprocess.run([sys.executable, str(Path(__file__).resolve().parent / 'observe.py'), str(self.gen), '--out', str(out), '--samples', '4', '--interval', str(max(5, math.ceil(2 * self.block_interval_s()))), '--no-faucet'],
                             text=True, capture_output=True)
        self.say(f'  observe.py: exit {run.returncode}: {(run.stdout + run.stderr).strip()[-400:]}')
        self.expect(run.returncode == 0, 'the sampler raised no alert on the healthy package', (run.stdout + run.stderr).strip()[-400:])
        samples = [json.loads(line) for line in (out / 'samples.jsonl').read_text().splitlines()]
        self.expect(len(samples) == 4 and all(len(x['roots']) == self.n and all('round' in r for r in x['roots'].values()) for x in samples), 'four samples, each with every root\'s certified head')
        first, last = (max(r['round'] for r in samples[i]['roots'].values()) for i in (0, -1))
        self.expect(last > first, 'the certified round moved between the first and the last sample', f'{first} -> {last}')
        declared = set(handoff_ops.load_compose(self.gen)['services']) - {'signer'}
        self.expect(all(set(x['services']) == declared and not x['missing'] and all(v['state'] == 'running' for v in x['services'].values()) for x in samples),
                    'every declared service (but the signer, not started) was seen running in every sample', str(sorted(declared - set(samples[0]['services']))))
        blocks = [x['gateway']['block'] for x in samples]
        self.expect(all(isinstance(b, int) for b in blocks), 'the gateway block was readable in every sample', str([x['gateway'] for x in samples][:2]))
        self.expect(blocks[-1] > blocks[0], 'the execution chain\'s block moved between the first and the last sample (an idle chain still produces blocks)', str(blocks))

    def send_to_survivors(self, survivors, raw, tx):
        """Send the latency samples directly so each survivor's acceptance can be checked."""
        for j in survivors:
            reply = self.inner_reply(f'http://ureth{j}:8545', 'eth_sendRawTransaction', [raw])
            error = str(reply.get('error', '')).lower()
            # "nonce too low" is acceptance only when this survivor already holds the transaction's receipt: the sends are sequential and a fast block can include it first
            known = 'already known' in error or ('nonce too low' in error and self.ureth(j, 'eth_getTransactionReceipt', [tx]) is not None)
            self.expect(reply.get('result') == tx or known, f'survivor {j} accepts the transaction', json.dumps(reply)[:200])

    def after_transition_latency(self, i, survivors, mine_within, stopped_at):
        """With validator i still down: AFTER_TRANSITION_SAMPLES transactions, one at a time, each timed from its acceptance to the first survivor's receipt. The first ones can still be in
        the adaptation burst: they start when the transition transaction mines, which can be 37 s after its acceptance with the burst running about 80 s more, and a T2 repeat in
        the burst took one sample 81.7 s (bft-core #886, run 41862942889). So phase 'after_transition' says only when they start, and runs before this name call it
        'settled'. Each row's `since_stop` and `accepted_at` let the report split them. Recorded, never judged here: the numbers go to the #886 report."""
        sender, to = self.funder_address(), '0x' + '44' * 20
        tx = None
        for k in range(AFTER_TRANSITION_SAMPLES):
            nonce = int(self.ureth(survivors[0], 'eth_getTransactionCount', [sender, 'latest']), 16)
            raw = self.raw_tx(to, nonce, int(self.ureth(survivors[0], 'eth_gasPrice'), 16))
            tx = self.cast_run('keccak', raw)
            self.send_to_survivors(survivors, raw, tx)
            accepted, accepted_at = time.monotonic(), self.utc_stamp()
            self.wait(f'survivor {survivors[0]} mines after-transition sample {k}', lambda: self.ureth(survivors[0], 'eth_getTransactionReceipt', [tx]), mine_within)
            with (self.evidence / 'restart-latency.jsonl').open('a') as out:
                out.write(json.dumps({'validator_down': i, 'phase': 'after_transition', 'sample': k, 'seconds_to_mine': round(time.monotonic() - accepted, 1), 'since_stop': round(accepted - stopped_at, 1), 'accepted_at': accepted_at, 'tx': tx}) + '\n')
        return tx

    @staticmethod
    def utc_stamp(plus=0):
        """An RFC 3339 UTC time with microseconds (what `docker compose logs --since/--until` takes)."""
        return (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=plus)).isoformat(timespec='microseconds').replace('+00:00', 'Z')

    def keep_stop_window(self, i, window):
        """The rotated epochs' stop window in evidence/stop-window-<target>-v<i>.log, redacted as at CAPTURE_SERVICES. Fails closed: a failed scan or a literal that survives
        writes nothing and says so; never fails the stage."""
        name = f'stop-window-{self.target}-v{i}.log'
        if (self.evidence / name).exists():   # keep earlier stop windows
            name = f'stop-window-{self.target}-v{i}-again.log'
        self.keep_redacted(self.evidence / name, window)

    def keep_redacted(self, path, text):
        """`text` in the file `path`, redacted as at CAPTURE_SERVICES. Fails closed: a failed scan or a literal that survives writes nothing and says so; never fails the stage."""
        name = path.name
        try:
            gen = getattr(self, 'gen', None)
            if not gen:
                raise SecretScanError('no generation to scan for secrets')
            secrets = known_secrets(gen)
            lines, _, withheld = redact_log(text, secrets)
            body = '\n'.join(lines)
            if any(secret in body for secret in secrets):
                self.say(f'  {name} NOT kept: a known secret literal survived the redaction')
                return
            path.write_text(body + '\n')
            self.say(f'  kept {name} ({len(lines)} lines, {withheld} withheld)')
        except Exception as error:   # evidence is best effort; the stage's verdict is about the package
            self.say(f'  {name} not kept: {error}')

    def capture_restart_window(self, i, start, stall):
        """Keep the consensus logs (root and shard services only) of the window in which validator i was down, redacted as described at CAPTURE_SERVICES, in
        evidence/pod-restart-logs/validator<i>-down-<seconds>s.log. Best effort for the evidence, strict for secrets: any failure here is said and never fails the stage."""
        try:
            end = self.utc_stamp(2)
            services = [f'{role}{j}' for role in CAPTURE_SERVICES for j in range(1, self.n + 1)]
            gen = getattr(self, 'gen', None)
            if not gen:
                raise SecretScanError('no generation to scan for secrets')
            secrets = known_secrets(gen)   # raises when the scan is incomplete or empty: then nothing is written
            lines, scrubbed, withheld, truncated = [], 0, 0, 0
            for service in services:
                text = self.compose('logs', '--no-color', '--timestamps', '--since', start, '--until', end, service, check=False)
                kept, s1, w1 = redact_log(text, secrets)
                scrubbed, withheld = scrubbed + s1, withheld + w1
                truncated += max(0, len(kept) - CAPTURE_MAX_LINES)
                lines += kept[:CAPTURE_MAX_LINES]
            body = '\n'.join(lines)
            if any(secret in body for secret in secrets):
                self.say(f'  pod-restart logs of validator {i} NOT kept: a known secret literal survived the redaction')
                return
            head = (f'# validator {i} down, survivors mined the probe transaction {stall} s after accepting it; window {start} .. {end}\n'
                    f'# services: {" ".join(services)}; {scrubbed} secret literals scrubbed, {withheld} lines withheld, {truncated} lines beyond {CAPTURE_MAX_LINES} per service dropped\n')
            out = self.evidence / 'pod-restart-logs'
            out.mkdir(exist_ok=True)
            (out / f'validator{i}-down-{stall}s.log').write_text(head + body + '\n')
            self.say(f'  kept the root/shard logs of the window: pod-restart-logs/validator{i}-down-{stall}s.log ({len(lines)} lines, {withheld} withheld)')
        except Exception as error:   # evidence is best effort; the stage's verdict is about the package
            self.say(f'  pod-restart logs of validator {i} not kept: {error}')

    def record_restart_latency(self, i, stall, rotated, tx):
        """The seconds the survivors needed to mine a transaction with validator i down: a log line (marked SLOW with the #886 note in a rotated epoch when the time is over
        SLOW_MINE_SECONDS: the note is wrong for a slow PoA run at epoch 1) and a line in evidence/restart-latency.jsonl."""
        slow = rotated and stall > SLOW_MINE_SECONDS
        self.say(f'  survivors mined it {stall} s after accepting it with validator {i} down' + (' (SLOW, bft-core #886: the schedule is still adapting to the stopped root, or in its recovery run)' if slow else ''))
        with (self.evidence / 'restart-latency.jsonl').open('a') as out:
            out.write(json.dumps({'validator_down': i, 'phase': 'transition', 'seconds_to_mine': stall, 'limit': MINE_SECONDS_ROTATED if rotated else MINE_SECONDS, 'tx': tx}) + '\n')

    def pod_restart(self, rotated=False, capture_logs=None):
        """One validator entity at a time: stop its execution client, root and shard node (its signing authority stays live, as the README requires), check what the
        public gateway availability and survivor agreement, then start them again and check they rejoin."""
        capture_logs = (not rotated) if capture_logs is None else capture_logs   # the PoA stage keeps the logs of each stop window (bft-core #886), the rotated epochs do not
        sender, to = self.funder_address(), '0x' + '22' * 20
        for i in self.pods:
            names = [f'ureth{i}', f'root{i}', f'shard{i}']
            survivors = [j for j in range(1, self.n + 1) if j != i]
            window_start = self.utc_stamp()
            self.say(f'  stopping validator {i}: {" ".join(names)}')
            stopped = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')
            stopped_at = time.monotonic()
            self.compose('stop', *names)
            self.wait('the public gateway is healthy with one validator down', lambda: self.http(self.rpc_host, 'GET', '/healthz')[0] == 200, 120)
            self.expect(int(self.call('eth_chainId'), 16) == self.chain_id, f'validator {i} down: public chain ID is readable')
            nonce = int(self.call('eth_getTransactionCount', [sender, 'latest']), 16)
            price = int(self.call('eth_gasPrice'), 16)
            raw = self.raw_tx(to, nonce, price)
            tx = self.cast_run('keccak', raw)
            self.expect(self.call('eth_sendRawTransaction', [raw]) == tx, f'validator {i} down: the gateway acknowledges the signed transaction', tx)
            blocks = set()
            accepted = time.monotonic()
            for j in survivors:
                r = self.wait(f'survivor {j} mines it with validator {i} down', lambda j=j: self.ureth(j, 'eth_getTransactionReceipt', [tx]), MINE_SECONDS_ROTATED if rotated else MINE_SECONDS)
                self.expect(r['status'] == '0x1', f'survivor {j} has a successful receipt', r['blockHash'])
                blocks.add(r['blockHash'])
            stall = round(time.monotonic() - accepted)
            self.record_restart_latency(i, stall, rotated, tx)
            if capture_logs:
                self.capture_restart_window(i, window_start, stall)
            self.expect(len(blocks) == 1, 'the survivors agree on the including block')
            receipt = self.call('eth_getTransactionReceipt', [tx])
            self.expect(receipt is not None and receipt['blockHash'] in blocks, 'the gateway serves the receipt during the outage')
            self.expect(self.call('eth_sendRawTransaction', [raw]) == tx, 'resubmitting the included transaction returns the same hash', tx)
            last = tx
            if rotated:
                last = self.after_transition_latency(i, survivors, MINE_SECONDS_ROTATED, stopped_at) or tx
                # the whole stop window of the survivors' roots and shards: the end-of-run log tail does not reach back to it
                roots = [f'{kind}{j}' for j in survivors for kind in ('root', 'shard')]
                window = self.compose('logs', '--no-color', '--since', stopped, *roots, check=False)
                self.keep_stop_window(i, window)
                with (self.evidence / 'restart-latency.jsonl').open('a') as out:   # tags the window's samples for the #886 two-stage bound
                    out.write(json.dumps({'validator_down': i, 'phase': 'window', 'repeats': repeated_certificates(window)}) + '\n')
            self.say(f'  starting validator {i}')
            self.compose('start', *names)
            r = self.wait(f'validator {i} catches up to the transaction mined without it', lambda: self.ureth(i, 'eth_getTransactionReceipt', [tx]), 300)
            self.expect(r['blockHash'] in blocks, f'validator {i} has the same block after restart', r['blockHash'])
            # the gateway reads the sender's nonce from a validator: wait until the restarted one has everything mined without it
            self.wait(f'validator {i} catches up to the last transaction mined without it', lambda: self.ureth(i, 'eth_getTransactionReceipt', [last]), 300)
            self.wait('the public gateway is healthy again', lambda: self.http(self.rpc_host, 'GET', '/healthz')[0] == 200, 120)
            receipt = json.loads(self.send_via_gateway('0x' + '33' * 20))
            self.expect(receipt['status'] == '0x1', f'a transaction through the public gateway succeeds after validator {i} rejoined', receipt['transactionHash'])
            for j in range(1, self.n + 1):
                r = self.wait(f'validator {j} has it', lambda j=j: self.ureth(j, 'eth_getTransactionReceipt', [receipt['transactionHash']]), 120)
                self.expect(r['blockHash'] == receipt['blockHash'], f'validator {j} has it in the same block')

    def backup_restore(self):
        """Quiesced backup and same-generation restore (backup.py, README "Quiesced backup"): every non-authority service is stopped, the live authorities are
        recorded, the generation is archived and restored in place, keeping the live authority mounts and project networks.
        Checks the history survived (a receipt from before the backup, on every validator), the network identity, the faucet pin, and that the network goes on."""
        backup = Path(__file__).with_name('backup.py')
        archive = self.gen.parent / 'backups' / (self.gen.name + '.tar.gz')
        archive.parent.mkdir(mode=0o700, exist_ok=True)
        marker = json.loads(self.send_via_gateway('0x' + '44' * 20))
        self.expect(marker['status'] == '0x1', 'a transaction before the backup', marker['transactionHash'])
        sender = self.funder_address()
        self.wait_receipt_block(marker)
        nonce_before = int(self.ureth(1, 'eth_getTransactionCount', [sender, marker['blockNumber']]), 16)
        stopped = [name for name in self.services() if not name.startswith('authority')]
        out = self.lifecycle.transition('stop', stopped, lambda: subprocess.run(
            [sys.executable, str(backup), 'backup', str(self.gen), str(archive)],
            check=True, text=True, capture_output=True)).stdout
        self.say('  ' + out.strip())
        self.expect(archive.is_file() and archive.with_suffix('.gz.sha256').is_file(), 'the archive and its sha256 sidecar exist outside the generation')
        running = set(self.compose('ps', '--services', '--status', 'running').split())
        self.expect(running == {s for s in self.services() if s.startswith('authority')}, 'only the signing authorities run after the backup')
        old_claims = (self.gen / 'claims').stat().st_ino
        out = subprocess.run([sys.executable, str(backup), 'restore', str(self.gen), str(archive), '--live-generation', str(self.gen)], check=True, text=True,
                             capture_output=True).stdout
        self.say('  ' + out.strip())
        self.expect((self.gen / 'claims').stat().st_ino != old_claims, 'the claims directory was restored in place')
        self.check_compose_protocol()
        self.lifecycle.transition('up', [s for s in stopped if s != 'signer'],
                                  lambda: start_generation.start_generation(self.gen, skip_signer=True))
        self.wait('the public gateway is healthy from the restored generation', lambda: self.http(self.rpc_host, 'GET', '/healthz')[0] == 200, 600)
        self.identity()
        for i in range(1, self.n + 1):
            r = self.wait(f'validator {i} has the pre-backup receipt', lambda i=i: self.ureth(i, 'eth_getTransactionReceipt', [marker['transactionHash']]), 120)
            self.expect(r['blockHash'] == marker['blockHash'], f'validator {i} has it in the same block after the restore')
        self.expect(int(self.call('eth_getTransactionCount', [sender, 'latest']), 16) == nonce_before, 'the funded account nonce is what it was at the backup')
        s, text = self.http(self.faucet, 'GET', '/api/network')
        pin = json.loads(text) if s == 200 else {}
        self.expect(pin.get('genesis_hash', '').lower() == self.genesis, 'the faucet guard publishes the same network pin after the restore')
        after = json.loads(self.send_via_gateway('0x' + '55' * 20))
        self.expect(after['status'] == '0x1', 'a fresh transaction through the public gateway succeeds from the restored generation', after['transactionHash'])
        self.expect(int(after['blockNumber'], 16) > int(marker['blockNumber'], 16), 'it lands after the pre-backup block')
        for i in range(1, self.n + 1):
            r = self.wait(f'validator {i} has it', lambda i=i: self.ureth(i, 'eth_getTransactionReceipt', [after['transactionHash']]), 120)
            self.expect(r['blockHash'] == after['blockHash'], f'validator {i} has it in the same block')

    def reset(self):
        """The ASSET-LOSING arbitrary reset (reset.py, README): the old generation is destroyed and a fresh network with a new genesis identity is generated and
        started. Checks: a changed block-zero hash and funded account, the old network pin gets the wrong-network answer from the faucet guard (checked before
        the captcha), the old history is not on the new chain, and the new network serves a paid transfer. Needs the generator's own arguments (--reset-*)."""
        need = ('out', 'ubft', 'b1genesis', 'keygen', 'captcha_sitekey', 'captcha_secret_file')
        missing = [k for k in need if not self.reset_args.get(k)]
        if missing:
            raise Failure('the reset stage needs --reset-' + ', --reset-'.join(m.replace('_', '-') for m in missing))
        old, old_genesis, old_faucet, old_funder, old_tx = self.gen, self.genesis, self.manifest['faucet_address'], self.funder_address(), getattr(self, 'tx', None)
        new = Path(self.reset_args['out'])
        a = self.reset_args
        reset_flags, inventory = self.reset_inventory_args(a)
        root = os.environ.get('CHECKPOINT_GENERATIONS_ROOT')
        out = self.lifecycle.reset(lambda: subprocess.run([sys.executable, str(Path(__file__).with_name('reset.py')), '--old', str(old), '--lose-all-assets', *reset_flags,
                              *(['--generations-root', root] if root else []),
                              '--', '--out', str(new), *inventory,
                              '--validators', str(self.n), '--chain-id', str(self.chain_id), '--ubft', a['ubft'], '--b1genesis', a['b1genesis'], '--keygen', a['keygen'],
                              '--captcha-sitekey', a['captcha_sitekey'], '--captcha-secret-file', a['captcha_secret_file'],
                              # the replacement keeps the selected signed-history profile (generate.py's default is on)
                              *self.reset_utb_args(),
                              # the new network keeps the old one's block interval (bft-core#1167): a generation from before it has none, the cadence it ran at
                              '--block-interval-ms', str(round(self.block_interval_s() * 1000))], check=True, text=True, capture_output=True), new).stdout
        self.say('  ' + out.strip().splitlines()[-1])
        self.expect(not old.exists(), 'the old generation directory is gone')
        retired = old.with_suffix('.retired-manifest.json')
        self.expect(retired.is_file() and json.loads(retired.read_text())['genesis_hash'].lower() == old_genesis, 'the old public manifest was kept beside it')
        self.adopt(new)
        self.bind_endpoints()
        self.lifecycle.check('new generation after reset')
        self.expect(self.genesis != old_genesis, 'the block-zero hash changed', f'{old_genesis[:12]}.. -> {self.genesis[:12]}..')
        self.expect(self.manifest['faucet_address'] != old_faucet and self.funder_address() != old_funder, 'the faucet and funder accounts are new ones')
        self.up()
        self.identity()
        if old_tx:
            for i in range(1, self.n + 1):
                self.expect(self.ureth(i, 'eth_getTransactionReceipt', [old_tx['transactionHash']]) is None, f'validator {i} does not have the old network\'s transaction')
        ip = {'X-Forwarded-For': PROXY_IPS[0] + '50', 'Content-Type': 'application/json'}
        self.compose('up', '-d', '--no-deps', 'faucet')
        self.wait('the faucet guard answers', lambda: self.http(self.faucet, 'GET', '/api/network')[0] == 200, 120)
        s, text = self.http(self.faucet, 'POST', '/api/claim', json.dumps({'address': '0x' + '11' * 20, 'chain_id': self.chain_id, 'genesis_hash': old_genesis}).encode(), ip)
        self.expect(s == 409, 'a wallet pinned to the old genesis gets the wrong-network answer', f'status {s}')
        s, text = self.http(self.faucet, 'POST', '/api/claim', json.dumps({'address': '0x' + '11' * 20, 'chain_id': self.chain_id, 'genesis_hash': self.genesis}).encode(), ip)
        self.expect(s == 400 and 'hCaptcha' in text, 'a wallet on the new pin passes the network check and stops at the captcha (the signer is not started)', f'status {s}')
        pin = json.loads(self.http(self.faucet, 'GET', '/api/network')[1])
        self.expect(pin['genesis_hash'].lower() == self.genesis, 'the faucet guard publishes the new pin')
        receipt = json.loads(self.send_via_gateway('0x' + '66' * 20))
        self.expect(receipt['status'] == '0x1', 'a paid transfer on the new network succeeds', receipt['transactionHash'])
        self.say('  note the old generation\'s surviving authority directories (the restore pointed at them) are left on disk by reset.py; a host removes them by hand')

STAGES = (('up', 'up'), ('identity', 'identity'), ('first-tx', 'first_tx'), ('gateway-limits', 'gateway_limits'), ('faucet-guard', 'faucet_guard'), ('load', 'load'), ('observe', 'observe'), ('pod-restart', 'pod_restart'), ('backup-restore', 'backup_restore'), ('reset', 'reset'))
Rehearsal.pos_resources = pos_sample.pos_resources
Rehearsal.pos_observe = pos_sample.pos_observe
POS_STAGES = (('pos-smoke', 'pos_smoke'), ('pos-observe', 'pos_observe'), ('pos-resources', 'pos_resources'))

VR_STANDING_STAGES = (('vr-silent-successor', 'vr_silent_successor'),)
# Manual and opt-in: needs a vrdev ubft (the handoff hold marker) and the checkpoint evidence helper, on its own fresh standing generation; see docs/ci-lanes.md.
VR_EXACTK_STAGES = (('vr-exactk-recover', 'vr_exactk_recover'), ('vr-exactk-member', 'vr_exactk_member'),
                    ('vr-exactk-auto', 'vr_exactk_auto'), ('vr-ack-progress', 'vr_ack_progress'))
UTB_STAGES = (('utb-live', 'utb_live'),)
# Manual and opt-in: the checkpoint live gate's stages, in this order on one fresh private VR/UTB generation whose package is built for that
# generation's checkpoint-voting allowlist (checkpoint_live_gate.py, scripts/checkpoint-live-gate.sh). Every other package build permits none.
# cp-returning takes the boundary the chain has just entered, so its first jump is a minute's rounds inside one epoch; cp-returning-crossing
# takes the boundary one epoch back, so the first jump crosses one on purpose (the product gap run 5 found, expected to fail until fixed).
CHECKPOINT_LIVE_STAGES = (('cp-returning', 'cp_returning'), ('cp-returning-crossing', 'cp_returning_crossing'), ('cp-reference', 'cp_reference'), ('cp-late-seat', 'cp_late_seat'),
                          ('cp-activation-crash', 'cp_activation_crash'), ('cp-twin', 'cp_twin'), ('cp-timing', 'cp_timing'),
                          ('cp-fresh-identity', 'cp_fresh_identity'), ('cp-gate-off', 'cp_gate_off'))
# Run vr-reject alone on a running VR/P85 generation dedicated to that stage. It creates its own joiner and waits out the output lifetime.
VR_STAGES = (('vr-pos-publish', 'vr_pos_publish'), ('vr-pos-advance', 'vr_pos_advance'), ('vr-pos-recover', 'vr_pos_recover'), ('vr-late-joiner', 'vr_late_joiner'), ('vr-joiner-exit', 'vr_joiner_exit'), ('vr-finalizer', 'vr_finalizer'), ('vr-reject', 'vr_reject'), ('vr-pop-miss', 'vr_pop_miss'),
             ('governed-join', 'governed_join'))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--generation', required=True, type=Path)
    p.add_argument('--evidence', required=True, type=Path)
    p.add_argument('--cast', default='cast')
    p.add_argument('--pods', default='2,1', help='validator entities pod-restart stops and restarts, one at a time, in this order')
    for name in ('out', 'ubft', 'b1genesis', 'keygen', 'captcha-sitekey', 'captcha-secret-file'):
        p.add_argument('--reset-' + name, help='the reset stage passes this to generate.py as --' + name + ' (--out: the new generation directory)')
    p.add_argument('--ubft', type=Path, help='the pinned ubft binary, for the handoff stages (they write and read files with it)')
    p.add_argument('--restore-pin', type=Path, help='scripts/h4-restore-pin built from the pinned source: the joiner\'s shard node is restored from a survivor\'s archive with it')
    p.add_argument('--vr-target-epoch', type=int, default=2, help='root epoch to observe with vr-wait-epoch or install with vr-pos-advance')
    p.add_argument('--vr-recover-validator', type=int, help='vr-pos-recover: the genesis validator whose authority is lost (default: the last)')
    p.add_argument('--checkpoint-evidence', type=Path, help='vr-exactk-recover and vr-exactk-member: the helper built with go build -o BIN ./deploy/testnet/checkpoint-evidence')
    p.add_argument('--checkpoint-archive', type=Path, help='cp-returning: the helper built with go build -o BIN ./deploy/testnet/checkpoint-archive')
    p.add_argument('--stages', default=','.join(s for s, _ in STAGES),
                   help='comma-separated stage names in catalogue order (defaults to the PoA stages). Run vr-reject alone on a clean VR/P85 generation and allow several hours.')
    a = p.parse_args()
    try:
        r = Rehearsal(a.generation, a.evidence, a.cast)
    except RuntimeError as error:
        p.error(str(error))
    r.ubft = a.ubft.resolve() if a.ubft else None
    r.restore_pin = a.restore_pin.resolve() if a.restore_pin else None
    r.pods = tuple(int(x) for x in a.pods.split(',') if x)
    r.recover_index = a.vr_recover_validator
    r.checkpoint_evidence = a.checkpoint_evidence.resolve() if a.checkpoint_evidence else None
    r.checkpoint_archive = a.checkpoint_archive.resolve() if a.checkpoint_archive else None
    r.reset_args = {k[len('reset_'):]: v for k, v in vars(a).items() if k.startswith('reset_')}
    wanted = a.stages.split(',')
    # These stages either drive publication themselves or exercise the standing-consent hook alone.
    r.manual_vr_publication = bool(set(wanted) & {name for name, _ in VR_STAGES + VR_STANDING_STAGES})
    ordered = STAGES + POS_STAGES + VR_STAGES + VR_STANDING_STAGES + VR_EXACTK_STAGES + UTB_STAGES + CHECKPOINT_LIVE_STAGES + (
        ('vr-bridge-rotate', 'vr_bridge_rotate'),
        ('vr-wait-epoch', 'vr_wait_epoch'),
        ('vr-weighted-roster', 'vr_weighted_roster'),
        ('governed-removal', 'governed_removal'),
        ('governed-raise', 'governed_raise'),
    )
    unknown = set(wanted) - {s for s, _ in ordered}
    if unknown:
        p.error(f'unknown stages {sorted(unknown)}')
    for stage, clocks in (('governed-removal', 'CADENCE'), ('governed-raise', 'RAISE_CADENCE')):
        if stage in wanted:
            import governed_rehearsal
            try:
                governed_rehearsal.require_profile(r, getattr(governed_rehearsal, clocks))
            except (RuntimeError, ValueError) as error:
                p.error(str(error))
    if 'vr-weighted-roster' in wanted:
        import vr_weighted_roster
        try:
            vr_weighted_roster.require_private(r)
        except RuntimeError as error:
            p.error(str(error))
    # The checkpoint-live stages start containers before their first expectation (cp-fresh-identity prepares a validator and edits the
    # override), and a stage run on its own may be given any generation: refuse a non-private, non-allowlisted one here, before dispatch.
    # The whole check, not only the name and the allowlist: an earlier stage of the same invocation (`up`) starts services and reads the gateway,
    # so the gateway has to be the generation's own private one before the first requested stage runs (bft-core#1589 review 5). A missing or
    # ambiguous gateway is refused here instead of falling back to the public default.
    checkpoint_stages = {name for name, _ in CHECKPOINT_LIVE_STAGES}
    if set(wanted) & checkpoint_stages:
        import checkpoint_live_gate
        try:
            checkpoint_live_gate.refuse_unless_private(r)
        except RuntimeError as error:
            p.error(f'the checkpoint-live stages need a private checkpoint-voting generation: {error}')
    if {'cp-returning', 'cp-returning-crossing'} <= set(wanted):
        p.error('cp-returning-crossing runs instead of cp-returning, not with it')
    if {name for name, _ in VR_STANDING_STAGES} <= set(wanted):
        p.error('run the two standing-consent stages on separate fresh generations')
    if {'vr-pos-advance', 'vr-wait-epoch', 'vr-bridge-rotate'} & set(wanted):
        r.target = a.vr_target_epoch
    code = 0
    try:
        for name, method in ordered:
            if name in wanted:
                r.stage(name, getattr(r, method))
        r.stage('service-lifecycle', r.lifecycle.finish)
    except Exception:
        code = 1
    finally:
        r.say('RESULT ' + ' '.join(f'{n}={s}' for n, s, _ in r.results))
        (a.evidence / 'result.json').write_text(json.dumps({'generation': r.gen.name, 'stages': r.results}, indent=2) + '\n')
    return code


if __name__ == '__main__':
    sys.exit(main())
