#!/usr/bin/env python3
"""Rehearse automatic expiry on a fresh four-validator private VR generation."""
import argparse
import base64
import concurrent.futures
import datetime as dt
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import threading
import time

from handoff_ops import Wrapper, plan_identity
from rehearse import Rehearsal
import compose_guard   # the one way this repository runs Compose (deploy/testnet/compose_guard.py; PYTHONPATH is the deploy/testnet directory)
from vr_recover import OPERATOR, Recovery, genesis_identity
from vr_reject import OUT_CLOSED, OUT_PUBLISHED, decode_output, decode_record

nodes = range(1, 5)
abort_round_slack = 8


def configure():
    parser = argparse.ArgumentParser(description=__doc__)
    for path in ("generation", "evidence", "gate", "proof_tool", "ubft", "cast"):
        parser.add_argument(path, type=lambda value: Path(value).resolve())
    parser.add_argument("--restart-root", type=int, choices=nodes, default=4)
    cases = parser.add_mutually_exclusive_group()
    cases.add_argument("--fresh-primary", action="store_true", help="complete a new primary after expiry")
    cases.add_argument("--late-commit", action="store_true", help="deliver a timely Commit proof to a root after the cutoff")
    cases.add_argument("--exact-recovery", choices=("available", "unavailable"),
                       help="rehearse exact recovery with the installed shard committee available or unavailable")
    args = parser.parse_args()
    if not args.generation.name.startswith("tn-h6-expiry-"):
        parser.error("requires a fresh generation created by the expiry launcher")
    return args

def utc():
    return dt.datetime.now(dt.timezone.utc).isoformat()

def event(name, **fields):
    row = dict(event=name, utc=utc(), monotonic=time.monotonic(), **fields)
    with (evidence / "events.jsonl").open("a") as out:
        out.write(json.dumps(row, sort_keys=True) + "\n")
    print(json.dumps(row, sort_keys=True), flush=True)

def save(path, data):
    (evidence / path).write_text(json.dumps(data, indent=2) + "\n")

def run(*args, timeout=8, check=True):
    return subprocess.run([str(a) for a in args], text=True, capture_output=True, check=check, timeout=timeout)

def compose(*args, timeout=12, check=True):
    # through deploy/testnet/compose_guard.py: the project is the generation directory's name, `-p` is always passed, and the Compose environment
    # is cleared, so an inherited COMPOSE_PROJECT_NAME cannot point this experiment at another stack
    return compose_guard.run(generation, *args, check=check, timeout=timeout)

def until(label, probe, seconds, interval=0.35):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = probe()
        if value:
            return value
        time.sleep(interval)
    raise AssertionError(f"timed out waiting for {label}")

def gate_write(value):
    staged = gate.with_name("commit-gate.tmp")
    staged.write_text(value + "\n")
    staged.chmod(0o444)
    staged.replace(gate)
    event("commit-gate", selector=value)

def namespace(i):
    cid = compose("ps", "-q", f"pod{i}").stdout.strip()
    return int(run("docker", "inspect", "--format", "{{.State.Pid}}", cid).stdout)

def get_ns(pid, url, body=None):
    payload = [] if body is None else ["-H", "Content-Type: application/json", "--data", json.dumps(body)]
    done = run("nsenter", "--target", pid, "--net", "curl", "--silent", "--show-error", "--fail",
               "--max-time", "2", *payload, url, timeout=3)
    return json.loads(done.stdout)


class LoopbackRoots:
    """The rehearsal's four operator endpoints, reached inside their own pods."""

    def post(self, i, path, body):
        response = run("nsenter", "--target", pids[i], "--net", "curl", "--silent", "--show-error",
                       "--max-time", "2", "-H", "Content-Type: application/json", "--data", body.decode(),
                       "--write-out", "\n%{http_code}", "http://127.0.0.1:8002" + path, timeout=3).stdout
        payload, _, status = response.rpartition("\n")
        return int(status), payload.encode()

def rpc(i, method, *params):
    body = dict(jsonrpc="2.0", id=1, method=method, params=params)
    row = get_ns(pids[i], "http://127.0.0.1:8545", body)
    if "error" in row:
        raise RuntimeError(f"ureth{i} {method}: {row['error']}")
    return row["result"]

def sample_node(i):
    errors = []
    sample = {}
    for key, probe in (
        ("round", lambda: get_ns(pids[i], "http://127.0.0.1:8002/api/v1/roundInfo")),
        ("status", lambda: get_ns(pids[i], "http://127.0.0.1:8002/api/v1/q3/status", {})),
        ("finalized", lambda: rpc(i, "eth_getBlockByNumber", "finalized", False)),
    ):
        try:
            sample[key] = probe()
        except (OSError, ValueError, subprocess.SubprocessError, RuntimeError) as exc:
            errors.append(f"{key}: {exc}")
    sample["errors"] = errors
    if sample.get("finalized"):
        sample["finalized"] = block_id(sample["finalized"])
    return i, sample

def sample(phase):
    data = dict(pool.map(sample_node, nodes))
    with (evidence / "outside-samples.jsonl").open("a") as log:
        log.write(json.dumps(dict(phase=phase, utc=utc(), monotonic=time.monotonic(), nodes=data)) + "\n")
    return data

def block_id(block):
    return {key: block[key] for key in ("number", "hash", "stateRoot", "receiptsRoot", "parentHash")}

def shard_tip(data, i, partition):
    rows = data[i].get("round", {}).get("partitionShards", [])
    return next((int(row["roundNumber"]) for row in rows if int(row["partitionId"]) == partition), None)

def root_tip(data, i):
    return int(data[i].get("round", {}).get("roundNumber", 0))

class Capture:
    """Background independent observer. The root status API exposes no handoff field, so every 0.15 s it copies each root's
    rootchain.db and runs h6-proof (commit QC verified against the pinned genesis trust base) for each wanted kind. The first
    verified proof per (root, kind) is kept as <kind>-root<i>.json. Freeze-to-expiry is 25 root rounds, so this must not
    share the sampling loop."""
    def __init__(self, kinds, attempt, output, trust, signing_scheme=1):
        self.kinds = kinds
        self.attempt = attempt
        self.output = output
        self.trust = trust
        self.signing_scheme = signing_scheme
        self.output.mkdir(exist_ok=True)
        self.found = {}
        self.errors = {}
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.loop, daemon=True)
        self.thread.start()

    def one(self, i, kinds):
        raw = generation / f"validator{i}/root/rootchain.db"
        snap = self.output / f".snap-{i}.db"
        try:
            shutil.copyfile(raw, snap)
        except OSError as exc:
            return {k: f"copy: {exc}" for k in kinds}
        out = {}
        try:
            for kind in kinds:
                dest = self.output / f"{kind}-root{i}.json"
                done = run(proof_tool, snap, genesis_trust, self.trust, self.signing_scheme, kind, self.attempt, dest,
                           check=False, timeout=6)
                if done.returncode == 0:
                    out[kind] = json.loads(dest.read_text())
                else:
                    dest.unlink(missing_ok=True)
                    out[kind] = done.stderr.strip()[-200:]
        finally:
            snap.unlink(missing_ok=True)
        return out

    def loop(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as cpool:
            while not self.stop.is_set():
                with self.lock:
                    wanted = {i: [k for k in self.kinds if (i, k) not in self.found] for i in nodes}
                jobs = {i: cpool.submit(self.one, i, ks) for i, ks in wanted.items() if ks}
                if not jobs:
                    self.stop.wait(0.5)
                    continue
                for i, job in jobs.items():
                    try:
                        res = job.result(timeout=20)
                    except Exception as exc:
                        self.errors[i] = str(exc)[-200:]
                        continue
                    for kind, val in res.items():
                        if isinstance(val, dict):
                            with self.lock:
                                new = (i, kind) not in self.found
                                if new:
                                    self.found[(i, kind)] = val
                            if new:
                                event("independent-proof", root=i, kind=kind, ordered=val["orderedRound"],
                                      committed=val["committedRound"], qc=val["qcRound"], frozen_id=val["frozenId"],
                                      record=val["recordId"], outcome=val["outcome"], signers=len(val["commitSigners"]))
                        else:
                            self.errors[(i, kind)] = val
                self.stop.wait(0.15)

    def get(self, kind):
        with self.lock:
            return {i: v for (i, k), v in self.found.items() if k == kind}

    def close(self):
        self.stop.set()
        self.thread.join(timeout=30)

def root_outcomes():
    """Each root's own `root handoff outcome` log events (logged when its committed root passes the ordering block)."""
    rows = {}
    for i in nodes:
        done = compose("logs", "--no-color", f"root{i}", timeout=60)
        for line in done.stdout.splitlines():
            if "root handoff outcome" not in line:
                continue
            try:
                row = json.loads(line.split("| ", 1)[1])
            except (IndexError, ValueError):
                continue
            rows.setdefault(i, []).append({k: row.get(k) for k in ("time", "phase", "attempt", "rootEpoch", "rootRound",
                                                                   "outcome", "expiryRound", "protectedBlocks")})
    return rows

def archives(i, height):
    # One namespace transition per validator for a full history and receipt read.
    code = """
import json, sys, urllib.request
def rpc(method, *params):
    q = json.dumps(dict(jsonrpc='2.0', id=1, method=method, params=params)).encode()
    req = urllib.request.Request('http://127.0.0.1:8545', data=q, headers={'Content-Type':'application/json'})
    with urllib.request.urlopen(req, timeout=4) as f:
        return json.load(f)['result']
out = []
for n in range(int(sys.argv[1]) + 1):
    block = rpc('eth_getBlockByNumber', hex(n), False)
    assert int(block['number'], 16) == n
    roots = {k: block[k] for k in ('number','hash','stateRoot','receiptsRoot','parentHash','transactions')}
    roots['receipts'] = rpc('eth_getBlockReceipts', hex(n))
    assert len(roots['receipts']) == len(roots['transactions'])
    out.append(roots)
print(json.dumps(out))
"""
    return json.loads(run("nsenter", "--target", pids[i], "--net", sys.executable, "-c", code, height, timeout=70).stdout)

def payment(label):
    to = "0x" + secrets.token_hex(20)
    receipt = json.loads(rehearsal.send_via_gateway(to))
    assert receipt["status"] == "0x1", receipt
    height = int(receipt["blockNumber"], 16)
    tx = receipt["transactionHash"]
    def prove():
        results = {}
        for i in nodes:
            latest = rpc(i, "eth_getBlockByNumber", "finalized", False)
            if not latest or int(latest["number"], 16) < height:
                return None
            same_block = rpc(i, "eth_getBlockByNumber", receipt["blockNumber"], False)
            same_receipt = rpc(i, "eth_getTransactionReceipt", tx)
            assert same_block["hash"] == receipt["blockHash"]
            assert same_receipt["status"] == "0x1" and same_receipt["blockHash"] == receipt["blockHash"]
            results[i] = {"finalized": block_id(latest), "block": block_id(same_block), "receipt": same_receipt}
        return results
    data = until(f"{label} paid receipt finalized on all four Ureth clients", prove, 140, 0.8)
    save(f"paid-{label}.json", data)
    event("paid-finalized", stage=label, tx=tx, block=height, hash=receipt["blockHash"])
    return receipt

def first(found):
    i = min(found)
    return i, found[i]


def captured(cap, kind):
    found = cap.get(kind)
    return first(found) if found else None


def start_participants():
    compose("up", "-d", "--no-deps", *(f"participant{i}" for i in nodes), timeout=90)


def wait_install(rec, epoch):
    def installed():
        state = sample("await-install")
        if any(state[i].get("status", {}).get("activeEpoch") != epoch for i in nodes):
            return None
        return rec.activation_record(1, epoch)

    return until("installed successor activation", installed, 180)


def verify_utb(commit, label):
    epoch = commit["epoch"] + 1

    def tip():
        number, entry, _ = rehearsal.utb_history(label, rehearsal.manifest["utb"]["genesis_id"])
        return (number, entry) if number >= epoch else None

    assert until("the installed successor's verified UTB entry", tip, 90) == (epoch, commit["utbEntryId"])


def abort_target(commit):
    target = {key: commit[key] for key in ("network", "attempt")}
    target["oldEpoch"] = commit["epoch"]
    for key in ("predecessorBodyId", "nextBodyId"):
        target[key] = base64.b64encode(bytes.fromhex(commit[key])).decode("ascii")
    return target


def late_commit(rec):
    behind = restart_root
    available = tuple(i for i in nodes if i != behind)
    cap = Capture(["freeze", "commit", "abort"], 0, evidence, genesis_trust)
    try:
        gate_write("hold 3 1 0")
        start_participants()
        _, freeze = until("the committed Freeze", lambda: captured(cap, "freeze"), 740)
        assert not cap.get("commit") and not cap.get("abort"), "an unexpected terminal record while Commit was held"
        compose("stop", "-t", "2", f"root{behind}", timeout=12)
        assert f"root{behind}" not in compose("ps", "--services", "--status", "running").stdout.split()
        gate.unlink()
        event("commit-gate-released", attempt=0, offline_root=behind)
        _, commit = until("the timely Commit from the running roots", lambda: captured(cap, "commit"), 45)
        assert commit["orderedRound"] < freeze["expiryRound"], commit
        assert commit["frozenId"] == freeze["frozenId"] and commit["nextBodyId"] == freeze["nextBodyId"], commit
        assert behind not in cap.get("commit") and not cap.get("abort"), "unexpected proof while the receiving root was offline"

        def past_cutoff():
            observed = sample("late-proof-offline")
            return observed if all(root_tip(observed, i) >= freeze["expiryRound"] for i in available) else None

        cutoff = until("the running roots pass the expiry round", past_cutoff, 120)
        save("late-proof-cutoff.json", cutoff)
        compose("start", f"root{behind}", timeout=20)
        epoch = commit["epoch"] + 1
        save("late-proof-activation.json", wait_install(rec, epoch))
        target = abort_target(commit)
        statuses = {}
        for i in nodes:
            status = get_ns(pids[i], "http://127.0.0.1:8002/api/v1/handoff/abort/status", target)
            assert status["state"] == "too_late" and status["outcome"] == "commit", status
            assert status["recordId"] == "0x" + commit["recordId"], status
            statuses[i] = status
        save("late-abort-status.json", statuses)
        refused = compose("exec", "-T", f"root{behind}", "ubft", "root", "handoff", "abort",
                          "--root-rpc", rec.root_rpc, "--network", commit["network"], "--old-epoch", commit["epoch"],
                          "--attempt", commit["attempt"], "--predecessor-body-id", commit["predecessorBodyId"],
                          "--next-body-id", commit["nextBodyId"], timeout=8, check=False)
        assert refused.returncode != 0 and "handoff already committed" in refused.stderr, refused
        save("late-abort-refusal.json", {"stdout": refused.stdout, "stderr": refused.stderr})
        assert not cap.get("abort"), "both Commit and Abort were certified for the same attempt"
        event("late-commit-pass", ordered=commit["orderedRound"], expiry=freeze["expiryRound"], late_root=behind)
    finally:
        cap.close()
        save("capture-errors.json", {str(key): value for key, value in cap.errors.items()})


def fresh_primary(rec, freeze, abort):
    result = freeze["stagedResult"]
    assert int(result, 16) and abort["closedResults"].count(result) == 1, (freeze, abort)
    attempt = abort["backoffAttempt"]
    assert attempt == freeze["attempt"] + 1
    gate_write(f"hold 3 1 {attempt}")
    next_dir = evidence / "fresh-primary"
    cap = Capture(["freeze", "commit", "abort"], attempt, next_dir, genesis_trust)
    try:
        registry = rec.deployment["registry"]
        vr_call = rehearsal.cast_run("calldata", "output(bytes32)", result)
        contract = rehearsal.REGISTRY
        count_call = rehearsal.cast_run("calldata", "recordCount()")

        def closed():
            tip = rpc(1, "eth_getBlockByNumber", "finalized", False)
            selector = {"blockHash": tip["hash"], "requireCanonical": True}
            status = decode_output(rpc(1, "eth_call", {"to": registry, "data": vr_call}, selector))
            if status["state"] != OUT_CLOSED:
                return None
            count = int(rpc(1, "eth_call", {"to": contract, "data": count_call}, selector), 16)
            records = []
            for index in range(count):
                calldata = rehearsal.cast_run("calldata", "recordAt(uint64)", str(index))
                record = decode_record(rpc(1, "eth_call", {"to": contract, "data": calldata}, selector))
                if record["kind"] == 1 and record["data"] == [int(result, 16)]:
                    records.append(record)
            assert len(records) == 1, (count, records)
            return {"result": result, "output": status, "record": records[0], "finalized": block_id(tip)}

        save("fresh-primary/session-closed.json", until("the aborted result's SessionClosed in finalized EVM state", closed, 180))
        # A fresh election alone can select the same assignment. Stage a payee
        # change on a fixture identity while keeping the signing keys live.
        payee = "0x" + secrets.token_hex(20)
        ident, owner, root_node, _ = genesis_identity(rec.gen, 1)
        vr = json.loads((rec.gen / "network/vr-deployment.json").read_text())
        root = json.loads((rec.gen / "validator1/root/node-info.json").read_text())
        policy = {"network": vr["networkWord"], "chainId": vr["chainId"], "registry": registry,
                  "authorized": [{"action": "binding", "owner": owner, "id": ident, "payee": payee,
                                  "rootNodeId": root_node, "rootKey": root["sigKey"]}]}
        policy_file = rec.gen / "validator1/auth/h6-payee-policy.json"
        policy_file.write_text(json.dumps(policy) + "\n")
        policy_file.chmod(0o644)
        rec.exec("authority1", "ubft", "signing-authority", "registration-policy", *OPERATOR,
                 "--policy", "/authority/" + policy_file.name)
        operator = rec.home(1, "h6-payee-operator")
        rotated = rec.cli(1, operator, "validator", "rotate", "--new-payee", payee, "--wait", "90s",
                          mounts=[(rec.gen / "validator1/auth", "/home/authority")])
        rehearsal.keep_redacted(next_dir / "rotate-payee.log", rotated.stdout + rotated.stderr)
        _, successor = until("the new primary's committed Freeze", lambda: captured(cap, "freeze"), 740)
        assert successor["stagedResult"] != result and int(successor["stagedResult"], 16), successor
        assert successor["nextBodyId"] != freeze["nextBodyId"] and successor["assignmentId"] != freeze["assignmentId"], successor
        assert any(base64.b64decode(member["operatorPayee"]).hex() == payee[2:] for member in successor["candidate"]["Identities"]), successor
        calldata = rehearsal.cast_run("calldata", "output(bytes32)", successor["stagedResult"])
        parent = {"blockHash": "0x" + successor["frozenParent"], "requireCanonical": True}
        output = decode_output(rpc(1, "eth_call", {"to": registry, "data": calldata}, parent))
        assert output["state"] == OUT_PUBLISHED, output
        save("fresh-primary/published.json", output)
        gate.unlink()
        event("commit-gate-released", attempt=attempt)
        _, commit = until("the fresh primary's independently verified Commit", lambda: captured(cap, "commit"), 45)
        assert not cap.get("abort"), "both Commit and Abort were certified for the fresh primary"
        assert commit["nextBodyId"] == successor["nextBodyId"] and commit["frozenId"] == successor["frozenId"], commit
        assert commit["orderedRound"] < successor["expiryRound"], commit
        epoch = successor["epoch"] + 1
        save("fresh-primary/activation.json", wait_install(rec, epoch))

        verify_utb(commit, "fresh-primary")
        payment("fresh-primary")
        event("fresh-primary-pass", closed=result, fresh=successor["stagedResult"], assignment=successor["assignmentId"],
              entry=commit["utbEntryId"])
    finally:
        cap.close()
        save("fresh-primary/capture-errors.json", {str(key): value for key, value in cap.errors.items()})


def exact_recovery(rec, committee_available):
    shards = tuple(f"shard{i}" for i in nodes)
    transport = LoopbackRoots()
    request = b'{"vrRecovery":true}'
    work = evidence / "exact-recovery"
    work.mkdir()
    cap = Capture(["freeze", "commit", "abort"], 0, work / "primary", genesis_trust)
    paused = False
    try:
        gate_write("hold 3 1 0")
        start_participants()
        _, primary = until("the installed primary's Freeze", lambda: captured(cap, "freeze"), 740)
        assert not cap.get("commit") and not cap.get("abort")
        compose("pause", *shards, timeout=15)
        paused = True
        gate.unlink()
        _, primary_commit = until("the primary's Commit", lambda: captured(cap, "commit"), 45)
        assert primary_commit["nextBodyId"] == primary["nextBodyId"] and not cap.get("abort")
        activation = wait_install(rec, 2)
        save("exact-recovery/primary-activation.json", activation)
        verify_utb(primary_commit, "recovery-primary")

        old_trust = work / "trust-base-epoch2.json"
        trusts = [rec.fetch(f"root{i}", "q3", "trust-base", "--root-rpc", rec.root_rpc, "--epoch", "2") for i in nodes]
        assert all(json.loads(tb) == json.loads(trusts[0]) for tb in trusts), "roots installed different trust bases"
        old_trust.write_bytes(trusts[0])
        cap.close()
        scheme = activation["signingScheme"]
        cap = Capture(["freeze", "commit", "abort", "abort-1", "abort-0"], 0, work / "expired", old_trust, scheme)
        gate_write("hold 3 2 0")

        def recovery_eligible():
            code, payload = transport.post(1, "/api/v1/handoff/plan", request)
            if code == 422 and b"no unacknowledged primary" in payload:
                # The new root can be active before it commits the shard's next technical record.
                return False
            assert code == 200 and plan_identity(payload)[0] == 0, (code, payload)
            return True

        until("the installed root exposes the pending primary", recovery_eligible, 45)
        driver = Wrapper(transport, nodes, lambda row: event("recovery-proposal", details=row), max_attempts=1)
        driver.propose(request)
        _, frozen = until("the exact recovery's Freeze", lambda: captured(cap, "freeze"), 45)
        assert frozen["stagedResult"] == primary["stagedResult"], frozen
        gate_write(f"refuse 3 2 0 {frozen['frozenId']}")
        if committee_available:
            # Resume shortly before expiry so the ordinary resend budget
            # still includes both protected turns after frozen ingress opens.
            def approaching_expiry():
                row = get_ns(pids[1], "http://127.0.0.1:8002/api/v1/roundInfo")
                round_number = int(row["roundNumber"])
                return round_number if round_number >= frozen["expiryRound"] - 3 else None

            resumed_at = until("the root approaches recovery expiry", approaching_expiry, 150)
            assert resumed_at < frozen["expiryRound"], (resumed_at, frozen["expiryRound"])
            compose("unpause", *shards, timeout=15)
            paused = False
            event("installed-committee-resumed", round=resumed_at, cutoff=frozen["expiryRound"])

        # Ask all roots for the retry as soon as the Abort is committed. A
        # running leader and voter still have to honor both protected turns.
        def next_plan():
            code, payload = transport.post(1, "/api/v1/handoff/plan", request)
            if code != 200:
                return None
            attempt, _ = plan_identity(payload)
            return payload if attempt == 1 else None

        plan = until("the first root queues the next exact recovery", next_plan, 175, 0.1)
        statuses = list(pool.map(lambda i: transport.post(i, "/api/v1/handoff/intent", plan), (2, 3, 4)))
        assert all(200 <= code < 300 for code, _ in statuses), statuses
        save("exact-recovery/retry-plan.json", json.loads(plan))
        _, aborted = until("the exact recovery's verified expiry Abort", lambda: captured(cap, "abort"), 20)
        assert aborted["outcome"] == "expiry_abort" and aborted["protected"] == 2 and not cap.get("commit"), aborted
        assert aborted["pendingHandoffs"] == frozen["pendingHandoffs"] and len(aborted["pendingHandoffs"]) == 1, aborted
        _, protected = until("both protected ordinary turns commit", lambda: captured(cap, "abort-0"), 20)
        result = bytes.fromhex(primary["stagedResult"][2:])
        new_records = [record for record in protected["rootRecords"][len(aborted["rootRecords"]):]
                       if base64.b64decode(record["Data"])[:32] == result]
        if committee_available:
            assert [record["Kind"] for record in new_records] == [2, 6], new_records
            assert not protected["pendingHandoffs"], protected
            for i in nodes:
                status, detail = transport.post(i, "/api/v1/handoff/plan", request)
                assert status != 200 and b"no unacknowledged primary" in detail, (status, detail)
            verify_utb(primary_commit, "recovery-acknowledged")
            payment("installed-committee")
            event("recovery-available-pass", abort=aborted["orderedRound"], acknowledged=protected["committedRound"])
            return

        assert not new_records and protected["pendingHandoffs"] == aborted["pendingHandoffs"], protected
        retry = Capture(["freeze", "commit", "abort"], 1, work / "retry", old_trust, scheme)
        try:
            gate_write("hold 3 2 1")
            # The Prepare may already be ordered from the queued intents.
            # Reuse the exact plan returned by root 1 and collect its endorsements.
            deadline = time.monotonic() + 40
            refusals = list(pool.map(lambda i: driver.endorse(i, plan, deadline), nodes))
            assert refusals.count(None) >= 3, refusals
            _, successor = until("the next exact recovery's certified Freeze", lambda: captured(retry, "freeze"), 45)
            candidate = successor["candidate"]
            authorization = primary["candidate"]["Authorization"]
            assert candidate["Identities"] == authorization["k"] and candidate["Authorization"] == authorization, candidate
            assert base64.b64decode(candidate["ReplacedAssignment"]) == bytes.fromhex(primary["assignmentId"][2:]), candidate
            assert successor["orderedRound"] > protected["committedRound"], (successor, protected)
            gate.unlink()
            _, commit = until("the next exact recovery's verified Commit", lambda: captured(retry, "commit"), 45)
            assert not retry.get("abort") and commit["nextBodyId"] == successor["nextBodyId"], commit
            save("exact-recovery/recovery-activation.json", wait_install(rec, 3))
            compose("unpause", *shards, timeout=15)
            paused = False
            verify_utb(commit, "exact-recovery")
            payment("recovered-committee")
            event("recovery-unavailable-pass", abort=aborted["orderedRound"], entry=commit["utbEntryId"])
        finally:
            retry.close()
            save("exact-recovery/retry/capture-errors.json", {str(key): value for key, value in retry.errors.items()})
    finally:
        cap.close()
        if paused:
            compose("unpause", *shards, timeout=15, check=False)
        save("exact-recovery/capture-errors.json", {str(key): value for key, value in cap.errors.items()})

def main():
    global pids, pool
    others = tuple(i for i in nodes if i != restart_root)
    pids = {i: namespace(i) for i in nodes}
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=8)
    rec = Recovery(rehearsal, 4)
    # Epoch 1 genesis. The root status API has no handoff field: the handoff state is observed only through
    # h6-proof on root DB snapshots (Capture) and the roots' own outcome log events.
    start = sample("baseline")
    assert all(start[i]["status"]["activeEpoch"] == 1 and root_tip(start, i) > 0 for i in nodes)
    for i in nodes:
        assert shard_tip(start, i, 7) is not None and shard_tip(start, i, 8) is not None, start[i]["round"]
    save("authority-before.json", {i: rec.auth_status(i) for i in nodes})
    before_utb, before_id, before_bundle = rehearsal.utb_history("before", rehearsal.manifest["utb"]["genesis_id"])
    assert before_utb == 1
    payment("before")
    if args.late_commit:
        try:
            late_commit(rec)
        finally:
            pool.shutdown(wait=True)
        return
    if args.exact_recovery:
        try:
            exact_recovery(rec, args.exact_recovery == "available")
        finally:
            pool.shutdown(wait=True)
        return
    cap = Capture(["freeze", "commit", "abort"], 0, evidence, genesis_trust)
    time.sleep(3)
    assert not cap.get("freeze") and not cap.get("commit") and not cap.get("abort"), "handoff record before the lane armed"
    gate_write("hold 3 1 0")
    try:
        start_participants()
        def wait_freeze():
            data = sample("await-freeze")
            assert not cap.get("commit"), "a Commit committed while the attempt was held"
            assert not cap.get("abort"), "an Abort was captured before any Freeze"
            found = cap.get("freeze")
            if not found:
                return None
            i, info = first(found)
            return i, info, data

        fi, freeze, at_freeze = until("independently verified committed Freeze", wait_freeze, 690, 0.2)
        shutil.copyfile(evidence / f"freeze-root{fi}.json", evidence / "freeze.json")
        ordered, expiry = freeze["orderedRound"], freeze["expiryRound"]
        assert freeze["phase"] == "endorsed" and freeze["deadline"] == 24 and expiry == ordered + 25, freeze
        assert (freeze["network"], freeze["epoch"], freeze["attempt"]) == (3, 1, 0), freeze
        frozen_hash = "0x" + freeze["frozenParent"]
        gate_write(f"refuse 3 1 0 {freeze['frozenId']}")
        evm_at_freeze = {i: shard_tip(at_freeze, i, 8) for i in nodes}

        def seen_parent():
            data = sample("frozen")
            assert not cap.get("commit"), "a Commit committed"
            tips = [data[i].get("finalized") for i in nodes]
            return (tips[0], data) if all(tip and tip["hash"] == frozen_hash for tip in tips) else None

        parent, frozen_sample = until("all finalized execution heads equal the certified frozen parent", seen_parent, 12, 0.2)
        height = int(parent["number"], 16)
        before = {i: pool.submit(archives, i, height) for i in nodes}
        root_before = {i: root_tip(frozen_sample, i) for i in nodes}
        agg_before = {i: shard_tip(frozen_sample, i, 7) for i in nodes}
        event("frozen-parent", height=height, hash=frozen_hash, root_rounds=root_before, aggregator_rounds=agg_before,
              evm_shard_rounds=evm_at_freeze, freeze_root=fi, ordered=ordered, expiry=expiry)
        restart = None
        last_frozen = frozen_sample
        restarted_pid = None

        def frozen_or_abort():
            nonlocal restart, last_frozen, restarted_pid
            data = sample("frozen")
            assert not cap.get("commit"), "a Commit committed"
            found = cap.get("abort")
            if found:
                i, info = first(found)
                return i, info, data
            assert all(data[i].get("status", {}).get("activeEpoch", 1) == 1 for i in nodes)
            assert all(not data[i].get("finalized") or data[i]["finalized"] == parent for i in nodes), data
            last_frozen = data
            observed = max(root_tip(data, i) for i in nodes)
            assert observed <= expiry + 60, f"no Abort captured by root round {observed} (expiry {expiry})"
            if restart is None and observed >= ordered + 10:
                cid = compose("ps", "-q", f"root{restart_root}").stdout.strip()
                restarted_pid = int(run("docker", "inspect", "--format", "{{.State.Pid}}", cid).stdout)
                event("root-restart-start", root=restart_root, old_pid=restarted_pid, round=observed)
                restart = pool.submit(compose, "restart", "-t", "5", f"root{restart_root}", timeout=35)
            return None

        ai, abort, at_abort = until("independently verified expiry Abort", frozen_or_abort, 115, 0.2)
        shutil.copyfile(evidence / f"abort-root{ai}.json", evidence / "abort.json")
        assert restart is not None, "root did not restart during Freeze"
        restart.result(timeout=40)
        current_cid = compose("ps", "-q", f"root{restart_root}").stdout.strip()
        current_pid = int(run("docker", "inspect", "--format", "{{.State.Pid}}", current_cid).stdout)
        assert current_pid > 0 and current_pid != restarted_pid
        event("root-restart-complete", root=restart_root, old_pid=restarted_pid, new_pid=current_pid)
        assert abort["frozenId"] == freeze["frozenId"] and abort["nextBodyId"] == freeze["nextBodyId"], abort
        assert abort["attempt"] == freeze["attempt"] and abort["phase"] == "aborted", abort
        assert abort["outcome"] == "expiry_abort" and expiry <= abort["orderedRound"] <= expiry + abort_round_slack, abort
        assert abort["committedRound"] <= expiry + abort_round_slack, abort
        assert all(root_tip(last_frozen, i) > root_before[i] for i in others), last_frozen
        assert all(shard_tip(last_frozen, i, 7) > agg_before[i] for i in others), last_frozen
        evm_frozen = {i: shard_tip(last_frozen, i, 8) for i in nodes}
        assert all(evm_frozen[i] is None or evm_at_freeze[i] is None or evm_frozen[i] <= evm_at_freeze[i] + 1 for i in nodes), (evm_at_freeze, evm_frozen)
        event("certification-during-freeze", roots_before=root_before, aggregator_before=agg_before,
              roots_after={i: root_tip(last_frozen, i) for i in nodes},
              aggregator_after={i: shard_tip(last_frozen, i, 7) for i in nodes},
              evm_shard_at_freeze=evm_at_freeze, evm_shard_before_abort=evm_frozen)

        def roots_past():
            data = sample("after-abort")
            return data if all(data[i]["status"]["activeEpoch"] == 1
                               and root_tip(data, i) >= abort["orderedRound"] + 3 for i in nodes) else None

        post = until("every old root passes the expiry Abort", roots_past, 90, 0.5)
        time.sleep(2)
        proofs = cap.get("abort")
        outcomes = root_outcomes()
        assert all(proof["recordId"] == abort["recordId"] for proof in proofs.values()), "conflicting certified Aborts"
        assert not cap.get("commit"), "both Commit and Abort were certified for the same attempt"
        agreement = {}
        for i in nodes:
            by_proof = i in proofs and proofs[i]["recordId"] == abort["recordId"]
            by_log = any(o["outcome"] == "expiry_abort" and o["attempt"] == abort["attempt"] and o["rootEpoch"] == 1
                         and o["rootRound"] == abort["orderedRound"] for o in outcomes.get(i, ()))
            conflicting = [o for o in outcomes.get(i, ()) if o["outcome"] != "expiry_abort" and o["phase"] != "lapsed"]
            assert not conflicting, (i, conflicting)
            agreement[i] = dict(own_db_proof=by_proof, own_outcome_log=by_log)
        save("abort-every-root.json", dict(agreement=agreement, outcomes=outcomes, sample=post,
                                          proof_records={i: p["recordId"] for i, p in proofs.items()}))
        event("abort-agreement", agreement=agreement)
        for i in nodes:
            assert agreement[i]["own_db_proof"] or agreement[i]["own_outcome_log"], f"root{i} shows no own evidence of the Abort"
        first_pay = payment("after-1")
        second_pay = payment("after-2")
        assert height < int(first_pay["blockNumber"], 16) <= int(second_pay["blockNumber"], 16)
        after = {i: pool.submit(archives, i, height) for i in nodes}
        for i in nodes:
            prior = before[i].result(timeout=80)
            later = after[i].result(timeout=80)
            assert prior == later, f"ureth{i} finalized history changed"
            assert later[-1]["hash"] == frozen_hash
            assert prior == before[1].result(), f"ureth{i} history differs from ureth1"
            save(f"history-before-ureth{i}.json", prior)
            save(f"history-after-ureth{i}.json", later)
        event("finalized-history-preserved", clients=4, blocks=height + 1, parent=frozen_hash)
        save("authority-after.json", {i: rec.auth_status(i) for i in nodes})
        after_utb, after_id, after_bundle = rehearsal.utb_history("after", rehearsal.manifest["utb"]["genesis_id"])
        assert (before_utb, before_id) == (after_utb, after_id) == (1, before_id)
        assert before_bundle.read_bytes() == after_bundle.read_bytes()
        event("core-pass", freeze=ordered, expiry=expiry, abort=abort["orderedRound"], committed=abort["committedRound"],
              freeze_root=fi, abort_root=ai)
    finally:
        cap.close()
        save("capture-errors.json", {str(k): v for k, v in cap.errors.items()})
    try:
        if args.fresh_primary:
            fresh_primary(rec, freeze, abort)
    finally:
        pool.shutdown(wait=True)


if __name__ == "__main__":
    args = configure()
    generation, evidence, gate, proof_tool = args.generation, args.evidence, args.gate, args.proof_tool
    restart_root = args.restart_root
    genesis_trust = evidence / "network/trust-base.json"
    rehearsal = Rehearsal(generation, evidence / "driver", str(args.cast))
    rehearsal.ubft = str(args.ubft)
    main()
