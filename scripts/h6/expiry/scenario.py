#!/usr/bin/env python3
"""Rehearse the automatic expiry of a stuck exact recovery on a fresh four-validator private VR generation."""
import argparse
import base64
import concurrent.futures
import datetime as dt
import json
from pathlib import Path
import secrets
import shutil
import subprocess
import threading
import time

from handoff_ops import Wrapper, plan_identity
from rehearse import Rehearsal
import compose_guard   # the one way this repository runs Compose (deploy/testnet/compose_guard.py; PYTHONPATH is the deploy/testnet directory)
from vr_recover import Recovery

nodes = range(1, 5)
CERTIFICATE_HELD = "VR handoff: a complete verified certificate is held"


def configure():
    parser = argparse.ArgumentParser(description=__doc__)
    for path in ("generation", "evidence", "gate", "proof_tool", "ubft", "cast"):
        parser.add_argument(path, type=lambda value: Path(value).resolve())
    parser.add_argument("--exact-recovery", choices=("available", "unavailable"), required=True,
                        help="with the installed shard committee available or unavailable")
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


def certificate_held():
    """Every root reports a complete certificate of the election's successor, so the handoff is due."""
    return all(CERTIFICATE_HELD in compose("logs", "--no-color", f"root{i}", timeout=60).stdout for i in nodes)


def exact_recovery(rec, committee_available):
    shards = tuple(f"shard{i}" for i in nodes)
    transport = LoopbackRoots()
    request = b'{"vrRecovery":true}'
    work = evidence / "exact-recovery"
    work.mkdir()
    cap = Capture(["commit"], 0, work / "primary", genesis_trust)
    paused = False
    try:
        gate_write("hold 3 1 0")
        start_participants()
        until("every root holds the primary's complete certificate", certificate_held, 740)
        selector = {"to": rec.deployment["registry"], "data": rehearsal.cast_run("calldata", "openOutput()")}
        result = rpc(1, "eth_call", selector, "latest")
        assert int(result, 16), "the election published no result"
        assert not cap.get("commit"), "the handoff was ordered while it was held"
        compose("pause", *shards, timeout=15)
        paused = True
        gate.unlink()
        _, primary = until("the primary's handoff", lambda: captured(cap, "commit"), 45)
        activation = wait_install(rec, 2)
        save("exact-recovery/primary-activation.json", activation)
        verify_utb(primary, "recovery-primary")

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
        assert frozen["stagedResult"] == result, frozen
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
        new_records = [record for record in protected["rootRecords"][len(aborted["rootRecords"]):]
                       if base64.b64decode(record["Data"])[:32] == bytes.fromhex(result[2:])]
        if committee_available:
            assert [record["Kind"] for record in new_records] == [2, 6], new_records
            assert not protected["pendingHandoffs"], protected
            for i in nodes:
                status, detail = transport.post(i, "/api/v1/handoff/plan", request)
                assert status != 200 and b"no unacknowledged primary" in detail, (status, detail)
            verify_utb(primary, "recovery-acknowledged")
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
    payment("before")
    try:
        exact_recovery(rec, args.exact_recovery == "available")
    finally:
        pool.shutdown(wait=True)


if __name__ == "__main__":
    args = configure()
    generation, evidence, gate, proof_tool = args.generation, args.evidence, args.gate, args.proof_tool
    genesis_trust = evidence / "network/trust-base.json"
    rehearsal = Rehearsal(generation, evidence / "driver", str(args.cast))
    rehearsal.ubft = str(args.ubft)
    main()
