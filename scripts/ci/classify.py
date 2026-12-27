#!/usr/bin/env python3
"""The PR path classifier for Ureth CI (docs/ci-lanes.md, 'Pull requests').

  classify.py --base BASE --head HEAD [--rules scripts/ci/pr-paths.json]     the changed paths come from `git diff --name-only BASE HEAD`
  classify.py --paths FILE|-                                                  one path per line
  classify.py selftest

Select the pinned Ureth tests and the CI selftests for a pull request.
"""
import json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_RULES = os.path.join(HERE, "pr-paths.json")


def glob_re(g):
    out, i = [], 0
    while i < len(g):
        c = g[i]
        if g.startswith("**/", i):
            out.append("(?:.*/)?"); i += 3; continue
        if g.startswith("**", i):
            out.append(".*"); i += 2; continue
        if c == "*":
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(c))
        i += 1
    return re.compile("^" + "".join(out) + "$")


def compile_all(rules):
    return {
        "ignore": [glob_re(g) for g in rules["ignore"]],
        "all": [glob_re(g) for g in rules["all"]],
        "lanes": {k: [glob_re(g) for g in v] for k, v in rules["lanes"].items()},
    }


def classify(paths, rules):
    c = compile_all(rules)
    reason = {}
    sel = {"ureth-targeted": False}
    selftests = False
    for p in paths:
        p = p.strip()
        if not p:
            continue
        if any(r.match(p) for r in c["all"]):
            for k in sel:
                if not sel[k]:
                    sel[k] = True; reason[k] = p
            selftests = True
            continue
        # Chain-free self-tests also cover workflow and local action manifests.
        if re.match(r"^(scripts/ci/|scripts/lib/reth-pin\.sh$|\.github/workflows/)", p) or os.path.basename(p) in ("action.yml", "action.yaml"):
            selftests = True
        if any(r.match(p) for r in c["ignore"]):
            continue
        for lane, globs in c["lanes"].items():
            if any(r.match(p) for r in globs):
                if not sel[lane]:
                    sel[lane] = True; reason[lane] = p
    return {"targeted": sel["ureth-targeted"], "selftests": selftests, "reason": reason}


def changed_paths(base, head):
    out = subprocess.run(["git", "diff", "--name-only", "-z", base, head], check=True, capture_output=True).stdout.decode()
    return [x for x in out.split("\0") if x]


def selftest():
    rules = json.load(open(DEFAULT_RULES))
    cases = [
        # (name, paths, targeted, selftests)
        ("docs only", ["docs/ci-lanes.md", "briefs/x.md", "README.md"], False, False),
        ("markdown anywhere", ["core/rootchain/README.md"], False, False),
        ("faucet and deploy", ["faucet/main.go", "deploy/testnet/pins.json"], False, False),
        ("a root consensus change", ["core/rootchain/consensus/consensus_manager.go"], False, False),
        ("a unit test file of consensus is still consensus code", ["core/rootchain/consensus/consensus_manager_test.go"], False, False),
        ("the adapter", ["evm/engineapi/adapter.go"], True, False),
        ("b1 vectors", ["reference/sealregistry/vectors.go"], True, False),
        ("retired election paths", ["evm/pos/relayer/tx.go"], False, False),
        ("the pin manifest selects everything", ["scripts/ci/lane-pins.json"], True, True),
        ("go.mod selects everything", ["go.mod"], True, True),
        ("the workflow selects everything", [".github/workflows/ci-lane.yml"], True, True),
        ("an ignored workflow runs only the self-tests", [".github/workflows/go-ci.yml"], False, True),
        ("a composite action runs the self-tests", [".github/actions/foundry/action.yml"], False, True),
        ("an action outside .github runs the self-tests", ["tools/local/action.yaml"], False, True),
        ("the paired monitor does not change the Ureth pin", ["scripts/d1-monitor.py"], False, False),
        ("the shared faucet probe", ["deploy/testnet/faucet/devnet_probe.py"], True, True),
        ("the shared EVM key helper", ["deploy/testnet/evm_keys.py"], True, True),
        ("the pinned-image helper used by lane builds", ["deploy/testnet/ci_images.py"], True, True),
        ("the Compose guard every generation script runs", ["deploy/testnet/compose_guard.py"], True, True),
        ("the docker guard every generation script runs", ["deploy/testnet/docker_guard.py"], True, True),
        ("an unreached deploy file selects nothing", ["deploy/testnet/package.json"], False, False),
        ("reth-pin.sh selects selftests", ["scripts/lib/reth-pin.sh"], False, True),
        ("an unnamed Go package selects no Ureth job", ["core/archive/frontier/service.go"], False, False),
        ("mixed: docs and one code file", ["docs/a.md", "core/trustbase/store/store.go"], False, False),
        ("empty", [], False, False),
    ]
    bad = 0
    for name, paths, targeted, selftests in cases:
        r = classify(paths, rules)
        ok = (r["targeted"], r["selftests"]) == (targeted, selftests)
        print(("  ok    " if ok else "  FAIL  ") + name + ("" if ok else "  got %r" % ((r["targeted"], r["selftests"]),)))
        bad += 0 if ok else 1
    print("classify self-test: %d cases, %d failures" % (len(cases), bad))
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["selftest"]:
        return selftest()
    base = head = paths_file = None
    rules_path = DEFAULT_RULES
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--base": base = argv[i + 1]; i += 2
        elif a == "--head": head = argv[i + 1]; i += 2
        elif a == "--paths": paths_file = argv[i + 1]; i += 2
        elif a == "--rules": rules_path = argv[i + 1]; i += 2
        else:
            print("classify: unknown argument %s" % a, file=sys.stderr); return 2
    rules = json.load(open(rules_path))
    if paths_file is not None:
        paths = (sys.stdin if paths_file == "-" else open(paths_file)).read().splitlines()
    elif base and head:
        paths = changed_paths(base, head)
    else:
        print("usage: classify.py --base B --head H | --paths FILE|- | selftest", file=sys.stderr); return 2
    print(json.dumps(classify(paths, rules), sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
