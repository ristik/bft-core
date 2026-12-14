"""`docker_guard` is the only way a script here removes, stops or kills a named docker object (bft-core#1623).

The issue's finding was that `mongo-up.sh` and `vt12-monitoring.sh` removed containers and volumes named from the environment without checking
whose they were, so `CI_MONGO_NAME=tn-public-regen10` would have removed the live testnet's container and its data volume. The fix has two halves,
and both are tested here: the guard (public names refused, ownership by a label the run set, creation that cannot adopt another run's object) and a
tree grep that fails on any bare `docker rm|stop|kill|container|volume|network` invocation outside this module, so the set stays closed.
"""
import ast
import contextlib
import io
import json
import os
import shutil
import pathlib
import re
import subprocess
import tempfile
import time
import tokenize
import unittest
import unittest.mock

import docker_guard
import remote_entity

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[1]
ROOTS = (HERE, REPO / 'scripts')
# the workflows run shell steps too (a `run:` block is a script), so they are scanned as shell
WORKFLOWS = tuple(sorted((REPO / '.github/workflows').glob('*.yml')))
HELPER = HERE / 'docker_guard.py'
# the docker subcommands that name an object this repository could destroy or create in the public testnet's namespace
VERBS = r'(?:rm|stop|kill|volume|network|container)'
PAIR = re.compile(r"""['"]docker['"]\s*,\s*['"]""" + VERBS + r"""['"]""")
# a command written as one string (`subprocess.run('docker rm -f x', shell=True)`): the quote has to open on the word itself, so a message
# that merely mentions one (`'(`docker stop <node>`)'`) is not an invocation
QUOTED = re.compile(r"""['"]docker\s+""" + VERBS + r'\b')
WRAPPED = re.compile(r"""\b(?:docker|docker_guard\s*\.\s*call)\s*\(\s*['"]""" + VERBS + r"""['"]""")
WORDS = re.compile(r'(?<![\w-])docker\s+' + VERBS + r'\b')
# the commands that *print* a command rather than run it (the driver's teardown hints, operator advice)
PRINT = re.compile(r'\b(?:echo|printf)\b')


def python_code(path):
    """The module's code with comments and docstrings removed: prose about `docker kill` is not a call."""
    source = path.read_text()
    tree = ast.parse(source)
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                docstrings.add(first.value.value)
    kept = []
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type == tokenize.COMMENT:
            continue
        if token.type == tokenize.STRING:
            try:
                value = ast.literal_eval(token.string)
            except (ValueError, SyntaxError):
                kept.append(token.string)
                continue
            if isinstance(value, str) and value in docstrings:
                continue
        kept.append(token.string)
    code = ' '.join(kept)
    # an operator message (`print('run docker stop x')`) prints the command, it does not run it
    return re.sub(r'\bprint\s*\((?:[^()]|\([^()]*\))*\)', 'print()', code, flags=re.S)


def strip_print_arguments(line):
    """The line without the arguments of its echo/printf commands, up to the next unquoted command separator: a message that mentions a
    command is not an invocation, and a command after the message on the same line is still seen."""
    out, i = [], 0
    while True:
        found = PRINT.search(line, i)
        if not found:
            break
        out.append(line[i:found.end()])
        j, quote = found.end(), None
        while j < len(line):
            ch = line[j]
            if quote:
                if ch == quote:
                    quote = None
            elif ch in '"\'':
                quote = ch
            elif line.startswith(('&&', '||'), j) or ch in ';|':
                break
            j += 1
        i = j
    out.append(line[i:])
    return ''.join(out)


def shell_code(path):
    """The script's command lines: `#` comments and the arguments of echo/printf are removed. A heredoc with other code in it (a `python3 -`
    block) is not a shell command line, so the text is also scanned for the argv and one-string forms by `offenders`."""
    kept = []
    for line in path.read_text().splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        kept.append(strip_print_arguments(stripped))
    return '\n'.join(kept)


def offenders():
    """Every production file that names a guarded docker subcommand itself: Python in either form, a shell script (or a workflow's steps) as
    command lines, and a shell script's embedded Python (a heredoc) in either form."""
    found = []
    shell_files = [path for root in ROOTS for path in sorted(root.rglob('*.sh'))] + list(WORKFLOWS)
    for root in ROOTS:
        for path in sorted(root.rglob('*')):
            if not path.is_file() or path == HELPER or path.name.startswith('test_') or '__pycache__' in path.parts:
                continue
            if path.suffix != '.py':
                continue
            code = python_code(path)
            if PAIR.search(code) or QUOTED.search(code) or WRAPPED.search(code):
                found.append(path)
    for path in shell_files:
        code = shell_code(path)
        if WORDS.search(code) or PAIR.search(code) or QUOTED.search(code) or WRAPPED.search(code):
            found.append(path)
    return found


class OnlyTheGuard(unittest.TestCase):
    def test_no_bare_docker_removal_outside_docker_guard(self):
        self.assertEqual([], [str(p.relative_to(REPO)) for p in offenders()],
                         'a bare `docker rm|stop|kill|volume|network|container` outside deploy/testnet/docker_guard.py: the name could be '
                         'another run\'s, or the public testnet\'s (use docker_guard.remove/stop/kill/create or its command line)')

    def test_the_probe_sees_a_violation(self):
        # a regression test for the test: a module that builds the command itself is found, a comment and a docstring are not
        with tempfile.TemporaryDirectory() as d:
            bad = pathlib.Path(d) / 'bad.py'
            bad.write_text('"""Removes a container: docker rm -f it."""\n'
                           '# docker volume rm x\n'
                           'import subprocess\n'
                           'subprocess.run([\'docker\', \'rm\', \'-f\', \'x\'])\n'
                           'subprocess.run([\'docker\', \'volume\', \'rm\', \'y\'])\n')
            self.assertRegex(python_code(bad), PAIR.pattern)
            prose = pathlib.Path(d) / 'prose.py'
            prose.write_text('"""Runs `docker kill x` when needed."""\n# docker stop y\n\n'
                             'def f():\n    """docker network rm z"""\n    print("run: docker rm -f w")\n    return 1\n')
            self.assertNotRegex(python_code(prose), PAIR.pattern)
            self.assertNotRegex(python_code(prose), QUOTED.pattern)
            mention = pathlib.Path(d) / 'mention.py'
            mention.write_text('HELP = \'(`docker stop <node> <authority>`) keeps the volume\'\n'
                               'CLEANUP = f\'timeout (docker kill over {30} s)\'\n')
            self.assertNotRegex(python_code(mention), QUOTED.pattern)   # prose mentions the command; it does not run it
            one = pathlib.Path(d) / 'one.py'
            one.write_text('import subprocess\nsubprocess.run(\'docker rm -f x\', shell=True)\n')
            self.assertRegex(python_code(one), QUOTED.pattern)
            wrapped = pathlib.Path(d) / 'wrapped.py'
            for invocation in ("docker('rm', name)", "docker_guard.call('network', 'rm', name)"):
                wrapped.write_text(invocation)
                self.assertRegex(python_code(wrapped), WRAPPED.pattern)
            shell = pathlib.Path(d) / 'bad.sh'
            shell.write_text('#!/bin/sh\n# docker rm -f x\necho "docker volume rm y"\ndocker rm -f "$name"\n')
            self.assertRegex(shell_code(shell), WORDS.pattern)

    def test_the_probe_reads_what_a_looser_scan_would_miss(self):
        # review of #1627: a command after a message on the same line, a Python argv in a shell heredoc, and a workflow step are all invocations
        with tempfile.TemporaryDirectory() as d:
            same_line = pathlib.Path(d) / 'same.sh'
            same_line.write_text('#!/bin/sh\necho "removing it" && docker rm -f "$name"\nprintf "%s\\n" start; docker volume rm "$v"\n')
            code = shell_code(same_line)
            self.assertRegex(code, WORDS.pattern)
            self.assertIn('docker volume rm', code)
            message_only = pathlib.Path(d) / 'message.sh'
            message_only.write_text('#!/bin/sh\necho "run docker rm -f $name by hand; then docker volume rm $v"\n'
                                    "printf 'docker stop %s\\n' \"$n\"\n")
            self.assertNotRegex(shell_code(message_only), WORDS.pattern)
            heredoc = pathlib.Path(d) / 'heredoc.sh'
            heredoc.write_text('#!/bin/sh\npython3 - "$1" <<\'PY\'\nimport subprocess\nsubprocess.run([\'docker\', \'stop\', \'x\'])\nPY\n')
            code = shell_code(heredoc)   # a heredoc's lines are not shell command lines
            self.assertNotRegex(code, WORDS.pattern)
            self.assertRegex(code, PAIR.pattern)   # ...but they are still scanned for what they are
            workflow = pathlib.Path(d) / 'lane.yml'
            workflow.write_text('jobs:\n  lane:\n    steps:\n      # docker rm -f x\n      - run: docker network rm "$net"\n')
            self.assertRegex(shell_code(workflow), WORDS.pattern)


def object_id(kind, name):
    """The identity docker would report for this object: a volume has no id, so its name is its identity."""
    return name if kind == 'volume' else f'{name}-id'


class FakeDocker:
    """A fake docker for the guard: `inspect` answers from a table of (kind, name) -> labels (a missing key is "no such object") with the object's
    identity and labels in one line, as the guard reads them; `ls` from a listing; everything else succeeds. Used as a context manager; `calls`
    is every argv it was asked for.

    The patch is on the module object (`docker_guard.subprocess.run` is `subprocess.run`), so it is scoped to the `with` block and never leaks
    into another test."""

    def __init__(self, objects=None, error=(), listing=()):
        self.objects = objects or {}
        self.error = set(error)
        self.listing = list(listing)
        self.calls = []

    def run(self, argv, **kwargs):
        self.calls.append(argv)
        if 'inspect' in argv:
            kind = 'container' if argv[1] == 'inspect' else argv[1]
            name = argv[-1]
            state_inspect = kind == 'container' and '{{.State.Status}}' in argv
            if state_inspect:
                name = name.removesuffix('-id')
            if (kind, name) in self.error:
                return subprocess.CompletedProcess(argv, 1, stdout='', stderr='Error response from daemon: driver failed')
            if (kind, name) not in self.objects:
                return subprocess.CompletedProcess(argv, 1, stdout='', stderr=f'Error: No such object: {name}')
            if state_inspect:
                return subprocess.CompletedProcess(argv, 0, stdout='exited\n', stderr='')
            if '--format' not in argv:   # an inventory's whole-object read
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps([{'Id': f'{name}-id', 'Name': name,
                                                                               'Labels': self.objects[(kind, name)]}]), stderr='')
            return subprocess.CompletedProcess(argv, 0, stdout=f'{object_id(kind, name)}\t{json.dumps(self.objects[(kind, name)])}', stderr='')
        if 'ls' in argv:
            return subprocess.CompletedProcess(argv, 0, stdout='\n'.join(self.listing) + '\n', stderr='')
        return subprocess.CompletedProcess(argv, 0, stdout='', stderr='')

    def __enter__(self):
        self.patcher = unittest.mock.patch.object(docker_guard.subprocess, 'run', side_effect=self.run)
        self.patcher.start()
        return self

    def __exit__(self, *exc):
        self.patcher.stop()


class TheGuardItself(unittest.TestCase):
    """The public names, the owner label, absence, creation and the inventories."""

    def test_a_public_name_is_refused_and_the_opt_in_is_checked_both_ways(self):
        with FakeDocker({('container', 'tn-public-regen10'): {docker_guard.OWNER_LABEL: 'me'}}) as fake:
            with self.assertRaisesRegex(docker_guard.Refused, 'public testnet'):
                docker_guard.remove('container', 'tn-public-regen10', owner='me')
            self.assertEqual([], fake.calls, 'a refused name is refused before docker is asked')
            self.assertTrue(docker_guard.remove('container', 'tn-public-regen10', owner='me', public=True))
            self.assertEqual(fake.calls[-1], ['docker', 'rm', '-f', 'tn-public-regen10-id'], 'the action addresses the inspected id')
            with self.assertRaisesRegex(docker_guard.Refused, 'accidental opt-in'):
                docker_guard.remove('container', 'lane-mongo-1', owner='me', public=True)

    def test_an_object_of_another_owner_is_refused(self):
        with FakeDocker({('container', 'lane-mongo-1'): {docker_guard.OWNER_LABEL: 'another-run'}}):
            with self.assertRaisesRegex(docker_guard.Refused, 'not .*me'):
                docker_guard.remove('container', 'lane-mongo-1', owner='me')
        with FakeDocker({('volume', 'lane-mongo-1-data'): {docker_guard.OWNER_LABEL: 'mongo-up'}}):
            with self.assertRaisesRegex(docker_guard.Refused, 'refusing another run'):
                docker_guard.remove('volume', 'lane-mongo-1-data', owner='me')

    def test_a_container_of_another_name_prefix_is_still_left_alone_and_the_owners_kind_is_honoured(self):
        # the Compose owner label is what makes a Compose container this stage's: the joiner's volumes use their own key
        with FakeDocker({('container', 'tn-x-authority1'): {docker_guard.COMPOSE_OWNER_LABEL: 'tn-x'},
                         ('volume', 'tn-x-joiner5_root'): {'unicity.joiner': 'tn-x-joiner5'}}) as fake:
            docker_guard.remove('container', 'tn-x-authority1', owner='tn-x', label=docker_guard.COMPOSE_OWNER_LABEL)
            docker_guard.remove('volume', 'tn-x-joiner5_root', owner='tn-x-joiner5', label='unicity.joiner')
        self.assertEqual([c for c in fake.calls if 'inspect' not in c],
                         [['docker', 'rm', '-f', 'tn-x-authority1-id'], ['docker', 'volume', 'rm', 'tn-x-joiner5_root']])

    def test_a_restart_is_verified_like_a_stop_and_addressed_by_identity(self):
        # review of #1627: a start is a use of an existing container, so it is checked, and the action names the object that was checked
        with FakeDocker({('container', 'c1'): {docker_guard.OWNER_LABEL: 'me'}}) as fake:
            docker_guard.start('c1', owner='me')
        self.assertEqual([c for c in fake.calls if 'inspect' not in c], [['docker', 'start', 'c1-id']])
        with FakeDocker({('container', 'c1'): {docker_guard.OWNER_LABEL: 'another'}}):
            with self.assertRaisesRegex(docker_guard.Refused, 'refusing another run'):
                docker_guard.start('c1', owner='me')
        with FakeDocker():
            with self.assertRaisesRegex(docker_guard.Refused, 'does not exist'):
                docker_guard.start('c1', owner='me')

    def test_a_use_of_an_existing_object_is_verified_not_only_its_creation(self):
        with FakeDocker({('volume', 'v1'): {docker_guard.OWNER_LABEL: 'me'}}) as fake:
            self.assertEqual('v1', docker_guard.verify('volume', 'v1', owner='me')[0])
        self.assertEqual([c for c in fake.calls if 'inspect' not in c], [], 'a check touches nothing')
        with FakeDocker():
            self.assertIsNone(docker_guard.verify('volume', 'gone', owner='me'))
        with FakeDocker({('container', 'c1'): {docker_guard.OWNER_LABEL: 'another'}}):
            with self.assertRaisesRegex(docker_guard.Refused, 'refusing another run'):
                docker_guard.verify('container', 'c1', owner='me')

    def test_this_run_s_object_is_removed_by_kind(self):
        objects = {('container', 'c1'): {docker_guard.OWNER_LABEL: 'me'}, ('volume', 'v1'): {docker_guard.OWNER_LABEL: 'me'},
                   ('network', 'n1'): {docker_guard.OWNER_LABEL: 'me'}}
        with FakeDocker(objects) as fake:
            self.assertTrue(docker_guard.remove('container', 'c1', owner='me'))
            self.assertTrue(docker_guard.remove('volume', 'v1', owner='me'))
            self.assertTrue(docker_guard.remove('network', 'n1', owner='me'))
        self.assertEqual([c for c in fake.calls if 'inspect' not in c],
                         [['docker', 'rm', '-f', 'c1-id'], ['docker', 'volume', 'rm', 'v1'], ['docker', 'network', 'rm', 'n1-id']])

    def test_an_absent_object_is_gone_for_a_removal_and_missing_for_a_stop(self):
        with FakeDocker() as fake:
            self.assertFalse(docker_guard.remove('container', 'c1', owner='me'), 'a teardown runs more than once')
            self.assertEqual([c for c in fake.calls if 'inspect' not in c], [])
            with self.assertRaisesRegex(docker_guard.Refused, 'does not exist'):
                docker_guard.stop('c1', owner='me')
            with self.assertRaisesRegex(docker_guard.Refused, 'does not exist'):
                docker_guard.kill('c1', owner='me')

    def test_an_unreadable_object_is_not_an_absent_one(self):
        with FakeDocker({}, error=[('container', 'c1')]):
            with self.assertRaisesRegex(docker_guard.DockerError, 'driver failed'):
                docker_guard.remove('container', 'c1', owner='me')

    def test_stop_and_kill_check_the_owner_and_the_running_container(self):
        with FakeDocker({('container', 'c1'): {docker_guard.OWNER_LABEL: 'me'}}) as fake:
            docker_guard.stop('c1', owner='me', seconds=5)
            docker_guard.kill('c1', owner='me')
        self.assertEqual([c for c in fake.calls if 'inspect' not in c], [['docker', 'stop', '-t', '5', 'c1-id'], ['docker', 'kill', 'c1-id']])

    def test_creation_refuses_another_run_s_object_and_reuses_this_run_s(self):
        with FakeDocker({('volume', 'v1'): {docker_guard.OWNER_LABEL: 'another'}}):
            with self.assertRaisesRegex(docker_guard.Refused, 'refusing to reuse'):
                docker_guard.create('volume', 'v1', owner='me')
        with FakeDocker({('volume', 'v1'): {docker_guard.OWNER_LABEL: 'me'}}) as fake:
            self.assertFalse(docker_guard.create('volume', 'v1', owner='me'), 'this run created it already')
            self.assertEqual([c for c in fake.calls if 'create' in c], [])
        with FakeDocker() as fake:
            self.assertTrue(docker_guard.create('volume', 'v2', owner='me'))
            self.assertTrue(docker_guard.create('network', 'n2', owner='me'))
        self.assertEqual([['docker', 'volume', 'create', '--label', 'bft-core.owner=me', 'v2'],
                          ['docker', 'network', 'create', '--label', 'bft-core.owner=me', 'n2']], [c for c in fake.calls if 'create' in c])

    def test_the_label_arguments_are_what_a_docker_run_adds(self):
        self.assertEqual(docker_guard.label_args('mongo-up'), ['--label', 'bft-core.owner=mongo-up'])
        self.assertEqual(docker_guard.label_args('tn-x', 'unicity.joiner'), ['--label', 'unicity.joiner=tn-x'])
        self.assertEqual(docker_guard.label_filter('me'), 'label=bft-core.owner=me')
        with self.assertRaises(docker_guard.Refused):
            docker_guard.label_args('')

    def test_a_name_that_is_not_a_name_is_refused(self):
        for bad in ('', '-f', 'a b', 'x;rm', 'a/b'):
            with self.assertRaises(docker_guard.Refused, msg=bad):
                docker_guard.remove('container', bad, owner='me')

    def test_absence_is_read_from_the_wording_docker_uses_for_each_kind(self):
        # container: "No such object: x"; volume: "get x: no such volume"; network: "network x not found" — and nothing else is an absence
        for kind, stderr in (('container', 'Error: No such object: x'), ('volume', 'Error response from daemon: get x: no such volume'),
                             ('network', 'Error response from daemon: network x not found')):
            with self.subTest(kind):
                class Says(FakeDocker):
                    def run(self, argv, **kwargs):
                        return subprocess.CompletedProcess(argv, 1, '', stderr)
                with Says():
                    self.assertFalse(docker_guard.exists(kind, 'x'))
        for stderr in ('docker: permission denied while trying to connect to the Docker daemon socket',
                       'Error response from daemon: plugin "x" not found',
                       'Error response from daemon: network plugin x is not found in the registry'):
            with self.subTest(stderr):
                class Says(FakeDocker):
                    def run(self, argv, **kwargs):
                        return subprocess.CompletedProcess(argv, 1, '', stderr)
                with Says():
                    with self.assertRaises(docker_guard.DockerError):
                        docker_guard.exists('network', 'x')

    def test_the_inventories_filter_by_a_plain_prefix(self):
        with FakeDocker(listing=['tn-x-a', 'tn-x-b', 'other']) as fake:   # docker volume ls / network ls share the fake's answer
            self.assertEqual(['tn-x-a', 'tn-x-b'], docker_guard.volumes(prefix='tn-x'))
            self.assertIn(['docker', 'volume', 'ls', '-q'], fake.calls)
        with FakeDocker(listing=['tn-y']):   # a network name, but no network `inspect` answer: the inventory reads what docker describes
            with self.assertRaises(docker_guard.DockerError):
                docker_guard.networks(prefix='tn-x')


class TheInventoriesAreReads(unittest.TestCase):
    def test_networks_are_described_and_filtered_by_project_and_prefix(self):
        given = [{'Name': 'tn-x_validators', 'Id': 'a' * 12, 'Labels': {'com.docker.compose.project': 'tn-x'},
                  'IPAM': {'Config': [{'Subnet': '172.30.80.0/24'}]}},
                 {'Name': 'tn-y_validators', 'Id': 'b' * 12, 'Labels': {'com.docker.compose.project': 'tn-y'}, 'IPAM': {'Config': []}}]
        calls = []
        def run(argv, **kwargs):
            calls.append(argv)
            if 'ls' in argv:
                return subprocess.CompletedProcess(argv, 0, stdout='aa,bb\n', stderr='')
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(given), stderr='')
        with unittest.mock.patch.object(docker_guard.subprocess, 'run', side_effect=run):
            infos = docker_guard.networks(project='tn-x')
            one = docker_guard.network('tn-x_validators')
        self.assertEqual(['tn-x_validators', 'tn-y_validators'], [n['Name'] for n in infos])
        self.assertEqual('tn-x_validators', one['Name'])
        self.assertEqual(calls[0], ['docker', 'network', 'ls', '-q', '--filter', 'label=com.docker.compose.project=tn-x'])
        self.assertEqual(calls[-1], ['docker', 'network', 'inspect', 'tn-x_validators'])

    def test_a_network_of_another_project_is_refused(self):
        # review of #1627: the joiner opens its own networking on this bridge, so the name alone is not enough to use it
        given = [{'Name': 'tn-x_validators', 'Id': 'a' * 12, 'Labels': {'com.docker.compose.project': 'tn-x'}, 'Options': {}}]
        def run(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(given), stderr='')
        with unittest.mock.patch.object(docker_guard.subprocess, 'run', side_effect=run):
            self.assertEqual('a' * 12, docker_guard.network('tn-x_validators', project='tn-x')['Id'])
            with self.assertRaisesRegex(docker_guard.Refused, 'refusing another project'):
                docker_guard.network('tn-x_validators', project='tn-y')
            self.assertEqual('tn-x_validators', docker_guard.network('tn-x_validators')['Name'], 'no project named: the description as is')


@unittest.skipUnless(shutil.which('flock'), 'the claim protocol needs flock(1): Linux, as the lanes are')
def _alive(pid):
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


@unittest.skipUnless(shutil.which('flock'), 'the claim protocol needs flock(1): Linux, as the lanes are')
class TheClaimIsThisRunS(unittest.TestCase):
    """Rounds 2-5 of the #1623 review. A directory outlives the run that used it (`lane-slot.sh mongo` defaults to one per slot; a monitoring dir can be
    temporary or shared), so ownership is a claim the launcher mints once (`CLAIM_ID`) and passes to both halves — never something read out of the
    directory. The claim is validated, used and retired under one flock on the directory, so a teardown cannot act with the token a newer run wrote."""

    # A stub that keeps the objects it was asked to create: the guard's inspect returns their identity and labels, so a removal is a real one and the
    # owner it carries can be asserted (review round 5, non-blocking note: an always-absent stub made the removal assertions vacuous).
    STUB = r"""#!/usr/bin/env python3
import json, os, sys, time
argv = sys.argv[1:]
open(os.environ['DOCKER_CALLS'], 'a').write(json.dumps(argv) + '\n')
state = os.environ['DOCKER_STATE']
objects = json.load(open(state)) if os.path.exists(state) else {}
def save():
    json.dump(objects, open(state, 'w'))
def absent(text):
    sys.stderr.write('Error: ' + text + '\n'); sys.exit(1)
if os.environ.get('STUB_ERROR'):
    sys.stderr.write(os.environ['STUB_ERROR'] + '\n'); sys.exit(1)
if argv[:2] == ['image', 'inspect']:
    print('mongo@sha256:' + 'a' * 64); sys.exit(0)
if argv[:1] == ['pull']:
    sys.exit(0)
def labels_of(values):
    out = {}
    for i, v in enumerate(values):
        if v == '--label' and i + 1 < len(values):
            k, _, val = values[i + 1].partition('=')
            out[k] = val
    return out
if argv[:1] == ['volume'] and argv[1] == 'create':
    name = argv[-1]
    objects.setdefault('volume:' + name, {'Id': name, 'Labels': labels_of(argv)})
    save(); print(name); sys.exit(0)
if argv[:1] == ['run']:
    name = argv[argv.index('--name') + 1]
    objects.setdefault('container:' + name, {'Id': name + '-id', 'Labels': labels_of(argv)})
    save(); sys.exit(0)
if argv[:2] == ['volume', 'inspect']:
    found = objects.get('volume:' + argv[-1])
    if not found: absent('No such volume: ' + argv[-1])
    print(found['Id'] + '\t' + json.dumps(found['Labels'])); sys.exit(0)
if argv[:2] == ['inspect', '--format']:
    found = objects.get('container:' + argv[-1])
    if not found: absent('No such object: ' + argv[-1])
    print(found['Id'] + '\t' + json.dumps(found['Labels'])); sys.exit(0)
if argv[:1] == ['logs']:
    if os.environ.get('STUB_SLOW_LOGS'):
        time.sleep(float(os.environ['STUB_SLOW_LOGS']))
    sys.exit(0)
if argv[:2] in (['container', 'rm'], ['volume', 'rm']) or argv[:1] == ['rm']:
    for name in argv[2:] if argv[1] == 'rm' else argv[2:]:
        for kind in ('container', 'volume'):
            for key in [k for k in objects if k.startswith(kind + ':') and objects[k]['Id'] == name]:
                objects.pop(key)
    save(); sys.exit(0)
if argv[:1] == ['exec']:
    text = ' '.join(argv)
    print('1' if 'ping' in text else 'true' if 'isWritablePrimary' in text else '')
    sys.exit(0)
sys.exit(0)
"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = pathlib.Path(self.tmp.name)
        self.stub = root / 'bin'
        self.stub.mkdir()
        (self.stub / 'docker').write_text(self.STUB)
        (self.stub / 'docker').chmod(0o755)
        self.calls = root / 'docker-calls'
        self.calls.write_text('')
        self.state = root / 'docker-state.json'
        self.log = root / 'log'
        self.env = dict(os.environ, PATH=f'{self.stub}:{os.environ["PATH"]}', DOCKER_CALLS=str(self.calls), DOCKER_STATE=str(self.state),
                        LANE_SLOT='0', CLAIM_LOCK_WAIT_SECONDS='20')
        for stale in ('GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT', 'CLAIM_ID', 'RESUME', 'STUB_ERROR', 'STUB_SLOW_LOGS'):
            self.env.pop(stale, None)

    def run_lane(self, *args, **extra):
        return subprocess.run(['bash', 'scripts/ci/mongo-up.sh', *map(str, args)], cwd=REPO, env=dict(self.env, **extra),
                              capture_output=True, text=True, timeout=180)

    def up(self, **extra):
        return self.run_lane('up', self.log, **extra)

    def down(self, **extra):
        return self.run_lane('down', self.log, **extra)

    def claim(self):
        text = (self.log / 'claim').read_text()
        return dict(line.split('=', 1) for line in text.splitlines() if '=' in line)

    def calls_made(self):
        """The stub appends one whole line per call; a line that is still being written is the next read's, not a parse error."""
        calls = []
        for line in self.calls.read_text().splitlines():
            try:
                calls.append(json.loads(line))
            except ValueError:
                continue
        return calls

    def wait_for_call(self, predicate, timeout=30.0):
        """Wait until the stub has recorded a call that matches, instead of sleeping a guessed interval (review round 7, non-blocking)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for call in self.calls_made():
                if predicate(call):
                    return call
            time.sleep(0.02)
        self.fail(f'no matching docker call within {timeout:.0f} s: {self.calls_made()}')

    @staticmethod
    def wait_until(predicate, timeout=10.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(0.02)
        return predicate()

    def removals(self):
        """The docker removals that actually ran, by the id the stub gave the object."""
        return [c for c in self.calls_made() if c[:2] in (['container', 'rm'], ['volume', 'rm']) or c[:1] == ['rm']]

    def objects(self):
        return json.loads(self.state.read_text()) if self.state.exists() else {}

    def test_the_whole_lifecycle_of_one_claim(self):
        first = self.up(CLAIM_ID='lane-1-aaaa1111')
        self.assertEqual(0, first.returncode, first.stderr)
        self.assertEqual({'id': 'lane-1-aaaa1111', 'run': 'local-0', 'token': 'mongo-up-lane-1-aaaa1111'}, self.claim())
        labelled = [c for c in self.calls_made() if c[:1] == ['run'] and 'bft-core.owner=mongo-up-lane-1-aaaa1111' in c]
        self.assertTrue(labelled, 'the container carries the claim\'s own token')
        # an existing claim is reused only when the caller asks for it by id, even this run's own
        again = self.up(CLAIM_ID='lane-1-aaaa1111')
        self.assertEqual(2, again.returncode, again.stderr)
        self.assertIn('RESUME=lane-1-aaaa1111', again.stderr)
        resumed = self.up(CLAIM_ID='lane-1-aaaa1111', RESUME='lane-1-aaaa1111')
        self.assertEqual(0, resumed.returncode, resumed.stderr)
        self.assertIn("resuming claim 'lane-1-aaaa1111'", resumed.stderr)
        self.assertEqual(2, len(self.objects()), 'the volume and the container exist under this claim')
        self.assertTrue(all(o['Labels']['bft-core.owner'] == 'mongo-up-lane-1-aaaa1111' for o in self.objects().values()), self.objects())
        teardown = self.down(CLAIM_ID='lane-1-aaaa1111')
        self.assertEqual(0, teardown.returncode, teardown.stderr)
        self.assertFalse((self.log / 'claim').exists(), 'a successful teardown retires the claim')
        self.assertEqual(2, len(self.removals()), self.removals())
        self.assertEqual({}, self.objects(), 'both objects were removed, by id')
        self.assertEqual(0, self.up(CLAIM_ID='lane-2-bbbb2222').returncode, 'and the next run starts clean')

    def test_a_new_id_that_resumes_a_claim_tears_it_down_with_the_resumed_id(self):
        # round 5, P2 2: up accepted RESUME but the teardown ignored it
        self.assertEqual(0, self.up(CLAIM_ID='lane-1-aaaa1111').returncode)
        resumed = self.up(CLAIM_ID='lane-2-bbbb2222', RESUME='lane-1-aaaa1111')
        self.assertEqual(0, resumed.returncode, resumed.stderr)
        self.assertEqual('lane-1-aaaa1111', self.claim()['id'], 'the resumed claim keeps its id')
        teardown = self.down(CLAIM_ID='lane-2-bbbb2222', RESUME='lane-1-aaaa1111')
        self.assertEqual(0, teardown.returncode, 'the same environment can tear down what it resumed: ' + teardown.stderr)
        self.assertEqual(2, len(self.removals()), self.removals())
        self.assertEqual({}, self.objects(), 'removed through the claim it resumed, not the id it minted')

    def test_a_second_local_up_then_an_unbound_down_leaves_the_first_run_s_objects(self):
        first = self.up()   # no CLAIM_ID: this run mints one
        self.assertEqual(0, first.returncode, first.stderr)
        token = self.claim()['id']
        made = len(self.calls_made())
        second = self.up()
        self.assertEqual(2, second.returncode, 'a second local run does not inherit the first run\'s claim')
        self.assertEqual(made, len(self.calls_made()))
        unbound = self.down()   # no CLAIM_ID
        self.assertEqual(2, unbound.returncode, unbound.stderr)
        self.assertIn('CLAIM_ID', unbound.stderr)
        self.assertIn('docs/lane-slots.md', unbound.stderr)
        self.assertEqual(made, len(self.calls_made()), 'no docker command ran: nothing was stopped or removed')
        self.assertEqual(token, self.claim()['id'], 'the claim is untouched')
        self.assertEqual(0, self.down(CLAIM_ID=token).returncode)

    def test_a_teardown_racing_a_restart_acts_on_its_own_claim(self):
        # round 5, P1: the token was re-read after validation, so a teardown could remove a newer run's objects or signal its exporters
        self.assertEqual(0, self.up(CLAIM_ID='lane-1-aaaa1111').returncode)
        teardown = subprocess.Popen(['bash', 'scripts/ci/mongo-up.sh', 'down', str(self.log)], cwd=REPO,
                                    env=dict(self.env, CLAIM_ID='lane-1-aaaa1111', STUB_SLOW_LOGS='3'),
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            # the teardown has validated the claim and is inside its object operations: it asks for the container's logs first, and the stub
            # holds that call open (STUB_SLOW_LOGS), so this is where a restart would find the lock taken -- a sleep would be a guess
            self.wait_for_call(lambda c: c[:1] == ['logs'])
            restart = self.up(CLAIM_ID='lane-2-bbbb2222')   # a new run starting on the same directory
            out, err = teardown.communicate(timeout=60)
        finally:
            if teardown.poll() is None:
                teardown.kill(); teardown.wait()
        self.assertEqual(0, teardown.returncode, err)
        # the restart waited on the lock, then found the claim retired and started cleanly: the teardown removed only its own objects
        self.assertEqual(0, restart.returncode, restart.stderr)
        self.assertEqual(2, len(self.removals()), 'the old container and volume were removed: ' + str(self.calls_made()))
        self.assertEqual('lane-2-bbbb2222', self.claim()['id'], 'the newer run holds its own claim')
        self.assertTrue(self.objects(), 'and the objects it made are there')
        self.assertTrue(all(o['Labels']['bft-core.owner'] == 'mongo-up-lane-2-bbbb2222' for o in self.objects().values()), self.objects())

    def test_an_interrupted_run_leaves_no_stale_lock(self):
        # round 5, P2 4: the mkdir lock had no owner, so a killed run blocked every later start
        self.assertEqual(0, self.up(CLAIM_ID='lane-1-aaaa1111').returncode)
        holder = subprocess.Popen(['bash', '-c', 'exec 9>"$1/claim.lock"; flock -x 9; sleep 60', 'x', str(self.log)])
        try:
            time.sleep(0.5)
            blocked = self.up(CLAIM_ID='lane-1-aaaa1111', RESUME='lane-1-aaaa1111', CLAIM_LOCK_WAIT_SECONDS='1')
            self.assertEqual(2, blocked.returncode)
            self.assertIn('being claimed or torn down', blocked.stderr)
        finally:
            holder.kill(); holder.wait()   # the kernel drops the lock: nothing to clean up
        self.assertEqual(0, self.up(CLAIM_ID='lane-1-aaaa1111', RESUME='lane-1-aaaa1111').returncode,
                         'after the holder died the lock is gone')
        # a claim left by a run that died after publishing it is resumed, not blocked
        self.assertEqual(0, self.down(CLAIM_ID='lane-1-aaaa1111').returncode)

    def test_a_half_written_claim_is_ignored_and_replaced(self):
        # interruption before the rename leaves a temp file, never a partial claim
        self.log.mkdir()
        (self.log / 'claim.tmp.9999').write_text('id=lane-9-deadbeef\n')
        self.assertEqual(0, self.up(CLAIM_ID='lane-1-aaaa1111').returncode)
        self.assertEqual('lane-1-aaaa1111', self.claim()['id'])
        self.assertFalse((self.log / 'claim.tmp.9999').read_text().strip() == self.claim()['id'])

    def test_a_claim_left_by_an_earlier_version_is_never_adopted(self):
        self.log.mkdir()
        (self.log / 'owner').write_text('mongo-up-1000-1-75125c13\n')
        for call in (self.up(CLAIM_ID='lane-2-bbbb2222'), self.down(CLAIM_ID='lane-2-bbbb2222'),
                     self.up(CLAIM_ID='lane-2-bbbb2222', RESUME='mongo-up-1000-1-75125c13')):
            self.assertEqual(2, call.returncode, call.stderr)
            self.assertIn('incomplete or legacy claim', call.stderr)
            self.assertIn('forget', call.stderr)
        self.assertEqual('mongo-up-1000-1-75125c13\n', (self.log / 'owner').read_text())
        self.assertFalse((self.log / 'claim').exists())
        self.assertEqual([], self.removals(), 'nothing was removed')

    def test_a_claim_missing_its_run_line_is_refused(self):
        self.log.mkdir()
        (self.log / 'claim').write_text('id=lane-1-aaaa1111\ntoken=mongo-up-lane-1-aaaa1111\n')
        call = self.up(CLAIM_ID='lane-1-aaaa1111', RESUME='lane-1-aaaa1111')
        self.assertEqual(2, call.returncode)
        self.assertIn('incomplete', call.stderr)

    def test_forget_keeps_the_claim_when_it_cannot_tell_whether_objects_exist(self):
        self.log.mkdir()   # a claim whose objects are already gone: the only state forget may clear
        (self.log / 'claim').write_text('id=lane-1-aaaa1111\nrun=local-0\ntoken=mongo-up-lane-1-aaaa1111\n')
        kept = self.run_lane('forget', self.log, STUB_ERROR='Cannot connect to the Docker daemon')
        self.assertEqual(2, kept.returncode, kept.stderr)
        self.assertIn('cannot tell', kept.stderr)
        self.assertTrue((self.log / 'claim').exists(), 'the claim is kept')
        gone = self.run_lane('forget', self.log)   # the stub reports absence
        self.assertEqual(0, gone.returncode, gone.stderr)
        self.assertFalse((self.log / 'claim').exists())

    def helper_mon(self, mon, *args, **extra):
        return subprocess.run(['bash', '-c', 'source scripts/vt12-monitoring.sh; claim_open "$MON" vt12-monitoring ' + args[0]],
                              cwd=REPO, env=dict(self.env, MON_DIR=str(mon), MON_NAME='tn-guard-mon', VT12_SOURCE_ONLY='1', **extra),
                              capture_output=True, text=True, timeout=120)

    def test_a_shared_monitoring_directory_is_one_run_s(self):
        mon = pathlib.Path(self.tmp.name) / 'mon'
        mon.mkdir()
        first = self.helper_mon(mon, 'up', CLAIM_ID='1000-1-aaaa1111')
        self.assertEqual(0, first.returncode, first.stderr)
        self.assertEqual('1000-1-aaaa1111', (mon / 'claim').read_text().split('id=')[1].split()[0])
        second = self.helper_mon(mon, 'up', CLAIM_ID='2000-1-bbbb2222')
        self.assertEqual(2, second.returncode)
        self.assertIn("holds claim '1000-1-aaaa1111'", second.stderr)
        self.assertEqual(0, self.helper_mon(mon, 'up', CLAIM_ID='2000-1-bbbb2222', RESUME='1000-1-aaaa1111').returncode)
        self.assertEqual(2, self.helper_mon(mon, 'act', CLAIM_ID='2000-1-bbbb2222').returncode)
        self.assertEqual(0, self.helper_mon(mon, 'act', CLAIM_ID='1000-1-aaaa1111').returncode)

    # A stand-in for `ubft validator exporter`: the launcher's readiness loop needs the process it started (by command line and working directory)
    # and a /metrics answer on the port it was given, and the exporter has to outlive the launcher that started it.
    EXPORTER_STUB = r'''#!/usr/bin/env bash
set -euo pipefail
listen=
while [ $# -gt 0 ]; do
  case $1 in
    --listen) listen=$2; shift 2 ;;
    *) shift ;;
  esac
done
python3 - "${listen##*:}" <<'SERVE' &
import http.server, socketserver, sys
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Length', '7')
        self.end_headers()
        self.wfile.write(b'metrics')
    def log_message(self, *args):
        pass
class Server(socketserver.TCPServer):
    allow_reuse_address = True
with Server(('127.0.0.1', int(sys.argv[1])), Handler) as server:
    server.serve_forever()
SERVE
child=$!
trap 'kill "$child" 2>/dev/null || true' EXIT TERM INT
wait "$child"
'''

    def monitoring_checkout(self):
        """A checkout whose `build/ubft` is the stand-in exporter above: the tests drive the launcher's own `start_exporter`, so a later change that
        starts an exporter without `claim_spawn` (round 6, P2) is caught here instead of passing a direct `claim_spawn` call (review round 7)."""
        tree = pathlib.Path(self.tmp.name) / 'checkout'
        (tree / 'build').mkdir(parents=True)
        for name in ('helper.sh', 'scripts', 'deploy'):
            (tree / name).symlink_to(REPO / name)
        stub = tree / 'build' / 'ubft'
        stub.write_text(self.EXPORTER_STUB)
        stub.chmod(0o755)
        return tree

    def start_monitoring_exporter(self, tree, mon, slot):
        return subprocess.run(['bash', '-c', 'source scripts/vt12-monitoring.sh; claim_open "$MON" vt12-monitoring up; '
                                                f'start_exporter {slot}; echo started'],
                              cwd=tree, env=dict(self.env, MON_DIR=str(mon), MON_NAME='tn-guard-mon', CLAIM_ID='1000-1-aaaa1111',
                                                 VT12_SOURCE_ONLY='1'),
                              capture_output=True, text=True, timeout=180)

    def started_exporter(self, mon, slot):
        """The exporter the launcher recorded, cleaned up with the stub server it started."""
        pidfile = mon / f'exporter{slot}.pid'
        self.assertTrue(pidfile.exists(), 'the launcher recorded the exporter it started')
        exporter = int(pidfile.read_text())
        self.addCleanup(lambda: (os.kill(exporter, 9) if _alive(exporter) else None))
        return exporter

    def test_a_matching_stop_reaches_the_exporters_while_they_run(self):
        # round 6, P2: the exporters inherited the claim's lock, so a matching `stop` could not take it until they exited
        mon = pathlib.Path(self.tmp.name) / 'mon'
        mon.mkdir()
        tree = self.monitoring_checkout()
        started = self.start_monitoring_exporter(tree, mon, 7)
        self.assertEqual(0, started.returncode, started.stderr)   # the launcher is gone: its lock must be free
        exporter = self.started_exporter(mon, 7)
        self.assertTrue(_alive(exporter), 'the stub exporter outlives the launcher')
        stopped = self.stop_monitoring(mon, '1000-1-aaaa1111', cwd=tree)
        self.assertEqual(0, stopped.returncode, 'the matching stop takes the lock while the exporter still runs: ' + stopped.stderr)
        self.assertIn('removed and the claim', stopped.stdout)
        self.assertTrue(self.wait_until(lambda: not _alive(exporter)), 'and the exporter it started is stopped')

    def test_a_matching_stop_reaches_the_exporters_after_the_launcher_is_killed(self):
        mon = pathlib.Path(self.tmp.name) / 'mon'
        mon.mkdir()
        tree = self.monitoring_checkout()
        launcher = subprocess.Popen(['bash', '-c', 'source scripts/vt12-monitoring.sh; claim_open "$MON" vt12-monitoring up; '
                                                    'start_exporter 8; exec sleep 90'],   # the launcher itself, holding the lock, until it is killed
                                    cwd=tree, env=dict(self.env, MON_DIR=str(mon), MON_NAME='tn-guard-mon', CLAIM_ID='1000-1-aaaa1111',
                                                       VT12_SOURCE_ONLY='1'),
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            for _ in range(200):
                if (mon / 'exporter8.pid').exists():
                    break
                time.sleep(0.05)
            launcher.kill(); launcher.communicate()
        finally:
            if launcher.poll() is None:
                launcher.kill(); launcher.communicate()
        exporter = self.started_exporter(mon, 8)
        self.assertTrue(_alive(exporter), 'the stub exporter outlives the killed launcher')
        stopped = self.stop_monitoring(mon, '1000-1-aaaa1111', cwd=tree)
        self.assertEqual(0, stopped.returncode, "the kernel released the dead launcher's lock: " + stopped.stderr)
        self.assertTrue(self.wait_until(lambda: not _alive(exporter)), 'and the exporter it started is stopped')

    def stop_monitoring(self, mon, claim, cwd=None):
        return subprocess.run(['bash', 'scripts/vt12-monitoring.sh', 'stop'], cwd=cwd or REPO,
                              env=dict(self.env, MON_DIR=str(mon), MON_NAME='tn-guard-mon', CLAIM_ID=claim,
                                       CLAIM_LOCK_WAIT_SECONDS='5'),
                              capture_output=True, text=True, timeout=120)

    def test_a_refused_monitoring_stop_does_not_stop_the_exporters(self):
        mon = pathlib.Path(self.tmp.name) / 'mon'
        mon.mkdir()
        exporter = subprocess.Popen(['sleep', '60'])
        self.addCleanup(lambda: (exporter.kill(), exporter.wait()))
        (mon / 'exporter0.pid').write_text(f'{exporter.pid}\n')
        refused = subprocess.run(['bash', 'scripts/vt12-monitoring.sh', 'stop'], cwd=REPO,
                                 env=dict(self.env, MON_DIR=str(mon), MON_NAME='tn-guard-mon', GITHUB_RUN_ID='2000', GITHUB_RUN_ATTEMPT='1'),
                                 capture_output=True, text=True, timeout=120)
        self.assertNotEqual(0, refused.returncode, 'a refusal is an error, not a warning')
        self.assertIn('holds no claim for this run', refused.stderr)
        self.assertIsNone(exporter.poll(), 'the exporter was not signalled')
        self.assertTrue((mon / 'exporter0.pid').exists(), 'and its pid file is still there')

    def test_monitoring_forget_keeps_the_claim_when_docker_cannot_be_read(self):
        mon = pathlib.Path(self.tmp.name) / 'mon'
        mon.mkdir()
        self.assertEqual(0, self.helper_mon(mon, 'up', CLAIM_ID='1000-1-aaaa1111').returncode)
        env = dict(self.env, MON_DIR=str(mon), MON_NAME='tn-guard-mon', STUB_ERROR='Cannot connect to the Docker daemon')
        kept = subprocess.run(['bash', 'scripts/vt12-monitoring.sh', 'forget'], cwd=REPO, env=env, capture_output=True, text=True, timeout=120)
        self.assertEqual(2, kept.returncode, kept.stderr)
        self.assertTrue((mon / 'claim').exists(), 'an unreadable docker is not an absence')
        exporter = subprocess.Popen(['sleep', '60'])
        self.addCleanup(lambda: (exporter.kill(), exporter.wait()))
        (mon / 'exporter0.pid').write_text(f'{exporter.pid}\n')
        live = subprocess.run(['bash', 'scripts/vt12-monitoring.sh', 'forget'], cwd=REPO, env=dict(self.env, MON_DIR=str(mon), MON_NAME='tn-guard-mon'),
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(2, live.returncode, live.stderr)
        self.assertIn('records a live process', live.stderr)
        self.assertTrue((mon / 'claim').exists(), 'the claim of a stack still running is kept')
        (mon / 'exporter0.pid').unlink()
        self.assertEqual(0, subprocess.run(['bash', 'scripts/vt12-monitoring.sh', 'forget'], cwd=REPO,
                                           env=dict(self.env, MON_DIR=str(mon), MON_NAME='tn-guard-mon'),
                                           capture_output=True, text=True, timeout=120).returncode)


class TheCommandLine(unittest.TestCase):
    """The shell scripts have no python: the guard is also a command line, and its exit status is what a `set -e` script reads."""

    def run_cli(self, argv, objects=None, capture=False):
        """The CLI's exit status and the docker calls it made; with CAPTURE, its stderr too (the message a refusal explains itself with)."""
        out, err = io.StringIO(), io.StringIO()
        with FakeDocker(objects) as fake, contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = docker_guard.main(argv)
        return (code, fake.calls, err.getvalue()) if capture else (code, fake.calls)

    def test_a_removal_needs_the_owner(self):
        code, calls, err = self.run_cli(['rm', 'container', 'c1'], capture=True)
        self.assertEqual((code, calls), (2, []))
        self.assertIn('--owner', err)

    def test_a_removal_reports_removed_absent_and_refused(self):
        code, calls = self.run_cli(['--owner', 'me', 'rm', 'container', 'c1'], {('container', 'c1'): {'bft-core.owner': 'me'}})
        self.assertEqual((code, calls[-1]), (0, ['docker', 'rm', '-f', 'c1-id']))
        code, calls = self.run_cli(['--owner', 'me', 'rm', 'container', 'c1'])
        self.assertEqual(code, 0)   # absent: a teardown runs twice
        code, calls = self.run_cli(['--owner', 'me', 'rm', 'container', 'tn-public-regen10'])
        self.assertEqual((code, calls), (2, []))   # refused before docker is asked
        code, _ = self.run_cli(['--public', '--owner', 'me', 'rm', 'container', 'tn-public-regen10'],
                               {('container', 'tn-public-regen10'): {'bft-core.owner': 'me'}})
        self.assertEqual(code, 0)

    def test_exists_is_present_absent_or_unreadable(self):
        code, _ = self.run_cli(['exists', 'container', 'c1'], {('container', 'c1'): {'bft-core.owner': 'me'}})
        self.assertEqual(code, 0)
        code, _ = self.run_cli(['exists', 'container', 'c1'])
        self.assertEqual(code, 3)
        # a daemon that cannot be read is an error, not an absent container: a script that reads 3 there would release its slot under a live one
        with FakeDocker({}, error=[('container', 'c1')]), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
            code = docker_guard.main(['exists', 'container', 'c1'])
        self.assertEqual(code, 1)
        self.assertIn('driver failed', err.getvalue())   # unreadable is reported, never read as absent

    def test_a_bad_option_value_is_a_usage_error_not_a_traceback(self):
        for argv in (['--timeout', 'soon', 'volumes'], ['--owner'], ['nonsense'], ['volumes', '--watch']):
            code, calls, err = self.run_cli(argv, capture=True)
            self.assertEqual((code, calls), (2, []), argv)   # refused before docker is asked
            self.assertTrue(err.strip(), argv)

    def test_a_docker_that_hangs_or_cannot_be_run_is_an_error_not_a_traceback(self):
        for raise_me, want in ((subprocess.TimeoutExpired(['docker', 'network', 'ls', '-q'], 300), 'no answer'),
                               (FileNotFoundError(2, 'No such file or directory', 'docker'), 'could not be run')):
            class Broken(FakeDocker):
                def run(self, argv, **kwargs):
                    raise raise_me
            with Broken(), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
                code = docker_guard.main(['volumes'])
            self.assertEqual(code, 1)
            self.assertIn(want, err.getvalue())

    def test_the_label_arguments_for_a_shell_docker_run(self):
        import contextlib
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = docker_guard.main(['--owner', 'mongo-up', 'label-args'])
        self.assertEqual(code, 0)
        self.assertEqual(out.getvalue().split('\n')[:2], ['--label', 'bft-core.owner=mongo-up'])

    def test_an_inventory_prints_names(self):
        import contextlib
        with FakeDocker(listing=['tn-x-a']), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(docker_guard.main(['volumes', '--prefix', 'tn-x']), 0)
        self.assertEqual(out.getvalue().strip(), 'tn-x-a')


class TheCallersUseIt(unittest.TestCase):
    """The sites the issue names, and the ones the grep found: each creates with the owner label and removes through the guard."""

    def source(self, relative):
        return (REPO / relative).read_text()

    def test_remote_relay_refuses_a_foreign_container_or_unauthorized_public_generation(self):
        for project, owner in (('tn-relay-test', 'tn-other'), ('tn-public-fixture', 'tn-public-fixture')):
            with self.subTest(project=project), tempfile.TemporaryDirectory() as d:
                gen = pathlib.Path(d) / project
                gen.mkdir()
                (gen / 'compose.yaml').write_text(json.dumps({'name': project, 'services': {}}))
                name = remote_entity.relay_name(gen)
                with FakeDocker({('container', name): {'unicity.laptop-relay': owner}}) as fake:
                    with self.assertRaisesRegex(RuntimeError, 'public testnet|refusing another run'):
                        remote_entity.relay_up(gen, 5, gen / 'sock', gen / 'relay.py', os.getuid())
                if project.startswith('tn-public'):
                    self.assertEqual([], fake.calls)
                else:
                    self.assertEqual(['inspect'], [argv[1] for argv in fake.calls])

    def test_remote_relay_replaces_its_stopped_container_by_id_on_its_validators_network(self):
        with tempfile.TemporaryDirectory() as d:
            gen = pathlib.Path(d) / 'tn-public-fixture'
            gen.mkdir()
            compose = {'name': gen.name, 'services': {'rpc': {'image': 'relay-image'}}}
            (gen / 'compose.yaml').write_text(json.dumps(compose))
            script = gen / 'source.py'
            script.write_text('# relay\n')
            name = remote_entity.relay_name(gen)
            objects = {('container', name): {'unicity.laptop-relay': gen.name},
                       ('network', 'validators'): {docker_guard.COMPOSE_OWNER_LABEL: gen.name,
                                                   'com.docker.compose.network': 'validators'}}
            objects[('network', 'validators')][docker_guard.COMPOSE_OWNER_LABEL] = 'tn-other'
            with FakeDocker(objects, listing=['validators']) as fake:
                with self.assertRaisesRegex(RuntimeError, '0 validators networks'):
                    remote_entity.relay_up(gen, 5, gen / 'sock', script, os.getuid(), public=True)
            self.assertTrue(all(argv[1] not in ('rm', 'run') for argv in fake.calls))

            objects[('network', 'validators')][docker_guard.COMPOSE_OWNER_LABEL] = gen.name
            with FakeDocker(objects, listing=['validators']) as fake, unittest.mock.patch.object(remote_entity.time, 'sleep'), \
                    unittest.mock.patch.object(remote_entity.os, 'chown'):
                result = remote_entity.relay_up(gen, 5, gen / 'sock', script, os.getuid(), public=True)
            self.assertTrue(result['started'])
            self.assertIn(['docker', 'rm', f'{name}-id'], fake.calls)
            run = next(argv for argv in fake.calls if argv[1] == 'run')
            self.assertEqual(f'unicity.laptop-relay={gen.name}', run[run.index('--label') + 1])
            self.assertEqual('validators-id', run[run.index('--network') + 1])

    def test_mongo_up_labels_what_it_makes_and_removes_through_the_guard(self):
        script = self.source('scripts/ci/mongo-up.sh')
        self.assertIn('docker_guard.py', script)
        self.assertIn('create volume', script)
        self.assertIn('label-args', script)          # the container carries the owner label too
        self.assertIn('rm container', script)
        self.assertIn('rm volume', script)
        self.assertNotRegex(shell_code(REPO / 'scripts/ci/mongo-up.sh'), WORDS.pattern)

    def test_vt12_monitoring_labels_its_three_containers_and_removes_through_the_guard(self):
        script = self.source('scripts/vt12-monitoring.sh')
        self.assertIn('label-args', script)
        self.assertEqual(3, script.count('"${owner_label[@]}"'), 'every container it starts carries the owner label')
        self.assertIn('rm container', script)
        self.assertNotRegex(shell_code(REPO / 'scripts/vt12-monitoring.sh'), WORDS.pattern)

    def test_the_scripts_share_one_claim_protocol(self):
        # rounds 2-4 of the review: one helper, not one hand-rolled token per script
        for relative in ('scripts/ci/mongo-up.sh', 'scripts/vt12-monitoring.sh', 'scripts/lane-slot.sh'):
            self.assertIn('scripts/lib/claim.sh', self.source(relative).replace("$here/../lib/claim.sh", 'scripts/lib/claim.sh')
                          .replace("$PWD/scripts/lib/claim.sh", 'scripts/lib/claim.sh').replace("$here/lib/claim.sh", 'scripts/lib/claim.sh'), relative)
        mongo = self.source('scripts/ci/mongo-up.sh')
        self.assertIn('claim_open "$log" mongo-up up', mongo)
        self.assertIn('claim_open "$log" mongo-up act', mongo)   # validated before any removal
        self.assertIn('claim_retire "$log"', mongo)
        monitor = self.source('scripts/vt12-monitoring.sh')
        stop = monitor[monitor.index('  stop)'):monitor.index('  status)')]
        self.assertLess(stop.index('claim_open "$MON" vt12-monitoring act'), stop.index('stop_pidfile'),
                        'the claim is validated before an exporter is signalled')
        self.assertIn('claim_retire "$MON"', monitor)
        # a launcher mints one id and passes it to both halves
        self.assertIn('CLAIM_ID=$(scripts/lane-slot.sh claim-id)', self.source('scripts/ci/run-lane.sh'))
        self.assertIn('scripts/lane-slot.sh claim-id', self.source('scripts/nb2-t7/run.sh'))

    def test_the_live_gate_driver_and_stage_share_the_owner(self):
        driver = self.source('scripts/checkpoint-live-gate.sh')
        self.assertIn('docker_guard.py', driver)
        self.assertIn('--owner "$NAME"', driver)
        stage = self.source('deploy/testnet/checkpoint_live_gate.py')
        self.assertIn('docker_guard.label_args(self.project)', stage)
        self.assertIn('docker_guard.stop(name, owner=self.project', stage)
        self.assertIn('docker_guard.kill(name, owner=self.project', stage)
        self.assertIn("docker_guard.remove('container', name, owner=self.project)", stage)

    def test_the_joiner_creates_its_volumes_with_the_project_label(self):
        joiner = self.source('deploy/testnet/remote_joiner.py')
        self.assertIn("docker_guard.create('volume'", joiner)
        self.assertIn('JOINER_LABEL', joiner)
        # review of #1627: the bridge name comes from the project's own Compose network, verified as such, and every create of an authorised
        # public generation forwards the caller's flag
        self.assertIn('docker_guard.network(f\'{project}_validators\', project=project)', joiner)
        creates = [line for line in joiner.splitlines() if "docker_guard.create('volume'" in line]
        self.assertEqual(2, len(creates), 'the volume set and the epoch backup')
        for line in creates:
            self.assertIn('public=', line, 'an authorised public generation\'s create receives the caller\'s flag')

    def test_every_use_of_an_existing_object_verifies_it(self):
        # review of #1627 (P2): a name is not an ownership claim; a writable reuse, a bridge change and a restart all re-check the label
        joiner = self.source('deploy/testnet/remote_joiner.py')
        self.assertIn('def vol_owned(self, volume):', joiner)
        self.assertIn("docker_guard.verify('volume', name, owner=self.project, label=JOINER_LABEL, public=self.public)", joiner)
        self.assertLess(joiner.index("docker_guard.verify('volume', backup"), joiner.index("self.dc('stop', f'root{j}')"))
        stage = self.source('deploy/testnet/checkpoint_live_gate.py')
        self.assertIn('done = docker_guard.start(name, owner=self.project)', stage)
        self.assertNotIn("subprocess.run(['docker', 'start'", stage)

    def test_the_stages_that_remove_a_compose_container_use_the_compose_owner(self):
        recover = self.source('deploy/testnet/vr_recover.py')
        self.assertIn('docker_guard.remove(', recover)
        self.assertIn('docker_guard.COMPOSE_OWNER_LABEL', recover)
        # and the nb2 driver's kill checks the driver label its creation set
        self.assertIn("'--label', f'bft-core.owner={DRIVER_OWNER}'", self.source('deploy/testnet/bridge/nb2/release_nb2.py'))
        self.assertIn('docker_guard.kill(name, owner=release_nb2.DRIVER_OWNER', self.source('deploy/testnet/bridge/nb2/rehearse_nb2.py'))

    def test_the_scripts_whose_docker_reading_changed_go_through_the_guard(self):
        for relative, marker in (('scripts/nb2-t7/run.sh', 'docker_guard.py'),
                                 ('scripts/h6/expiry/run.sh', 'docker_guard.py'),
                                 ('scripts/checkpoint-live-gate.sh', 'docker_guard.py'),
                                 ('deploy/testnet/generate.py', 'docker_guard.networks('),
                                 ('deploy/testnet/rehearse.py', 'docker_guard.networks(')):
            self.assertIn(marker, self.source(relative), relative)


if __name__ == '__main__':
    unittest.main()
