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
import pathlib
import re
import subprocess
import tempfile
import tokenize
import unittest
import unittest.mock

import docker_guard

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
            if PAIR.search(code) or QUOTED.search(code):
                found.append(path)
    for path in shell_files:
        code = shell_code(path)
        if WORDS.search(code) or PAIR.search(code) or QUOTED.search(code):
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
            if (kind, name) in self.error:
                return subprocess.CompletedProcess(argv, 1, stdout='', stderr='Error response from daemon: driver failed')
            if (kind, name) not in self.objects:
                return subprocess.CompletedProcess(argv, 1, stdout='', stderr=f'Error: No such object: {name}')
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


class TheOwnerFileIsThisRunS(unittest.TestCase):
    """Round 2 of the #1623 review: a log directory outlives a run, so the owner written into it must not be adopted by the next run that finds it.
    `lane-slot.sh mongo` still defaults to one directory per slot, and a directory shared by two GitHub runs made them agree on ownership."""

    STUB = r"""#!/usr/bin/env python3
import json, os, sys
argv = sys.argv[1:]
open(os.environ['DOCKER_CALLS'], 'a').write(json.dumps(argv) + '\n')
def absent(text):
    sys.stderr.write('Error: ' + text + '\n'); sys.exit(1)
if argv[:2] == ['image', 'inspect']:
    print('mongo@sha256:' + 'a' * 64); sys.exit(0)
if argv[:1] == ['pull']:
    sys.exit(0)
if argv[:2] == ['volume', 'inspect']:
    absent('No such volume: ' + argv[-1])
if argv[:2] == ['inspect', '--format']:
    absent('No such object: ' + argv[-1])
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
        self.log = root / 'log'

    def up(self, run, attempt='1', **extra):
        self.env = dict(os.environ, PATH=f'{self.stub}:{os.environ["PATH"]}', DOCKER_CALLS=str(self.calls), LANE_SLOT='0', **extra)
        self.env.pop('GITHUB_RUN_ID', None); self.env.pop('GITHUB_RUN_ATTEMPT', None)
        if run is not None:
            self.env.update(GITHUB_RUN_ID=run, GITHUB_RUN_ATTEMPT=attempt)
        return subprocess.run(['bash', 'scripts/ci/mongo-up.sh', 'up', str(self.log)], cwd=REPO, env=self.env,
                              capture_output=True, text=True, timeout=120)

    def owner(self):
        return (self.log / 'owner').read_text().strip()

    def creates(self):
        return [c for c in self.calls.read_text().splitlines() if '"run"' in c or '"create"' in c]

    def test_two_runs_sharing_a_directory_do_not_share_an_owner(self):
        first = self.up('1000')
        token = self.owner()
        self.assertEqual(0, first.returncode, first.stderr)
        self.assertRegex(self.owner(), r'^mongo-up-1000-1-[0-9a-f]{8}$')
        labelled = [c for c in self.creates() if 'bft-core.owner=' in c]
        self.assertTrue(labelled and all(f'bft-core.owner={self.owner()}' in c for c in labelled), labelled)
        made = len(self.creates())
        second = self.up('2000')
        self.assertEqual(2, second.returncode, 'a run that finds another run\'s owner refuses instead of adopting it')
        self.assertIn('holds run 1000-1', second.stderr)
        self.assertIn('MONGO_UP_RESUME=1', second.stderr, 'the way out is named')
        self.assertEqual(token, self.owner(), 'the stored claim is untouched')
        self.assertEqual(made, len(self.creates()), 'nothing was created under the other run\'s ownership')

    def test_a_deliberate_resume_adopts_the_stored_claim(self):
        self.up('1000')
        token = self.owner()
        resumed = self.up('2000', MONGO_UP_RESUME='1')
        self.assertEqual(0, resumed.returncode, resumed.stderr)
        self.assertIn('resuming the claim of run 1000-1', resumed.stderr)
        self.assertEqual(token, self.owner())

    def test_separate_directories_are_separate_owners(self):
        self.up('1000')
        elsewhere = pathlib.Path(self.tmp.name) / 'other'
        subprocess.run(['bash', 'scripts/ci/mongo-up.sh', 'up', str(elsewhere)], cwd=REPO, env=self.env,
                       capture_output=True, text=True, timeout=120)
        self.assertNotEqual(self.owner(), (elsewhere / 'owner').read_text().strip())

    def test_local_runs_share_no_identity_through_a_directory(self):
        # round 3: a local run has no id of its own, so one shared directory and one "local" identity made every local run believe the first
        # run's claim was its own
        first = self.up_local()
        self.assertEqual(0, first.returncode, first.stderr)
        token = self.owner()
        self.assertRegex(token, r'^mongo-up-local-[0-9a-f]{8}-[0-9a-f]{8}$')
        claimed = (self.log / 'run-id').read_text().strip()
        self.assertRegex(claimed, r'^local-[0-9a-f]{8}$')
        made = len(self.creates())
        second = self.up_local()
        self.assertEqual(2, second.returncode, 'a second local run does not inherit the first run\'s claim')
        self.assertIn("not this run's", second.stderr)
        self.assertEqual(token, self.owner(), 'the claim is untouched')
        self.assertEqual(made, len(self.creates()), 'nothing was created')
        self.assertEqual(claimed, (self.log / 'run-id').read_text().strip())
        # and the claim is what `down` acts on, with no identity of this invocation to offer
        self.env.pop('GITHUB_RUN_ID', None)
        teardown = self.down()
        self.assertEqual(0, teardown.returncode, teardown.stderr)

    def up_local(self):
        return self.up(None)

    def down(self):
        return subprocess.run(['bash', 'scripts/ci/mongo-up.sh', 'down', str(self.log)], cwd=REPO, env=self.env,
                              capture_output=True, text=True, timeout=120)

    def test_a_shared_monitoring_directory_is_one_run_s(self):
        # round 3: the monitoring helper read whatever token it found, so two runs that shared a temporary monitoring directory shared an owner
        mon = pathlib.Path(self.tmp.name) / 'mon'
        mon.mkdir()
        def helper(action, run, **extra):
            env = dict(os.environ, MON_DIR=str(mon), MON_NAME='tn-guard-mon', VT12_SOURCE_ONLY='1', **extra)
            env.pop('GITHUB_RUN_ID', None); env.pop('GITHUB_RUN_ATTEMPT', None)
            if run is not None:
                env.update(GITHUB_RUN_ID=run, GITHUB_RUN_ATTEMPT='1')
            return subprocess.run(['bash', '-c', f'source scripts/vt12-monitoring.sh; owner_token {action}'], cwd=REPO, env=env,
                                  capture_output=True, text=True, timeout=120)
        first = helper('create', '1000')
        self.assertEqual(0, first.returncode, first.stderr)
        token = (mon / 'owner').read_text().strip()
        self.assertRegex(token, r'^vt12-monitoring-1000-1-[0-9a-f]{8}$')
        self.assertEqual('1000-1', (mon / 'run-id').read_text().strip())
        second = helper('create', '2000')
        self.assertEqual(2, second.returncode, 'a second run does not inherit the claim')
        self.assertIn('holds run 1000-1', second.stderr)
        self.assertEqual(token, (mon / 'owner').read_text().strip(), 'the claim is untouched')
        resumed = helper('create', '2000', MON_RESUME='1')
        self.assertEqual(0, resumed.returncode, resumed.stderr)
        self.assertIn('resuming the claim of run 1000-1', resumed.stderr)
        self.assertEqual(token, resumed.stdout.strip())
        # `stop` acts on the stored claim and only when the caller's own identity is that claim
        foreign = helper('', '2000')
        self.assertEqual(2, foreign.returncode)
        self.assertIn("not this run's", foreign.stderr)
        same = helper('', '1000')
        self.assertEqual(0, same.returncode, same.stderr)
        self.assertEqual(token, same.stdout.strip())

    def test_the_slot_default_directory_names_the_run(self):
        # lane-slot.sh mongo: one directory per slot is shared by the host, so the default carries the run and attempt
        line = [l for l in (REPO / 'scripts/lane-slot.sh').read_text().splitlines() if '"$here/ci/mongo-up.sh"' in l][0]
        self.assertIn('GITHUB_RUN_ID', line)
        self.assertIn('GITHUB_RUN_ATTEMPT', line)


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

    def test_the_owner_is_the_run_s_and_not_the_tool_s(self):
        # review of #1627 (P1): a constant owner makes two jobs with the same effective name agree on ownership, so the second reuses the first's
        # volume. Each script keeps a token with the run (its log or evidence directory) and reads it back at teardown.
        mongo = self.source('scripts/ci/mongo-up.sh')
        self.assertNotIn('owner=mongo-up\n', mongo)
        self.assertIn('$log/owner', mongo)
        self.assertIn("printf '%s-%s' \"$GITHUB_RUN_ID\" \"${GITHUB_RUN_ATTEMPT:-0}\"", mongo)   # the run and attempt
        self.assertIn("local-%s", mongo)                  # a local run mints one, stored with the claim
        self.assertIn("\"mongo-up-$stored-\"*", mongo)     # a token must name the claim in the directory
        self.assertIn('MONGO_UP_RESUME', mongo)           # ... or when this run asks for it, explicitly
        self.assertIn('token_hex', mongo)
        monitor = self.source('scripts/vt12-monitoring.sh')
        self.assertNotIn('OWNER=vt12-monitoring\n', monitor)
        self.assertIn('$MON/owner', monitor)
        self.assertIn('token_hex', monitor)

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
