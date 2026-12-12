"""compose_guard is the only way this repository runs `docker compose` (bft-core#1589 review 4).

The review's finding was that the project could still be selected by the environment in a caller the earlier rounds did not convert
(`reset.py`), so this test closes the class rather than one caller: it reads every script under `deploy/testnet` and `scripts` and fails if a
Compose invocation exists outside `compose_guard.py`. Prose that mentions the command (docstrings, comments, operator messages) is not an
invocation and is ignored — a Python literal that is a docstring, a `#` comment, or a shell `echo`/`printf` line.

Two probes: the production scripts (`deploy/testnet`, `scripts`, tests excluded) are scanned as text, so an argv built in a variable is found
too; every module including the tests is walked for a `subprocess.run/Popen/check_output/check_call` call that runs the command, so a test
may still *assert* an expected argv. CI workflows are out of scope: they run their own fixture stacks (`deploy/local`, `/srv/tn-bridge-1`) from
the workflow's directory, not a generated generation.
"""
import ast
import io
import pathlib
import re
import tokenize
import unittest
import unittest.mock

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[1]
ROOTS = (HERE, REPO / 'scripts')
HELPER = HERE / 'compose_guard.py'
# a Compose invocation: the argument pair of a command list, or the words of a command line
PAIR = re.compile(r"""['"]docker['"]\s*,?\s*['"]compose(?:['"]|-[-\w]*['"])""")
WORDS = re.compile(r'docker[\s-]+compose\b')
# lines that *print* the command rather than run it (the driver's teardown hints, generate.py's closing advice)
MESSAGE = re.compile(r'\b(?:echo|printf|print)\b')


def python_code(path):
    """The module's code with comments and docstrings removed, so prose is not read as an invocation."""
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
            if isinstance(value, str) and WORDS.search(value):
                kept.append(token.string)   # a command written as one string is an invocation, not prose
                continue
        kept.append(token.string)
    code = ' '.join(kept)
    # an operator message (`print('... docker compose up -d')`) prints the command, it does not run it
    return re.sub(r'\bprint\s*\((?:[^()]|\([^()]*\))*\)', 'print()', code, flags=re.S)


def shell_code(path):
    """The script's command lines: `#` comments and the arguments of echo/printf are removed."""
    kept = []
    for line in path.read_text().splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        if MESSAGE.search(stripped.split('#')[0]):
            continue
        kept.append(stripped)
    return '\n'.join(kept)


def running_offenders():
    """Every `subprocess.run(['docker', 'compose', ...])` of the tree, tests included: an assertion that names the expected argv is not an
    invocation, a call that runs one is."""
    found = []
    for root in ROOTS:
        for path in sorted(root.rglob('*.py')):
            if path == HELPER or '__pycache__' in path.parts:
                continue
            tree = ast.parse(path.read_text())
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                name = getattr(node.func, 'attr', None) or getattr(node.func, 'id', None)
                if name not in ('run', 'Popen', 'check_output', 'check_call'):
                    continue
                text = ast.get_source_segment(path.read_text(), node) or ''
                if PAIR.search(text) or WORDS.search(text):
                    found.append((path, node.lineno))
    return found


def offenders():
    found = []
    for root in ROOTS:
        for path in sorted(root.rglob('*')):
            if not path.is_file() or path == HELPER or path.name.startswith('test_') or '__pycache__' in path.parts:
                continue
            if path.suffix == '.py':
                code = python_code(path)
                if PAIR.search(code) or WORDS.search(code):
                    found.append(path)
            elif path.suffix == '.sh':
                code = shell_code(path)
                if WORDS.search(code):
                    found.append(path)
    return found


class OnlyHelper(unittest.TestCase):
    def test_no_compose_invocation_outside_compose_guard(self):
        found = offenders()
        self.assertEqual([], [str(p.relative_to(REPO)) for p in found],
                         'a Compose invocation outside deploy/testnet/compose_guard.py: the project would be decided by that caller '
                         '(use compose_guard.run/argv/exec_ or its command line)')

    def test_no_module_runs_compose_outside_the_helper_tests_included(self):
        self.assertEqual([], [(str(p.relative_to(REPO)), n) for p, n in running_offenders()],
                         'a module runs `docker compose` itself: the project would be decided by that caller')

    def test_the_production_modules_really_use_it(self):
        # the guard would also pass if a caller stopped using Compose altogether: the modules that drive a generation keep doing so through it
        for name in ('rehearse.py', 'generate.py', 'reset.py', 'handoff_ops.py', 'observe.py', 'backup.py', 'vr_recover.py', 'remote_joiner.py'):
            source = (HERE / name).read_text()
            self.assertIn('compose_guard', source, name)

    def test_the_shell_driver_goes_through_the_helper(self):
        driver = (REPO / 'scripts' / 'checkpoint-live-gate.sh').read_text()
        self.assertIn('compose_guard.py', driver)
        self.assertNotRegex(shell_code(REPO / 'scripts' / 'checkpoint-live-gate.sh'), WORDS)

    def test_the_probe_itself_sees_a_violation(self):
        # a regression test for the test: a module that builds the command itself is found, a docstring and a comment are not
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            bad = pathlib.Path(d) / 'bad.py'
            bad.write_text('"""Runs `docker compose down` when needed."""\n'
                           '# docker compose -p x down\n'
                           'import subprocess\n'
                           'subprocess.run([\'docker\', \'compose\', \'down\'])\n')
            self.assertRegex(python_code(bad), PAIR.pattern)
            prose = pathlib.Path(d) / 'prose.py'
            prose.write_text('"""Runs `docker compose down`."""\n# docker compose down\n\ndef f():\n    """docker compose up"""\n    return 1\n')
            self.assertNotRegex(python_code(prose), PAIR.pattern)
            self.assertNotRegex(python_code(prose), WORDS.pattern)


class ImportedFromRepoRoot(unittest.TestCase):
    """CI runs the entry points as `python3 deploy/testnet/<script>.py` from the repository root: only the script's own directory is on
    sys.path, so a script in a subdirectory has to put deploy/testnet there itself before it imports the helper (preflight failed on
    bridge/nb2/deploy_nb2.py importing compose_guard before its path inserts)."""

    def importers(self):
        # deploy/testnet only: the lane drivers under scripts/ run with PYTHONPATH=deploy/testnet (scripts/h6/expiry/run.sh), which is how their
        # sibling imports of handoff_ops and rehearse resolve too
        return sorted(p for p in HERE.rglob('*.py')
                      if 'import compose_guard' in p.read_text() and p != HELPER and '__pycache__' not in p.parts)

    def test_every_importer_can_reach_the_helper_from_its_own_directory(self):
        importers = self.importers()
        self.assertIn(HERE / 'generate.py', importers)
        self.assertIn(HERE / 'bridge' / 'nb2' / 'deploy_nb2.py', importers)
        for path in importers:
            parent = path.parent
            if parent == HERE:
                continue   # the script's own directory is deploy/testnet
            text = path.read_text()
            at = text.index('import compose_guard')
            before = text[:at]
            # a path insert of the deploy/testnet directory (an ancestor) has to come before the import
            reachable = False
            for line in before.splitlines():
                if 'sys.path.insert' not in line:
                    continue
                if 'parent.parent' in line or 'HERE.parent' in line or 'HERE' in line or 'deploy/testnet' in line:
                    reachable = True
            self.assertTrue(reachable, f'{path.relative_to(REPO)}: put deploy/testnet on sys.path before importing compose_guard '
                                         '(CI runs it as `python3 <path>` from the repository root)')

    def test_the_path_insert_is_what_the_import_needs(self):
        # the failure itself: the nb2 script's imports run before a path insert from the repository root
        import subprocess
        import sys
        done = subprocess.run([sys.executable, '-c', 'import sys; sys.path.insert(0, "deploy/testnet/bridge/nb2"); import deploy_nb2'],
                              cwd=REPO, capture_output=True, text=True, timeout=120)
        self.assertEqual(done.returncode, 0, done.stderr.strip()[-400:])

    def test_the_nb2_entry_points_start_from_the_repository_root(self):
        import subprocess
        import sys
        for name in ('deploy/testnet/bridge/nb2/deploy_nb2.py', 'deploy/testnet/bridge/nb2/rehearse_nb2.py'):
            done = subprocess.run([sys.executable, name, '--help'], cwd=REPO, capture_output=True, text=True, timeout=120)
            self.assertEqual(done.returncode, 0, f'{name}: {done.stderr.strip()[-400:]}')
            self.assertIn('usage:', done.stdout)


class ProjectSelectionIsNotData(unittest.TestCase):
    """bft-core#1589 review 5: the project is the verified generation name, a suffix only as the caller's argument, the public opt-in only as the
    caller's flag, and no second project or file selector in the arguments."""

    def generation(self, directory, name):
        import json
        gen = pathlib.Path(directory) / name
        gen.mkdir(parents=True)
        (gen / 'compose.yaml').write_text(json.dumps({'name': name, 'services': {}}))
        return gen

    def test_a_derived_project_is_the_generation_plus_the_caller_s_suffix(self):
        import tempfile
        import compose_guard
        self.assertEqual(compose_guard.derived_project('tn-cp-live-1', '-joiner5'), 'tn-cp-live-1-joiner5')
        for suffix in ('', '-other', '-joiner', '-joiner0', '-joiner5-extra', '-joiner5 '):
            if suffix == '':
                continue   # the generation's own name is allowed: that is not a derived project
            with self.assertRaises(compose_guard.Refused, msg=suffix):
                compose_guard.derived_project('tn-cp-live-1', suffix)
        with tempfile.TemporaryDirectory() as d:
            home = pathlib.Path(d) / 'tn-cp-live-1'
            (home / 'run').mkdir(parents=True)
            (home / 'compose.json').write_text('{"name": "tn-cp-live-1-joiner5", "services": {}}')
            argv = compose_guard.derived_argv(home, 'tn-cp-live-1', '-joiner5', 'ps')
            self.assertEqual(argv[:3], ['docker', 'compose', '-p'])
            self.assertEqual(argv[3], 'tn-cp-live-1-joiner5')   # the project is computed, never read back from a state file
            # a directory that is neither the generation nor its derived project is refused
            other = pathlib.Path(d) / 'tn-cp-live-2'
            other.mkdir()
            (other / 'compose.json').write_text('{}')
            with self.assertRaises(compose_guard.Refused):
                compose_guard.derived_argv(other, 'tn-cp-live-1', '-joiner5', 'ps')

    def test_the_public_opt_in_is_the_caller_s_flag_never_the_name(self):
        import compose_guard
        # a public generation does not grant the permission by being public: the derived project inherits the prefix, and the flag is required
        with self.assertRaises(compose_guard.Refused):
            compose_guard.derived_project('tn-public-regen10', '-joiner5')
        self.assertEqual(compose_guard.derived_project('tn-public-regen10', '-joiner5', public=True), 'tn-public-regen10-joiner5')
        # and the flag is not permission for a private project
        with self.assertRaises(compose_guard.Refused):
            compose_guard.derived_project('tn-cp-live-1', '-joiner5', public=True)

    def test_a_second_project_or_file_selector_is_refused(self):
        # a selector is a *global* option: it is refused in the prefix, in every spelling (review 6 added the attached short forms, which select
        # exactly like the spaced ones: `docker compose -fother.yaml config` applied other.yaml)
        import tempfile
        import compose_guard
        with tempfile.TemporaryDirectory() as d:
            gen = self.generation(d, 'tn-cp-live-1')
            for extra in (['-p', 'tn-public-regen10'], ['--project-name', 'x'], ['--project-name=tn-x'], ['-pother'], ['-p=tn-x'],
                          ['-f', 'other.yaml'], ['--file=other.yaml'], ['-fother.yaml'], ['-f=other.yaml'],
                          ['--project-directory', '/tmp'], ['--env-file', '/tmp/.env']):
                with self.assertRaisesRegex(compose_guard.Refused, 'project|file', msg=str(extra)):
                    compose_guard.argv(gen, *extra, 'ps')
            # a global option that carries a value is skipped with it, so its value is not mistaken for the subcommand
            argv = compose_guard.argv(gen, '--profile', 'tools', '--ansi', 'never', 'ps')
            self.assertEqual(argv[argv.index('-p') + 1], 'tn-cp-live-1')
            self.assertEqual(argv[-5:], ['--profile', 'tools', '--ansi', 'never', 'ps'])

    def test_the_words_of_an_inner_command_are_not_compose_options(self):
        # `exec … rm -f /tmp/x` is a removal: reading its -f as a Compose file selector refused the command that cleans up after an export, and an
        # exception during argv construction cannot be suppressed by check=False (review 6, vr_recover.Recovery.fetch)
        import tempfile
        import compose_guard
        with tempfile.TemporaryDirectory() as d:
            gen = self.generation(d, 'tn-cp-live-1')
            argv = compose_guard.argv(gen, 'exec', '-T', 'root1', 'rm', '-f', '--', '/tmp/x')
            self.assertEqual(argv[-7:], ['exec', '-T', 'root1', 'rm', '-f', '--', '/tmp/x'])
            # and compose itself refuses a selector past the subcommand, which is why stopping there loses nothing
            self.assertEqual(compose_guard.argv(gen, 'exec', '-T', 'root1', 'cat', '/tmp/x')[-3:], ['root1', 'cat', '/tmp/x'])

    def test_the_command_line_reads_its_options_only_before_the_separator(self):
        import contextlib
        import io
        import json
        import tempfile
        import unittest.mock
        import compose_guard
        with tempfile.TemporaryDirectory() as d:
            public = self.generation(d, 'tn-public-regen10')
            seen = []
            def record(argv_, **kwargs):
                seen.append(argv_)
                return __import__('subprocess').CompletedProcess(argv_, 0)
            # `--public` after the separator is the inner command's flag, not the guard's: the public project stays refused
            with unittest.mock.patch.object(compose_guard.subprocess, 'run', side_effect=record), \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                code = compose_guard.main([str(public), '--', 'exec', '-T', 'root1', 'python3', '-c', 'print(1)', '--public'])
            self.assertEqual(code, 2)
            self.assertIn('public testnet', err.getvalue())
            self.assertEqual(seen, [])
            # before it, it is the guard's
            with unittest.mock.patch.object(compose_guard.subprocess, 'run', side_effect=record):
                self.assertEqual(compose_guard.main(['--public', str(public), '--', 'config']), 0)
            self.assertEqual(seen[-1][:4], ['docker', 'compose', '-p', 'tn-public-regen10'])
            self.assertEqual(seen[-1][-1], 'config')


class ReadyToRunCalls(unittest.TestCase):
    """A caller that builds the argv itself must run it with the helper's environment (review 5, P2 11)."""

    def generation(self, directory, name):
        import json
        gen = pathlib.Path(directory) / name
        gen.mkdir(parents=True)
        (gen / 'compose.yaml').write_text(json.dumps({'name': name, 'services': {}}))
        return gen

    def test_the_command_carries_the_cleared_environment_with_the_argv(self):
        import os
        import tempfile
        import unittest.mock
        import compose_guard
        with tempfile.TemporaryDirectory() as d:
            gen = self.generation(d, 'tn-cp-live-1')
            with unittest.mock.patch.dict('os.environ', {'COMPOSE_PROJECT_NAME': 'tn-public-regen10', 'COMPOSE_FILE': '/tmp/x.yaml', 'KEEP': '1'}):
                argv, child_env = compose_guard.command(gen, 'ps')
                plain, plain_env = compose_guard.plain_command(d, project='tn-cp-live-1', file=gen / 'compose.yaml', )
            self.assertEqual(argv[:4], ['docker', 'compose', '-p', 'tn-cp-live-1'])
            self.assertEqual(child_env.get('KEEP'), '1')
            for cleared in compose_guard.CLEARED:
                self.assertNotIn(cleared, child_env)
                self.assertNotIn(cleared, plain_env)
            self.assertIn('-p', plain)

    def test_a_caller_s_environment_cannot_re_introduce_a_selector(self):
        import compose_guard
        # the helper's own runner filters a caller-supplied environment the same way: it is where every subprocess call is built
        call = compose_guard.call_for({'env': {'COMPOSE_PROJECT_NAME': 'tn-public-regen10', 'COMPOSE_FILE': '/tmp/x', 'KEEP': '1'}})
        self.assertEqual(call['env'].get('KEEP'), '1')
        for cleared in compose_guard.CLEARED:
            self.assertNotIn(cleared, call['env'])

    def test_every_caller_that_runs_an_argv_itself_passes_the_environment(self):
        # the sites the review named: a Popen, a check_output, a run with its own streams
        import re
        for name in ('handoff_ops.py', 'vr_advance.py', 'vr_release.py', 'smoke-faucet.py', 'remote_joiner.py'):
            source = (HERE / name).read_text()
            ready = any(k in source for k in ('compose_guard.command(', 'compose_guard.derived_command(', 'compose_guard.plain_command('))
            self.assertTrue(ready, f'{name}: build its calls with compose_guard.command/derived_command/plain_command')
            for line in source.splitlines():
                if 'subprocess.run(' in line or 'subprocess.check_output(' in line or 'subprocess.Popen(' in line:
                    if 'cmd' in line or 'argv' in line or 'command' in line:
                        self.assertNotIn('compose_guard.env()', line, f'{name}: {line.strip()}')


class RecoveryFetchThroughTheGuard(unittest.TestCase):
    """bft-core#1589 review 6, P2 1: `vr_recover.Recovery.fetch` writes a proof, reads it back and then removes the temporary file with
    `exec … rm -f <remote>`. The removal's `-f` used to be read as a Compose file selector, so the argv could not even be built, `check=False` could
    not suppress it, and the proof bytes were discarded (the archive loop then retried until its deadline). Only the subprocess is mocked here: the
    guard builds every argv."""

    def generation(self, directory, name='tn-cp-live-1'):
        import json
        gen = pathlib.Path(directory) / name
        gen.mkdir(parents=True)
        (gen / 'compose.yaml').write_text(json.dumps({'name': name, 'services': {'root1': {'image': 'node'}}}))
        return gen

    def test_a_complete_fetch_runs_through_the_real_guard(self):
        import compose_guard
        import subprocess as sp
        import tempfile
        import unittest.mock
        import vr_recover
        with tempfile.TemporaryDirectory() as d:
            gen = self.generation(d)
            rec = object.__new__(vr_recover.Recovery)
            rec.r = object()
            rec.gen, rec.project = gen, gen.name
            rec.ev = gen
            seen = []
            envelope = b'\x83\x00\x02\x44\xff\r\n\x80'

            def run(argv, **kwargs):
                seen.append(argv)
                out = envelope if 'cat' in argv else b''
                if kwargs['text']:
                    return sp.CompletedProcess(argv, 0, stdout=out.decode('utf-8'), stderr='')
                return sp.CompletedProcess(argv, 0, stdout=out, stderr=b'')

            with unittest.mock.patch.object(compose_guard.subprocess, 'run', side_effect=run):
                proof = rec.fetch('root1', 'q3', 'proof-envelope', '--root-rpc', 'http://127.0.0.1:8002', '--epoch', '2')

            self.assertEqual(proof, envelope)
            self.assertEqual(len(seen), 3, seen)   # write, read back, remove the temporary file
            for argv in seen:
                self.assertEqual(argv[:4], ['docker', 'compose', '-p', gen.name])
                self.assertIn('exec', argv)
            write, read, remove = seen
            self.assertEqual(write[-2:], ['--out', write[-1]])   # the writer's own --out, not a Compose option
            self.assertEqual(read[-3:], ['root1', 'cat', read[-1]])
            # the removal is `rm -f -- <remote>`: its flag is the command's, and the guard kept it
            self.assertEqual(remove[-4:], ['rm', '-f', '--', write[-1]])


class ThePlainCommandLine(unittest.TestCase):
    """bft-core#1589 review 6, P2 2: the plain CLI scanned the whole tail for `--file` and stripped `--public` anywhere, so an inner command's file
    became a second Compose file and both of its flags disappeared. The guard's own options are read in the prefix, and the words after the
    separator are the Compose arguments verbatim."""

    def fixture(self, directory):
        import json
        root = pathlib.Path(directory) / 'fixture'
        root.mkdir()
        (root / 'compose.json').write_text(json.dumps({'name': 'fixture', 'services': {}}))
        (root / 'other.yaml').write_text(json.dumps({'name': 'fixture', 'services': {}}))
        return root, root / 'other.yaml'

    def run_cli(self, argv, fail=False):
        import subprocess as sp
        import unittest.mock
        import compose_guard
        def fake(command, **kwargs):
            if fail:
                raise sp.CalledProcessError(1, command)
            return sp.CompletedProcess(command, 0)
        with unittest.mock.patch.object(compose_guard.subprocess, 'run', side_effect=fake) as run:
            code = compose_guard.main(argv)
        return code, (run.call_args.args[0] if run.call_args else None)

    def test_the_prefix_names_the_files_and_the_tail_is_the_command(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            root, other = self.fixture(d)
            tail = ['exec', '-T', 'a', 'sh', '-c', 'echo', '--file', str(other), '--public']
            code, command = self.run_cli(['--plain', 'fixture', '--directory', str(root), '--file', str(other), '--', *tail])
            self.assertEqual(code, 0)
            self.assertEqual(command.count('-f'), 1)   # the guard's own --file names the file set, like compose -f
            self.assertEqual(command[command.index('-f') + 1], str(other))
            self.assertEqual(command[-6:], tail[-6:])  # the inner command's words are untouched: no stripping, no second -f

    def test_an_inner_public_flag_does_not_opt_the_guard_in(self):
        # a public project still needs the guard's own --public, which is only read in the prefix
        import tempfile
        import unittest.mock
        import compose_guard
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d) / 'tn-public-regen10'
            root.mkdir()
            (root / 'compose.json').write_text('{"name": "tn-public-regen10", "services": {}}')
            code, command = self.run_cli(['--plain', 'tn-public-regen10', '--directory', str(root), '--',
                                          'exec', '-T', 'a', 'sh', '-c', 'x', '--public'])
            self.assertEqual((code, command), (2, None))
            code, command = self.run_cli(['--public', '--plain', 'tn-public-regen10', '--directory', str(root), '--', 'ps'])
            self.assertEqual(code, 0)
            self.assertEqual(command[-1], 'ps')


class ResetValidatesBeforeTeardown(unittest.TestCase):
    """reset.py destroys a generation: both targets are validated before it tears anything down, and its teardown runs in the verified project
    (bft-core#1589 review 4 — an inherited project could otherwise select the public stack before the generator's checks ran)."""

    def reset_raw(self, directory, old, generator_args):
        """The generator arguments verbatim (the `--out` forms are the subject of one test)."""
        import json
        import os
        import subprocess
        import sys
        import generate
        spy = pathlib.Path(directory) / 'docker-called'
        bin_ = pathlib.Path(directory) / 'bin'
        bin_.mkdir(exist_ok=True)
        (bin_ / 'docker').write_text(f'#!/bin/sh\necho "$@" >> {spy}\nexit 1\n')
        (bin_ / 'docker').chmod(0o755)
        records = pathlib.Path(directory) / 'images.json'
        records.write_text(json.dumps({'sources': dict(generate.PINS), 'images': {}}))
        return subprocess.run([sys.executable, str(HERE / 'reset.py'), '--old', str(old), '--lose-all-assets', '--disposable', '--',
                               *generator_args, '--no-utb', '--images', str(records)],
                              env={**os.environ, 'PATH': f'{bin_}{os.pathsep}{os.environ["PATH"]}',
                                   'CHECKPOINT_GENERATIONS_ROOT': str(pathlib.Path(directory) / 'root')},
                              capture_output=True, text=True, timeout=120), spy

    def reset(self, directory, old, out, *extra):
        import json
        import os
        import subprocess
        import sys
        import generate
        spy = pathlib.Path(directory) / 'docker-called'
        bin_ = pathlib.Path(directory) / 'bin'
        bin_.mkdir(exist_ok=True)
        # the teardown fails on purpose: what is asserted is the command reset.py ran before it, and that the old generation is still there
        (bin_ / 'docker').write_text(f'#!/bin/sh\necho "$@" >> {spy}\nexit 1\n')
        (bin_ / 'docker').chmod(0o755)
        records = pathlib.Path(directory) / 'images.json'
        records.write_text(json.dumps({'sources': dict(generate.PINS), 'images': {}}))   # the reset checks the profile's records before it starts
        done = subprocess.run([sys.executable, str(HERE / 'reset.py'), '--old', str(old), '--lose-all-assets', '--disposable', *extra, '--',
                               '--out', str(out),
                               '--no-utb', '--images', str(records)],
                              env={**os.environ, 'PATH': f'{bin_}{os.pathsep}{os.environ["PATH"]}',
                                   'CHECKPOINT_GENERATIONS_ROOT': str(pathlib.Path(directory) / 'root')},
                              capture_output=True, text=True, timeout=120)
        return done, spy

    def generation(self, root, name, declared=None, manifest=True):
        import json
        gen = pathlib.Path(root) / name
        gen.mkdir(parents=True)
        (gen / 'compose.yaml').write_text(json.dumps({'name': declared or name, 'services': {}}))
        if manifest:
            (gen / 'manifest.json').write_text(json.dumps({'genesis_hash': '0x1'}))
        return gen

    def test_a_public_old_generation_is_refused_before_any_teardown(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d) / 'root'
            root.mkdir()
            old = self.generation(root, 'tn-public-regen10')
            done, spy = self.reset(d, old, pathlib.Path(d) / 'tn-new')
            self.assertEqual(done.returncode, 2, done.stderr)
            self.assertIn('public testnet', done.stderr)
            self.assertFalse(spy.exists(), 'the refusal is before any Compose call')
            self.assertTrue(old.exists())

    def test_a_new_output_the_generator_would_refuse_is_refused_before_the_teardown(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d) / 'root'
            root.mkdir()
            old = self.generation(root, 'tn-old')
            for out, why in ((pathlib.Path(d) / 'not-a-generation', 'generation directory name'),
                             (pathlib.Path(d) / 'tn-public-regen10', 'public Compose project'),
                             (pathlib.Path(d) / 'tn-x' / 'tn-nested', 'inside the generation')):
                done, spy = self.reset(d, old, out)
                self.assertEqual(done.returncode, 2, (out, done.stderr))
                self.assertIn(why, done.stderr, out)
                self.assertFalse(spy.exists(), f'{out}: nothing is torn down for a refused new generation')
                self.assertTrue(old.exists())

    def test_two_outputs_are_refused_before_the_teardown(self):
        # reset.py validated the FIRST --out while the generator's parser uses the LAST (review 5): one output could be checked and another torn
        # down for, so both spellings are counted and any second one is refused before the teardown
        import pathlib as _pathlib
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            root = _pathlib.Path(d) / 'root'
            root.mkdir()
            old = self.generation(root, 'tn-old')
            first, second = _pathlib.Path(d) / 'tn-new', _pathlib.Path(d) / 'tn-other'
            for args in (['--out', str(first), '--out', str(second)],
                         ['--out', str(first), '--out=' + str(second)],
                         ['--out=' + str(first), '--out', str(second)]):
                done, spy = self.reset_raw(d, old, args)
                self.assertEqual(done.returncode, 2, (args, done.stderr))
                self.assertIn('supply --out once', done.stderr)
                self.assertFalse(spy.exists(), 'nothing is torn down for an ambiguous output')
                self.assertTrue(old.exists())

    def test_an_abbreviated_out_is_refused_like_a_duplicate(self):
        # review 6: argparse accepts `--ou tn-two` and the generator would write tn-two while reset had validated tn-one. The target comes from the
        # generator's own parser now, and a spelling that disagrees with the literal word is refused before anything is destroyed.
        import pathlib as _pathlib
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            root = _pathlib.Path(d) / 'root'
            root.mkdir()
            old = self.generation(root, 'tn-old')
            first, second = _pathlib.Path(d) / 'tn-one', _pathlib.Path(d) / 'tn-two'
            for args, message in ((['--out', str(first), '--ou', str(second)], 'is not the directory the generator would write'),
                                  (['--ou', str(second)], 'abbreviation of --out'),
                                  (['--out=' + str(first), '--ou=' + str(second)], 'is not the directory the generator would write'),
                                  (['--ou=' + str(second)], 'abbreviation of --out')):
                done, spy = self.reset_raw(d, old, args)
                self.assertEqual(done.returncode, 2, (args, done.stderr))
                self.assertIn(message, done.stderr)
                self.assertFalse(spy.exists(), 'nothing is torn down for a target the generator does not have')
                self.assertTrue(old.exists())
                self.assertFalse(first.exists() or second.exists())

    def test_the_teardown_runs_in_the_verified_project_of_the_old_generation(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d) / 'root'
            root.mkdir()
            old = self.generation(root, 'tn-old')
            done, spy = self.reset(d, old, pathlib.Path(d) / 'tn-new')
            self.assertEqual(done.returncode, 1, done.stderr)   # the spy's docker fails: the teardown is what ran
            argv = spy.read_text().split()
            self.assertEqual(argv[:5], ['compose', '-p', 'tn-old', '-f', str((old / 'compose.yaml').resolve()), ], argv)
            self.assertEqual(argv[5:], ['down'], argv)   # the teardown keeps reset.py's own command, in the verified project
            self.assertTrue(old.exists(), 'a failed teardown leaves the generation')


class TheGuardItself(unittest.TestCase):
    """The verified project: the directory's own name, the file agreeing, the public project refused, and the environment cleared."""

    def generation(self, directory, name, declared=None, file='compose.yaml'):
        import json
        gen = pathlib.Path(directory) / name
        gen.mkdir(parents=True)
        (gen / file).write_text(json.dumps({'name': name if declared is None else declared, 'services': {}}))
        return gen

    def test_the_project_is_the_directory_name_and_the_file_agrees(self):
        import tempfile
        import compose_guard
        with tempfile.TemporaryDirectory() as d:
            gen = self.generation(d, 'tn-cp-live-1')
            self.assertEqual(compose_guard.project_of(gen), 'tn-cp-live-1')
            self.assertEqual(compose_guard.argv(gen, 'ps')[:5], ['docker', 'compose', '-p', 'tn-cp-live-1', '-f'])

    def test_a_file_that_declares_another_project_is_refused(self):
        import tempfile
        import compose_guard
        with tempfile.TemporaryDirectory() as d:
            gen = self.generation(d, 'tn-cp-live-1', declared='tn-public-regen10')
            with self.assertRaisesRegex(compose_guard.Refused, 'declares the project'):
                compose_guard.project_of(gen)

    def test_an_argv_prefix_is_never_taken_for_a_file_list(self):
        # the regression: `handoff_ops.compose_files()` returns `-p <project> -f <file>...`, and passing that as extra_files made docker read the
        # prefix as file names, so a lane's `ps` came back empty and the pos-proposal preflight failed with a bare 'root 1 certifies' 1 s later
        import tempfile
        import compose_guard
        import handoff_ops
        with tempfile.TemporaryDirectory() as d:
            gen = self.generation(d, 'tn-cp-live-1')
            override = gen / 'compose.install-epoch-2.json'
            override.write_text('{}')
            argv = compose_guard.argv(gen, 'ps', extra_files=handoff_ops.overrides(gen) + [override])
            self.assertEqual([argv[i + 1] for i, a in enumerate(argv) if a == '-f'],
                             [str((gen / 'compose.yaml').resolve()), str(override.resolve())])
            self.assertEqual(argv[-1], 'ps')
            self.assertEqual([a for a in argv if a.startswith('-')], ['-p', '-f', '-f'])
            for prefix in (['-p', 'tn-cp-live-1'], ['-f', 'x.yaml'], ['--project-name', 'y']):
                with self.assertRaisesRegex(compose_guard.Refused, 'is a Compose argument, not an extra -f file'):
                    compose_guard.argv(gen, 'ps', extra_files=prefix)
                with self.assertRaisesRegex(compose_guard.Refused, 'is a Compose argument'):
                    compose_guard.files(gen, prefix)

    def test_the_public_project_needs_the_explicit_opt_in(self):
        import tempfile
        import compose_guard
        with tempfile.TemporaryDirectory() as d:
            gen = self.generation(d, 'tn-public-regen10')
            with self.assertRaisesRegex(compose_guard.Refused, 'public testnet'):
                compose_guard.project_of(gen)
            self.assertEqual(compose_guard.project_of(gen, public=True), 'tn-public-regen10')
            private = self.generation(d, 'tn-cp-live-2')
            with self.assertRaisesRegex(compose_guard.Refused, 'accidental opt-in'):
                compose_guard.project_of(private, public=True)

    def test_a_generation_under_the_root_must_be_a_direct_child(self):
        import tempfile
        import compose_guard
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d) / 'srv-testnet'
            (root / 'tn-cp-live-1').mkdir(parents=True)
            nested = self.generation(root / 'tn-cp-live-1', 'tn-cp-live-2')
            for kwargs in ({'root_dir': root}, {'root_dir': root, 'require_root': True}):
                with self.assertRaisesRegex(compose_guard.Refused, 'direct child|inside the generation'):
                    compose_guard.project_of(nested, **kwargs)
            outside = self.generation(d, 'tn-cp-live-3')
            with self.assertRaisesRegex(compose_guard.Refused, 'generations root'):
                compose_guard.project_of(outside, root_dir=root, require_root=True)
            self.assertEqual(compose_guard.project_of(outside, root_dir=root), 'tn-cp-live-3')

    def test_the_helper_takes_capture_output_or_explicit_streams_never_both(self):
        # subprocess refuses `capture_output=True` together with `stdout=`/`stderr=`: a caller that supplies its own streams gets those, a
        # caller that supplies none gets the capture (preflight ran into the ValueError on generate.py's merged `exec` output)
        import subprocess
        import tempfile
        import compose_guard
        with tempfile.TemporaryDirectory() as d:
            gen = self.generation(d, 'tn-cp-live-1')
            seen = []
            def record(*args, **kwargs):
                seen.append(kwargs)
                return subprocess.CompletedProcess(args, 0, stdout='out', stderr='')
            with unittest.mock.patch.object(compose_guard.subprocess, 'run', side_effect=record):
                compose_guard.run(gen, 'ps')
                compose_guard.run(gen, 'ps', stderr=subprocess.STDOUT)
                compose_guard.run(gen, 'ps', stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                compose_guard.run(gen, 'ps', capture_output=False)
                compose_guard.plain_run(d, 'ps', project='tn-cp-live-1', file=gen / 'compose.yaml')
                compose_guard.plain_run(d, 'ps', project='tn-cp-live-1', file=gen / 'compose.yaml', stdout=subprocess.PIPE)
                # the merging callers still read the text: a merged stderr is captured as stdout
                self.assertEqual(compose_guard.output(gen, 'ps', stderr=subprocess.STDOUT), 'out')
                self.assertEqual(compose_guard.exec_output(gen, 'authority1', ('ubft', 'signing-authority', 'node-info'),
                                                          stderr=subprocess.STDOUT), 'out')
            self.assertTrue(seen[0]['capture_output'], 'no streams from the caller: the helper captures')
            self.assertNotIn('capture_output', seen[1])              # stderr=STDOUT, no capture_output
            self.assertEqual(seen[1]['stderr'], subprocess.STDOUT)
            self.assertNotIn('capture_output', seen[2])
            self.assertFalse(seen[3]['capture_output'])              # an explicit capture_output is honoured
            self.assertTrue(seen[4]['capture_output'])
            self.assertNotIn('capture_output', seen[5])
            self.assertEqual(seen[6]['stdout'], subprocess.PIPE)     # output() gives a merging caller its text
            self.assertNotIn('capture_output', seen[6])
            self.assertEqual(seen[7]['stdout'], subprocess.PIPE)
            self.assertEqual(seen[7]['stderr'], subprocess.STDOUT)

    def test_the_child_environment_cannot_select_a_project_or_a_file(self):
        import os
        import compose_guard
        with unittest.mock.patch.dict('os.environ', {'COMPOSE_PROJECT_NAME': 'tn-public-regen10', 'COMPOSE_FILE': '/tmp/x.yaml',
                                                     'COMPOSE_PROFILES': 'all', 'COMPOSE_ENV_FILES': '/tmp/.env',
                                                     'COMPOSE_PATH_SEPARATOR': ':', 'KEEP': '1'}):
            env = compose_guard.env()
        self.assertEqual(env.get('KEEP'), '1')
        for cleared in compose_guard.CLEARED:
            self.assertNotIn(cleared, env)

    def test_the_command_line_is_the_shell_s_way_in(self):
        import contextlib
        import io
        import tempfile
        import compose_guard
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d) / 'root'
            gen = self.generation(root, 'tn-cp-live-1')
            out = io.StringIO()
            with unittest.mock.patch.dict('os.environ', {'CHECKPOINT_GENERATIONS_ROOT': str(root)}), contextlib.redirect_stdout(out):
                self.assertEqual(compose_guard.main(['--require-root', '--name', str(gen)]), 0)
            self.assertEqual(out.getvalue().strip(), 'tn-cp-live-1')
            public = self.generation(root, 'tn-public-regen10')
            with unittest.mock.patch.dict('os.environ', {'CHECKPOINT_GENERATIONS_ROOT': str(root)}), \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(compose_guard.main(['--require-root', '--name', str(public)]), 2)
            self.assertIn('public testnet', err.getvalue())

if __name__ == '__main__':
    unittest.main()
