"""The one way a script in this repository runs `docker compose` (bft-core#1589 review 4).

Every Compose invocation goes through this module, so the project is decided in one place: `-p` is always passed, the project is the generation
directory's own name (the file's declared name must agree), a `tn-public*` name — the public testnet's project, slot 0 — is refused unless the
caller says on purpose that it is the public one, and the child's environment has `COMPOSE_PROJECT_NAME`, `COMPOSE_FILE`, `COMPOSE_PROFILES`,
`COMPOSE_ENV_FILES` and `COMPOSE_PATH_SEPARATOR` removed, so an inherited environment cannot select another stack.

A generation is a directory named `tn-*` that holds its `compose.yaml`. Its project is that name, never the environment's and never a path: a
nested `tn-cp-live-x/tn-public-regen10` would otherwise pass a prefix test in the caller while Compose started in the public project.

The canonical generations root is `/srv/testnet` (`deploy/testnet/README.md`; `CHECKPOINT_GENERATIONS_ROOT` overrides it for a rehearsal
elsewhere). A generation that lives under the root must be a direct child of it, and a caller that must not touch anything else — the checkpoint
live gate, the release reset — passes `require_root=True` and is refused outside it.

`test_compose_guard.py` greps `deploy/testnet` and `scripts` and fails if a `docker compose` invocation exists anywhere but here.
"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

DEFAULT_ROOT = Path('/srv/testnet')
NAME_RE = re.compile(r'tn-[a-z0-9][a-z0-9_-]*')
PUBLIC_RE = re.compile(r'tn-public[a-z0-9._-]*')
# the public testnet's project names (slot 0): refused like a tn-public* one
PUBLIC_PROJECTS = frozenset({'tn-public-regen10'})
# variables that can override the project or the file set of a `docker compose` call, removed from every child
CLEARED = ('COMPOSE_PROJECT_NAME', 'COMPOSE_FILE', 'COMPOSE_PROFILES', 'COMPOSE_ENV_FILES', 'COMPOSE_PATH_SEPARATOR')


class Refused(RuntimeError):
    """A Compose call was refused before it ran. Nothing was started, stopped or removed."""


def root():
    """The directory generations live in on this host (resolved: a symlinked path and the directory's real path are the same root)."""
    return Path(os.environ.get('CHECKPOINT_GENERATIONS_ROOT') or DEFAULT_ROOT).resolve()


def load(path):
    """A generated compose file: the generator writes JSON, whatever the file is called."""
    return json.loads(Path(path).read_text())


def is_public(name):
    return bool(name) and (bool(PUBLIC_RE.fullmatch(name)) or name in PUBLIC_PROJECTS)


def _check_public(name, public, what):
    if is_public(name) and not public:
        raise Refused(f'{what} {name!r} is the public testnet\'s project (slot 0): pass the explicit public opt-in to touch it')
    if public and not is_public(name):
        raise Refused(f'the public opt-in is for a public project, and {what} {name!r} is not one: refusing an accidental opt-in')


def project_of(gen, *, public=False, root_dir=None, require_root=False):
    """The verified project of a generation directory: its own name, and a generation under the canonical root."""
    gen = Path(gen).resolve()
    compose = gen / 'compose.yaml'
    if not compose.is_file():
        raise Refused(f'{gen} is not a generation: it holds no compose.yaml')
    name = gen.name
    if not NAME_RE.fullmatch(name):
        raise Refused(f'{gen} is not a generation directory name (tn- followed by lowercase letters, digits, dashes or underscores)')
    r = Path(root_dir).resolve() if root_dir is not None else root().resolve()
    if gen.parent == r:
        pass
    elif require_root:
        raise Refused(f'{gen} is not a direct child of the generations root {r}: its project would be a subdirectory\'s name')
    elif NAME_RE.fullmatch(gen.parent.name):
        # elsewhere (a tool's own work directory, a laptop rehearsal): still not a generation inside a generation
        raise Refused(f'{gen} is inside the generation {gen.parent.name}: a generation is not nested in another one')
    _check_public(name, public, 'the generation')
    try:
        declared = load(compose).get('name')
    except (OSError, ValueError) as error:
        raise Refused(f'{compose} is not readable as a compose file: {error}') from error
    if declared != name:
        raise Refused(f'{compose} declares the project {declared!r}, not the directory\'s name {name!r}: the two must agree')
    return name


def _extra_files(extra):
    """The caller's extra `-f` files, as paths. A caller that hands over its own `-p`/`-f` argv prefix by mistake is refused: docker would read
    the prefix as file names and the call would silently ask another project (a lane's `ps` came back empty from exactly that)."""
    paths = []
    for path in extra:
        if str(path).startswith('-'):
            raise Refused(f'{path!r} is a Compose argument, not an extra -f file: pass the file paths to `extra_files` and let this module '
                          'build the project and file arguments')
        paths.append(Path(path).resolve())
    return paths


def files(gen, extra=(), **kwargs):
    """The `-p`/`-f` prefix of a generation's Compose calls, for a caller that builds the rest of the command itself (handoff_ops)."""
    gen = Path(gen).resolve()
    name = project_of(gen, **kwargs)
    out = ['-p', name, '-f', str(gen / 'compose.yaml')]
    for path in _extra_files(extra):
        out += ['-f', str(path)]   # resolved like the generation: one -f path per file, whichever spelling a caller passed
    return out


def argv(gen, *args, public=False, root_dir=None, require_root=False, extra_files=(), compose='compose.yaml', directory=None):
    """`docker compose -p <verified project> -f <the generation's file> ...`. `directory` is for a project whose file is not the generation's
    (the joiner's home): the project still comes from the directory's own name, and the public rules still apply."""
    gen = Path(gen).resolve()
    name = project_of(gen, public=public, root_dir=root_dir, require_root=require_root)
    path = gen / compose
    if not path.is_file():
        raise Refused(f'{gen} holds no {compose}: refusing a Compose call that would fall back to another file')
    out = ['docker', 'compose', '-p', name]
    if directory is not None:
        out += ['--project-directory', str(Path(directory).resolve())]
    out += ['-f', str(path)]
    for extra in _extra_files(extra_files):
        out += ['-f', str(extra)]
    return out + [str(a) for a in args]


def derived_argv(directory, project, generation, *args, public=False, extra_files=()):
    """A project built from a generation's name (the remote joiner's `<generation>-joiner<N>`): the name is passed, never read from the
    environment, it must be the tool's own directory's name, it must be derived from the generation it joins, and a public derivation needs the
    public opt-in."""
    directory = Path(directory).resolve()
    generation = str(generation)
    if not NAME_RE.fullmatch(generation):
        raise Refused(f'{generation!r} is not a generation name')
    if not NAME_RE.fullmatch(str(project)) or not str(project).startswith(f'{generation}-'):
        raise Refused(f'the project {project!r} is not derived from the generation {generation!r}')
    if str(project) != directory.name:
        raise Refused(f'the project {project!r} is not the directory\'s own name {directory.name!r}: refusing to start another stack')
    _check_public(str(project), public or is_public(generation), 'the derived project')
    out = ['docker', 'compose', '-p', str(project), '--project-directory', str(directory)]
    path = directory / 'compose.json'
    out += ['-f', str(path if path.is_file() else directory / 'compose.yaml')]
    for extra in extra_files:
        out += ['-f', str(Path(extra).resolve())]
    return out + [str(a) for a in args]


def plain_argv(directory, *args, project=None, files=None, file=None, public=False):
    """A Compose project that is not a generation (a fixture directory, a tool's own compose file): the project is the directory's own name, or
    one the caller passes, never the environment's — and a public name still needs the explicit opt-in. Every file it applies is checked here, so
    a call cannot fall back to a stray `compose.yaml`."""
    directory = Path(directory).resolve()
    name = project or re.sub(r'[^a-z0-9_-]', '-', directory.name.lower()).strip('-_') or 'compose'
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]*', name):
        raise Refused(f'the project {name!r} is not a valid Compose project name')
    _check_public(name, public, 'the project')
    if files is not None:
        paths = [Path(f) for f in files]
    else:
        paths = [directory / (file or ('compose.yaml' if (directory / 'compose.yaml').is_file() else 'compose.json'))]
    for path in paths:
        if not path.is_file():
            raise Refused(f'{path} is missing: refusing a Compose call that would fall back to another file')
    out = ['docker', 'compose', '-p', name, '-f', str(paths[0])]
    for path in paths[1:]:
        out += ['-f', str(path)]
    return out + [str(a) for a in args]


def call_for(kwargs):
    """subprocess.run's arguments: bounded, non-interactive, with the Compose environment cleared. A caller that passes its own `stdout`/`stderr`
    (to merge them, or to write to a file) gets those instead of `capture_output`: subprocess refuses the two together."""
    call = {'check': True, 'timeout': 600, 'capture_output': True, 'text': True, 'stdin': subprocess.DEVNULL, 'env': env()}
    explicit = 'stdout' in kwargs or 'stderr' in kwargs
    call.update(kwargs)
    if explicit and 'capture_output' not in kwargs:
        call.pop('capture_output', None)
    return call


def plain_run(directory, *args, **kwargs):
    """plain_argv with subprocess.run's defaults: a bounded, non-interactive call with the Compose environment cleared."""
    control = {k: kwargs.pop(k) for k in ('project', 'files', 'file', 'public') if k in kwargs}
    return subprocess.run(plain_argv(directory, *args, **control), **call_for(kwargs))


def env():
    """The child environment: the project comes from `-p`, never from the caller's environment."""
    return {k: v for k, v in os.environ.items() if k not in CLEARED}


def run(gen, *args, **kwargs):
    """Run `docker compose` for a generation. Arguments go to subprocess.run; `public`, `root_dir`, `require_root`, `extra_files`, `compose`
    and `directory` select the project (see argv)."""
    control = {k: kwargs.pop(k) for k in ('public', 'root_dir', 'require_root', 'extra_files', 'compose', 'directory') if k in kwargs}
    return subprocess.run(argv(gen, *args, **control), **call_for(kwargs))


def output(gen, *args, **kwargs):
    """`docker compose` with its stdout, checked. A caller that merges stderr into stdout (`stderr=subprocess.STDOUT`) still gets the text."""
    kwargs.setdefault('check', True)
    if 'stderr' in kwargs and 'stdout' not in kwargs:
        kwargs['stdout'] = subprocess.PIPE
    return run(gen, *args, **kwargs).stdout


def exec_(gen, service, command, **kwargs):
    """`docker compose exec -T <service> <command...>` in a generation (no TTY: a script is not a terminal)."""
    kwargs.setdefault('stdin', subprocess.DEVNULL)
    return run(gen, 'exec', '-T', service, *command, **kwargs)


def exec_output(gen, service, command, **kwargs):
    kwargs.setdefault('check', True)
    if 'stderr' in kwargs and 'stdout' not in kwargs:
        kwargs['stdout'] = subprocess.PIPE
    return exec_(gen, service, command, **kwargs).stdout


def print_name(gen, **kwargs):
    """A generation's verified project, for a shell driver that has to name it (and cannot call this module's functions)."""
    print(project_of(gen, **kwargs))


def main(argv_):
    """`compose_guard.py [--require-root] [--public] GENERATION [--name] -- <compose arguments...>`: the shell's way in. Without `--name` the
    verified `docker compose` command is executed, with the caller's stdout/stderr/exit status.

    A project that is not a generation (an experiment's own directory and files) is named explicitly:
    `compose_guard.py --plain PROJECT --directory DIR [--file FILE ...] -- <compose arguments...>`. It still goes through the same checks
    (a valid non-public project name unless `--public`, every file checked) and the environment is cleared the same way."""
    require_root = '--require-root' in argv_
    public = '--public' in argv_
    name_only = '--name' in argv_
    if '--plain' in argv_:
        try:
            i = argv_.index('--plain')
            project = argv_[i + 1]
            d = argv_.index('--directory') if '--directory' in argv_ else None
            directory = argv_[d + 1] if d is not None else '.'
            files = [argv_[j + 1] for j, a in enumerate(argv_) if a == '--file']
            taken = {i, i + 1} | ({d, d + 1} if d is not None else set()) | {j for j, a in enumerate(argv_) if a == '--file' for j in (j, j + 1)}
            rest = [a for j, a in enumerate(argv_) if j not in taken and a not in ('--public',)]
            if '--' not in rest:
                raise ValueError('--plain needs -- before the compose arguments')
            cut = rest.index('--')
            command = plain_argv(directory, *rest[cut + 1:], project=project, files=files or None, public=public)
        except (ValueError, IndexError, Refused) as error:
            print(f'compose_guard: {error}', file=sys.stderr)
            return 2
        return subprocess.run(command, env=env()).returncode
    rest = [a for a in argv_ if a not in ('--require-root', '--public', '--name')]
    if '--' not in rest and name_only:
        rest = rest + ['--']   # --name needs no Compose arguments
    if '--' not in rest:
        print('usage: compose_guard.py [--require-root] [--public] GENERATION [--name] -- <compose arguments...>', file=sys.stderr)
        return 2
    cut = rest.index('--')
    generation, arguments = rest[:cut], rest[cut + 1:]
    if len(generation) != 1:
        print('usage: compose_guard.py [--require-root] [--public] GENERATION [--name] -- <compose arguments...>', file=sys.stderr)
        return 2
    try:
        if name_only:
            print_name(generation[0], public=public, require_root=require_root)
            return 0
        command = argv(generation[0], *arguments, public=public, require_root=require_root)
    except Refused as error:
        print(f'compose_guard: {error}', file=sys.stderr)
        return 2
    return subprocess.run(command, env=env()).returncode


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
