"""The one place a script here runs a plain `docker` command that names an object (bft-core#1623).

`compose_guard` closed the Compose door: every `docker compose` call pins a verified project. But scripts here also use `docker` directly, and the
names they act on were trusted:

* `scripts/ci/mongo-up.sh` removed a container and a volume named from `CI_MONGO_NAME`, an environment variable;
* `scripts/vt12-monitoring.sh` removed three containers named from `MON_NAME`;
* the checkpoint live gate stopped, killed and removed its own containers by name, and several stages read the volume and network namespace.

Those names live in the same namespace as the public testnet's (slot 0), so on a shared host `CI_MONGO_NAME=tn-public-regen10` would have removed
the live testnet's container and its data volume without asking anyone.

This module is the single door for them:

* a name is refused when it is the public testnet's (`tn-public*`, the slot-0 projects) unless the caller passes `public=True`, and the opt-in is
  refused on a private name — an accidental opt-in is as much a mistake as a missing one;
* an object is only touched when it carries the owner label this run set when it created it (`bft-core.owner=<owner>`, or the Compose project
  label for a container Compose made): a name collision with another run, or a leftover of another tool, is refused instead of removed;
* creation is guarded too: `docker volume create` on an existing name silently *reuses* it, so a volume of another owner is refused rather than
  adopted;
* every call is bounded and non-interactive, and an object that cannot be inspected is never read as absent.

`test_docker_guard.py` greps `deploy/testnet` and `scripts` and fails on any bare `docker rm|stop|kill|container|volume|network` invocation
outside this module, so the set is closed by construction.
"""
import json
import re
import subprocess
import sys

import compose_guard

# The label a run sets on the objects it creates (containers with `docker run --label`, volumes and networks with `create`). The value is the
# run's identity: a tool name for a script that cleans up after a previous invocation, the generation's project for a stage.
OWNER_LABEL = 'bft-core.owner'
# The label Compose sets on everything it creates: the owner of a container Compose made, for the stages that act on one by name.
COMPOSE_OWNER_LABEL = 'com.docker.compose.project'
KINDS = ('container', 'volume', 'network')
NAME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]*')
TIMEOUT = 300   # seconds: no docker call of a script here should outlive its caller's own deadline


class Refused(RuntimeError):
    """A docker call was refused before it ran: the public testnet's object, or another run's."""


class DockerError(RuntimeError):
    """docker answered with an error that is not 'no such object'. `done` is the process if there was one, so a caller that reports the status
    (a failed kill is evidence, not a reason to lose it) can read it."""

    def __init__(self, message, done=None):
        super().__init__(message)
        self.done = done


def label_args(owner, label=OWNER_LABEL):
    """The `docker run` arguments that make a container this run's (the guarded removals check them)."""
    if not owner:
        raise Refused('an owner label value is required')
    return ['--label', f'{label}={owner}']


def label_filter(owner, label=OWNER_LABEL):
    """The `--filter` value that lists this run's objects."""
    if not owner:
        raise Refused('an owner label value is required')
    return f'label={label}={owner}'


def _check_name(name):
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise Refused(f'{name!r} is not a docker object name: refusing a name this module cannot verify')


def check_public(name, public=False):
    """The public testnet's names are refused unless the caller says, in so many words, that this call is about them."""
    # An interrupted Compose replacement leaves its container as <12 hex digits>_<name>.
    is_public = compose_guard.is_public(re.sub(r'^[0-9a-f]{12}_', '', str(name)))
    if is_public and not public:
        raise Refused(f'{name!r} is the public testnet\'s (slot 0): pass the explicit public opt-in to touch it')
    if public and not is_public:
        raise Refused(f'the public opt-in is for a public name, and {name!r} is not one: refusing an accidental opt-in')


def call(*args, check=True, timeout=TIMEOUT):
    """One docker call: bounded, no TTY, stdin closed. The argv is always `docker <args...>` built here, never a shell string."""
    done = subprocess.run(['docker', *[str(a) for a in args]], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    if check and done.returncode:
        raise DockerError(f'docker {" ".join(str(a) for a in args)}: exit {done.returncode}: {(done.stderr or "").strip()[-400:]}', done=done)
    return done


# docker's "there is no such object", as each kind words it (an inspect of a missing network says "network X not found"): the only error that means
# absent. Anything else is an error, not an absence.
ABSENT_RE = {'container': re.compile(r'no such (object|container)'),
             'volume': re.compile(r'no such volume|no such object'),
             'network': re.compile(r'network \S+ not found|no such network|no such object')}


def _absent(kind, stderr):
    return bool(ABSENT_RE[kind].search((stderr or '').lower()))


def _inspect(kind, name, field=None):
    argv = ['inspect'] if kind == 'container' else [kind, 'inspect']
    if field:
        argv += ['--format', field]
    return (*argv, name)


# The identity an action addresses, and the labels the ownership check reads, in one inspect: the object that is checked is the object that is
# acted on, even if a same-named one is created in between (a volume has no id; `docker volume rm` takes its name).
IDENT_FIELD = {'container': '{{.Id}}', 'volume': '{{.Name}}', 'network': '{{.Id}}'}
LABELS_FIELD = {'container': '{{json .Config.Labels}}', 'volume': '{{json .Labels}}', 'network': '{{json .Labels}}'}


def probe(kind, name, *, timeout=TIMEOUT):
    """(identity, labels) of the object, or None when docker says there is no such object. A daemon that cannot be read raises: an unreadable
    object is not an absent one."""
    _check_name(name)
    if kind not in LABELS_FIELD:
        raise Refused(f'{kind!r} is not a docker object kind')
    done = call(*_inspect(kind, name, f'{IDENT_FIELD[kind]}\t{LABELS_FIELD[kind]}'), check=False, timeout=timeout)
    if done.returncode:
        if _absent(kind, done.stderr):
            return None
        raise DockerError(f'docker {kind} inspect {name}: exit {done.returncode}: {(done.stderr or "").strip()[-400:]}', done=done)
    ident, _, labels = (done.stdout or '').partition('\t')
    try:
        return ident.strip(), (json.loads(labels or '{}') or {})
    except ValueError as error:
        raise DockerError(f'docker {kind} inspect {name}: labels are not JSON: {error}') from error


def labels(kind, name, *, timeout=TIMEOUT):
    """The object's labels; None when it does not exist."""
    found = probe(kind, name, timeout=timeout)
    return None if found is None else found[1]


def exists(kind, name, *, timeout=TIMEOUT):
    return probe(kind, name, timeout=timeout) is not None


def verify(kind, name, *, owner, label=OWNER_LABEL, public=False, timeout=TIMEOUT):
    """(identity, labels) of an object proven to be this owner's, or None when it does not exist; another owner's object is refused. This is the
    check every *use* of an existing object makes, not only its creation: a name is not an ownership claim."""
    _check_name(name)
    if kind not in KINDS:
        raise Refused(f'{kind!r} is not a docker object kind')
    check_public(name, public)
    if not owner:
        raise Refused(f'{kind} {name!r}: an owner is required to verify who may touch it')
    found = probe(kind, name, timeout=timeout)
    if found is None:
        return None
    ident, have = found
    if have.get(label) != owner:
        raise Refused(f'{kind} {name!r} carries {label}={have.get(label)!r}, not {owner!r}: refusing another run\'s object')
    return ident or name, have


def owned(kind, name, *, owner, label=OWNER_LABEL, public=False, timeout=TIMEOUT):
    """The identity to act on, for an object this owner made. Refused when the object does not exist (a stop or a kill of nothing is not a
    success) and when it is another run's."""
    found = verify(kind, name, owner=owner, label=label, public=public, timeout=timeout)
    if found is None:
        raise Refused(f'{kind} {name!r} does not exist')
    return found[0]


def remove(kind, name, *, owner, label=OWNER_LABEL, public=False, force=True, timeout=TIMEOUT):
    """`docker rm` / `docker volume rm` / `docker network rm` of an object this run owns, addressed by its inspected identity. An object that
    is already gone is not an error — a teardown runs more than once — but an object this run does not own is refused, never removed. Returns
    whether something was removed."""
    found = verify(kind, name, owner=owner, label=label, public=public, timeout=timeout)
    if found is None:
        return False
    ident = found[0]
    if kind == 'container':
        call('rm', *(('-f',) if force else ()), ident, timeout=timeout)
    elif kind == 'volume':
        call('volume', 'rm', ident, timeout=timeout)
    else:
        call('network', 'rm', ident, timeout=timeout)
    return True


def stop(name, *, owner, label=OWNER_LABEL, public=False, seconds=30, timeout=None):
    ident = owned('container', name, owner=owner, label=label, public=public, timeout=timeout or seconds + 120)
    return call('stop', '-t', str(seconds), ident, timeout=timeout or seconds + 120)


def kill(name, *, owner, label=OWNER_LABEL, public=False, timeout=TIMEOUT):
    ident = owned('container', name, owner=owner, label=label, public=public, timeout=timeout)
    return call('kill', ident, timeout=timeout)


def start(name, *, owner, label=OWNER_LABEL, public=False, timeout=TIMEOUT):
    """`docker start` of a container this run owns: a restart is a use of an existing object, so it is verified like a stop, and addressed by
    the inspected identity."""
    ident = owned('container', name, owner=owner, label=label, public=public, timeout=timeout)
    return call('start', ident, timeout=timeout)


def create(kind, name, *, owner, label=OWNER_LABEL, public=False, extra=(), timeout=TIMEOUT):
    """`docker volume create` / `docker network create` carrying this run's owner label; True when it was created, False when this run's already
    existed. An object of that name belonging to another owner is refused: `docker volume create` silently reuses an existing volume, so another
    run's data would be adopted."""
    if kind not in ('volume', 'network'):
        raise Refused(f'{kind!r} cannot be created with an owner label; only a volume or a network')
    _check_name(name)
    check_public(name, public)
    if not owner:
        raise Refused(f'{kind} {name!r}: an owner is required')
    have = labels(kind, name, timeout=timeout)
    if have is not None:
        if have.get(label) != owner:
            raise Refused(f'{kind} {name!r} already exists with {label}={have.get(label)!r}, not {owner!r}: refusing to reuse it')
        return False   # this run's already: created is False, so a caller that seeds it does not seed it twice
    call(kind, 'create', *label_args(owner, label), *extra, name, timeout=timeout)
    return True


def volumes(*, prefix='', owner=None, label=OWNER_LABEL, timeout=TIMEOUT):
    """The names of the volumes under PREFIX (a plain prefix test, not docker's substring `--filter name=`)."""
    argv = ['volume', 'ls', '-q'] + (['--filter', label_filter(owner, label)] if owner else [])
    return [n for n in call(*argv, timeout=timeout).stdout.split() if n.startswith(prefix)]


def networks(*, prefix='', project=None, timeout=TIMEOUT):
    """The networks docker describes ({Name, Id, IPAM, Labels, ...}); with PROJECT, the ones that project's Compose created."""
    argv = ['network', 'ls', '-q'] + (['--filter', f'label={COMPOSE_OWNER_LABEL}={project}'] if project else [])
    ids = call(*argv, timeout=timeout).stdout.split()
    if not ids:
        return []
    infos = json.loads(call('network', 'inspect', *ids, timeout=timeout).stdout)
    return [n for n in infos if str(n.get('Name', '')).startswith(prefix)]


def network(name, *, project=None, timeout=TIMEOUT):
    """One network as docker describes it; with PROJECT, only when that Compose project made it. The joiner opens its own networking on this
    bridge, so a same-named network of another project is refused rather than used."""
    _check_name(name)
    info = json.loads(call('network', 'inspect', name, timeout=timeout).stdout)[0]
    made_by = (info.get('Labels') or {}).get(COMPOSE_OWNER_LABEL)
    if project is not None and made_by != project:
        raise Refused(f'network {name!r} was made by {COMPOSE_OWNER_LABEL}={made_by!r}, not {project!r}: refusing another project\'s network')
    return info


def container_ids(*, project=None, name=None, timeout=TIMEOUT):
    """The ids of the containers of a Compose project, or of the containers whose name matches exactly."""
    argv = ['ps', '-aq']
    if project:
        argv += ['--filter', f'label={COMPOSE_OWNER_LABEL}={project}']
    if name:
        argv += ['--filter', f'name=^/{name}$']
    return call(*argv, timeout=timeout).stdout.split()


def main(argv=None):
    """`docker_guard.py [--public] [--owner OWNER] [--label KEY] ACTION [KIND] NAME...` for the shell scripts.

    Actions: `rm`, `stop`, `kill`, `create` (KIND is container, volume or network), `exists` and `labels` (one KIND and name each), `label-args`
    (the `--label` arguments for a `docker run`), and the read-only inventories `volumes`, `networks`, `network NAME`, `containers`. Exit status:
    0 done or present, 1 a docker error, 2 refused, 3 absent (`exists`/`labels`)."""
    args = list(sys.argv[1:] if argv is None else argv)
    options = {'public': False, 'label': OWNER_LABEL, 'prefix': '', 'project': None, 'owner': None, 'timeout': str(TIMEOUT)}
    rest, i = [], 0
    while i < len(args):
        arg = args[i]
        if arg == '--public':
            options['public'] = True
            i += 1
        elif arg in ('--owner', '--label', '--prefix', '--project', '--timeout'):
            if i + 1 >= len(args):
                return _usage(f'{arg} needs a value')
            options[arg[2:]] = args[i + 1]
            i += 2
        elif arg.startswith('-'):
            return _usage(f'unknown option {arg}')
        else:
            rest.append(arg)
            i += 1
    if not rest:
        return _usage()
    action, names = rest[0], rest[1:]
    try:
        timeout = float(options['timeout'])
    except ValueError:
        return _usage(f'--timeout takes seconds, and {options["timeout"]!r} is not a number')
    try:
        if action in ('rm', 'stop', 'kill', 'create', 'exists', 'labels'):
            if len(names) < 2:
                return _usage(f'{action} needs KIND and a name')
            kind, names = names[0], names[1:]
            if kind not in KINDS:
                return _usage(f'{kind!r} is not a docker object kind')
            if action in ('rm', 'stop', 'kill', 'create') and not options['owner']:
                return _usage(f'{action} needs --owner: only the run that made an object may touch it')
            if action == 'rm':
                for name in names:
                    removed = remove(kind, name, owner=options['owner'], label=options['label'], public=options['public'], timeout=timeout)
                    print('removed' if removed else 'absent', name)
                return 0
            if action in ('stop', 'kill'):
                for name in names:
                    (stop if action == 'stop' else kill)(name, owner=options['owner'], label=options['label'],
                                                         public=options['public'], timeout=timeout)
                    print(name)
                return 0
            if action == 'create':
                for name in names:
                    made = create(kind, name, owner=options['owner'], label=options['label'], public=options['public'], timeout=timeout)
                    print(name, 'created' if made else 'exists')
                return 0
            if action == 'exists':
                if len(names) != 1:
                    return _usage('exists takes one name')
                present = exists(kind, names[0], timeout=timeout)
                print('yes' if present else 'no')
                return 0 if present else 3
            if len(names) != 1:
                return _usage('labels takes one name')
            found = labels(kind, names[0], timeout=timeout)
            if found is None:
                return 3
            print(json.dumps(found, sort_keys=True))
            return 0
        if action == 'volumes':
            for name in volumes(prefix=options['prefix'], owner=options['owner'], label=options['label'], timeout=timeout):
                print(name)
            return 0
        if action == 'networks':
            for info in networks(prefix=options['prefix'], project=options['project'], timeout=timeout):
                print(info.get('Name', ''))
            return 0
        if action == 'network':
            if len(names) != 1:
                return _usage('network takes one name')
            print(json.dumps(network(names[0], timeout=timeout), sort_keys=True))
            return 0
        if action == 'label-args':
            # the `docker run` arguments a shell script needs to make its container this run's: one per line, for `mapfile -t`
            if not options['owner']:
                return _usage('label-args needs --owner')
            print('\n'.join(label_args(options['owner'], options['label'])))
            return 0
        if action == 'containers':
            for cid in container_ids(project=options['project'], name=names[0] if names else None, timeout=timeout):
                print(cid)
            return 0
    except Refused as error:
        print(f'docker_guard: {error}', file=sys.stderr)
        return 2
    except DockerError as error:
        print(f'docker_guard: {error}', file=sys.stderr)
        return 1
    except subprocess.TimeoutExpired as error:
        print(f'docker_guard: {" ".join(str(a) for a in (error.cmd or []))}: no answer within {error.timeout} s', file=sys.stderr)
        return 1
    except OSError as error:
        print(f'docker_guard: docker could not be run: {error}', file=sys.stderr)
        return 1
    return _usage(f'unknown action {action!r}')


def _usage(message=None):
    if message:
        print(f'docker_guard: {message}', file=sys.stderr)
    print('usage: docker_guard.py [--public] [--owner OWNER] [--label KEY] ACTION [KIND] NAME...   (see the module docstring)',
          file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main())
