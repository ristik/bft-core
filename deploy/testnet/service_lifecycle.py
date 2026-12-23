"""Rehearsal-only lifecycle checks for the generation's Compose services."""
import datetime
from contextvars import ContextVar
from pathlib import Path
import json
import subprocess
from dataclasses import asdict, dataclass

import compose_guard

active = ContextVar('rehearsal_lifecycle', default=None)


def compose_run(gen, *args, **kwargs):
    """Use the ordinary Compose guard; watch only the current rehearsal project."""
    watch = active.get()
    def run():
        return compose_guard.run(gen, *args, **kwargs)
    if watch is not None and Path(gen).resolve().name == watch.project:
        return watch.compose(args, run)
    return run()



@dataclass(frozen=True)
class Container:
    name: str
    service: str
    id: str
    started: str
    restarts: int
    status: str
    exit_code: int


# Inspect only lifecycle metadata. Never collect the container's environment,
# configuration, mount contents or healthcheck output.
INSPECT = ('{{json .Name}}\t{{json (index .Config.Labels "com.docker.compose.service")}}\t'
           '{{json .Id}}\t{{json .State.StartedAt}}\t{{json .RestartCount}}\t'
           '{{json .State.Status}}\t{{json .State.ExitCode}}')


def snapshot(project):
    ids = subprocess.run(
        ['docker', 'ps', '-aq', '--no-trunc', '--filter', f'label=com.docker.compose.project={project}',
         '--filter', 'label=com.docker.compose.oneoff=False'],
        check=True, capture_output=True, text=True, timeout=30).stdout.split()
    if not ids:
        return {}
    rows = subprocess.run(['docker', 'inspect', '--format', INSPECT, *ids],
                          check=True, capture_output=True, text=True, timeout=30).stdout.splitlines()
    result = {}
    for row in rows:
        name, service, ident, started, restarts, status, code = (json.loads(field) for field in row.split('\t'))
        c = Container(name.lstrip('/'), service, ident, started, restarts, status, code)
        if c.name in result or not service:
            raise RuntimeError(f'invalid service lifecycle readback of {project}: {c.name}')
        result[c.name] = c
    if {c.id for c in result.values()} != set(ids):
        raise RuntimeError(f'incomplete service lifecycle readback of {project}')
    return result


def violations(before, after, action=None, services=(), probe_ids=None):
    """Only the named targets may make the requested transition. Unexpected
    automatic restarts are failures even on a deliberately restarted service."""
    probe_ids = probe_ids or {}
    errors = []
    for name in sorted(before.keys() | after.keys()):
        old, new = before.get(name), after.get(name)
        service = (new or old).service
        allowed = action if service in services else None
        problem = None
        if new is None:
            if allowed not in ('remove', 'reset'):
                problem = 'container disappeared'
        elif new.id in probe_ids:
            if old and old.id != new.id and allowed != 'up':
                problem = 'control container replaced unexpectedly'
            elif not probe_ids[new.id] and (new.restarts or new.status not in ('running', 'exited')):
                problem = 'exit-only control restarted or entered an unexpected state'
        elif new.restarts:
            problem = f'unexpected automatic restart count {new.restarts}'
        elif allowed in ('up', 'start', 'restart'):
            if new.status != 'running':
                problem = 'service did not stay running after start'
            elif old and old.id != new.id and allowed != 'up':
                problem = 'container replaced during start/restart'
        elif allowed == 'stop':
            if new.status not in ('exited', 'created') or (old and (old.id, old.started) != (new.id, new.started)):
                problem = 'service did not stay stopped with its original identity'
        elif old is None:
            if new.status != 'running' and not (action == 'initial' and new.status == 'created'):
                problem = f'unexpected service state {new.status}'
        elif new != old:
            # Exit code/State change catches a stopped service as well as a
            # process that exited and started again between polls.
            problem = 'unexpected container identity, start time, restart count or state change'
        if problem:
            errors.append((new or old, problem))
    if action in ('up', 'start', 'restart'):
        for service in sorted(set(services) - {c.service for c in after.values()}):
            old = next((c for c in before.values() if c.service == service), None)
            missing = old or Container(service, service, '', '', 0, 'missing', -1)
            if not any(c.name == missing.name for c, _ in errors):
                errors.append((missing, 'requested service container is absent'))
    return errors


class Watch:
    def __init__(self, rehearsal):
        self.r = rehearsal
        # Construction is also used by offline fixture tests. Verify the
        # project when the first real stage takes its lifecycle snapshot.
        self.project = None
        self.previous = None
        # Only the deliberately failing container ID is exempt. The low-pid
        # control also expects automatic restarts; the root install control does not.
        self.probe_ids = {}
        self.next_probe = None
        self.failure_reported = False

    def check(self, label, action=None, services=()):
        if self.project is None:
            self.project = compose_guard.project_of(self.r.gen)
        current = snapshot(self.project)
        if self.previous is None:
            action = 'initial'
        errors = violations(self.previous or {}, current, action, services, self.probe_ids)
        with (self.r.evidence / 'service-lifecycle.jsonl').open('a') as out:
            out.write(json.dumps(dict(time=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                                      project=self.project, boundary=label, action=action,
                                      services=sorted(services), containers=[asdict(c) for c in current.values()],
                                      violations=[dict(container=asdict(c), reason=reason) for c, reason in errors])) + '\n')
        if errors:
            self.failure_reported = True
            self.r.rescan()
            for c, reason in errors:
                self.r.say(f'  unexpected lifecycle: {c.name} ({c.id}) {reason}; state={c.status}, exit code={c.exit_code}')
                try:
                    if not c.id:
                        raise OSError('container was not created')
                    logs = subprocess.run(['docker', 'logs', '--timestamps', '--tail', '30', c.id],
                                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30)
                    detail = logs.stdout
                except (OSError, subprocess.SubprocessError):
                    detail = '[container logs unavailable]'
                self.r.say(f'  last 30 log lines of {c.name}:\n' + self.r.scrub(detail, True))
            raise RuntimeError('unexpected service lifecycle: ' + ', '.join(f'{c.name}: {reason} (exit code {c.exit_code})' for c, reason in errors))
        self.previous = current

    def allow_next_probe(self, service, *, automatic_restarts=False):
        if self.next_probe is not None:
            raise RuntimeError('the previous intentional failure control has not started')
        self.next_probe = (service, automatic_restarts)

    def transition(self, action, services, operation):
        """Check everyone before the command and after it. An explicit stop
        changes the expected state until the matching start; permission is
        consumed here rather than lasting for the rest of the stage."""
        if not services:
            raise RuntimeError(f'rehearsal {action} must name its services')
        self.check(f'before {action}')
        result = operation()
        if getattr(result, 'returncode', 0) == 0:
            # The intentional failure controls cover only the exact container
            # created by their named up. A normal recreation consumes the exception.
            if action == 'up':
                for c in self.previous.values():
                    if c.service in services:
                        self.probe_ids.pop(c.id, None)
                if self.next_probe and self.next_probe[0] in services:
                    service, automatic_restarts = self.next_probe
                    actual = snapshot(self.project)
                    matches = [c for c in actual.values() if c.service == service]
                    if len(matches) != 1:
                        raise RuntimeError(f'expect one container for deliberate control {service}')
                    self.probe_ids[matches[0].id] = automatic_restarts
                    self.next_probe = None
            self.check(f'after {action}', action, services)
        return result

    def compose(self, args, operation):
        if not args or args[0] not in ('stop', 'kill', 'start', 'restart', 'up', 'rm'):
            return operation()
        action = {'kill': 'stop', 'rm': 'remove'}.get(args[0], args[0])
        # These are the value-taking options used by lifecycle operations.
        # All other options are flags; service names are positional.
        services = []
        skip = False
        for arg in args[1:]:
            if skip:
                skip = False
            elif arg in ('-t', '--timeout', '-s', '--signal'):
                skip = True
            elif not arg.startswith('-'):
                services.append(arg)
        return self.transition(action, services, operation)

    def reset(self, operation, new):
        self.check('before reset')
        services = {c.service for c in self.previous.values()}
        result = operation()
        self.check('old project removed by reset', 'reset', services)
        if self.previous:
            raise RuntimeError(f'reset left service containers in {self.project}')
        self.project = compose_guard.project_of(new)
        self.previous = None
        return result

    def finish(self):
        self.check('end of rehearsal')
        if self.probe_ids or self.next_probe:
            raise RuntimeError('rehearsal left an intentional failure control without restoring the service')
