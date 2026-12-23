#!/usr/bin/env python3
"""Run-scoped lifecycle checks for the Linux CI lane's native services.

A small supervisor owns each wait(), even when the shell that launched a
node exits. Records contain only identity, the log path, signals and status.
The lane's existing ownership checks still decide which PIDs may be stopped.
"""
import fcntl
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import time
import uuid


def write_json(path, value):
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(value) + '\n')
    temporary.replace(path)


def read_json(path):
    return json.loads(path.read_text())


def process(pid):
    """Linux proc stat: state and field 22 (start ticks since boot)."""
    try:
        fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
        return fields[0], fields[19]
    except (FileNotFoundError, ProcessLookupError):
        return None, None


def same_process(pid, expected_start):
    state, start = process(pid)
    return state not in (None, 'Z', 'X') and start == expected_start


def alive(record):
    return same_process(record['pid'], record['start'])


def expected_exit(record, status):
    signals = record['signals']
    return bool(signals) and (status == 0 or -status in signals or status - 128 in signals)


def pid_at(path):
    try:
        return int(Path(path).read_text().strip())
    except (FileNotFoundError, ValueError):
        return None


def tail(stream, start=0):
    stream.seek(max(start, stream.seek(0, os.SEEK_END) - 65536))
    return '\n'.join(stream.read().decode(errors='replace').splitlines()[-30:])


def log_tail(path):
    try:
        with Path(path).open('rb') as stream:
            return tail(stream)
    except OSError as error:
        return f'(log unavailable: {error})'


class Watch:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)

    def lock(self):
        stream = (self.directory / 'lock').open('a')
        fcntl.flock(stream, fcntl.LOCK_EX)
        return stream

    def records(self):
        return [(p.parent, read_json(p)) for p in sorted(self.directory.glob('*/start.json'))]

    def error(self, message):
        with (self.directory / 'errors.log').open('a') as stream:
            print(message, file=stream)
        print(f'lane lifecycle: {message}', file=sys.stderr)

    def failure(self, path, record, reason):
        saved = path / 'failure.log'
        if not saved.exists():
            # The supervisor may be reaping the child right now. It does not
            # need the inventory lock to publish its exit status.
            for _ in range(80):
                if (path / 'exit.json').exists() or alive(record):
                    break
                time.sleep(.025)
            result = read_json(path / 'exit.json') if (path / 'exit.json').exists() else None
            status = result['status'] if result else 'unavailable'
            tail = result['tail'] if result else log_tail(record['log'])
            message = f"{record['pidfile']}: pid {record['pid']} start {record['start']}: {reason}; exit code {status}"
            saved.write_text(f'{message}\nlast 30 log lines:\n{tail}\n')
        # Tails go into the CI evidence pack, which is scanned for secrets.
        # Do not echo them to the unscanned workflow console.
        print(f'lane lifecycle: {saved.read_text().splitlines()[0]} (see {saved})', file=sys.stderr)

    def check(self, final=False):
        errors = self.directory / 'errors.log'
        good = not errors.exists()
        if final and not good:
            print(errors.read_text(), file=sys.stderr, end='')
        shutdown_deadline = time.monotonic() + 120 if final else None
        for path, record in self.records():
            if (path / 'failure.log').exists():
                if final:
                    print(f'lane lifecycle: {(path / "failure.log").read_text().splitlines()[0]} (see {path / "failure.log"})', file=sys.stderr)
                good = False
                continue
            result = path / 'exit.json'
            if record['signals']:
                if final:
                    while not result.exists() and time.monotonic() < shutdown_deadline:
                        time.sleep(.05)
                if result.exists():
                    status = read_json(result)['status']
                    if not expected_exit(record, status):
                        self.failure(path, record, 'crashed during planned stop')
                        good = False
                elif final:
                    self.failure(path, record, 'planned stop did not report an exit')
                    good = False
            elif result.exists() or not alive(record) or pid_at(record['pidfile']) != record['pid']:
                self.failure(path, record, 'unexpected exit or replacement')
                good = False
            elif not same_process(record['supervisor'], record['supervisor_start']):
                self.failure(path, record, 'exit supervisor disappeared')
                good = False
        return good

    def start(self, pidfile, log, mode, command):
        """Wait for the supervisor to publish the *child's* PID and start.

        The supervisor receives argv over a pipe, never in its own command
        line: the lane's ownership sweeps must see only the actual node.
        """
        read_fd, ready_fd = os.pipe()
        runner = subprocess.Popen(
            [sys.executable, __file__, 'supervise', pidfile, log, mode, str(ready_fd)],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            pass_fds=(ready_fd,),
        )
        os.close(ready_fd)
        with runner.stdin:
            runner.stdin.write(json.dumps(command).encode())
        with os.fdopen(read_fd, 'rb') as ready:
            if not select.select([ready], [], [], 15)[0]:
                self.error(f'{pidfile}: supervisor did not register a process within 15 s')
                return False
            answer = ready.read().decode().strip()
        if answer != 'ok':
            self.error(f'{pidfile}: {answer or "supervisor exited before recording PID"}')
            return False
        return True

    def supervise(self, pidfile, log, mode, fd):
        command = json.load(sys.stdin)
        path = self.directory / uuid.uuid4().hex
        child = None
        output = None
        try:
            with self.lock():
                if not self.check():
                    raise RuntimeError('previous lifecycle failure; refusing a new start')
                for other, record in self.records():
                    if record['pidfile'] == pidfile:
                        if not record['signals'] or alive(record):
                            self.failure(other, record, 'new start without a completed planned stop')
                            raise RuntimeError('previous generation of this service was not stopped')
                        deadline = time.monotonic() + 2
                        while not (other / 'exit.json').exists() and time.monotonic() < deadline:
                            time.sleep(.025)
                        if not (other / 'exit.json').exists() or not self.check():
                            self.failure(other, record, 'previous generation did not complete its planned stop')
                            raise RuntimeError('previous generation did not report a successful exit')
                path.mkdir()
                try:
                    # Preserve the log's open file even if a restore unlinks
                    # its old home before the supervisor writes the exit.
                    output = open(log, mode + '+b')
                    log_start = output.seek(0, os.SEEK_END)
                    child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT)
                except OSError as error:
                    raise RuntimeError(f'could not start process (exit code 127): {error}') from error
                _, start = process(child.pid)
                record = {'pidfile': pidfile, 'log': log, 'pid': child.pid, 'start': start, 'signals': [],
                          'supervisor': os.getpid(), 'supervisor_start': process(os.getpid())[1]}
                write_json(path / 'start.json', record)
                Path(pidfile).write_text(f'{child.pid}\n')
            os.write(fd, b'ok\n')
        except Exception as error:
            if child is not None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                if (path / 'start.json').exists():
                    write_json(path / 'exit.json', {'status': child.returncode, 'tail': tail(output, log_start)})
            if output is not None:
                output.close()
            os.write(fd, str(error).encode())
            return
        finally:
            os.close(fd)
        status = child.wait()
        with output:
            record = read_json(path / 'start.json')
            # Keep the actual crash tail, not every normal service shutdown.
            # Publication of the status never needs the inventory lock.
            write_json(path / 'exit.json', {'status': status, 'tail': '' if expected_exit(record, status) else tail(output, log_start)})

    def stop(self, target, sig, by_pid=False):
        """Check before signing off a stop; send only to the same PID instance."""
        good = self.check()
        if by_pid:
            matches = [(p, r) for p, r in self.records() if r['pid'] == int(target)]
            # A PID may have been reused by a later registered generation.
            # Never signal a different start time with an old record.
            matching_live = [(p, r) for p, r in matches if alive(r)]
            if matching_live:
                matches = matching_live
        else:
            matches = [(p, r) for p, r in self.records() if r['pidfile'] == target and not r['signals']]
        for path, record in matches:
            if not alive(record) or (not by_pid and pid_at(target) != record['pid']):
                if not record['signals']:
                    self.failure(path, record, 'process changed before planned stop')
                    return 1
                return 0 if good else 1
            try:
                # The pidfd prevents a reused PID from receiving our signal.
                fd = os.pidfd_open(record['pid'])
                try:
                    if not alive(record):
                        raise ProcessLookupError('pid changed before signal')
                    signal.pidfd_send_signal(fd, sig)
                finally:
                    os.close(fd)
            except ProcessLookupError:
                self.failure(path, record, 'exited before planned signal')
                return 1
            record['signals'].append(sig)
            write_json(path / 'start.json', record)
            return 0 if good else 1
        if by_pid:
            return 3  # a pre-existing, untracked process; the caller checks ownership
        self.error(f'{target}: no live registered generation for planned stop')
        return 1

    def mongo(self, action, name, owner, created=None):
        # Use the existing ownership boundary, then inspect only the exact
        # container identity and lifecycle fields, never its configuration.
        sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'deploy/testnet'))
        import docker_guard
        identity = None
        actual = None
        saved = self.directory / 'mongo.json'
        try:
            identity = docker_guard.owned('container', name, owner=owner, timeout=15)
            fmt = ('{"id":{{json .Id}},"start":{{json .State.StartedAt}},'
                   '"restarts":{{json .RestartCount}},"state":{{json .State.Status}},"exit":{{json .State.ExitCode}}}')
            result = docker_guard.call('container', 'inspect', '--format', fmt, identity, timeout=15)
            actual = json.loads(result.stdout)
            if action == 'mongo-start':
                if saved.exists() or actual['id'] != created or actual['state'] != 'running' or actual['restarts'] != 0:
                    raise RuntimeError('unexpected MongoDB state at creation')
                write_json(saved, actual)
                return True
            previous = read_json(saved)
            if actual != previous:
                raise RuntimeError(f'MongoDB changed since its start: was {previous}')
            return True
        except Exception as error:
            status = actual['exit'] if actual else 'unavailable'
            message = f'{name}: MongoDB unexpected lifecycle: {error}; observed {actual}; exit code {status}'
            tail = '(logs unavailable)'
            if identity:
                try:
                    logs = docker_guard.call('logs', '--tail', '30', identity, check=False, timeout=15)
                    tail = logs.stdout + logs.stderr
                except Exception:
                    pass
            with (self.directory / 'mongo-failure.log').open('a') as failure:
                failure.write(f'{message}\nlast 30 log lines:\n{tail}\n')
            print(f'lane lifecycle: {message} (see mongo-failure.log)', file=sys.stderr)
            return False


def main(args):
    watch = Watch(os.environ['LANE_LIFECYCLE_DIR'])
    action, *rest = args
    if action == 'start':
        pidfile, log, mode, *command = rest
        return 0 if watch.start(str(Path(pidfile).absolute()), str(Path(log).absolute()), mode, command) else 1
    if action == 'supervise':
        pidfile, log, mode, fd = rest
        watch.supervise(pidfile, log, mode, int(fd))
        return 0
    with watch.lock():
        if action in ('check', 'final'):
            if action == 'final' and rest == ['require-starts'] and not watch.records():
                watch.error('successful lane has no native process registrations')
            return 0 if watch.check(action == 'final') else 1
        if action in ('stop', 'signal-pid'):
            target, name = rest
            by_pid = action == 'signal-pid'
            return watch.stop(target if by_pid else str(Path(target).absolute()), int(getattr(signal, f'SIG{name}')), by_pid)
        if action in ('mongo-start', 'mongo-check'):
            return 0 if watch.mongo(action, *rest) else 1
    raise ValueError(f'unknown lane lifecycle action {action}')


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
