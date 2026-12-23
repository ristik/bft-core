"""Chain-free checks using real native processes and a scoped inspect fixture."""
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
GUARD = HERE / 'lane-process-watch.py'
HELPER = HERE.parents[1] / 'helper.sh'
spec = importlib.util.spec_from_file_location('lane_process_watch', GUARD)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


@unittest.skipUnless(sys.platform == 'linux', 'CI process start time and pidfd use Linux')
class NativeLifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.inventory = self.root / 'watch'
        self.pidfile = self.root / 'root1.pid'
        self.log = self.root / 'root1.log'
        self.env = dict(os.environ, LANE_LIFECYCLE_DIR=str(self.inventory), LANE_LIFECYCLE_GUARD=str(GUARD))
        self.addCleanup(self.stop_remaining)

    def run_guard(self, *args, want=0):
        run = subprocess.run([sys.executable, GUARD, *map(str, args)], env=self.env,
                             capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, want, run.stdout + run.stderr)
        return run

    def start(self, code='import time; time.sleep(60)'):
        run = subprocess.run(['bash', '-c', 'source "$1"; shift; lane_start "$@"', 'fixture', HELPER,
                              self.pidfile, self.log, 'w', sys.executable, '-c', code], cwd=self.root, env=self.env,
                             capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        return int(self.pidfile.read_text())

    def stop(self, want=0, pattern='python'):
        run = subprocess.run(['bash', '-c', 'source "$1"; stop_pidfile "$2" "$3" TERM', 'fixture', HELPER, self.pidfile, pattern],
                             cwd=self.root, env=self.env, capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, want, run.stdout + run.stderr)
        self.assertFalse(self.pidfile.exists())

    def exits(self, count):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if len(list(self.inventory.glob('*/exit.json'))) == count:
                return
            time.sleep(.025)
        self.fail(f'did not get {count} exit records')

    def stop_remaining(self):
        # A failed fixture may leave its own child alive. Never act on a
        # stale PID or any process outside this fixture's inventory.
        for start in self.inventory.glob('*/start.json'):
            record = json.loads(start.read_text())
            if guard.alive(record):
                fd = os.pidfd_open(record['pid'])
                try:
                    if guard.alive(record):
                        signal.pidfd_send_signal(fd, signal.SIGKILL)
                finally:
                    os.close(fd)
        count = len(list(self.inventory.glob('*/start.json')))
        self.exits(count)

    def test_unexpected_exit_fails_with_status_and_tail(self):
        self.start('print("fixture died", flush=True); raise SystemExit(7)')
        self.exits(1)
        self.log.unlink()  # a later restore may remove the old home
        self.run_guard('check', want=1)
        failure = next(self.inventory.glob('*/failure.log')).read_text()
        self.assertIn('root1.pid', failure)
        self.assertIn('exit code 7', failure)
        self.assertIn('fixture died', failure)
        # Removing the PID file or asking for another generation cannot
        # erase the observed failure from the final result.
        self.stop(want=1)
        self.run_guard('final', want=1)
        self.run_guard('start', self.pidfile, self.log, 'w', sys.executable, '-c', 'pass', want=1)

    def test_successful_lane_requires_registration(self):
        self.run_guard('final')
        self.run_guard('final', 'require-starts', want=1)

    def test_planned_restart_passes(self):
        first = self.start()
        identity = (first, guard.process(first)[1])
        self.run_guard('check')
        self.stop()
        self.exits(1)
        second = self.start()
        self.assertNotEqual(identity, (second, guard.process(second)[1]))
        self.run_guard('check')
        self.stop()
        self.exits(2)
        self.run_guard('final')

    def test_supervisor_does_not_match_node_ownership_sweep(self):
        pattern = 'ubft root-node run'
        run = subprocess.run(['bash', '-c', 'source "$1"; shift; lane_start "$@"', 'fixture', HELPER,
                              self.pidfile, self.log, 'w', 'bash', '-c', f'exec -a "{pattern}" sleep 60'],
                             cwd=self.root, env=self.env, capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, 0, run.stderr)
        record = json.loads(next(self.inventory.glob('*/start.json')).read_text())
        # A cleanup's existing command-pattern sweep must not kill the
        # supervisor in place of its actual root process.
        for pid, contains in ((record['pid'], True), (record['supervisor'], False)):
            cmdline = Path(f'/proc/{pid}/cmdline').read_bytes().replace(b'\0', b' ').decode()
            self.assertEqual(pattern in cmdline, contains)
        self.stop(pattern=pattern)
        self.exits(1)
        self.run_guard('final')

    def test_new_process_crashing_during_restart_is_red(self):
        self.start()
        self.stop()
        self.exits(1)
        self.start('print("restart crashed", flush=True); raise SystemExit(8)')
        self.exits(2)
        self.stop(want=1)
        self.run_guard('final', want=1)
        failure = next(self.inventory.glob('*/failure.log')).read_text()
        self.assertIn('exit code 8', failure)
        self.assertIn('restart crashed', failure)

    def test_crash_in_the_old_process_while_stopping_is_red(self):
        self.start('import signal, time; signal.signal(signal.SIGTERM, lambda *_: exit(9)); print("ready", flush=True); time.sleep(60)')
        deadline = time.monotonic() + 5
        while 'ready' not in self.log.read_text() and time.monotonic() < deadline:
            time.sleep(.025)
        self.assertIn('ready', self.log.read_text())
        self.stop()
        self.exits(1)
        self.run_guard('final', want=1)
        failure = next(self.inventory.glob('*/failure.log')).read_text()
        self.assertIn('crashed during planned stop', failure)
        self.assertIn('exit code 9', failure)

    def test_pid_replacement_is_not_signalled(self):
        original = self.start()
        with subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], cwd=self.root) as other:
            try:
                self.pidfile.write_text(f'{other.pid}\n')
                self.stop(want=1)
                self.assertIsNone(other.poll())
                self.assertTrue(guard.alive({'pid': original, 'start': guard.process(original)[1]}))
                self.run_guard('final', want=1)
            finally:
                other.terminate()

    def test_same_pid_with_wrong_start_time_is_not_signalled(self):
        pid = self.start()
        record_path = next(self.inventory.glob('*/start.json'))
        record = json.loads(record_path.read_text())
        try:
            guard.write_json(record_path, dict(record, start='different start time'))
            self.stop(want=1)
            self.assertTrue(guard.alive(record))
            self.assertTrue((record_path.parent / 'failure.log').exists())
        finally:
            guard.write_json(record_path, record)


class MongoLifecycle(unittest.TestCase):
    @unittest.skipUnless(sys.platform == 'linux', 'the lane claim helper uses Linux flock')
    def test_teardown_refuses_a_lost_claim_without_docker_calls(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inventory, log, bin_dir = [root / name for name in ('watch', 'mongo', 'bin')]
            for path in (inventory, log, bin_dir):
                path.mkdir()
            (inventory / 'mongo.json').write_text('{}\n')
            docker = bin_dir / 'docker'
            docker.write_text('#!/bin/sh\ntouch "$DOCKER_CALLED"\nexit 99\n')
            docker.chmod(0o755)
            env = dict(os.environ, PATH=f'{bin_dir}:{os.environ["PATH"]}', LANE_LIFECYCLE_DIR=str(inventory),
                       CI_MONGO_NAME='lane-mongo-fixture', CLAIM_ID='fixture', DOCKER_CALLED=str(root / 'docker-called'))
            run = subprocess.run(['bash', HERE / 'mongo-up.sh', 'down', log], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
            self.assertFalse((root / 'docker-called').exists())
            self.assertIn('original claim', (inventory / 'mongo-failure.log').read_text())

    def test_scoped_inspect_detects_restart(self):
        sys.path.insert(0, str(HERE.parents[1] / 'deploy/testnet'))
        import docker_guard
        state = {'id': 'id', 'start': 'start', 'restarts': 0, 'state': 'running', 'exit': 0}

        def call(*args, **kwargs):
            if args[0] == 'logs':
                self.assertEqual(args, ('logs', '--tail', '30', 'id'))
                return subprocess.CompletedProcess(args, 0, 'mongo restarted\n', '')
            self.assertEqual(args[:3], ('container', 'inspect', '--format'))
            self.assertNotIn('.Config', args[3])
            self.assertEqual(args[4], 'id')
            return subprocess.CompletedProcess(args, 0, json.dumps(state), '')

        with tempfile.TemporaryDirectory() as tmp:
            watch = guard.Watch(tmp)
            with patch.object(docker_guard, 'owned', return_value='id') as owned, patch.object(docker_guard, 'call', side_effect=call):
                self.assertTrue(watch.mongo('mongo-start', 'lane-mongo-test', 'own', 'id'))
                self.assertTrue(watch.mongo('mongo-check', 'lane-mongo-test', 'own'))
                state.update(start='second', restarts=1)
                self.assertFalse(watch.mongo('mongo-check', 'lane-mongo-test', 'own'))
                owned.assert_called_with('container', 'lane-mongo-test', owner='own', timeout=15)
                report = (Path(tmp) / 'mongo-failure.log').read_text()
                self.assertIn('exit code 0', report)
                self.assertIn('mongo restarted', report)

    def test_foreign_mongo_container_is_not_inspected_or_logged(self):
        sys.path.insert(0, str(HERE.parents[1] / 'deploy/testnet'))
        import docker_guard
        with tempfile.TemporaryDirectory() as tmp:
            watch = guard.Watch(tmp)
            with patch.object(docker_guard, 'owned', side_effect=docker_guard.Refused('foreign container')), patch.object(docker_guard, 'call') as call:
                self.assertFalse(watch.mongo('mongo-check', 'lane-mongo-test', 'own'))
                call.assert_not_called()
                self.assertIn('exit code unavailable', (Path(tmp) / 'mongo-failure.log').read_text())


if __name__ == '__main__':
    unittest.main()
