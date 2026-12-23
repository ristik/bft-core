import dataclasses
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import rehearse
import service_lifecycle as life


def container(service, **changes):
    return dataclasses.replace(life.Container(
        name=f'tn-test-{service}-1', service=service, id=f'id-{service}',
        started='before', restarts=0, status='running', exit_code=0), **changes)


def state(*containers):
    return {c.name: c for c in containers}


class LifecycleTest(unittest.TestCase):
    def setUp(self):
        self.agg, self.root = container('aggregator'), container('root1')
        self.before = state(self.agg, self.root)

    def test_unexpected_restart(self):
        restarted = dataclasses.replace(self.agg, restarts=1, started='after')
        for action, services in ((None, []), ('up', ['aggregator']), ('restart', ['root1'])):
            with self.subTest(action=action):
                errors = life.violations(self.before, state(restarted, self.root), action, services)
                self.assertEqual([c.name for c, _ in errors], [self.agg.name])

    def test_allowed_restart_is_explicit_and_does_not_cover_another_service(self):
        restarted = dataclasses.replace(self.root, started='after')
        self.assertEqual(life.violations(self.before, state(self.agg, restarted), 'restart', ['root1']), [])
        self.assertTrue(life.violations(self.before, state(self.agg, restarted)))
        bad_agg = dataclasses.replace(self.agg, started='after')
        self.assertEqual([c.name for c, _ in life.violations(self.before, state(bad_agg, restarted),
                                                             'restart', ['root1'])], [self.agg.name])

    def test_exited_container(self):
        exited = dataclasses.replace(self.agg, status='exited', exit_code=1)
        self.assertTrue(life.violations(self.before, state(exited, self.root)))
        self.assertEqual(life.violations(self.before, state(exited, self.root), 'stop', ['aggregator']), [])
        self.assertEqual(life.violations(state(exited, self.root), state(exited, self.root)), [])
        self.assertTrue(life.violations(self.before, state(exited, self.root), 'up', ['aggregator']))
        self.assertTrue(life.violations({}, state(exited)))

    def test_recreated_container(self):
        replacement = dataclasses.replace(self.root, id='new-id', started='after')
        self.assertEqual(life.violations(self.before, state(self.agg, replacement), 'up', ['root1']), [])
        self.assertTrue(life.violations(self.before, state(self.agg, replacement)))
        self.assertTrue(life.violations(self.before, state(self.agg, replacement), 'start', ['root1']))
        self.assertTrue(life.violations(self.before, state(self.agg), 'up', ['root1']))
        self.assertTrue(life.violations({}, {}, 'up', ['root1']))

    def test_snapshot_reads_only_owned_service_lifecycle_fields(self):
        fields = [self.agg.name, self.agg.service, self.agg.id, self.agg.started, 0, 'running', 0]
        with patch.object(life.subprocess, 'run', side_effect=[
            subprocess.CompletedProcess([], 0, self.agg.id+'\n', ''),
            subprocess.CompletedProcess([], 0, '\t'.join(map(json.dumps, fields))+'\n', ''),
        ]) as run:
            self.assertEqual(life.snapshot('tn-test'), state(self.agg))
        self.assertIn('label=com.docker.compose.project=tn-test', run.call_args_list[0].args[0])
        self.assertIn('label=com.docker.compose.oneoff=False', run.call_args_list[0].args[0])
        self.assertNotIn('.Config.Env', life.INSPECT)

    def test_transition_consumes_the_exception_before_next_boundary(self):
        old = dataclasses.replace(self.root, status='exited', exit_code=143)
        started = dataclasses.replace(self.root, started='new start')
        stopped_again = dataclasses.replace(started, status='exited', exit_code=1)
        with tempfile.TemporaryDirectory() as td:
            class Fake:
                gen = Path(td)/'tn-test'
                evidence = Path(td)
                def rescan(self):
                    pass
                def say(self, text):
                    pass
                def scrub(self, text, patterns=False):
                    return text
            with patch.object(life.compose_guard, 'project_of', return_value='tn-test'):
                watch = life.Watch(Fake())
            with patch.object(life, 'snapshot', side_effect=[
                self.before, self.before, state(self.agg, old),
                state(self.agg, old), state(self.agg, started), state(self.agg, stopped_again),
            ]), patch.object(life.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, 'last line', None)):
                watch.check('initial')
                watch.compose(('stop', 'root1'), lambda: None)
                watch.compose(('start', 'root1'), lambda: None)
                with self.assertRaisesRegex(RuntimeError, 'root1.*exit code 1'):
                    watch.check('after stage')

    def test_stage_fails_and_preserves_a_scrubbed_log_tail(self):
        exited = dataclasses.replace(self.agg, status='exited', exit_code=17)
        with tempfile.TemporaryDirectory() as td:
            class Fake(rehearse.Rehearsal):
                def __init__(self):
                    self.gen = Path(td)/'tn-test'
                    self.evidence = Path(td)
                    self.log = io.StringIO()
                    self.results = []
                    self.messages = []
                def rescan(self):
                    pass
                def say(self, text):
                    self.messages.append(text)
                def scrub(self, text, patterns=False):
                    return text.replace('test-secret', '[redacted]')
            r = Fake()
            with patch.object(life.compose_guard, 'project_of', return_value='tn-test'):
                r.lifecycle = life.Watch(r)
            with patch.object(life, 'snapshot', side_effect=[self.before, state(exited, self.root)]):
                with patch.object(life.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, 'test-secret\nlast line\n', None)) as run:
                    with self.assertRaisesRegex(RuntimeError, 'aggregator.*exit code 17'):
                        r.stage('observe', lambda: None)
                self.assertIn('--tail', run.call_args.args[0])
                self.assertIn('30', run.call_args.args[0])
            self.assertEqual(r.results[0][:2], ('observe', 'FAIL'))
            self.assertIn('last line', '\n'.join(r.messages))
            self.assertNotIn('test-secret', '\n'.join(r.messages))
            rows = [json.loads(line) for line in (r.evidence/'service-lifecycle.jsonl').read_text().splitlines()]
            self.assertEqual(rows[-1]['violations'][0]['container']['exit_code'], 17)


if __name__ == '__main__':
    unittest.main()
