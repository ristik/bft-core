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


class FakeRehearsal(rehearse.Rehearsal):
    def __init__(self, directory):
        self.gen = Path(directory)/'tn-test'
        self.evidence = Path(directory)
        self.log = io.StringIO()
        self.results = []
        self.messages = []

    def rescan(self):
        pass

    def say(self, text):
        self.messages.append(text)

    def scrub(self, text, patterns=False):
        if patterns:
            return '\n'.join(rehearse.redact_log(text, ('test-secret',))[0])
        return text.replace('test-secret', '[redacted]')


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
            watch = life.Watch(FakeRehearsal(td))
            with patch.object(life.compose_guard, 'project_of', return_value='tn-test'), patch.object(life, 'snapshot', side_effect=[
                self.before, self.before, state(self.agg, old),
                state(self.agg, old), state(self.agg, started), state(self.agg, stopped_again),
            ]), patch.object(life.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, 'last line', None)):
                watch.check('initial')
                watch.compose(('stop', 'root1'), lambda: None)
                watch.compose(('start', 'root1'), lambda: None)
                with self.assertRaisesRegex(RuntimeError, 'root1.*exit code 1'):
                    watch.check('after stage')

    def test_disappeared_container(self):
        errors = life.violations(self.before, state(self.root))
        self.assertEqual([(c.name, reason) for c, reason in errors],
                         [(self.agg.name, 'container disappeared')])

    def test_final_check_rejects_a_restart_after_the_last_stage(self):
        with tempfile.TemporaryDirectory() as td:
            watch = life.Watch(FakeRehearsal(td))
            restarted = dataclasses.replace(self.agg, restarts=1, started='after')
            with patch.object(life.compose_guard, 'project_of', return_value='tn-test'), \
                    patch.object(life, 'snapshot', side_effect=[self.before, state(restarted, self.root)]), \
                    patch.object(life.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, '', None)):
                watch.check('last stage')
                with self.assertRaisesRegex(RuntimeError, 'aggregator.*restart count 1'):
                    watch.finish()

    def test_reset_refuses_leftover_containers(self):
        with tempfile.TemporaryDirectory() as td:
            watch = life.Watch(FakeRehearsal(td))
            with patch.object(life.compose_guard, 'project_of', return_value='tn-test'), \
                    patch.object(life, 'snapshot', return_value=self.before):
                watch.check('initial')
                with self.assertRaisesRegex(RuntimeError, 'reset left service containers'):
                    watch.reset(lambda: None, Path(td)/'tn-new')

    def test_failure_controls_are_exact_and_consumed_on_recreation(self):
        probe = dataclasses.replace(self.root, id='probe-id', started='probe start', status='restarting', restarts=1, exit_code=1)
        other = dataclasses.replace(self.agg, restarts=1)
        uncontrolled = dataclasses.replace(probe, id='uncontrolled-id')
        self.assertEqual([c.name for c, _ in life.violations(state(self.agg, probe), state(other, probe),
                                                             probe_ids={probe.id: True})], [self.agg.name])
        self.assertTrue(life.violations(state(self.agg, probe), state(self.agg, uncontrolled),
                                        probe_ids={probe.id: True}))
        with tempfile.TemporaryDirectory() as td:
            watch = life.Watch(FakeRehearsal(td))
            current = self.before
            def install(c):
                nonlocal current
                current = state(self.agg, c)
            normal = dataclasses.replace(self.root, id='normal-id', started='normal start')
            with patch.object(life.compose_guard, 'project_of', return_value='tn-test'), \
                    patch.object(life, 'snapshot', side_effect=lambda _: current), \
                    patch.object(life.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, '', None)):
                watch.check('initial')
                watch.allow_next_probe('root1', automatic_restarts=True)
                watch.transition('up', ['root1'], lambda: install(probe))
                self.assertEqual(watch.probe_ids, {probe.id: True})
                watch.check('low-pid control')
                with self.assertRaisesRegex(RuntimeError, 'intentional failure control'):
                    watch.finish()
                watch.transition('up', ['root1'], lambda: install(normal))
                self.assertEqual(watch.probe_ids, {})
                watch.finish()
                install(dataclasses.replace(normal, restarts=1))
                with self.assertRaisesRegex(RuntimeError, 'root1.*restart count 1'):
                    watch.finish()

    def test_exit_only_control_cannot_restart_automatically(self):
        probe = dataclasses.replace(self.root, id='probe-id', started='probe start', status='exited', exit_code=1)
        self.assertEqual(life.violations(self.before, state(self.agg, probe), 'up', ['root1'],
                                         probe_ids={probe.id: False}), [])
        restarted = dataclasses.replace(probe, status='running', restarts=1)
        self.assertTrue(life.violations(state(self.agg, probe), state(self.agg, restarted),
                                        probe_ids={probe.id: False}))

    def test_late_joiner_only_arms_the_refusal_probe(self):
        import vr_late_joiner
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as td:
            override = Path(td)/'override.json'
            override.write_text(json.dumps({'services': {'root5': {'entrypoint': ['ubft', 'root-node', 'run'],
                                                                  'restart': 'unless-stopped'}}}))
            watch, rec = Mock(), Mock()
            token = life.active.set(watch)
            try:
                vr_late_joiner.install_joiner_root(rec, 5, override, 3, probe=True)
                watch.allow_next_probe.assert_called_once_with('root5')
                self.assertEqual(json.loads(override.read_text())['services']['root5']['restart'], 'no')
                vr_late_joiner.install_joiner_root(rec, 5, override, None)
                watch.allow_next_probe.assert_called_once_with('root5')
                self.assertEqual(json.loads(override.read_text())['services']['root5']['restart'], 'unless-stopped')
            finally:
                life.active.reset(token)

    def test_stage_fails_and_preserves_a_scrubbed_log_tail(self):
        exited = dataclasses.replace(self.agg, status='exited', exit_code=17)
        with tempfile.TemporaryDirectory() as td:
            r = FakeRehearsal(td)
            r.lifecycle = life.Watch(r)
            with patch.object(life.compose_guard, 'project_of', return_value='tn-test'), patch.object(life, 'snapshot', side_effect=[self.before, state(exited, self.root)]):
                with patch.object(life.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, 'test-secret\nauthorization: hidden-tail\nlast line\n', None)) as run:
                    with self.assertRaisesRegex(RuntimeError, 'aggregator.*exit code 17'):
                        r.stage('observe', lambda: None)
                self.assertIn('--tail', run.call_args.args[0])
                self.assertIn('30', run.call_args.args[0])
            self.assertEqual(r.results[0][:2], ('observe', 'FAIL'))
            self.assertIn('last line', '\n'.join(r.messages))
            self.assertNotIn('test-secret', '\n'.join(r.messages))
            self.assertNotIn('hidden-tail', '\n'.join(r.messages))
            self.assertIn(rehearse.WITHHELD_LINE, '\n'.join(r.messages))
            rows = [json.loads(line) for line in (r.evidence/'service-lifecycle.jsonl').read_text().splitlines()]
            self.assertEqual(rows[-1]['violations'][0]['container']['exit_code'], 17)


if __name__ == '__main__':
    unittest.main()
