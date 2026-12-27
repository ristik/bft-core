"""Exercise the real project guard against temporary Compose files without a daemon."""
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from unittest.mock import Mock, patch

import backup
import compose_guard
import handoff_ops
import observe
import pos_sample

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'bridge/nb2'))
import deploy_nb2
import deploy_bridge
import publish_admission


class PublicTools(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.object(compose_guard, 'root', return_value=self.root))
        node = {'entrypoint': ['--rpc-server-address', 'localhost:8002']}
        self.public = self.root / 'tn-public-fixture'
        self.private = self.root / 'tn-private-fixture'
        for gen in (self.public, self.private):
            gen.mkdir()
            (gen / 'compose.yaml').write_text(json.dumps({'name': gen.name, 'services': {
                'rpc': {'image': 'fixture'}, 'pod1': {}, 'root1': node, 'shard1': node, 'authority1': {}}}))

    def test_refusal_precedes_writes_and_docker(self):
        out = self.root / 'output'
        commands = [
            (deploy_nb2, [], ['--nb2-evidence', 'missing']),
            (publish_admission, [], ['release', 'calibration', str(out)]),
            (observe, [], ['--out', str(out)]),
            (pos_sample, [], ['--out', str(out)]),
            (handoff_ops, ['propose'], ['--ubft', 'ubft', '--next-trust-base', 'next']),
            (handoff_ops, ['abort'], ['--', '--old-epoch', '1']),
            (backup, ['backup'], [str(out)]),
            (backup, ['restore'], [str(out), '--live-generation']),
        ]
        with patch('compose_guard.subprocess.run') as run:
            for module, prefix, tail in commands:
                for gen, flags, reason in ((self.public, [], 'explicit public opt-in'),
                                           (self.private, ['--public'], 'accidental opt-in')):
                    args = [module.__name__, *prefix, *flags, str(gen), *tail]
                    if prefix == ['restore']:
                        args.append(str(gen))
                    with self.subTest(args=args), patch.object(sys, 'argv', args), redirect_stderr(io.StringIO()) as err:
                        with self.assertRaises(SystemExit) as result:
                            module.main()
                        self.assertEqual(result.exception.code, 2)
                        self.assertIn(reason, err.getvalue())
            run.assert_not_called()
        self.assertFalse(out.exists())
        self.assertFalse((self.public / 'bridge').exists())

    def test_public_cli_reaches_the_operation(self):
        gen = self.public
        release = self.root / 'release.json'
        release.write_text('{}')
        calibration = self.root / 'calibration.json'
        calibration.write_text('{}')
        target = self.root / 'profile.json'
        with patch.object(sys, 'argv', ['deploy_nb2', str(gen), '--public', '--nb2-evidence', 'bin']), \
                patch.object(deploy_nb2, 'run_deployment') as deploy:
            deploy_nb2.main()
            self.assertTrue(deploy.call_args.kwargs['public'])
        with patch.object(sys, 'argv', ['publish_admission', str(gen), '--public', str(release),
                                       str(calibration), str(target), '--issuer-network', '--calibration-sha256', 'digest']), \
                patch.object(publish_admission, 'issuer_network', return_value={}) as publish:
            publish_admission.main()
            self.assertEqual(publish.call_args.args[0], gen)
            self.assertTrue(target.is_file())

    def test_bridge_checks_pod_execution_and_tools_network(self):
        gen = self.public
        pod = 'a' * 64
        execution = 'b' * 64
        service = dict.fromkeys(deploy_nb2.release_nb2.URETH_POD_KEYS)
        service['network_mode'] = 'service:pod1'
        with patch('compose_guard.subprocess.run') as run, patch('deploy_nb2.subprocess.check_output',
                return_value='container:' + pod), patch('deploy_bridge.image', return_value='fixture'):
            run.side_effect = [Mock(stdout=pod), Mock(stdout=execution), Mock(stdout=json.dumps({'name': gen.name})),
                               Mock(stdout='')]
            target = deploy_nb2.execution_rpc(gen, 'ureth1', service, vr_pos=True, public=True)
            self.assertEqual(target.network, 'container:' + pod)
            deploy_bridge.tools(deploy_bridge.BridgeProject(gen, True), 'cast', 'keccak')
            for call in run.call_args_list[:3]:
                self.assertEqual(call.args[0][2:4], ['-p', gen.name])
            self.assertIn(gen.name + '_validators', run.call_args.args[0])

    def test_public_sampling_and_handoff_use_the_selected_project(self):
        gen = self.public
        transport = handoff_ops.proposal_transport(gen, public=True)
        with patch('compose_guard.subprocess.run', return_value=Mock(stdout='pod', returncode=0)) as run:
            self.assertIn('container:pod', transport.command(1, '/health', 5))
            self.assertEqual(run.call_args.args[0][2:4], ['-p', gen.name])
        cmd, _ = handoff_ops.abort_commands(gen, [1], [], public=True)[1]
        self.assertEqual(cmd[2:4], ['-p', gen.name])
        self.assertIn('abort', cmd)
        with patch('compose_guard.subprocess.run', side_effect=RuntimeError('stop at ps')) as run:
            with self.assertRaisesRegex(RuntimeError, 'stop at ps'):
                observe.collect(gen, Mock(entities=[]), endpoints={}, public=True)
            self.assertEqual(run.call_args.args[0][2:4], ['-p', gen.name])

    def test_backup_checks_public_container_name_owner_and_identity(self):
        gen = self.public
        ident = 'a' * 64
        row = {'Name': gen.name + '-root1-1', 'ID': ident, 'Service': 'root1'}
        labels = {backup.docker_guard.COMPOSE_OWNER_LABEL: gen.name}
        with patch('docker_guard.probe', return_value=(ident, labels)) as probe, \
                patch('docker_guard.call', return_value=Mock(stdout='exited time')):
            result = backup.stopped_services(gen, [row], ['root1'], public=True)
            self.assertEqual(result[ident]['service'], 'root1')
            self.assertEqual(probe.call_args.args, ('container', row['Name']))
            with self.assertRaisesRegex(ValueError, 'changed during backup'):
                backup.stopped_services(gen, [{**row, 'ID': 'b' * 64}], ['root1'], public=True)
