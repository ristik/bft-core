import io
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock, call, patch

from ci_images import build, pull_pinned_image


DIGEST = 'sha256:' + 'a' * 64
PROMETHEUS = f'prom/prometheus:v3.2.1@{DIGEST}'
PROMETHEUS_MIRROR = f'mirror.gcr.io/prom/prometheus@{DIGEST}'


class ImagePullTest(unittest.TestCase):
    def setUp(self):
        self.run = Mock()
        self.sleep = Mock()
        logger = patch('ci_images.sys.stderr', new_callable=io.StringIO)
        logger.start()
        self.addCleanup(logger.stop)
        self.failed = subprocess.CalledProcessError(1, ['docker', 'pull'])
        self.timed_out = subprocess.TimeoutExpired(['docker', 'pull'], 12)

    def pull(self, image):
        return pull_pinned_image(image, run=self.run, sleep=self.sleep)

    def pulled_refs(self):
        for invocation in self.run.call_args_list:
            self.assertEqual(invocation.args[0][:2], ['docker', 'pull'])
            self.assertEqual(invocation.kwargs, {'check': True, 'timeout': 12})
        return [invocation.args[0][2] for invocation in self.run.call_args_list]

    def test_primary_retry(self):
        self.run.side_effect = [self.failed, self.timed_out, None]
        self.assertEqual(self.pull(PROMETHEUS), PROMETHEUS)
        self.assertEqual(self.pulled_refs(), [PROMETHEUS] * 3)
        self.assertEqual(self.sleep.call_args_list, [call(2), call(4)])

    def test_mirror_fallback_preserves_digest(self):
        self.run.side_effect = [self.failed] * 4 + [self.timed_out, None]
        self.assertEqual(self.pull(PROMETHEUS), PROMETHEUS_MIRROR)
        self.assertEqual(self.pulled_refs(), [PROMETHEUS] * 4 + [PROMETHEUS_MIRROR] * 2)
        self.assertEqual(self.sleep.call_args_list, [call(2), call(4), call(8), call(2)])

    def test_mirror_uses_library_namespace(self):
        image = f'docker.io/python:3-alpine@{DIGEST}'
        self.run.side_effect = [self.failed] * 4 + [None]
        mirror = f'mirror.gcr.io/library/python@{DIGEST}'
        self.assertEqual(self.pull(image), mirror)
        self.assertEqual(self.pulled_refs(), [image] * 4 + [mirror])

    def test_both_registries_have_a_retry_limit(self):
        self.run.side_effect = self.failed
        with self.assertRaisesRegex(RuntimeError, 'could not pull'):
            self.pull(PROMETHEUS)
        self.assertEqual(self.pulled_refs(), [PROMETHEUS] * 4 + [PROMETHEUS_MIRROR] * 4)
        self.assertEqual(self.sleep.call_args_list, [call(2), call(4), call(8)] * 2)

    def test_unpinned_or_non_hub_images_are_refused(self):
        for image in ('prom/prometheus:v3.2.1', f'ghcr.io/prom/prometheus@{DIGEST}'):
            with self.subTest(image=image), self.assertRaises(ValueError):
                self.pull(image)
        self.run.assert_not_called()



class ImageBuildTest(unittest.TestCase):
    def test_build_uses_the_resolved_reference_for_each_stage(self):
        dockerfile = Path(__file__).with_name('faucet') / 'Dockerfile.backend'
        pins = dict(
            line.removeprefix('ARG ').split('=', 1)
            for line in dockerfile.read_text().splitlines()
            if line.startswith('ARG ')
        )
        runtime_digest = pins['RUNTIME_IMAGE'].partition('@')[2]
        runtime_mirror = f'mirror.gcr.io/library/alpine@{runtime_digest}'
        resolved = [pins['BUILD_IMAGE'], runtime_mirror]
        with patch('ci_images.pull_pinned_image', side_effect=resolved) as pull, patch('ci_images.subprocess.run') as run:
            build(dockerfile, 'faucet-signer:test', 'deploy/testnet/faucet')
        self.assertEqual(pull.call_args_list, [call(pins['BUILD_IMAGE']), call(pins['RUNTIME_IMAGE'])])
        run.assert_called_once_with(
            ['docker', 'build', '-f', str(dockerfile), '-t', 'faucet-signer:test',
             '--build-arg', f"BUILD_IMAGE={pins['BUILD_IMAGE']}",
             '--build-arg', f'RUNTIME_IMAGE={runtime_mirror}', 'deploy/testnet/faucet'],
            check=True,
        )
