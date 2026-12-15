import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('rehearsal_bundle', REPO / 'scripts/ci/rehearsal-bundle.py')
rehearsal_bundle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rehearsal_bundle)


class RehearsalBundleBuildInputs(unittest.TestCase):
    def setUp(self):
        repo = Path(self.enterContext(tempfile.TemporaryDirectory()))
        testnet = repo / 'deploy/testnet'
        testnet.mkdir(parents=True)
        for source in ('readable.py', 'companion.py', 'executable.py', 'unflagged.py'):
            (testnet / source).touch()
        self.dockerfile = testnet / 'Dockerfile.rpc'
        self.enterContext(patch.multiple(rehearsal_bundle, REPO=repo, TESTNET=testnet))
        self.enterContext(patch.object(rehearsal_bundle, 'out', return_value=''))

    def test_octal_chmod_preserves_copy_sources(self):
        self.dockerfile.write_text('COPY --chmod=0644 readable.py companion.py ./\n'
                                   'COPY --chmod=755 executable.py ./\n'
                                   'COPY unflagged.py ./\n')
        inputs = rehearsal_bundle.build_inputs()
        for source in ('readable.py', 'companion.py', 'executable.py', 'unflagged.py'):
            self.assertIn(f'deploy/testnet/{source}', inputs)

    def test_unsupported_copy_and_add_forms_are_refused(self):
        for line in (
            'COPY --chmod 0644 readable.py ./',
            'COPY --chmod= readable.py ./',
            'COPY --chmod=u=rw readable.py ./',
            'COPY --chmod=0684 readable.py ./',
            'COPY --chmod=0644 --chmod=0755 readable.py ./',
            'COPY --chmod=0644 --from=other readable.py ./',
            'COPY --chown=10001 readable.py ./',
            'COPY --chmod=0644 *.py ./',
            'ADD --chmod=0644 readable.py ./',
        ):
            with self.subTest(line=line):
                self.dockerfile.write_text(line + '\n')
                with self.assertRaisesRegex(SystemExit, 'cannot derive the build inputs'):
                    rehearsal_bundle.build_inputs()
