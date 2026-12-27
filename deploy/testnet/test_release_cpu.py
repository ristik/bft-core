import os
import unittest
from unittest.mock import patch

import check_release_cpu
import release_cpu


class ReleaseCPU(unittest.TestCase):
    def test_inherited_flags_cannot_raise_the_minimum(self):
        inherited = {
            'GOAMD64': 'v4', 'GOFLAGS': '-tags=local', 'CGO_CFLAGS': '-march=native',
            'CFLAGS': '-march=native', 'CXXFLAGS': '-march=native', 'CGO_CXXFLAGS': '-mavx2',
            'RUSTFLAGS': '-Ctarget-cpu=native', 'CARGO_ENCODED_RUSTFLAGS': '-Ctarget-feature=+adx',
            'CFLAGS_x86_64-unknown-linux-gnu': '-mavx2', 'CXXFLAGS_x86_64_unknown_linux_gnu': '-mbmi2',
            'TARGET_CFLAGS': '-march=native', 'HOST_CXXFLAGS': '-march=native',
        }
        with patch.dict(os.environ, inherited, clear=True):
            env = release_cpu.build_env('1.27.4')
        self.assertEqual(env['RUSTFLAGS'], '-Ctarget-cpu=x86-64')
        for flag in ('GOAMD64', 'CFLAGS', 'CXXFLAGS', 'CGO_CFLAGS', 'CGO_CXXFLAGS'):
            self.assertNotIn(flag, env)
        for name, value in inherited.items():
            self.assertNotEqual(env.get(name), value)

    @patch('release_cpu.subprocess.check_output')
    def test_missing_portable_feature_fails_even_on_an_older_builder(self, output):
        output.return_value = 'blst v0.3.16\nblst feature "default"\n'
        with self.assertRaisesRegex(SystemExit, 'blst/portable'):
            release_cpu.check_blst('.', {})
        output.return_value += 'blst feature "portable"\n'
        release_cpu.check_blst('.', {})

    @patch('check_release_cpu.subprocess.check_output')
    def test_go_build_metadata_must_match_the_baseline(self, output):
        for setting in ('', 'v2', 'v3', 'v4'):
            output.return_value = 'build\tGOAMD64=' + setting
            with self.assertRaisesRegex(RuntimeError, 'GOAMD64'):
                check_release_cpu.check_go('ubft')
        output.return_value = 'build\tGOAMD64=v1\n'
        check_release_cpu.check_go('ubft')

    @patch('check_release_cpu.rpc', return_value='0x')
    def test_an_empty_precompile_result_does_not_pass(self, rpc):
        with self.assertRaisesRegex(RuntimeError, 'KZG'):
            check_release_cpu.check_kzg(1)
