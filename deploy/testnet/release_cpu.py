"""Compiler settings for the Linux amd64 node and validator images."""
import os
import subprocess


def build_env(go_version):
    # Cargo prefers encoded flags to RUSTFLAGS. The cc crate also appends
    # target-specific flags after CFLAGS, so clear those inherited overrides.
    env = os.environ.copy()
    for name in ('CARGO_ENCODED_RUSTFLAGS', 'CARGO_BUILD_TARGET', 'CARGO_TARGET_DIR',
                 'GOAMD64', 'CGO_CPPFLAGS', 'CGO_LDFLAGS', 'CGO_FFLAGS'):
        env.pop(name, None)
    for flags in ('CFLAGS', 'CXXFLAGS'):
        for target in ('x86_64-unknown-linux-gnu', 'x86_64_unknown_linux_gnu'):
            env.pop(f'{flags}_{target}', None)
        env.pop('HOST_' + flags, None)
        env.pop('TARGET_' + flags, None)
        env.pop(flags, None)
        env.pop('CGO_' + flags, None)
    # Keep Rust's default target explicit. The v2 target slows down Keccak.
    env.update(RUSTFLAGS='-Ctarget-cpu=x86-64', GOOS='linux', GOARCH='amd64',
               CGO_ENABLED='1', GOENV='off', GOFLAGS='', GOWORK='off', GOTOOLCHAIN='go' + go_version)
    return env


def check_blst(source, env):
    # A builder without ADX could pass the emulator even after losing the feature.
    tree = subprocess.check_output(
        ['cargo', 'tree', '--locked', '--offline', '--color', 'never', '-p', 'unicity-reth',
         '--edges', 'normal,build,features', '--invert', 'blst', '--depth', '1', '--prefix', 'none'],
        cwd=source, env=env, text=True)
    if 'blst feature "portable"' not in tree.splitlines():
        raise SystemExit('unicity-reth must enable blst/portable')
