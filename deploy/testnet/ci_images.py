#!/usr/bin/env python3
"""Pull pinned Docker Hub images for CI, with a Google registry fallback."""

import argparse
from functools import partial
from pathlib import Path
import re
import subprocess
import sys
import time


DOCKER_HUB_PIN = re.compile(
    r'(?:docker\.io/)?((?:[a-z0-9][a-z0-9_-]*/)?[a-z0-9][a-z0-9_.-]*)'
    r'(?::[\w.-]+)?@(sha256:[0-9a-f]{64})'
)
PULL_DELAYS = (0, 2, 4, 8)
# Each registry gets this much time in total, including retry delays.
PULL_TIMEOUT = 300


def pinned_image_refs(image):
    """Return the Docker Hub pin and its digest-preserving mirror reference."""
    match = DOCKER_HUB_PIN.fullmatch(image)
    if not match:
        raise ValueError(f'expected a digest-pinned Docker Hub image, got {image!r}')
    repository, digest = match.groups()
    if '/' not in repository:
        repository = f'library/{repository}'
    return image, f'mirror.gcr.io/{repository}@{digest}'


def pull_pinned_image(image, *, run=subprocess.run, sleep=time.sleep, monotonic=time.monotonic):
    """Pull a Docker Hub pin and return the exact reference available to Docker."""
    primary, mirror = pinned_image_refs(image)

    last_error = None
    for ref in (primary, mirror):
        deadline = monotonic() + PULL_TIMEOUT
        for attempt, delay in enumerate(PULL_DELAYS, start=1):
            if deadline - monotonic() <= delay:
                break
            if delay:
                sleep(delay)
            timeout = deadline - monotonic()
            if timeout <= 0:
                break
            try:
                run(['docker', 'pull', ref], check=True, timeout=timeout)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
                last_error = exc
                print(f'Pull {attempt}/{len(PULL_DELAYS)} failed for {ref}: {exc}', file=sys.stderr)
            else:
                return ref
    raise RuntimeError(f'could not pull {image} or {mirror}') from last_error


def build(dockerfile, tag, context):
    """Build with the pulled refs for the Dockerfile's pinned image arguments."""
    image_args = re.findall(r'^ARG ([A-Z_]+_IMAGE)=(\S+)$', dockerfile.read_text(), re.MULTILINE)
    if not image_args:
        raise ValueError(f'{dockerfile} declares no pinned image arguments')
    command = ['docker', 'build', '-f', str(dockerfile), '-t', tag]
    for name, image in image_args:
        command.extend(['--build-arg', f'{name}={pull_pinned_image(image)}'])
    subprocess.run([*command, context], check=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pull', metavar='IMAGE', help='print the resolved pinned image reference')
    parser.add_argument('-f', '--file', type=Path)
    parser.add_argument('-t', '--tag')
    parser.add_argument('context', nargs='?')
    args = parser.parse_args(argv)
    build_args = (args.file, args.tag, args.context)
    if args.pull is not None:
        if any(arg is not None for arg in build_args):
            parser.error('--pull cannot be combined with build arguments')
        print(pull_pinned_image(args.pull, run=partial(subprocess.run, stdout=sys.stderr)))
        return
    if any(arg is None for arg in build_args):
        parser.error('building requires --file, --tag and a context')
    build(*build_args)


if __name__ == '__main__':
    main()
