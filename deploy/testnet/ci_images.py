#!/usr/bin/env python3
"""Pull pinned Docker Hub images for CI, with a Google registry fallback."""

import argparse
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
PULL_TIMEOUT = 12


def pull_pinned_image(image, *, run=subprocess.run, sleep=time.sleep):
    """Pull a Docker Hub pin and return the exact reference available to Docker."""
    match = DOCKER_HUB_PIN.fullmatch(image)
    if not match:
        raise ValueError(f'expected a digest-pinned Docker Hub image, got {image!r}')
    repository, digest = match.groups()
    if '/' not in repository:
        repository = f'library/{repository}'
    mirror = f'mirror.gcr.io/{repository}@{digest}'

    last_error = None
    for ref in (image, mirror):
        for attempt, delay in enumerate(PULL_DELAYS, start=1):
            if delay:
                sleep(delay)
            try:
                run(['docker', 'pull', ref], check=True, timeout=PULL_TIMEOUT)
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


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=build.__doc__)
    parser.add_argument('-f', '--file', type=Path, required=True)
    parser.add_argument('-t', '--tag', required=True)
    parser.add_argument('context')
    args = parser.parse_args()
    build(args.file, args.tag, args.context)
