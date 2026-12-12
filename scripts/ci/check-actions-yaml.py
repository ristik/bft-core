#!/usr/bin/env python3
"""Validate GitHub Actions YAML in the checked-out tree."""

from pathlib import Path
import subprocess
import sys

import yaml


WORKFLOWS = Path(".github/workflows")


def main():
    tracked = subprocess.check_output(
        [
            "git", "ls-files", "-z", "--",
            ":(glob).github/workflows/*.yml", ":(glob).github/workflows/*.yaml",
            ":(glob)**/action.yml", ":(glob)**/action.yaml",
        ],
        text=True,
    )
    paths = [Path(name) for name in tracked.split("\0") if name]
    errors = []
    for path in paths:
        try:
            source = path.read_text(encoding="utf-8")
            yaml.safe_load(source)
            if path.parent != WORKFLOWS:
                continue
            # Inspect the original key spelling because safe_load resolves bare 'on' to True.
            root = yaml.compose(source, Loader=yaml.SafeLoader)
        except (OSError, UnicodeError, yaml.YAMLError) as exc:
            errors.append(f"{path}: {exc}")
            continue

        keys = set()
        if isinstance(root, yaml.MappingNode):
            keys = {key.value for key, _ in root.value if isinstance(key, yaml.ScalarNode)}
        missing = [key for key in ("on", "jobs") if key not in keys]
        if missing:
            errors.append(f"{path}: missing top-level keys: {', '.join(missing)}")

    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"Checked {len(paths)} GitHub Actions YAML files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
