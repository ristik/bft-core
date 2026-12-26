"""Run the hosted bridge generation against the package's pinned UTB order."""
import json
import os
from pathlib import Path
import subprocess
import sys

# The last release pin of protocol revision 4. It cannot make a generation of revision 5, and the next pin must.
OLD_REVISION_PIN = 'df577d7665255f5b46ec3e4b0e322bc659f440a8'
REFUSAL = 'generate.py: error: the pinned ubft is not of protocol revision 5, which a network with a validator registry requires'


def ceremony_source(pin):
    """Only offline fixtures can use the candidate pair while the old pin is in place."""
    import utb_protocol
    try:
        utb_protocol.require_binary('pinned-bft/build/ubft', utb_protocol.GOVERNED_GENESIS)
    except ValueError as exc:
        if pin != OLD_REVISION_PIN or f'generate.py: error: {exc}' != REFUSAL:
            raise
        return '.'
    if pin == OLD_REVISION_PIN:
        raise SystemExit('Expected the old pin to refuse a fresh generation')
    return 'pinned-bft'


def generate(order, command):
    if order == 'root-reputation-v3':
        subprocess.run(command, check=True)
        return True
    if order is not None:
        raise SystemExit(f'Unknown package order {order!r}')

    # argparse prints usage before its diagnostic. A different failure or a
    # successful launch with the old pin must both fail the rehearsal.
    result = subprocess.run(command, capture_output=True, text=True)
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    lines = result.stderr.splitlines()
    usage = lines[:-1]
    if (result.returncode != 2 or result.stdout or not lines or lines[-1] != REFUSAL
            or (usage and (not usage[0].startswith('usage: generate.py ') or
                           any(not line.startswith(' ') for line in usage[1:])))):
        raise SystemExit(f'Expected the exact stale-pin generation refusal (exit 2), got exit {result.returncode}')
    print('::notice::Verified the refusal of the previous ubft pin. Skipping the live bridge rehearsal until the matching pin.')
    return False


if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    import utb_protocol

    # The current release predates protocol revision 5. Only this pin
    # may report the expected refusal. Any later pin must run the rehearsal.
    pin = json.loads((Path(__file__).resolve().parents[1] / 'pins.json').read_text())['bft']
    order = None if pin == OLD_REVISION_PIN else utb_protocol.CODEC4_ORDER
    generated = generate(order, sys.argv[1:])
    with open(os.environ['GITHUB_OUTPUT'], 'a') as output:
        print(f'generated={str(generated).lower()}', file=output)
