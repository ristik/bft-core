#!/usr/bin/env python3
"""Check one empty-store bridge restart. Usage: utb-repair-check.py IN OUT

The caller verifies the exact epoch 3 snapshot. The single worker fetches one
successor at a time. A certification response can supply both entries while a
page is in flight. The worker counts only its own appends,
so neither summing counts nor ordering completion logs establishes provenance.
"""
import json
import sys
from pathlib import Path

lines = [json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines() if line.strip()]
target = 3
if not lines or lines[0]['msg'] != 'Serving the trust-base history' or lines[0]['tipEpoch'] != 1:
    raise SystemExit('expected a fresh history at epoch 1')
if any(row['msg'] == 'dropping an invalid trust-base update' for row in lines):
    raise SystemExit('the aggregator dropped an invalid trust-base update')

responses = [row for row in lines if row['msg'] == 'trust-base entries appended from certification response'
             and row['added'] > 0]
response_tip = max((row['tip'] for row in responses), default=1)
start = None
page = False
requested = set()
fetched = set()
finished = False
for row in lines:
    msg = row['msg']
    if msg == 'trust-base catch-up started':
        start = row['from']
        page = False
    elif msg in ('trust-base catch-up page', 'trust-base catch-up page failed') and row['from'] == start:
        if start <= target:
            requested.add(start)
        if row.get('status') == 'OK' and row['entries'] > 0:
            page = True
    elif msg == 'trust-base catch-up finished' and start is not None:
        if 'error' not in row:
            # added is 0 when a response stored the page's entry first.
            if page and row['tip'] >= start:
                fetched.add(start)
            if row['tip'] == target:
                finished = True
        start = None

if not finished:
    raise SystemExit('no successful catch-up finished at epoch 3 after the restart')
# The tip logged after a response is shared state. Require a completed fetch
# for each requested missing epoch, even if a response advanced the store.
# A first probe past the snapshot can legitimately have no entries to fetch.
required = requested | set(range(response_tip + 1, target + 1))
for epoch in sorted(required):
    if epoch not in fetched:
        raise SystemExit(f'no successful root page for missing epoch {epoch}')

summary = f'peer repair: verified tip {target}; completed root pages for epochs {sorted(fetched)}; tip after response {response_tip}'
Path(sys.argv[2]).write_text(summary + '\n' + ''.join(json.dumps(row) + '\n' for row in lines))
