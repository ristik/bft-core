#!/usr/bin/env bash
# The operator helper reports the exact refusal or timeout without a live network.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
python3 -m unittest test_prepare_handoff -k timeout -k endorse -k interrupts
