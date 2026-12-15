#!/usr/bin/env bash
# Host tests for the Revealer Project ports:
#   - tests/test_airlift_poc.py          AirLift archive/Books/plist + run loop
#   - tests/test_revealer_integration.py static wiring for worse_query, Lightshield,
#                                        authd_nday, Serotonin reference, CLI matrix
#   - scripts/run_worse_query_policy_host_test.sh  compiled C policy decisions
#
# No device, no network.
set -euo pipefail

cd "$(dirname "$0")/.."

# pytest's summary line includes a wall-clock duration; strip it so the output
# is deterministic for the host-verification pin.
pytest_out=$(python3 -m pytest -q tests/test_airlift_poc.py tests/test_revealer_integration.py)
printf '%s\n' "$pytest_out" | sed -E 's/ in [0-9.]+s$//'
bash scripts/run_worse_query_policy_host_test.sh
