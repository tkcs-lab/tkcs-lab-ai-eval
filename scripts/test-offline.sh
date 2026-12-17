#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
(cd suites/long-context/core && python3 -B lc.py self-test)
python3 -B suites/local/test_run.py -v
