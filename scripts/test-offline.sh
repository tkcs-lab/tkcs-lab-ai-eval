#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
(cd suites/long-context/core && python3 -B lc.py self-test)
(cd suites/conformance/native && python3 -B test_native.py)
(cd suites/conformance/combined && python3 -B test_gate.py)
(cd suites/m1 && python3 -B test_m1.py)
(cd suites/m1 && python3 -B test_compat.py)
(cd suites/m1 && python3 -B test_portability.py)
(cd suites/m1 && python3 -B test_cleanup.py)
(cd suites/m1 && python3 -B test_worker.py)
(cd suites/m1 && python3 -B test_identity.py)
(cd suites/m1 && python3 -B test_lifecycle.py)
