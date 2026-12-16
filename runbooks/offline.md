# Offline validation

From root run `bash scripts/test-offline.sh`. Expected 27 core, 28 native, 33 combined tests. Loopback mock transport only. Corrected replay `suites/conformance/combined/replay_gate_r1.py` accepts the pinned version string with optional `opencode` and `v` prefixes; original script preserved. To replay a privately extracted known case, invoke that script with the case directory from a private path. Do not commit generated outputs.

The exact r7 and older model tools are private canonical originals: use the private archive runbook. Redacted public legacy text is for review only. Target-host Docker runs require separate operator-approved mock instructions.
