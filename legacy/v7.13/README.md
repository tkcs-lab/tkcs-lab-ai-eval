# Frozen Gate 1 baseline

The private v7.13 ZIP is canonical for historical reproducibility. It contains 110 checksummed files, all original harness releases, reference archives, raw evidence, historical reports and runbooks. The public `source-review/` copies are text files by design: infrastructure-specific literals are replaced with example addresses/names; the legacy harness has strict frozen source/archive hashes and cannot be run against these substitutes as if they were originals. The source-import manifest records each original and derivative hash.

Use the private exact originals to reproduce Gate 1; keep them separate from the public Git tree. Public standalone short-context execution is an explicit follow-up: build a separately versioned portable adapter with disclosure-approved synthetic replay data, test it against the original where authorized, and never modify historical grades/hash checks. Do not claim equivalent behavior until verified. No legacy live run is approved.
