# Offline validation

From root run `bash scripts/test-offline.sh`. Expected 27 core, 28 native, 33 combined, 18 M1, 18 M1.1, 26 M1.2, 19 M1.3, 4 M1.4, 24 M1.5, 7 M1.6, 7 M1.7, 5 M1.8 and 13 M1.9 tests (229 total). Loopback mock transport only. Corrected replay `suites/conformance/combined/replay_gate_r1.py` accepts the pinned version string with optional `opencode` and `v` prefixes; original script preserved. To replay a privately extracted known case, invoke that script with the case directory from a private path. Do not commit generated outputs.

The exact r7 and older model tools are private canonical originals: use the private archive runbook. Redacted public legacy text is for review only. Target-host Docker runs require separate operator-approved mock instructions.

## Engineering workflow

Use [TKCS Devflow](https://github.com/tkcs-lab/tkcs-lab-devflow/tree/1f6e9c68e7c1f16aa250027c695c5bce56105976) 2.x. Its checkout provides `cli/tld` (Python 3.11+ and PyYAML). Add that cli directory to PATH. Avoid the unrelated PyPI package. From this repository root run the following before planning or changing the profile.

```sh
tld profile base fetch
tld profile validate .tld/toolkit.yaml
tld profile validate --explain
```

The first fetch needs GitHub access. Repeat in new checkouts or after a reviewed pin update. Stop TLD work if resolution fails. The organization base supplies the bot, owner, critical security posture, blocking final security review and Reflektor at definition of done. Verify bot identity before using the adapter's /implement. Codex CLI profile validation alone cannot perform those reviews.

Plan scope, touched files and exit checks first. Keep phases on one feature branch. Use feature, fix or chore followed by a slash and a kebab-case name. Update the runbook for command changes and CHANGELOG.md under [Unreleased] for behavior or workflow changes. Run the fast and definition-of-done checks after integration and before review on Python 3.12 with assertions enabled.

```sh
python3 scripts/check-public.py
bash scripts/test-offline.sh
```

Check the staged diff and untracked paths separately. The public check reads tracked paths from Git and bytes from disk. It requires sha256sum with --check support. Never regenerate the manifest pins to accommodate drift. Use new paths for additive work. CI runs both commands on pushes and PRs without TLD network setup. CI can flag an exposure only after push.

Open one PR against main with a TLD Summary, verification counts, limitations and sensitive file changes. Check the body with `tld plan summary-check --kind pr --changed PATHS BODY`, using one changed path per line. Wait for green checks and independent review. A human merges. The default is a merge commit. Harness versions follow ROADMAP.md independently of TLD versions. No release workflow is configured. Packaging v7.14 requires separate approval after Step 3.

CI runs both checks on CPython 3.12 and 3.14. The same offline script
runs test_m1.py, test_compat.py, test_portability.py, test_cleanup.py, test_worker.py, test_identity.py and test_lifecycle.py in suites/m1.
Use a non-root Linux account without active sudo authentication. M1.5 uses synthetic metadata, inert child processes and a simulated daemon. The M1.2 tests include harmless subprocess
groups with deadline and interruption controls. They use the existing
timeout and isolated system Python without sudo. M1.3 exercises actual
fork, session separation, pipes, receipts and interruption against
a simulated daemon. Run just these controls with
`python3 -B suites/m1/test_cleanup.py`. The frozen combined HTTP 403
test may emit a ResourceWarning on 3.14. Preserve any warning in the
validation record. Do not suppress it or edit the imported test.
M1 uses fabricated receipts and the frozen response gate. It needs no Docker
daemon, tracing privileges or inference. See the [Dell procedure](m1.md)
for separately authorized target controls. Never invoke bootstrap.py on the host.
