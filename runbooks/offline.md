# Offline validation

Run both commands below. Expect 27 frozen LC tests and 10 local controls,
including loopback mock HTTP. Historical conformance and M1 tests remain
in Git outside the active checks. No target access or inference. For owner
operations use only [local.md](local.md).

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

Open one PR against main with a TLD Summary, verification counts, limitations and sensitive file changes. Check the body with `tld plan summary-check --kind pr --changed PATHS BODY`, using one changed path per line. Wait for green checks and independent review. A human merges. The default is a merge commit.

CI runs on CPython 3.12 and 3.14. Preserve any warnings in the validation record.
