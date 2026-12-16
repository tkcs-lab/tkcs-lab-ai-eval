> Historical staging record. The public import has landed. See [M0](reports/m0.md) for current validation and open decisions.

# Disclosure and migration review — not approved for publication

- Scope: all available earlier tool source families and harness release revisions, plus current LC implementation; no archive blobs or raw host traces are included in this tree. Historical full reports/runbooks/reviews retained privately; public summaries and governing contracts provided.
- Source manifest distinguishes exact candidate bytes from redacted derivatives. Legacy sources are `.py.txt`/`.sh.txt` review copies, intentionally not an executable public legacy harness. Infrastructure literal redactions only; historical original grading unchanged. Public LC suite copies include frozen synthetic reference answers and captured tool schemas used for offline regressions. These require licensing/disclosure review and must never be mounted into the evaluated agent. Unpublished qualification cases must be separate.
- Local bounded pattern scan checked known private IP/name/path patterns and common secret formats; this is not a comprehensive secret/rights audit. No public push, PR, issue, release, or GitHub CI invocation performed.
- Exact standalone Gate 1 Studio replay script and audit named in reconciliation were not found in the accessible artifacts; preserve if recovered, do not claim newly replayed 86 pairs in migration. Exact r7 original self-test was executed against available frozen reference data.
- 88 staged LC tests passed; all 31 combined raw evidence directories replayed using staged r1; 737 recorded checks. Private v7.13 110 checksums and nested r7 checksums passed; five older original self-tests passed. No Docker or live runs.
- CI workflow is a proposed GitHub Actions configuration; actual remote execution and TLD integration are pending. Python defaults on hosted CI can change, so Codex should confirm supported/pinned versions.
