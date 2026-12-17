# TKCS Lab AI Eval

A temporary tool for choosing a personal OpenCode setup. Start with
[the owner runbook](runbooks/local.md), [reproduction prerequisites](runbooks/reproduction.md)
and [local-B-1](methodology/local-B-1.md).
The first question is whether a local agent diagnoses CI setup failures
from evidence without inventing test or deployment results.

The recorded 64K pair is **Qwen3.8 27B**, not the earlier Qwen3-Coder
30B screening entry. Confirm the intended pair before inference.
The owner executed the comparison; see [the December 17 closeout](reports/local-B-1-closeout-2026-12-17.md).
Q4 is the resource-efficient provisional default; Q8 is retained inactive. The owner
verified private raw retention and cleanup; gateway cross-check and exact external
artifact restoration remain unverified. Only the owner runs live commands. No automatic retry or deployment.

- `suites/local/` runs one fresh OpenCode session and grades public Task B.
- `suites/long-context/core/` supplies frozen fixtures, configuration primitives,
  pins and grading. Its own CLI and status describe the original contract.
- [Roadmap](ROADMAP.md) governs current work. M1 through M1.9, conformance
  suites and their runbooks are historical. See `reports/`, `reviews/`,
  `methodology/` and `evidence/manifests/` for original outcomes and limits.
  Redacted `legacy/` sources are review-only. Keep raw evidence private.
- [Engineering checks](runbooks/offline.md) use Python, Git and loopback
  mocks. Run `python3 scripts/check-public.py` and `bash scripts/test-offline.sh`.
  No Docker or inference required.

Public fixtures are regression material. See [license](LICENSE) and
[open rights questions](LICENSE-REVIEW.md) before redistribution.
