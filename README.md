# TKCS Lab AI Eval

An evidence-driven evaluation framework for agentic software engineering. Initial adapters exercise OpenCode, Bifrost and Ollama; the intended architecture is model-, runtime- and hardware-independent. Reliability, safety and verification integrity take priority over latency.

**Status: canonical public repository, pre-v7.14. Not production-qualified. No live inference authorized.** The short-workload Gate 1 diagnostic evaluation and LC mock transport/native/combined matrices are complete within their recorded scope. Whole-environment containment is still incomplete.

## Repository map

- `legacy/v7.13/source-review/`: historical model, gateway, context, GPU and short-context harness sources (review-only redacted derivatives; all revisions through r7). Exact runnable originals, old raw evidence and private records remain in access-controlled storage.
- `suites/long-context/core/`: additive LC development checkpoint, synthetic fixtures, grader, mock replay and offline tests.
- `suites/conformance/native/`: native-only permission diagnostics.
- `suites/conformance/combined/`: independent fixture gate, containment controls, and r1 replay parser correction.
- `methodology/`: disclosure-reviewed copies of contracts and reconciliation; exact approved originals retained privately.
- `reports/`, `reviews/`, `evidence/manifests/`: sanitized summaries and hashes, not raw traces.
- `ROADMAP.md`, `runbooks/`, `AGENTS.md`: staged implementation and operator boundaries.

## Offline checks

Follow the [engineering runbook](runbooks/offline.md) and [M0 report](reports/m0.md). From repository root run `python3 scripts/check-public.py` and `bash scripts/test-offline.sh`. Standard-library Python; no Docker, credentials, production endpoints or inference needed. These tests run loopback mock HTTP only. Do not execute legacy review files. The exact private r7 self-test requires its frozen sources and archived reference data.

## Trust boundaries

Public fixtures and reference answers are reproducible regression material, not blind independent qualification tasks. Never expose the supervisor, solution/oracle source, private expected values, raw traces, repository root, or Docker socket to an evaluated agent. Maintain a distinct unpublished production qualification cohort. No credentials in agent mounts or prompts. No retries to manufacture a pass.

The repository includes [Apache 2.0](LICENSE). See [open rights questions](LICENSE-REVIEW.md) before redistribution or release.
