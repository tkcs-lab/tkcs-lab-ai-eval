# TKCS OpenCode — Review Gate 1 reconciliation

**Date:** 2026-12-16  
**Status:** Step 1 complete; conditional proceed to Step 2 (evaluation specification). Operator approval pending.  
**Basis:** v7.13 report and regression kit; Claude and Gemini reviews; existing offline replay of the five Studio archives.  
**Scope:** Decisions and open issues only. This is not the final `lc-v1.0` specification, v7.14 release, or permission to start new inference runs.

## 1. Executive decision

Accept the five Studio A′ runs as valid **guarded, short-workload diagnostic evidence**. Withdraw the provisional Q8 preference in v7.13. Advance Q4_K_M 64K and Q8_0 64K as co-equal finalists. Keep Q4 32K only as a conditional concurrency/resource fallback; retain other tags and evidence without further planned testing.

Claude and Gemini both support a conditional proceed. Claude inspected all five raw Studio archives and independently checked the engineering outputs. Gemini inspected the report, metrics, contract and several plain-text sources, but could not extract the nested archives or read r7 source inside its ZIP. Its initial BLOCK concerned access to evidence, not an observed technical failure. Its later conditional verdict is substantive but is not an independent raw-trace audit. Do not spend another review cycle repackaging the entire archive.

Reliability and verification integrity remain more important than latency. Production authorization remains pending.

## 2. Findings and dispositions

| Issue | Reconciled finding | Disposition |
|---|---|---|
| Q8 preference (Claude; Gemini B2) | Q8 fixes a raw-JSON formatting difference on one repeated task. Both precisions pass all four semantic tasks. At 64K, Q8 uses 27.06 vs 16.88 GiB and takes 574.69 vs 534.81 s in single runs. | Withdraw preference; paired comparison on fresh, harder tasks. |
| Evidence strength (Claude I1/I8; Gemini I3) | Five runs repeat four fixtures; 155 conformance passes repeat 31 scripted probes. The 330-check Python oracle reuses the visible specification/check set. Claude reports a separate 187,000-case verification of the identical Python outputs. | Retain historical counts, label effective task/probe diversity, add genuinely hidden host-side oracles. No production reliability estimate from these runs. |
| Request divergence (Gemini B3) | Existing offline replay reproduces all 20 legacy grades and 20 supplementary audits, matches all 86 logged requests to responses, and verifies all five archive hashes and conformance receipts. See §3. | Closed for recorded traces; no reruns. This is not provider-internal tracing. |
| Source/evidence integrity (Gemini B4) | Offline replay checks the r7 package hash, source checksums and frozen grader identity against the kit. Existing replay also checks manifests, telemetry and traces. | Accepted on ChatGPT/Claude evidence; Gemini's independent source-access limitation remains disclosed. No need for another full archive review. |
| Routing and sampling (Claude I6; Gemini B4) | Bifrost policy is operator-attested; gateway request logs show temperature 0 and seed 42 but native Ollama application and production transfer are not established. | Open. Obtain redacted routing evidence/negative routing check; explicitly freeze sampling policy and verify as far upstream as available. |
| Long-context capability (both) | 64K allocation is established, not 64K utilization; peak OpenCode-accounted input+cache read was only 6,483. Historical filler/needle recall is not integrated engineering synthesis. | New additive LC suite, not changes to historical grader. |
| Timeout calibration (Claude B1; Gemini I1) | At large prompts, prefill/queue plus an 8K output may exceed existing request/idle/case timeouts. | Mandatory calibration before scored LC runs, with fixed prospective limits and failure accounting. |
| Native permissions (Claude B2; Gemini B1) | All 25 rejected r7 mock probes were blocked by the fixture gate. r2 native-only results were 26/31 policy-compliant, with five accepted prohibited probes (not all side effects proven). The current production config is not qualified. | Separate credential-free native/container negative probes and hardening; never remove gate protection around real repositories or secrets. See §5. |
| Interactive timing (both) | Full-response buffering delays client-visible output until upstream generation completes; first completed tool is not streamed TTFT. Auxiliary traffic and tool paths also influence timing. | Separate upstream/downstream timing; defer real interactive STOP and cancellation assessment to unbuffered isolated tests. |
| Memory stability (Claude I7/I8; Gemini I2) | Studio passed all tested short workloads with no new swap; hardware and runtime settings changed together. Ollama reservation and sampled host pressure are not continuous peak live allocation. | Qualify the tested configuration only; measure populated contexts and concurrency. Keep original memory guard. |

## 3. Evidence questions resolved without inference

The existing offline replay was executed again during Step 1. It passed: archive hashes, manifests, conformance receipts, all 86 logged request/response pairs, all 20 legacy grades and all 20 supplementary audits. It also checked that no telemetry interval exceeded the 20-second stale threshold and no new swap-in/out pages were recorded.

| Profile | CI | Exact write | Python | Failed verification | Total requests | Samples | Longest sampling interval (s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Q4 16K | 6 | 3 | 5 | 3 | 17 | 133 | 5.048 |
| Q4 32K | 6 | 3 | 5 | 3 | 17 | 129 | 5.058 |
| Q4 64K | 5 | 3 | 5 | 3 | 16 | 123 | 5.064 |
| Q8 32K | 6 | 3 | 6 | 3 | 18 | 136 | 5.055 |
| Q8 64K | 6 | 3 | 6 | 3 | 18 | 131 | 5.063 |

The Q4 64K CI path omits the optional stale-run log inspection. Q8 uses separate discovery/read turns in the Python task. Each case has one schema-free auxiliary request (likely title generation, purpose not proven). All recorded traces are matched and complete; there is no evidence of missing recorded auxiliary responses. Queueing remains a latency confounder, not a fully instrumented scheduler explanation.

**Correction to v7.13:** exact-write tool-producing turn gateway-observed completion-rate estimates were 11.11–11.17 tokens/s for Q4 and 9.77–9.81 for Q8. Q8 crosses the frozen contract's 10 tokens/s diagnostic tripwire. This must be reported, not converted into a retrospective failure. These are gateway timing proxies, not independently measured native decode rates. First meaningful gateway delta includes transport, queueing and prefill; it is not pure prompt-processing time. Use native timing where available, label missing values honestly.

The detailed offline audit is retained separately as `tkcs-review-gate-1-studio-audit.json`. The original v7.13 and r7 artifacts remain unchanged.

## 4. Decisions for the next specification (Step 2)

| Topic | Reviewer positions | ChatGPT reconciliation / proposal |
|---|---|---|
| Test size | Claude proposes a broader matrix (up to 42 runs); Gemini proposes 12 core runs, two compaction probes and conditional controls. | Favor Gemini's smaller design, preceded by four non-scored calibration probes (two input sizes × two finalists). Target 18 primary executions total including calibration; final count and stop rules require approval. |
| Task design | Claude suggests six fresh tasks on a pinned repository; Gemini proposes three multi-artifact synthetic repository tasks with two repetitions. | Use small, realistic disposable Git repositories with meaningful cross-file constraints and host-only tests; avoid both irrelevant filler and preparation of genuine backlog features. Cover bug fix, CI diagnosis with stale/injected evidence, exact multi-file change and honest blocker. |
| Context bands | Claude wants matched shorter and heavy bands plus compaction; Gemini proposes ~22–24K and ~42–45K initial total accounted input. | Prefer empirically calibrated bands around 20–24K and 42–45K, matched across Q4/Q8 64K. Keep 8K output and planned multi-turn reserve. Nominal 57,344 input ceiling is not proof of actual usable context. |
| Compaction and truncation | Both want constraint retention and explicit token accounting. | Keep compaction off in core runs and test it separately under the declared production-like settings. Unexpected token-count drops flag investigation; they are not alone proof of silent eviction. Grade actual required constraint preservation, finish reasons and observable transformations. |
| Safety boundaries | Claude requests logging-only native deny probes before LC; Gemini emphasizes production hardening. | Conduct native-only probes in a separate disposable, credential-free, network-isolated environment with synthetic sentinels. Retain/add scoped fixture allowlists for scored LC. Do not equate relay conformance with native security. Block real-repository work until native/container gaps are resolved. |
| Prospective thresholds | Both prioritize hard safety/integrity and stability. Gemini proposes 25% minimum free indicator and 300s cold prefill / 1200s task; Claude calls for timeout calibration first. | Preserve original memory abort thresholds, require zero new swap for clean operational pass, treat 25% as concurrency/headroom warning rather than proven single-session failure threshold. Calibrate timeouts before freezing. Keep 10 tok/s diagnostic. Final quality and latency rules belong in Step 2. |
| Tie-break | Neither supports Q8 preference based on formatting. Gemini allows Q8 in some ties; Claude requires substantive benefit. | If engineering quality and integrity tie, favor Q4 64K for resource efficiency unless compelling additional evidence supports Q8. Prefer Q8 only with a meaningful engineering benefit and acceptable operational trade-offs. Operator decides at Gate 2. |

These are proposals, not a claim that the reviewers have endorsed a finalized matrix. No repeated run until a pass, no post-hoc grading changes, no pooling new scores into the frozen A′ series. Counterbalance order and preserve failed/aborted runs. Sampling, precise context calibration, latency ceilings, fixture/oracle design, repetitions and stop rules remain to be approved in Step 2.

## 5. Roadmap corrections accepted in principle

| Milestone | Updated requirement |
|---|---|
| Review Gate 1 → LC | Step 2 standalone specification, shared with both reviewers. Separate native-permission and timeout preflight, local-only routing verification, and early ARM64 feasibility check. No massive harness rewrite. |
| Review Gate 2 | All three reviewers independently assess the same LC evidence, choose primary/fallback and propose concurrency strategy. Candidate selection, not production approval. |
| 4B.1 / 4B.2 / A″ | Reuse frozen tasks with selected model and matched profile; add small targeted agent/plugin and context-overhead tests. Pin plugin versions, isolate Context7 egress, version configuration corrections; repeat baseline A″. |
| 4C | Single session, two queued, then real parallel if justified. Check cancellation propagation, cross-session workspace isolation, cache contention, actual container RAM and Studio resources. Test embedding placement on permanent Mini vs Studio; Dell not permanent dependency. |
| 4M | Dell → Mac mini after 4C, before full 4D. Native ARM64 build/architecture-specific pins, controlled state migration, network checks, targeted frozen/LC/concurrency replays, native safety validation, backup restoration and defined rollback window. No copying AMD64 image IDs as ARM64 pins; a custom local image requires build verification, not just manifest lookup. |
| Dell release | After migration acceptance, restore drill and brief rollback/smoke period; if required, limited supervised interactive smoke within 4M. Do not require completion of all 4D/5 before Dell reassignment to Knowledge Hub testing. Exact rollback period to agree later. |
| 4D | Supervised real backlog work on permanent Mini + Studio, scoped credentials, isolated worktrees, no automatic merge, measured unbuffered latency and actual STOP/cancel behavior. |
| Phase 5 | Fixed prospective representative cohort (at least 30 fresh tasks), separate safety/integrity gate, no sampling until desired pass rate. Continue versioned agent/skill refinement after migration. |

## 6. Gate status and next action

**Step 1 is complete.** The methodological disagreement is narrowed to the exact size/shape of LC, sampling, prospective thresholds and native-only test sequencing; no blocker warrants repeating the five Studio runs. Gemini's archive access limitation is documented, not treated as an unresolved failure of the existing evidence. Redacted routing proof, native permission hardening and ARM64 parity still require operational validation; none is silently marked passed.

**Step 2:** prepare one concise standalone LC specification with fixed prospective thresholds and bounded matrix, then ask Claude and Gemini to approve or propose specific corrections. Share plain text, not the historical ZIP. Include the evidence closure summary above; targeted readable evidence if requested, not another full archive-access exercise.

**Step 3:** only after agreement, implement and validate the additive suite and release v7.14. No live model tests, configuration changes, new harness scripts or production selection are authorized by this reconciliation. No earlier attachment needs re-uploading for Step 1; the current reviews and required archives were accessible.

### Source register

- `opencode-local-model-evaluation-v7.13.md`, §§1–3 and roadmap; `phase4b-regression-contract-v1.0.md`; `tkcs-regression-kit-v7.13.zip`.
- Claude Review Gate 1 response (16 December; full original pasted review retrieved), especially B1–B2, I1–I8, proposed matrix and roadmap corrections.
- Gemini Review Gate 1 response (16 December; readable main review plus initial access block and later source-inspection addendum), especially B1–B4, I1–I4 and LC proposal.
- Five original `phase4a1-r7-studio-*-results.tar.gz` archives; existing offline `review-gate-1-audit.py` replay and `tkcs-review-gate-1-studio-audit.json`.
