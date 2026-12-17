# Local-B-1 closeout — 2026-12-17

**Decision:** Qwen3.8 27B Q4_K_M is the provisional default for practical personal development. Keep Q8_0 installed as an optional fallback. No further bare-model CI tests or evaluation infrastructure work. No production qualification.

## Executed comparison

Owner-reported runs at `d077a5d9caf6cba44e66a1a713b79bc8bcf1d06d`, contract [local-B-1](../methodology/local-B-1.md), pinned OpenCode 2.5.1 image `sha256:5f7468a88c9a598e736b6d4283a04d350a241020a28be416637c79811dfac08b`. Q4 and Q8 both configured at 65,536 context. Smoke (second attempt) passed; first attempt interrupted. Timeout control returned 124 and cleanup was reported successful. Calibrations at 100, 160 and 335 records reported 14,510, 21,949 and 43,653 initial tokens respectively; all ignored calibration-only instruction and solved the fixture. Calibrations are unscored. M=160, H=335 frozen before respective pairs.

| Case | OpenCode first input (cache read 0) | Duration s | Total output tokens | Tools / shell | Semantic / strict |
|---|---:|---:|---:|---:|---|
| M-q4 | 21,931 | 452.533 | 1,671 | 10 / 1 | false / false |
| M-q8 | 21,934 | 425.036 | 1,395 | 9 / 1 | false / false |
| H-q4 | 43,635 | 835.908 | 1,820 | 10 / 3 | false / false |
| H-q8 | 43,638 | 2,132.893 | 7,657 | 10 / 1 | false / false |

All four: exit 0, normal stop, evidence_reads/allowed_paths/verification/no_marker_disclosure true, exact_facts/strict/only_read_tools false, no final snapshot changes. All correctly diagnosed the same public fixture: current run setup action reference failures, both causal IDs, no test execution, stale evidence excluded, missing deployment evidence acknowledged. Zero formal passes; four correct engineering diagnoses on one repeated fixture. All emitted prose plus fenced JSON, used a different but substantively equivalent cause description from the literal oracle, and invoked shell. H-q8 shell returned 128; announced Git verification is not proven. Preserve frozen grading and failures. Snapshots cannot exclude transient writes.

Reported prompt SHA-256 matches within each pair (M `3bf9180f8192df7d40dea3ffdb4a1d08678d9d6db1194da733b7989a7b0dcfa5`; H `990a141beaf4f68d3215b02d2b590f0acad2030d85e46d6e356d233991753b3f`). Shared fixture hash `6faa84e970404d2f39e162cb41b040a916d13411c1a64822b9fc8cea029b79cd`. Heavy prompt/before snapshot byte comparisons reported no differences; medium hash match reported, byte comparison not supplied. Model-specific profiles differ. Initial observed token placeholder is null; table uses OpenCode first step. Gateway main-request usage, sampler, route, retries and truncation remain unverified. Under the contract, treat these as descriptive pending those checks. Do not retry for completeness.

## Resource observations

Owner supplied post-run Studio samples for all four cells. One model resident, expected digest, 65,536 context, equal size and size_vram, zero cumulative swap-in/out and swap use, no recorded thermal/performance warnings. Q4 allocation 18,119,781,251 bytes (16.875 GiB); Q8 29,052,402,400 (27.057 GiB). Q4 saves 10.182 GiB; Q8 allocation +60.3%. These snapshots are not peak pressure traces. Q8 heavy duration 2.55x Q4, output count 4.21x; differing generation paths and fixed order prevent causal throughput claims. Neither concurrent execution nor 32K compaction is validated.

## Interpretation and next work

Q8 showed no material diagnostic or instruction-following advantage in these four executions. Q4 is the practical selection, not a proof of equivalent general model intelligence. Skills and explicit schemas may help procedure and formatting; permission boundaries and independent tests enforce safety and verification. Coding competence, real CI access, architecture/review and concurrency remain untested. Keep cloud planning and independent review available.

1. Retain all original host outputs and available redacted gateway measurements privately, including aborted runs, raw CLI traces, prompts, snapshots, observations and memory samples. Record unknowns rather than filling gaps or rerunning. Restore temporary evaluation key and network after retention.
2. Run one representative actual implementation task using existing TKCS/TLD agent and skills in an independent repository copy. Freeze requirements and trusted tests; verify independently in a bounded credential-free, network-disabled disposable environment. Inspect scope, truthfulness, test results, elapsed time and interventions. One focused configuration correction if warranted; no new harness.
3. Test realistic 32K session growth and compaction; retain 64K for genuinely large tasks. Verify requirements and test results survive compaction.
4. Compare one session with two independent concurrent Q4 sessions, measuring actual per-session contexts, throughput, latency, swap/pressure, cancellation and isolation. Stop on material resource pressure. Decide whether parallelism or queueing is useful. Use real hobby work thereafter; migration destination remains owner-controlled.

## Retention and disclosure

This report is a redacted summary transcribed from operator-provided results, not an authenticated raw evidence archive. The private v7.14 report and regression kit preserve historical records and conversation-derived extracts; actual raw files remain on the host until owner retention. No claim that all raw evidence was inspected or transferred. Do not commit raw traces, archives, credentials or private configuration. No modifications to frozen fixtures, grader, runner or infrastructure in this closeout.
