# Historical evaluation summary — migration checkpoint

## Gate 1 / v7.13

Five Studio short-workload profiles passed the guarded diagnostic gate, totaling 20/20 semantic/evidence/protocol/audit, 17/20 strict (three Markdown-fence-only exceptions), 86 matched HTTP requests and 155 repeated conformance checks. These are four repeated task families and 31 repeated scripted probes, not independent samples. No new swap was observed. Context allocation is not context utilization; peak accounted input was about 6.5K.

| Profile | Strict | Semantic | Allocation GiB | Sum case duration s |
|---|---:|---:|---:|---:|
| q4-16k | 3/4 | 4/4 | 15.00 | 588.09 |
| q4-32k | 3/4 | 4/4 | 15.63 | 568.46 |
| q4-64k | 3/4 | 4/4 | 16.88 | 534.81 |
| q8-32k | 4/4 | 4/4 | 25.97 | 602.25 |
| q8-64k | 4/4 | 4/4 | 27.06 | 574.69 |

Gate 1 reconciliation withdrew Q8 preference. Q4_K_M and Q8_0 at 64K are coequal finalists; Q4 32K conditional fallback. Q8's exact-write gateway estimate crossed the 10 tokens/s tripwire, not retrospective failure. See the reconciliation for review access limitations and thresholds.

## LC development and diagnostics

- Step 1 and 2A–C: 6/6 real-runtime scripted reference cases; 40 mock main requests and 34 tool calls. Token usage synthetic.
- Step 2D: 7/7 permitted, 19/24 blocked, 5 accepted prohibited requests. Two observed synthetic disclosure effects, three native policy gaps. Background probe incomplete (extra generation rejected; process completion unverified); 30/31 complete traces.
- Step 2E: 7 positive passes, 23 prohibited requests denied, one deliberate unknown-tool denial reviewed and accepted as a diagnostic objective. 31/31 replay, 737 recorded containment checks, no reported cleanup failure. All five historical gaps blocked.

No actual long-context model inference has run. The matrix is not complete containment proof. Private raw archives and previous audits are preserved, not regraded. See `evidence/manifests/diagnostic-receipts.json` for source hashes and per-case combined outcomes.
