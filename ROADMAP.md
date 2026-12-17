# Personal OpenCode decisions

Local-B-1 comparison executed on Dell and Studio. See [December 17 closeout](reports/local-B-1-closeout-2026-12-17.md). Provisional choice: Qwen3.8 27B Q4_K_M on resource efficiency; Q8 retained inactive, no automatic fallback. Formal failures retained, correct diagnostic findings separate. Private raw retention and cleanup confirmed by owner; gateway cross-check remains incomplete. See [reproduction prerequisites](runbooks/reproduction.md).

1. Completed: private raw retention and evaluation access cleanup. Retain available gateway observations privately without rerunning; review effective personal configuration at next startup.
2. Actual implementation using existing TKCS/TLD agent and skills in an independent repository copy, with trusted independent verification. Require reported actions and test results to match actual events, scope/stop compliance and acceptable useful work per hour. One focused configuration correction if warranted; reconsider the primary local model if practical latency or reliability is inadequate.
3. Test realistic 32K context and compaction; retain 64K for large tasks if useful.
4. Test single versus two simultaneous Q4 sessions, including memory, throughput, cancellation and isolation; decide parallel versus queued work. Begin real hobby work. Cloud planning and independent review remain available.

Stop infrastructure work here. No new evaluation framework, model screening, mandatory qualification gates or retries for bad answers. Further work needs explicit owner approval and a demonstrated problem protecting resources, preserving evaluation integrity, executing a required evaluation or avoiding significant recurring cost. Preserve wrong answers and incomplete runs. Host migration is an independent owner decision.

The [M1.9 roadmap](https://github.com/tkcs-lab/tkcs-lab-ai-eval/blob/3ae4b7434e94bd9574d7a8d33d68833d10c9e14b/ROADMAP.md) and its pending gates and release plans are retired. No M1.10. Historical failures, partial diagnostics and classifications stand.
