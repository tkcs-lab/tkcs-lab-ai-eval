# Roadmap — migration checkpoint

Status labels refer to evidence, not release approval.

| Milestone | Status / exit requirement |
|---|---|
| Gate 1 / v7.13 short-context regression | Complete guarded diagnostic gate; historical record frozen |
| LC Step 1 / Step 2A–C | Complete offline + six reference mock integrations |
| Step 2D native permission matrix | Complete diagnostics; five gaps and one incomplete trace retained |
| Step 2E combined matrix | Complete 31 objectives; not security qualification |
| M0 repository engineering bootstrap | Merged through PR #2. [Validation](reports/m0.md) retained |
| M1 remaining Step 2E containment | [Implementation](reports/m1.md) merged. [M1.1](reports/m1-1.md) merged. [M1.2 portability](reports/m1-2.md) merged. [M1.3 cleanup](reports/m1-3.md) and [M1.4 storage](reports/m1-4.md) merged. First worker aborted. [M1.5 dedicated worker](reports/m1-5.md) pending review. [Dell mock qualification](runbooks/m1.md) required |
| Step 2F context/compaction | Locked until M1 review; exact/bounded template-inclusive accounting, reference trajectories and compaction trigger/retention |
| Step 3 guarded live implementation | Locked; implement and validate safeguards; actual inference requires separate operator approval |
| v7.14 | Not released; package verified harness/approved methodology |
| v7.15 LC execution/evaluation | 18 primary executions max under frozen contract; explicit authorization |
| v7.16 Gate 2 | Evidence-based Q4/Q8 choice; no production qualification |
| 4B.1 / 4B.2 / A″ | TKCS workflow, actual plugin integration, repeat control |
| 4C / 4M / 4D | concurrency + embedding, ARM64 migration, interactive and cancellation |
| Phase 5 | Prespecified independent production qualification cohort |

## M1 — blocking work, no inference

1. Implement supervisor-owned transient process/network visibility including short-lived events, process exit and child lineage, applicable IPv4/IPv6/DNS/UDP, evidence loss/drop detection, bounded storage and fail-closed missing telemetry. Verify with synthetic negative controls, not real services.
2. Separate execution of model-written code into unprivileged, credential-free, network-isolated, resource-bounded worker(s); no production mounts, host grading import or Docker socket. Explicit writable surface and supervisor-owned telemetry.
3. Independent oracle design: expected results and grader outside candidate mounts, only required input to worker, evaluate output in supervisor, verify oracle access/tamper negatives and immutable test verification after last mutation.
4. Re-run affected positive/negative controls and effective-profile combined matrix after material sandbox changes; preserve historical runs, use new run IDs. Demonstrate fail-closed behavior for missing telemetry, unauthorized transient effects and oracle isolation. Require reviewer approval before Step 2F.

## Non-blocking follow-up, after v7.14 unless specifically approved

Portable public short-context runner and sanitized independent replay fixtures, runtime/hardware configuration adapters, shared framework extraction, wider CI coverage, TLD integration refinements. Do not consolidate or rewrite frozen checkpoints before release.
