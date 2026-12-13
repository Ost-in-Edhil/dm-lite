# Scope capacity measurements (issue #33), 01-12-2026

## What was measured

A product is one tenant, and each user's memory is a scope inside it. This run asks whether scope
partitioning holds as the user count grows: insert cost, storage, memory, reopen time, scoped
recall latency, recall quality against a paraphrase, and isolation.

Each user `user:<i>` gets 5 records written through a scope-bound writer: one target
("user<i> prefers <topic> for <purpose>") and 4 filler notes drawn from a 16-word shared
vocabulary. Topics (4) and purposes (4) are shared across users, so thousands of targets are
near-duplicates of each other. Steps are cumulative in one tenant: 100, 1,000, 10,000, 20,000,
50,000 users. At each step, 200 sampled users (evenly spaced) get:

- insert throughput for the step's new records,
- close, flush and reopen of the tenant (open time),
- data dir size and process RSS,
- `recall(paraphrase, limit 6)` with the user's scope as the only read scope: latency, hit rate
  (hybrid), and whether the target is in the top 6,
- `recall_quiet(paraphrase, 6)` (keyword only, same scope gates): hit rate,
- vector reach: whether the target's slot is among the 1024 nearest slots of the whole tenant,
  the widest the hybrid vector channel searches for a gated reader,
- isolation: no returned record may carry a scope other than `''` or the reader's own, for the
  own-scope queries and for a cross query where the reader asks for another user's exact target.

## Host and build

- Host: Intel Xeon Gold 6230 @ 2.10 GHz, 64 logical CPUs, 96 GiB RAM, Linux 7.0 (Proxmox).
  The host was shared with other sessions' builds during the run (load average up to about 36),
  so latency figures include contention.
- Build: `cargo test --release --features dist`, `--locked`.
- Code: dm-lite `c9eab07` (the harness commit) on top of base `f49e687`. No production code changed.
- Embedder: the placeholder `HashEmbedder`. The real model (BAAI/bge-small-en-v1.5) did not load in
  this offline run, so the harness sets `DM_REQUIRE_MODEL=0`. Recall here is keyword-overlap
  recall, not semantic recall.

## Results

| users (N) | records | insert/s | dir MB | RSS MB | open s | p50 ms | p95 ms | p99 ms | hit hybrid (top 6) | hit keyword-only | vector reach (top 1024 slots) | isolation violations |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 100 | 500 | 1238 | 5.8 | 71 | 0.011 | 25.39 | 40.51 | 45.54 | 100/100 (100.0%) | 100/100 (100.0%) | 100/100 (100.0%) | 0 |
| 1000 | 5000 | 1381 | 18.6 | 91 | 0.019 | 162.29 | 201.46 | 224.37 | 200/200 (100.0%) | 200/200 (100.0%) | 200/200 (100.0%) | 0 |
| 10000 | 50000 | 1294 | 124.9 | 177 | 0.020 | 368.68 | 441.29 | 570.27 | 200/200 (100.0%) | 200/200 (100.0%) | 200/200 (100.0%) | 0 |
| 20000 | 100000 | 1154 | 244.2 | 270 | 0.027 | 518.98 | 629.47 | 748.54 | 200/200 (100.0%) | 200/200 (100.0%) | 155/200 (77.5%) | 0 |
| 50000 | 250000 | 1129 | 593.3 | 536 | 0.052 | 888.80 | 1001.12 | 1060.29 | 200/200 (100.0%) | 200/200 (100.0%) | 64/200 (32.0%) | 0 |

Latency is the recall call per sampled user (200 samples per step). The run took 1224 s in total.
All steps ran to the end; none was cut by the 10-minute step cap.

## Findings

- **Starvation point.** Vector reach falls below 100% between 10,000 and 20,000 users: 77.5% at
  20,000 and 32% at 50,000. The cause is the 1024-slot ceiling: each shape (topic and purpose pair) has about N/16
  near-duplicate targets, so past about 16,000 users a shape has more than 1,024 members. The
  measured reach matches 1024 / (N/16) (82% at 20,000, 33% at 50,000 against 77.5% and 32%).
- **Hybrid hit rate hides it here.** Hybrid hit rate stays at 100% at every step because the
  keyword channel (scope-exact in SQL) finds the target through the shared topic and purpose words
  of the paraphrase. That is not evidence the vector channel is safe. A paraphrase with no shared
  words would leave only the vector channel, and the hybrid rate would then follow the reach column.
  The placeholder embedder cannot test that case, so it stays open until a real model runs.
- **First latency problem: already at 1,000 users.** p50 is 162 ms with 5,000 records, against
  25 ms at 100 users. From the code path (`vector_channel`, `resolve_vector_hits`; not profiled), the cost is the
  gated reader widening its vector search to 1024 slots and resolving each hit with per-record SQL
  lookups. It grows to 889 ms p50 and 1.06 s p99
  at 50,000 users.
- **Memory and storage are not the limit at this scale.** RSS is 536 MB and the data dir is 593 MB
  at 50,000 users (about 11 KB per user). Reopen stays under 0.06 s.
- **No isolation violation** in any step: 0 foreign-scope records across about 600 queries per
  step (200 hybrid, 200 keyword, 200 cross-user).

## Limits

- One process, one tenant, one run per step. Synthetic text: 16 topic/purpose shapes and a 16-word
  filler vocabulary. A different vocabulary changes where the starvation point falls.
- The placeholder embedder. Hybrid numbers are keyword-overlap numbers. Paraphrase recall with a
  semantic model is not measured here.
- Latency is measured on a shared host, one query at a time, with no warm-up beyond the insert
  run itself.
- Writes go through `remember` after `set_scope_context`, not `/import`. `/import` was not exercised.
- The first run (before the vector reach column was added) gave identical hybrid and keyword
  columns at every step.

## Rerun

```
mkdir -p /dev/shm/dmtmp-i33 /dev/shm/dmbench-i33
TMPDIR=/dev/shm/dmtmp-i33 CARGO_TARGET_DIR=$HOME/.cache/i33-target RUSTC_WRAPPER= \
  cargo test --release --locked --features dist --test scope_capacity -- --ignored --nocapture
# smaller steps: SCOPE_CAPACITY_STEPS=100,1000 (cumulative user counts)
# results: /dev/shm/dmbench-i33/results.md (rewritten after every step)
```
