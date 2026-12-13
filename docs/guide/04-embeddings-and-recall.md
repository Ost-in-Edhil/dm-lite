# 4. Embeddings and recall

**What this page is for.** It explains the embedding model dm-lite uses, how to run it offline, what a model change costs, and which numbers we measured.
**Who reads it.** Operators who deploy the server, and engineers who tune recall quality.

## What an embedding does here

An **embedding** is a list of numbers (a vector) that stands for the meaning of a text. dm-lite embeds every record body when it is saved, and every query when it is recalled. The vector channel of recall finds records whose vectors are close to the query vector. This finds a record that shares no words with the query.

Example, run on the test server with the real model: the query `how many days of annual leave` found the record "Leave policy: staff get 14 days of annual leave; apply through the HR portal." The explain output showed keyword rank 1 and vector rank 1 with cosine 0.79.

## The default model

| Item | Value |
|---|---|
| Model | `BAAI/bge-small-en-v1.5` (English-first) |
| Runtime | candle (pure Rust), CPU |
| Vector size | 384 numbers |
| Size on disk | about 130 MB (README) |
| Process memory | about 0.8 to 1.2 GiB for a warm server (README, order of magnitude) |
| Source | Downloaded from HuggingFace on first use into the standard HuggingFace cache |
| Input limit | 512 tokens per window. A longer body is split into windows of up to 510 tokens, up to a cap of about 130 KB of body. Text beyond the cap is found by keyword search only. |

The server needs the model. If it cannot load, `dmem serve` does not start (a clear error names the model and the cache). Clients need no model: embedding happens on the server.

Check readiness before you deploy:

```bash
dmem doctor
```

```
dmem 0.5.11 - doctor
mode        : embedded
embedder    : candle-bge-small
model       : BAAI/bge-small-en-v1.5
model_cache : <HuggingFace cache dir>
model_cached: yes
offline_ok  : yes
model_state : ok (the model is cached)
```

`dmem doctor --json` prints the same as JSON (`model_cached`, `model_state`, `first_run_needs_network`, ...).

## Offline and air-gapped use

Fill the cache on a connected machine, carry it over, and forbid downloads:

```bash
HF_HOME=/srv/hf-cache HF_HUB_OFFLINE=1 dmem doctor      # model_cached: yes
HF_HOME=/srv/hf-cache HF_HUB_OFFLINE=1 dmem serve --addr 127.0.0.1:8077
```

The cache is `HUGGINGFACE_HUB_CACHE` if set, else `$HF_HOME/hub`, else `~/.cache/huggingface/hub`. The README ("Offline / air-gapped") has the exact steps to fill and copy the cache (`tar` the `models--BAAI--bge-small-en-v1.5` directory so the `refs/` and snapshot links survive). With `HF_HUB_OFFLINE=1` nothing is downloaded.

## Other models

You can load another 384-number BERT-type checkpoint without a rebuild:

| Variable | Use |
|---|---|
| `DM_CANDLE_MODEL` | HuggingFace model id. Must produce 384-number vectors and have a `tokenizer.json`. |
| `DM_CANDLE_POOLING=mean` | For models trained with mean pooling (the e5 family). Default is CLS pooling. |
| `DM_CANDLE_PREFIX_QUERY`, `DM_CANDLE_PREFIX_DOC` | Role prefixes some models expect, for example `query: ` and `passage: `. |
| `DM_CANDLE_F16=1` | Load weights as half precision (half the model memory). |
| `DM_M2V_MODEL` | Model id for a build with the `model2vec` feature (smaller, weaker recall). |

The README names `intfloat/multilingual-e5-small` as a choice for English plus Malay. We did not run it for this guide (to confirm).

A custom model reports its name as `candle-custom`. The recall floor (cosine 0.62) was calibrated on bge-small. Cosine scores differ by model, so after a model change check the floor with `dmem recall --explain` on real queries, and set `DM_RECALL_FLOOR=0` to switch it off while you tune (to confirm: the best floor for a custom model; the code ships one fixed value).

## What a model change costs

Vectors from two models cannot be compared. After you change the model (or after running on the placeholder embedder), every record must be embedded again:

1. Stop the server (the index must not be open elsewhere).
2. For each tenant: `DM_TENANT=<tenant> dmem reindex_embeddings`.
3. Start the server.

The command re-embeds every live record. It is idempotent. The cost is one embedding per live record. We measured it on a copy of a tenant (a 64-CPU shared host, 2 embedding permits not applicable because the command runs embedded):

| Records | Wall time |
|---|---|
| 18 (including model load) | 5.4 s |
| 300 | 2 min 3 s |

That is about 0.4 s per record on that host. Extrapolating to 60,000 records gives about 7 hours. This is an estimate, not a measurement. Measure on your own hardware before you plan a window. A closed (forgotten) record has no vector.

If the vector index is missing or damaged, the server rebuilds it from the database in the background. We restored a tenant from a database backup with no vector directory: the server logged `rebuilding their vectors in the background`, then `re-embedded 18 record(s)`, then `vector backfill complete`, and recall worked. Until then the tenant answers by keyword only. See [chapter 6](06-administration.md).

## Placeholder embedder

`DM_REQUIRE_MODEL=0` lets the server run without the model on a hash-based placeholder (256 numbers, keyword overlap, not meaning). It is for tests only. `/readyz` reports `degraded: placeholder embedder`. Records saved meanwhile keep placeholder vectors, so run `reindex_embeddings` before you use that data with the model. If the model is cached, `DM_REQUIRE_MODEL=0` still loads it, which is what happened on the test host: all examples in this guide ran with the real model.

## Measured numbers

**Capacity run** (`docs/design/capacity-measurements-01-12-2026.md`; placeholder embedder, one tenant, 5 records per user, one query at a time on a shared 64-CPU host). Recall latency of a scoped reader:

| Users | Records | p50 | p95 | Vector reach |
|---|---|---|---|---|
| 100 | 500 | 25 ms | 41 ms | 100% |
| 1,000 | 5,000 | 162 ms | 201 ms | 100% |
| 10,000 | 50,000 | 369 ms | 441 ms | 100% |
| 20,000 | 100,000 | 519 ms | 629 ms | 77.5% |
| 50,000 | 250,000 | 889 ms | 1,001 ms | 32% |

**Our own run for this guide** (real `bge-small-en-v1.5`, one tenant, 300 records over 30 scopes, one sequential client, same shared host): save p50 209 ms (p95 235 ms), full-tenant recall p50 163 ms (p95 182 ms). Embedding dominates both. The server logged 41 embeddings at a mean of about 0.16 s each (from `dmem_embed_seconds`).

What is not measured: real-embedder recall at scale (the capacity run used the placeholder), concurrent clients, and recall quality for paraphrases at scale. See [chapter 7](07-sizing-and-limits.md).

## Tuning knobs

| Variable | Default | Effect |
|---|---|---|
| `DM_RECALL_FLOOR` | on | `0`, `off`, `false` or `no` switches the relevance floor off. |
| `DM_RECALL_FLOOR_SCOPE=area` | off | A folder-scoped recall judges the relative gate against the best hit in the folders. |
| `DM_RECALL_EXPAND` | 1 | Graph hops for the per-prompt hook (0 off, at most 5). |
| `DM_RECALL_DECAY` | 0.5 | Per-hop score decay of linked records. |
| `DM_RECALL_BODY_CHARS` | built in | Body clip in the per-prompt block. |
| `DM_EMBED_CONCURRENCY` | half the CPUs, 1 to 2 | Record bodies embedded at once across tenants (1 to 64). |
| `DM_EMBED_QUERY_CONCURRENCY` | 2 | Recall queries embedded at once (1 to 64). |

Next: [10. Governance](10-governance.md), then [5. API reference](05-api-reference.md).
