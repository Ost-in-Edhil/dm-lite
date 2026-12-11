# Folder-scoped recall: a vector-side filter (0.6)

Status: a note for 0.6, not built. 0.5.3 fixes the keyword side exactly and the vector side
approximately; this records what is left and what the measurements say.

## What 0.5.3 does

`recall_in` (POST /recall with `namespaces`) now applies the folder prefixes inside both
channels. The keyword query carries them before its `LIMIT`. The vector search is still a
nearest-neighbour search over the whole tenant: hits outside the folders are dropped after
the search, and the search widens (k x4, up to 4096 slots when scoped) until it has found
enough records under the folders.

## What is left

The widening is top-N-then-filter. A folder whose records rank below the 4096th nearest slot
is not found on the vector side, however the keyword side does.

Measured on the real embedder (candle bge-small, 400 on-topic records in one folder, 3 in
another, real sentences, query "how were the tender bids evaluated and ranked"):

| record | cosine | rank of 403 |
|---|---|---|
| Small notes0 | 0.671 | 383 |
| Small notes1 | 0.655 | 401 |
| Small notes2 | 0.636 | 402 |
| best Big | 0.730 | 1 |

- All three cleared the 0.62 cosine gate, but the lowest by only **0.016**. A folder whose
  text is a little further from the query is gated out, scoped or not.
- They only surfaced after the search had widened past about **1000 slots** (the steps are
  20, 80, 320, 1280). With 400 competing records that is cheap; with a tenant of tens of
  thousands it reaches the 4096 cap before the folder.
- `DM_RECALL_FLOOR_SCOPE=area` does not change either point: it moves the relative gate, not
  the absolute cosine gate, and not the search depth.

## The 0.6 change

Add a `namespace` string field to the zvec collection schema and pass
`filter("namespace like 'p%' or ...")` in the search query, so the index returns only the
folders' slots (zvec's query builder supports `filter`, its parser supports `LIKE`).

- New tenants get the field from the schema. Existing collections need `add_column` and a
  backfill (re-upsert of every slot, as `rebuild_keeping` does). Measure the backfill time on a
  real tenant before choosing between doing it on open and doing it by a command.
- Test that an **old dmem opens the new index** (a collection with an added column) and that
  a new dmem opens an old index and backfills.
- LIKE escaping: a prefix is literal. Escape `%`, `_` and the escape character, or compare
  another way; test a folder named `100%_done`.
- Decide with the real embedder what the cosine gate should do for a folder-scoped recall:
  keep 0.62, or take a lower, scoped one. The margin above is the case for deciding it.
