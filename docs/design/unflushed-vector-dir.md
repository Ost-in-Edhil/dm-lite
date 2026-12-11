# A vector directory whose creation was interrupted

Status: built in 0.5.6 (commit 3b0efea, "rebuild a vector directory whose creation was
interrupted"; test `an_index_directory_whose_creation_was_interrupted_is_moved_aside_and_rebuilt`).
Found on a live deployment on 19-11-2026 (dmem 0.4.2); 0.5.4 had the same behaviour. The text below
is the original design and diagnosis.

## What happened

After a restore onto a freshly formatted volume, 7 of 11 tenants (all empty) had
`vectors/<t>/` with only `LOCK`, `manifest.0` and `idmap.0`: no segment `0`, no `del.0`. dmem
logged `zvec vector index unavailable (... segment path not found ...)`, the tenant fell back to
keyword-only, `/readyz` answered `{"vectors":"fail"}` and the pod was not Ready. The server's
retry thread (5 s doubling to 5 min) failed the same way every time.

## Why

zvec creates a collection in steps (`CollectionImpl::create`): make the directory, take the
`LOCK`, write the id map (`idmap.0`) and the empty delete store (`del.0`), start the version
manager (`manifest.0`), then create the first segment (`0`) and write the manifest again. It is
not atomic. A completed creation has `0` at once (checked on a running server: a new tenant had
`0`, `LOCK`, `del.0`, `idmap.0`, `manifest.0` before any flush). A process killed between those
steps leaves a directory that `Collection::open` cannot reopen. dmem does not treat it as fresh
(`fresh = !vdir.exists()`), `torn_reason` only looks at the newest `manifest.N` (non-empty here),
and the dirty-marker probe runs only when a `<t>.dirty` marker exists. Nothing recreates it.
A fresh empty index that opens fine counts as having an index; the failure is the open.

Most likely sequence on the pod (not proven): the first start after the restore opened the 11
tenants, was killed (a failed probe, an out-of-memory kill, a replaced pod) while it was creating
the empty ones, and the next start found them half made. The four tenants with data had
finished before the kill.

Reproduced with the live 0.4.2 binary and library: create an index, delete `0` and `del.0`,
open again: unavailable. `dmem reindex_embeddings` on that directory fails too ("vector index
unavailable; cannot reindex embeddings"). Moving the directory aside and opening once cleanly
makes a good index (this is what was done on the pod, by hand).

## The fix

In `open_vector_index`, when `ZvecIndex::open` fails and ALL of these hold:

1. the directory exists;
2. the error is not a lock error (`is_lock_error`: another process, such as the server beside a
   CLI run, holds the index; that is "in use", not damaged);
3. the directory has no segment directory `0`;

then quarantine it (`<t>.corrupt-<UTC stamp>`, nothing is deleted), log one line saying why, and
create a fresh index, which the existing backfill fills from the database. The server's retry
thread reaches the same code, so a tenant that is stuck at start heals within its retry interval.

Do NOT test "no segment `0`" before the open, in `torn_reason`: a creation in progress in
another process has no segment yet, and a CLI run beside a server could move that index aside.
The failed open (not a lock error) is the evidence. Checked: a CLI opening a tenant that a
running server holds fails with `Can't lock read-write collection: .../LOCK`, which
`is_lock_error` already matches, so the rule leaves it alone.

Open question for review: also require `del.0` to be absent? The reproduction shows both gone;
the pod showed neither. "No `0`" is the condition that matters (a collection that was ever
flushed has it); keep it as the single condition unless a case shows otherwise.

## Tests (red first)

- Build a directory in the broken state (index created and closed, then `0` and `del.0` removed);
  `open_vector_index` returns an index, the old directory is at `<t>.corrupt-...`, and the log
  line is printed.
- With records in the database, the `.backfill` marker is written and the backfill refills it.
- A directory held open by another process (a second open in a child) is NOT moved: lock error.
- A healthy index and a flushed empty index (has `0`) are untouched.
- The server path: a tenant started with the broken directory has `has_vector_index` true after
  the first retry and `/readyz` passes.

## Also in this item

- README spelling: the subcommand is `dmem reindex_embeddings` (underscore). The README said
  `reindex-embeddings` (fixed on this branch); the same hyphen appears in the user-visible error
  text in `src/tools.rs` ("reindex-embeddings runs in embedded mode...") and in a comment in
  `src/server.rs`; correct both with the code change. Released CHANGELOG entries keep their
  wording; the next entry says which spelling is right.
- Prevention is the pod's: do not kill dmem while it is opening tenants for the first time (a startup probe or grace long enough for the first open of every tenant). Until this item ships, a kill during that window can leave half-made indexes, and the manual fix above applies.
