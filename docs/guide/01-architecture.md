# 1. Architecture

**What this page is for.** It explains the parts of dm-lite and how they fit, so you can decide where it sits in your product.
**Who reads it.** Architects and backend engineers, before anything else.

dm-lite is the small, single-binary edition of the memory engine. The binary is `dmem`. It runs as a CLI, as an MCP server (`dmem mcp`) and as an HTTP server (`dmem serve`). A product uses the HTTP server.

## Parts

```
 your backend / agents                         dmem serve (one process)
 ---------------------                         ------------------------------------------
  HTTP + JSON  ---- bearer token ---->  auth -> rate limit -> tenant lookup
  MCP over HTTP (POST /mcp)                         |
                                                    v
                                     one lock per tenant
                                       |                         |
                          data/tenants/<tenant>.db        data/vectors/<tenant>/
                          (SQLite: records, edges,        (vector index, rebuilt from
                           full-text index)                the database when missing)

                          data/iam.db: tenants and hashed tokens (one file, whole server)
```

- **Server.** One process. It authenticates every request with a bearer token and maps the token to one tenant.
- **Tenant.** The hard boundary. One tenant is one SQLite database file and one vector index. Nothing crosses tenants.
- **Scope.** A label on each record, inside one tenant. It partitions the tenant by audience (for example one scope per user). See [chapter 2](02-identity-and-access.md).
- **Embedder.** The model that turns text into a 384-number vector. It runs inside the server, so clients need no model. See [chapter 4](04-embeddings-and-recall.md).
- **IAM.** `iam.db` holds tenants and token hashes. A token is stored as a SHA-256 hash. The plain token is shown once, when it is minted.

The default data directory holds `iam.db`, `tenants/` and `vectors/`. This is what the test server for this guide produced:

```
data/iam.db  data/tenants/<tenant>.db  data/vectors/<tenant>/
```

## Records

A record is a piece of memory. Each record has:

- a **kind** (`memory`, `decision`, `lesson`, `incident_summary`, `runbook`, `project_convention`, `reminder`, `persona`, `protocol`, `skill`, and entity kinds such as `person`, `org`, `product`; the full list is `Kind::from_str` in `src/entry.rs`);
- a **namespace**, a path such as `resources/policies`;
- a **title** and a **body**;
- a **uri**, built as `daimon://<namespace>/<kind>/<slug of the title>`. Saving the same kind, namespace and title again replaces the record in place (a new version);
- a **scope** (empty string means the global scope).

Records are **append-only and bitemporal**. Two clocks are kept:

| Clock | Fields | Meaning |
|---|---|---|
| System time | `system_from_ms`, `system_to_ms` | When dm-lite learned the record, and when it stopped believing it. |
| Valid time | `valid_from_ms`, `valid_to_ms` | When the fact was true in the world. |

Nothing is overwritten. `forget` closes the system-time interval. `invalidate` ends the valid-time interval. Both keep history, and `recall` with `as_of` or `valid` reads the past. To erase for good, use a purge (see [chapter 6](06-administration.md)).

## Recall pipeline

`POST /recall` runs these steps (`recall_hybrid` in `src/tools.rs`):

1. **Keyword channel.** SQLite FTS5 full-text search, scored by BM25.
2. **Vector channel.** Nearest neighbours of the query vector in the tenant's vector index, scored by cosine similarity.
3. **Visibility.** Both channels only return records the token may read (scope rules). For a restricted reader the vector search widens until it has enough visible hits, up to 1,024 slots.
4. **Relevance floor.** A vector hit needs an absolute cosine of at least 0.62. A relative gate (0.45 of the best hit of a channel) also trims weak tails. This is why an off-topic query returns nothing instead of weak matches. Switch it off with `DM_RECALL_FLOOR=0`.
5. **Fusion.** Reciprocal rank fusion (RRF) with k = 60 merges the two ranked lists.
6. **Signal nudge.** A bounded multiplier (at most 1.25) from importance, recency of last access and access count. It reorders near ties only.
7. **Supersession.** A record that a live newer record supersedes is left out.
8. **Limit.** The default limit is 6. The server caps it at 1,000.

The pool before the floor is `max(2 x limit, 10)` records per channel.

`POST /recall_explain` shows the candidates, ranks, scores and why each was kept or dropped.

## Graph links

Records can be linked: `from -[rel]-> to`. Edges come from three sources:

- `[[name]]` references in a body. A save turns them into `links` edges. A reference resolves to a live record in the writer's own scope or in the global scope, never into another scope.
- `link` calls (`POST /link`, MCP `link`, `dmem link`), with a relation such as `about` or `part-of`. A scoped token needs a relation matching `^[a-z][a-z0-9_-]{0,31}$`.
- Entities (`dmem entity`, MCP `entity`): nodes such as `person` or `org`, related with `link`.

`POST /recall_expanded` and the CLI `dmem recall` (which expands 1 hop by default) pull each hit's neighbours too. Neighbours are marked `linked` and ranked by `seed weight x 0.5^hops` (`DM_RECALL_DECAY`).

## Supersession

A new record can replace an old one without deleting it. Declare it in one of two ways:

- MCP `remember` or `log_decision` with `supersedes: [uri, ...]`;
- `POST /link` with `rel: "supersedes"` (from the new record to the old).

Recall then hides the old record. As-of recall still finds it. `unlink` with `rel: supersedes` brings it back. A scoped writer may supersede only records it owns. Supersession is never guessed. See the worked example in [chapter 5](05-api-reference.md).

## Lint

`dmem lint` (or `POST /lint`) is a read-only report on store hygiene: links that did not derive, pairs where a newer record may replace an older one, records nobody recalls, empty bodies, and the size of the session-start block. It needs a full-tenant token. See [chapter 6](06-administration.md).

## Concurrency model

- One process serves all tenants.
- **One lock per tenant.** Writes and reads of a tenant take its lock for the database work. Embedding runs outside the lock. A slow request in a tenant delays other requests of the same tenant. It does not delay other tenants.
- Embedding is bounded: `DM_EMBED_CONCURRENCY` record bodies and `DM_EMBED_QUERY_CONCURRENCY` queries at once (defaults printed at start: 2 and 2 on the test host).
- There is no replication and no automatic failover. See [chapter 7](07-sizing-and-limits.md).

## Worked example

Start a server and make a tenant (the first block of [chapter 9](09-quickstart-saas-backend.md) shows how). Then, with a full-tenant token in `$TOKEN`:

```bash
curl -s -X POST $BASE/remember -H @token.hdr \
  -H 'Content-Type: application/json' \
  -d '{"text":"Leave policy: staff get 14 days of annual leave; apply through the HR portal.","namespace":"resources/policies"}'
```

```json
{"scope":"","uri":"daimon://resources/policies/memory/leave-policy-staff-get-14-days-of-annual-leave-apply-through"}
```

```bash
curl -s -X POST $BASE/recall -H @token.hdr \
  -H 'Content-Type: application/json' \
  -d '{"query":"how many days of annual leave","limit":3}'
```

The answer is a JSON list. Each item has `title`, `body`, `kind`, `namespace`, `scope`, `uri`, `importance`, `created_ms`, `system_from_ms`, `system_to_ms`, `valid_from_ms`, `valid_to_ms` and `tags`.

Output depends on the embedder. These runs used the real `bge-small-en-v1.5` model (it was cached on the test host).

Next: [2. Identity and access](02-identity-and-access.md).
