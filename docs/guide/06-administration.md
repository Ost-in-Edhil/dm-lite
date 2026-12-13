# 6. Administration

**What this page is for.** It covers running `dmem serve`: provisioning, health, metrics and logs, backup and restore, upgrade, erasure, and lint.
**Who reads it.** Operators. Tenant and user lifecycle (add, suspend, offboard) has its own page: [6b. Tenants and users](06b-tenants-and-users.md).

## Install and run

Unpack the release archive. Keep `dmem` and the native vector library (`libzvec_c_api.so` on Linux) in the same directory.

```bash
export DM_DATA_DIR=/srv/dmem/data            # tenants, vectors, iam.db live here
export DM_ADMIN_TOKEN="$(cat /etc/dmem/admin.token)"   # at least 16 characters; set it BEFORE the first start
dmem serve --addr 127.0.0.1:8077
```

**Set `DM_ADMIN_TOKEN` before the first start.** On a fresh data directory without it, the server generates a root admin token, prints it to stderr (so into your service log or journal) and writes it to `admin.token` in the data directory. That token stays valid after you set `DM_ADMIN_TOKEN` later: the server only warns, naming the file. If this happened, revoke it (`dmem admin revoke <that token>`), delete the file, and scrub the log. Rotate the admin token if it ever appeared in a log, a shell history or a chat.

At start the server prints the embedder and model cache, the embed concurrency, whether TLS is on, and `start-up checks done (N known tenant(s) opened)`. It opens every known tenant at start and reports not ready until that is done.

Choices that matter:

| Topic | What to do |
|---|---|
| Bind address | The default is `127.0.0.1:8077`. A non-loopback address needs TLS (`--tls-cert` and `--tls-key`, or `--tls-generate`). **Do not use `--allow-insecure-http` off the host**: bearer tokens and memory text would cross the network in clear text. A reverse proxy goes on the same host and talks to `127.0.0.1`; or give dmem its own TLS and restrict its port to the proxy in a firewall. |
| Admin token | Set `DM_ADMIN_TOKEN` (at least 16 characters; shorter makes the server refuse to start). Rotation: set a new value and restart. The old value is revoked. A revoked value stays revoked unless `DM_ADMIN_TOKEN_ALLOW_ROTATE_BACK=1`. |
| Data directory | `DM_DATA_DIR`, or `data_dir` in the config file, else the platform default. Use a private directory: the server runs with umask 077. |
| Config file | `DM_CONFIG` names it. `DM_CONFIG=/dev/null` means no file. |
| IAM failure | An unopenable `iam.db` stops the server (revocation could not be enforced). `--allow-env-only` overrides this. Do not use it in production. |
| Service | `dmem service install` installs `dmem serve` as a launchd or systemd user service (for a loopback daemon). On a server host, write your own unit. |
| Stop | SIGTERM or SIGINT: no new connections, in-flight requests finish for up to `DM_SHUTDOWN_GRACE_SECS` (default 15), then every tenant's vector index and database are flushed and closed. Give the service manager a stop timeout of the grace plus 10 seconds. |

All environment variables the server reads are in the table at the end of this page.

## Health, readiness, doctor

- `GET /healthz` answers 200 while the process runs. Use it for liveness.
- `GET /readyz` answers 200 or 503. Checks: `iam`, `embedder`, `vectors` (every tenant has a vector index), `data_dir`, `startup`, `shutdown`. We ran it: `{"checks":{"data_dir":"pass","embedder":"pass","iam":"pass","shutdown":"pass","startup":"pass","vectors":"pass"},"status":"ready"}`. With the admin token each check has a detail, such as `4 open tenant(s), each with a vector index`.
- `dmem doctor` (on the host that runs the server) shows the embedder, the model and its cache, and whether the server can start offline. `dmem doctor --json` is machine-readable. `dmem status` shows the store and wiring.
- If a tenant's vector index fails to open, recall for that tenant falls back to keyword only, and `/readyz` fails. The server retries the open (after 5 s, doubling up to 5 min). `DM_REQUIRE_VECTORS=1` turns the silent fallback into a 500.

## Metrics

`GET /metrics` (admin token, or `DM_METRICS_TOKEN` of at least 16 characters; set it for the scraper so the admin token stays out of monitoring). Prometheus text. We listed the series on the test server:

| Series | Type | Meaning |
|---|---|---|
| `dmem_build_info{version}` | gauge | Version. |
| `dmem_ready`, `dmem_shutting_down` | gauge | State. |
| `dmem_requests_in_flight` | gauge | Requests now. |
| `dmem_tenants_open`, `dmem_tenants_without_vector_index` | gauge | Open tenants, and those with no vector index. Alert on the second. |
| `dmem_embedder_info{name,placeholder}` | gauge | The embedder. Alert on `placeholder="true"` in production. |
| `dmem_embed_seconds{phase}` | histogram | Embedding time, `before_lock` and `under_lock`. |
| `dmem_embed_permits`, `dmem_embed_permit_wait_seconds{pool}` | gauge, histogram | Embed concurrency use, pools `save` and `query`. |
| `dmem_tenant_lock_wait_seconds`, `dmem_tenant_lock_hold_seconds` | histogram | Time waiting for, and holding, a tenant lock. The first one growing means tenants are contended. |
| `dmem_request_duration_seconds{route}`, `dmem_responses_total` | histogram, counter | Per route. |
| `dmem_zvec_failures_total{op}` | counter | Vector index operation failures. |

No label carries a tenant name. Per-tenant load is therefore not visible in metrics.

## Logs

The server logs to stderr. Collect it with your service manager. Lines you will see:

- start-up lines (embedder, concurrency, TLS, checks);
- per tenant: `rebuilding their vectors in the background`, `re-embedded N record(s)`, `vector backfill complete`;
- refusals: `dmem serve: refused: <rule>` for a guard refusal, and `dmem serve: refused kind=<401|403|429> route=<template> fp=<8 hex> tenant=<tenant> count=<n>` for auth and rate limit. `fp` is the first 8 hex of the token's hash, so you can tell tokens apart without the token. 401 lines from one address, and 429 lines from one token, are limited to one a minute, with a count;
- shutdown: `SIGTERM received ...`, `closed N tenant(s), vector index flushed for N`, `shutdown complete`.

Tokens, headers, bodies and query strings are never logged. **Record uris can be.** The error-path lines `dmem serve: refused: <message>` and some engine messages quote a record uri, and a uri holds the slug of the record's title or first words (for example `daimon://resources/notes/memory/ana-allergic-to-peanuts`). Treat the log as sensitive: restrict who reads it, set a short retention, and remember that purging a record does not rewrite old log lines. A request log per route is not written; use the metrics.

## Backup and restore

dm-lite has **no backup command**. Everything lives in the data directory:

```
iam.db                 tenants and token hashes
tenants/<tenant>.db    one SQLite database per tenant: the records
vectors/<tenant>/      the vector index (rebuilt from the database if missing)
```

**What to back up:** `iam.db` and `tenants/*.db`. The vector index is derived data. Back it up only if you want a faster restore.

**Online copy.** Each database is SQLite in WAL mode, so copying the files while the server runs can give an inconsistent copy. Use SQLite's own backup, which is safe on a running database. We ran this against the running test server:

```bash
umask 077                              # files and directories owner-only
mkdir -p restore/tenants
sqlite3 data/iam.db ".backup 'restore/iam.db'"
sqlite3 data/tenants/hub.db ".backup 'restore/tenants/hub.db'"
sqlite3 restore/tenants/hub.db 'pragma integrity_check;'
# ok
```

(`sqlite3` is not shipped with dm-lite. Install the SQLite command line tool.)

**Protect the backups.** A backup holds every record in plain text and every token hash. Create it under `umask 077` in a directory with mode 0700, and encrypt it before it leaves the host (for example with `age` or `gpg`, or an encrypted volume or bucket). Give the key to fewer people than the live server. Plain `shred` does not reliably erase a file on an SSD, a journaling or a copy-on-write filesystem; use encrypted storage and delete the key when you must destroy a backup.

**Cold copy.** Stop the server (SIGTERM flushes everything), then copy the whole data directory, or take a filesystem snapshot.

**Restore.** Put `iam.db` and `tenants/` in an empty data directory (owner-only, mode 0700 for the directory and 0600 for files) and start the server on it. We restored a tenant from the online copy above, with no `vectors/` directory:

```
dmem serve: tenant 'hub': its vector index is new but the database has records; rebuilding their vectors in the background
dmem serve: start-up checks done (1 known tenant(s) opened)
dmem serve: tenant 'hub': re-embedded 12 record(s) of 14 uri(s) in the database (closed ones have no vector)
dmem serve: tenant 'hub': vector backfill complete
```

`/readyz` was ready, and the restored tokens still worked (the token hashes are in `iam.db`). **That is also the danger: a restore revives everything the backup contained, including tokens you revoked and data you purged after the backup was made.** While the backfill runs, that tenant answers by keyword only. Backfill time equals the re-embed cost in [chapter 4](04-embeddings-and-recall.md): about 0.4 s per record on our host.

**Keep a replay log, and apply it after every restore, before traffic.** dm-lite does not remember what you removed after a backup. Keep an append-only log (owner-only, encrypted like the backups) of every revoke and purge you run, with the date: the exact `dmem admin revoke <token or tenant>`, `dmem admin rm`, `dmem admin purge_scope`, `dmem admin purge` / `dmem purge`, and `dmem admin purge_tenant` commands. After a restore:

1. Start the restored server on loopback only, or keep it behind the firewall.
2. Replay every log entry newer than the backup. Revokes first, then purges.
3. Run a recall for a few erased phrases and a call with a revoked token, and confirm `[]` and 401.
4. Only then open the port.

If a token value in the log is itself a secret you do not want to keep, log the tenant name and revoke the whole tenant, then mint fresh tokens. A `forget` is not erasure and does not need replay for erasure, but it should be replayed to keep the record retracted.

**What is not covered.** There is no replication, no automatic failover and no point-in-time recovery. A warm standby is a restored backup on another host. Back up on a schedule that matches the data you can afford to lose. Test the restore, and keep the vector library and binary versions in step with the backup (a backup made by a newer version may not open in an older one: to confirm).

Erased data stays in old backups (see below).

## Upgrade

```bash
dmem upgrade
```

`dmem upgrade` finds the newest release on GitHub Releases, downloads the archive and its detached `.minisig` signature, verifies the signature against a release key compiled into your binary, asks for confirmation (`--yes` skips only the question), then replaces the binary and the native vector library. An unsigned or tampered archive never leaves the temporary directory. `--pre` includes pre-releases. We ran it on a copy of 0.5.11 and it answered `dmem 0.5.11 is already up to date (latest stable: X)` and changed nothing. **We did not run the replace path** (it replaces the binary).

Rules from the code and the README:

- A **managed install** does not self-upgrade. If the file `.daimon-managed` sits beside the real `dmem` binary, or `DM_MANAGED` is `1`, `true`, `yes` or `on`, `dmem upgrade` refuses before it does anything, names the installer's command and exits 3. See [managed-install](../managed-install.md).
- A release key was replaced in 0.3.6: an install on 0.3.5 or older must be installed by hand once.
- Roll the **server first, then the clients**. A newer client may refuse features an older server lacks (`--scope` against a server older than 0.3.7).
- Stop with SIGTERM, replace the binary and the library together, start. Restarting is not hot: requests during the restart fail.
- First start of 0.5.11 derives `[[name]]` link edges for existing records, once, and logs the count. 0.5.9 added `child_tokens`; 0.5.11 added tables `refs`, `derived_edges`, `derived_state`, `supersedes`. An older binary ignores them, so a downgrade is possible but loses their effect (children refused, supersession not applied). **Revoke `no_global` tokens before a rollback to a version older than 0.5.9**: an older binary ignores the flag and reads the global scope again (CHANGELOG 0.5.9).
- Take a backup before an upgrade. There is no rollback command: restore the old binary and the backup.

## Purge and erasure at rest

`forget` and `invalidate` keep history. To remove data so that it cannot be read from the files, use a purge. A purge deletes every version of the records, their full-text entries, vectors, edges, and the link and supersession bookkeeping, then runs `VACUUM` and truncates the write-ahead log, and also erases quarantined index copies.

| Command | Who | Erases |
|---|---|---|
| `dmem purge --namespace NS` (`POST /purge`) | Full-tenant token with no agent label | Every record under the namespace prefix, in every scope. A prefix matches whole path segments (`a/b` erases `a/b` and `a/b/...`, not `a/bc`). |
| `POST /admin/purge` | Root admin | The same, in one named tenant. |
| `dmem admin purge_scope <tenant> <scope>` | Root admin | Every record of exactly one scope. Never the global scope (400). |
| `dmem admin purge_tenant <tenant>` | Root admin | A whole tenant: database, vector index, tokens. The tenant must be suspended first (`dmem admin rm`); otherwise 409 `the tenant is active: suspend it with /admin/rm first`. |

Ran on the test server: `dmem admin purge_scope hub user:ben` answered `erased 1 record (1 version) of scope user:ben in hub`, and a full-tenant recall for that user's note then returned `[]`. A second call returns `erased 0 records`.

"Erased" means erased from dm-lite's own database and index files, and only for `purge`, `/admin/purge` and `purge_scope`, which overwrite freed pages (`secure_delete`), rebuild the full-text index, `VACUUM` and truncate the log. Be exact about what is **not** erased:

- **No purge overwrites the disk blocks it frees.** `purge`, `/admin/purge` and `purge_scope` overwrite freed database pages inside the file, but the write-ahead log is only truncated, `VACUUM` frees the file's tail, and the old vector index directory is deleted after the rebuild (its documents hold uris): the freed bytes can stay in blocks on the filesystem until reused. `purge_tenant` deletes the files with no overwrite at all. This holds on any filesystem; on SSD and copy-on-write storage even more.
- **Backups and snapshots**, and old blocks on copy-on-write filesystems. Erasure on request therefore needs a backup policy (expire them, or restore, replay and purge). See the replay log above.
- **The server log.** Lines can quote record uris, whose slugs come from titles and first words.
- **Copies made by the agent side:** the harness's own transcripts of text that recall injected into a session; the hook debug log if `DM_HOOK_DEBUG` was on; `dmem-pre-edit-*.seen` files (lists of uris) in the temp directory; skills written to disk by `dmem skills sync`; and the model provider's copy of anything the model saw. dm-lite cannot reach these. Delete or expire them by your own procedure.
- **`forget` and `invalidate` are not erasure.** They keep every version for history and as-of recall.
- **A namespace purge hits every scope.** `dmem purge --namespace NS` and `/admin/purge` erase that namespace for all users, not only one. To erase one person, use `purge_scope`.

Purge uses the long timeout (`DM_LONG_REQUEST_TIMEOUT_SECS`). Do not retry blindly after a 408; a repeat purge of an already-erased prefix answers 0.

## Lint

`dmem lint` reads the whole store and reports. It never writes and never bumps an access signal. It needs a full-tenant token without an agent label.

```
records: 21 live (agent_lesson 1, decision 1, incident_summary 1, memory 13, ...)
links: 1 references, 1 resolved, 0 without an edge, 0 unresolved, 0 ambiguous
records a newer one may replace: 1 pair(s)
  1.00  daimon://resources/policies/memory/travel-policy-economy-class-for-flights-under-6-hours  ->  daimon://resources/policies/memory/travel-policy-economy-class-for-flights-under-5-hours
unused for 180 days: 1 record(s), 1 never recalled
empty body: 0
persona and protocols: 2 record(s), 95 chars (about 23 tokens)
```

How to act on it:

- `without an edge` should always be 0. If not, run `dmem reindex_links` (a repair).
- "may replace" pairs: if the newer record really replaces the older one, declare it: `dmem --scope '' link NEW OLD --rel supersedes`. dm-lite does not guess this.
- Unused records: review, then `forget` or leave. `--stale_days N` sets the age.
- Session-start size: see [chapter 10](10-governance.md).
- `--similar X` (0.3 to 1.0) sets the word overlap for pairs. It looks at the 50,000 most important live records and 200,000 edges; `truncated` says when that cut in.

On a tenant with the explicit-write-scope policy, `lint` counts as a full-tenant operation that needs a named scope: run `dmem --scope '' lint` (without it the server answers `lint needs a full-tenant token`). Run it on a schedule (weekly) and send the output to the people who own the rules.

## Other commands for operators

| Command | Use |
|---|---|
| `dmem reindex_embeddings` | Re-embed every live record after a model change (server stopped; `DM_TENANT=<tenant>`). |
| `dmem reindex_links` | Repair: re-derive `[[name]]` edges. |
| `dmem reindex_mentions` | Add `mentions` edges between records and the entities named in their text. |
| `dmem skills import <dir>` | Load skills. Needs the root admin token for a remote server: `DM_TOKEN="$(cat admin.token)" dmem skills import <dir>` (the token stays out of your shell history and out of other users' `ps`). |
| `dmem login <url> [--ca-cert ...]` | Point a client at a server. Give the token with `DM_LOGIN_TOKEN` or the prompt, never as an argument (an argument lands in shell history and `ps`). Note that the `dmem admin add` output prints a `dmem login <url> <token>` line: do not paste it as is. |

## Server environment variables

| Variable | Default | Meaning |
|---|---|---|
| `DM_DATA_DIR` | platform default | Data directory. |
| `DM_CONFIG` | platform default | Config file path. |
| `DM_ADMIN_TOKEN` | none | Root admin token, at least 16 characters. |
| `DM_METRICS_TOKEN` | none | Scrape-only token for `/metrics`, at least 16 characters. |
| `DM_TOKEN_<TENANT>[__<AGENT>]` | none | A static full-tenant token, at least 16 characters. Outside IAM. |
| `DM_REQUIRE_MODEL` | required | `0`, `false` or `no` allows the placeholder embedder (tests only). |
| `DM_REQUIRE_VECTORS` | off | A tenant with no vector index fails requests (500). |
| `DM_RATE_PER_MIN` | 600 | Requests per token per minute. 0 is off. |
| `DM_REQUEST_TIMEOUT_SECS` | 60 | 1 to 3600, 0 is off. |
| `DM_LONG_REQUEST_TIMEOUT_SECS` | 3600 | For bulk routes. |
| `DM_HEADER_TIMEOUT_SECS` | 10 | 1 to 60. |
| `DM_SHUTDOWN_GRACE_SECS` | 15 | 0 to 3600. |
| `DM_EMBED_CONCURRENCY`, `DM_EMBED_QUERY_CONCURRENCY` | half the CPUs (1 to 2), 2 | 1 to 64. |
| `DM_RECALL_FLOOR`, `DM_RECALL_FLOOR_SCOPE`, `DM_RECALL_EXPAND`, `DM_RECALL_DECAY` | see [chapter 4](04-embeddings-and-recall.md) | Recall tuning. |
| `DM_CANDLE_*`, `DM_M2V_MODEL`, `HF_HOME`, `HF_HUB_OFFLINE` | see [chapter 4](04-embeddings-and-recall.md) | Model and cache. |
| `DM_MANAGED` | unset | Marks a managed install. |

Next: [6b. Tenants and users](06b-tenants-and-users.md).
