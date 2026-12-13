# dm-lite integrator and operator guide

**What this is for.** This guide explains how to use dm-lite as the AI memory of a multi-user product, for example an internal workspace with an AI assistant for about 300 staff. The main README covers one person and one agent harness. This guide covers the rest: architecture, identity and access, many users, embeddings, the API, running the server, governance of agent behaviour, sizing, and a worked example.

**Who reads it.** Technical teams that integrate dm-lite into a backend, and the operators who run it. Version covered: dm-lite 0.5.11. Earlier releases do not have links derived on save, explicit supersession or `dmem lint`; check `dmem --version`.

**What dm-lite is, in one paragraph.** One binary (`dmem`) that runs as a CLI, an MCP server or an HTTP server. Memory is stored per tenant: one SQLite file and one vector index. Inside a tenant, records carry a scope, a label that partitions the tenant by audience. Access is by bearer token. It is small and simple on purpose: one process, one lock per tenant, no replication, no automatic failover.

## Reading order

| # | Page | Read it to |
|---|---|---|
| 1 | [Architecture](01-architecture.md) | Learn the parts: tenant, scope, record, recall, links, supersession, lint. |
| 2 | [Identity and access](02-identity-and-access.md) | See every token type and exactly what each can read and write. |
| 3 | [Multi-user patterns](03-multi-user-patterns.md) | Choose one tenant with a scope per user, or a tenant per team. |
| 4 | [Embeddings and recall](04-embeddings-and-recall.md) | Run the embedding model, offline, and know what a model change costs. |
| 5 | [Governance](10-governance.md) | Steer agent behaviour with persona, protocols, SOPs and skills, and know what is only advice. Includes "Hooks: best practice". |
| 6 | [API reference](05-api-reference.md) | Every HTTP route and MCP tool, with a run example. |
| 7 | [Administration](06-administration.md) | Health, metrics, logs, backup, upgrade, erasure, lint. |
| 8 | [Tenants and users](06b-tenants-and-users.md) | Create, suspend and purge tenants; issue, rotate and revoke tokens; onboard and offboard. |
| 9 | [Sizing and limits](07-sizing-and-limits.md) | Check the fit for 300 staff, with the measured numbers and the gaps. |
| 10 | [Reference architecture](08-reference-architecture.md) | See one design end to end: proxy, adapter tokens, global scope, operator. |
| 11 | [Quickstart for a SaaS backend](09-quickstart-saas-backend.md) | Build the first integration in 30 minutes. |

File names keep their original numbers. The order above is the reading order.

Short paths:

- **Architect:** 1, 2, 3, then 9 and 10.
- **Backend engineer:** 1, 2, 6, 11.
- **Operator:** 7, 8, 9.
- **Support or operations lead who writes the agent rules:** 5, then 2.

## How the examples were produced

Every `curl` and `dmem` example was run against a local `dmem serve` 0.5.11 on a loopback address, with its own data directory, `DM_CONFIG=/dev/null`, and an admin token read from a 0600 file. Tokens never appear: curl examples read them from header files (`-H @ana.hdr`, mode 0600), and token files were created under `umask 077`. The test host had the real `BAAI/bge-small-en-v1.5` model cached, so recall examples used the real embedder even with `DM_REQUIRE_MODEL=0`. Ranking and score output depends on the embedder and will differ on other hardware. The names (`hub`, `support`, `user:ana`) and sample records are invented for this guide.

## What dm-lite does not do

- No replication, no automatic failover. A warm standby is a restored backup.
- One lock per tenant; no horizontal scale for one tenant.
- No encryption at rest, no per-user quota, no per-tenant metrics.
- No approval workflow for governance records, no `applies_to` field.
- A persona or protocol is advice to the model. Only tokens, scopes and server refusals are hard limits ([chapter 10](10-governance.md)).

An enterprise edition (Postgres and Milvus) is being designed for 100,000 and more users. It is not part of dm-lite.

## Related documents in this repository

- [Managed installs](../managed-install.md) and [releasing](../releasing.md).
- Design notes: [scope-exact engine](../design/scope-exact-0.3.7.md), [token blast radius](../design/token-blast-radius-01-12-2026.md) (a review at an earlier version; some findings it lists were fixed later), [scope isolation review](../design/scope-isolation-review-01-12-2026.md), [capacity measurements](../design/capacity-measurements-01-12-2026.md), [scope-keyed edges](../design/scope-keyed-edges-01-12-2026.md), [mTLS client certificate](../design/mtls-client-cert-0.5.2.md), [MCP over HTTP](../design/mcp-http-transport.md).
- [CHANGELOG](../../CHANGELOG.md) and the [main README](../../README.md).

## Open points

Things we could not confirm from the code or by running them. They are also marked "(to confirm)" in the text.

1. **Real-embedder recall at scale.** The capacity run used the placeholder embedder. Recall quality, the relevance floor and latency with the real model at 100,000 records are not measured.
2. **Concurrent clients.** All measurements are one request at a time. Lock contention with many active users is not measured.
3. **Other embedding models.** The multilingual model named in the README (`intfloat/multilingual-e5-small`) was not run. The best relevance floor for a custom model is not known; the code ships one fixed value (0.62).
4. **Timing and count side channels.** Whether other scopes' records change the timing or counts a scoped reader sees (including `/recall_explain` vector counts) is not verified. The earlier token review lists it as not verified, and we did not measure it.
5. **Adapter cap size.** We ran a cap of two scopes. How long a cap list can be, and the cost of 300 scopes, is not tested.
6. **Backup.** The online copy with SQLite's `.backup` and the restore without a vector directory were run. Copying a running data directory with plain `cp`, compatibility of a backup with an older binary, and point-in-time recovery were not.
7. **Upgrade.** `dmem upgrade` was run only to the "already up to date" answer. The download, verify and replace path was not run. There is no rollback command.
8. **Many tenants.** The cost of hundreds of open tenants is not measured.
9. **Token inventory.** No command lists a tenant's token labels or last-used time (`last_used_ms` is stamped, per the CHANGELOG, but nothing displays it in 0.5.11). Keep your own register.
10. **Governance in a non-global scope.** We ran persona and protocol import in the global scope only. Writing them into another scope with the operator token was not run.
11. **Per-harness hook limits.** Only Claude Code's limit is in the code. The limits of the other harnesses are not.
12. **Moving records.** There is no export route or copy-between-tenants command. The `dmem migrate` JSONL field names are read loosely; check your export on a sample.
13. **mTLS enforcement.** `dmem serve` does not request client certificates. A reverse proxy that does was not tested here.
14. **Multi-host revocation.** A revoke takes effect on the next request on the server that reads `iam.db`. Several hosts sharing copies of it were not tested.
15. **Sizing numbers are from one shared 64-CPU host.** Extrapolations in this guide (re-embed time for 60,000 records, recalls per second) are marked as estimates.
16. **Code behaviour the guide warns about, not changed here.** Minting `--scope-write ''` (a global writer) is accepted; an agent-labelled full-tenant token can retract governance records; the bootstrap admin token is printed to stderr; `DM_HOOK_DEBUG` writes to a shared temp path with the default mode; `dmem admin revoke ""` revokes the tenant `default`; error-path log lines can quote record uris. Each is described where it matters, with its safe practice.
