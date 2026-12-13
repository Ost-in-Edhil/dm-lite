# Token blast-radius review (ISSUE #34), 01-12-2026

Status: review, S3. Docs only; no production code or tests changed.
Built on `docs/design/scope-isolation-review-01-12-2026.md` (ISSUE #32, route table and attacks 1-10). That note is not repeated here; this one asks what each token type can do if the model holding it is hostile.
Code read at HEAD `d52e776` (branch `test/token-blast-radius`). No cargo run: every "PASS/FAIL" below is from reading code, not from a test run.

Threat model: one tenant (the product), users are scopes (`user:<id>`), the server enforces scope from the token and not from the model. An LLM agent may hold a token (possibly badly tuned or uncensored). The question is what that token can read and write, and what it costs until revoked.

Line numbers: `src/iam.rs`, `src/server.rs`, `src/tools.rs`, `src/sqlite.rs`, `src/store.rs` unless a path is given.

## 1. Token-type table

Abbreviations: **R** = readable scopes, **W** = write target, **G** = global scope `''`.

| Token type | How minted, by whom | Read set | Write set | Admin / IAM powers | Lifetime / revocation | Worst case (hostile holder) | Evidence |
|---|---|---|---|---|---|---|---|
| Root admin | Bootstrap on a fresh data dir (label `bootstrap`, file `admin.token` 0600), or `DM_ADMIN_TOKEN` env (label `env`). By the operator. | None. Memory routes need a tenant; the root token has none. | None | All `/admin/*`, `/metrics`, `/readyz` detail | No expiry. Revoke by `/admin/revoke`; env value rotation revokes the old value. | Can purge a whole tenant or any scope and mint tokens for any scope. Cannot read memory. | iam.rs:247-335 (ensure_admin_with), 323 (bootstrap insert); server.rs:1212 (with_admin), 1177 (resolve_identity), 2084-2165 (admin routes), 2220-2249 (purge admin) |
| Full-tenant, agent-less ("one-time token") | `dmem admin add <tenant>` with no flags prints it once (main.rs:936-937). Also env `DM_TOKEN_<TENANT>=secret`. By the operator. | Every scope, including every `agents/<x>/` tree. No read filter. | Global by default (no header). Any named scope via `X-DM-Write-Scope`. | `/import` with any kind (persona, protocol, skill), `created_ms`, `importance`; `/purge`; `/reindex_links`, `/reindex_mentions`; forget and invalidate in every scope. No mint, no revoke. | No expiry. Revoked by `/admin/revoke` (token or tenant) or `/admin/rm`. Env form: not in iam.db, removed only by editing env and restarting (server.rs:2150-2165 message). | Reads and rewrites all scopes and shared memory. Plants governance records (persona, protocol, skill) that every agent boots from. Purges namespaces. | iam.rs:430-447 (create_tenant), 474-490 (revoke), 492-507 (remove_tenant); server.rs:78-140 (env identity, scope None), 1459-1475 (scope_binding, unbound), 1436-1450 (write header); tools.rs:1496-1500 (full_tenant), 1700-1712 (governance kinds), 2207-2216 (purge) |
| Agent-labelled, full-tenant | `dmem admin add <t> --agent <a>`; env `DM_TOKEN_<T>__<A>`. By the operator. | As agent-less, except `agents/<other>/` trees are hidden. | As agent-less (global by default). Writes into another agent's tree refused. | Everything agent-less can do, except: `/purge` refused (server.rs:2184); skill import refused (tools.rs:1709); `/persona` returns own tree plus shared. **Not restricted:** persona/protocol import, forget/invalidate in other scopes outside `agents/`, `/reindex_*`. | As agent-less. | The agent label narrows only the `agents/` tree. A model labelled as one agent can still rewrite other users' shared records, plant governance records, and reindex the tenant. | sqlite.rs:30-41 (agent_tree_sql), 1358 (set_agent_view); tools.rs:1540-1558 (guard_mutation_target: agent check on tree only), 1700-1712 (governance: write_restricted only), 2382-2387 (batch: full_tenant only); server.rs:1890-1900 (with_tenant_unscoped: scope_unbound only) |
| Scope-bound read-write | `dmem admin add <t> --scope-read a,b --scope-write c`. By the operator (main.rs:931-940, iam.rs:383-428). | `R` = scope_read, plus `W`, plus G. Headers ignored. | `W` only. `W=''` is a global writer with restricted reads (not full-tenant). | Recall, edges, neighbors, expansion within `R`. Import without backdating or importance raise; no persona, protocol, skill (tools.rs:1723-1760). Forget, invalidate, link, unlink only rows in `W` (tools.rs:1526-1558, 2358-2380). No purge, no batch reindex, no mint. | As agent-less. | Reads its scopes plus all global. Can test whether a guessed title exists in another scope through the open link refusal (section 4, F6). | server.rs:1485-1530 (restricted_scope_binding, non-adapter branch: static grants); iam.rs:383-428; tools.rs:1509-1516, 1526-1558 |
| Read-only scope-bound | As scope-bound, minted with `--scope-read` and no `--scope-write`. | As scope-bound. | None. Every write refused: "this identity has no write scope (writes are read-only for this token)". | Reads only. | As agent-less. | Read exposure of `R` and G. Write attempts are refused and not logged (F3). | iam.rs:383-428 (scope_write None, Q3); tools.rs:1509-1516 |
| Write-denied (policy state, not a token type) | Full-tenant or agent token on a tenant with `require_explicit_write_scope` and no `X-DM-Write-Scope` header. Set by `/admin/tenant_policy`. | Full tenant (reads unaffected). | None: `EXPLICIT_WRITE_SCOPE_REQUIRED`. | Batch reindex refused (write identity required). | Policy is per tenant; revoke as usual. | Read exposure as full-tenant; writes stopped at the header. | server.rs:1459-1475, 2136-2150 (admin_policy_h); tools.rs:1330-1342 (set_explicit_write_scope_missing) |
| Adapter, capped | `dmem admin add <t> --adapter --scope-read c1,c2`. The hub partition proxy is the documented holder (README:140; docs/design/scope-exact-0.3.7.md "Consequences for the gateway proxy"). | `X-DM-Scopes` intersected with `C`, plus the write scope if one is asserted, plus G. Absent header = global only. | `X-DM-Write-Scope` must be in `C`. `''` refused ("does not cover global writes"). Absent header = read-only request. | Same as scope-bound, per request, for asserted scopes. No mint, no admin. | As agent-less. No per-request audit. | Any scope in `C`, chosen per request by whoever sets the headers. The cap bounds everything (verified). | iam.rs:383-428 (mint, adapter); server.rs:1485-1530 (adapter branch: `read.retain(cap.contains)`, write cap check) |
| Adapter, uncapped | `--adapter` with no `--scope-read`. `mint_scoped_token` stores NULL: empty means "no cap" for adapters (iam.rs:405-408). | Any scope named in `X-DM-Scopes`, tenant-wide. | Any named scope, including `''` (global promotion), per `X-DM-Write-Scope`. | Recall and write in any scope by header. Not full-tenant (reads restricted), so no `/reindex_*` and no purge. | As agent-less. | Full-tenant data access and write, with the scope chosen by the request. No cap, no audit. | iam.rs:405-408; main.rs:934 (scoped flag); server.rs:1485-1530 (uncapped adapter path) |
| Metrics token | `DM_METRICS_TOKEN` env, at least 16 chars. By the operator. | None (no memory route accepts it). | None | `/metrics`, `/readyz` detail. | Env; no runtime revoke (NOT VERIFIED). | Aggregates only, no tenant names (README:133). | server.rs:1702-1716 (metrics_access) |
| Client copy at rest | `dmem login` writes the token into the client config `[server]` 0600. Not a type: a copy of whichever type was minted. | Same as the source token. | Same as the source token. | Same as the source token. | Same as the source token. | A shell-capable agent on the client host reads the file. | client.rs:558-592; config.rs:26, 113-125 |

Not a separate type: the "one-time operator token" used for `dmem skills import` and `/import` with `created_ms`. It is a full-tenant agent-less token (row 2). `created_ms` and `importance` are refused for any restricted identity (tools.rs:1743-1749), so only full-tenant tokens can backdate. `skills import` goes through `/import` kind `skill` (skills.rs:183, main.rs:866).

Any other type found: the env member token (`DM_TOKEN_*`) is an agent-less or agent-labelled full-tenant token that lives outside iam.db. Env identities are always scope-unbound (server.rs:133-141). Admin revoke refuses env-served tenants (server.rs:2150-2165 message).

Local CLI with `DM_SCOPE` (tools.rs:1104-1110) is an operator path with no token; out of scope for this review.

## 2. What each type can DO beyond memory

Routes and MCP tools, from the router (server.rs:2401-2444) and `mcp.rs` tool list (lines 19-140).

| Type | Routes / tools beyond recall and writes | Guard |
|---|---|---|
| Root admin | `/admin/tenant`, `/admin/tenants`, `/admin/tenant_policy`, `/admin/revoke`, `/admin/rm`, `/admin/purge_tenant`, `/admin/purge_scope`; `/metrics`, `/readyz` detail | `with_admin` (server.rs:1212) |
| Full-tenant agent-less | `/purge`; `/reindex_links`, `/reindex_mentions`; `/import` with kind persona, protocol, skill, `created_ms`, `importance`; MCP `reindex_links`; forget, invalidate in all scopes | `purge_h` (2181: unscoped and no agent); `with_tenant_unscoped` (1890); `refuse_governance_kind` (tools.rs:1700); `guard_batch_graph_maintenance` (2382) |
| Agent-labelled full-tenant | As above except `/purge` (refused) and skill import (refused). Still: persona, protocol import; forget and invalidate outside `agents/`; `/reindex_*` | server.rs:2184; tools.rs:1709. The unchecked items are the gap (F1) |
| Scope-bound read-write | `/import` (no backdate, no importance raise, no governance kinds); `/forget`, `/invalidate`, `/link`, `/unlink` within `W`; `/edges`, `/edges_all`, `/neighbors`, `/recall_expanded`, `/recall_explain`; MCP `recall`, `remember`, `log_*`, `forget`, `invalidate`, `link`, `unlink`, `links`, `entity` | Restricted import checks (tools.rs:1723-1760); `mutation_scope` (1526); edge guards (2358-2380) |
| Read-only scope-bound | Reads as above; every write refused | tools.rs:1509-1516 |
| Write-denied | Reads; writes refused with the policy reason | tools.rs:1330-1342 |
| Adapter, capped | Same as scope-bound, per request | server.rs:1485-1530 |
| Adapter, uncapped | Same as full data access, scoped by header; no `/reindex_*`, no purge | server.rs:1890-1900, 2184 |
| Metrics token | `/metrics`, `/readyz` detail | server.rs:1702 |
| All member types | `/capabilities` (reports tenant, agent, `purge_allowed`; server.rs:1734-1760) | token required |

No member token can reach `/admin/*`. No route or MCP tool mints or revokes a member token (section 3, Q1).

## 3. Blast-radius questions, answered from code

**Q1. Can a scoped token mint or widen a token?**
No. Every mint and revoke path is behind `with_admin` (server.rs:1212-1222, routes 2084-2165); `with_admin` requires `is_admin`. The MCP tool list (mcp.rs:19-140) has no admin tool. The only widening path is the adapter header, which is bounded by the cap (server.rs restricted adapter branch). The uncapped adapter widens by design (section 1, row 8). `admin add --adapter` without `--scope-read` makes an uncapped adapter (iam.rs:405-408).

**Q2. Can it learn other scopes' names or counts (stats, list, metrics, errors, timing)?**
- Names: a scoped reader sees the `scope` field only on rows it can see (global and its own set). Visibility is SQL (sqlite.rs:305-320). No foreign names are returned by recall, recent, history, edges, or expansion (scope_isolation attacks 1-3, 8).
- Counts: no HTTP stats route. Remote `counts()` returns empty (client.rs:429-432). `/metrics` is admin or metrics-token only (server.rs:1702).
- `/recall_explain` (server.rs:1778-1785, tools.rs:1851, `RecallExplain` tools.rs:60-71) is new since the #32 review (its O-1 said no such route exists). It returns `keyword_hits`, `vector_hits`, `pool`, the floor thresholds and the embedder name. The keyword floor reference uses the gated store (tools.rs:1934-1939), so keyword counts are visible-only. Vector counts come from a tenant-wide index with post-filter widening up to 1024 slots (tools.rs:2053-2083). Whether that leaks counts of other scopes: NOT VERIFIED.
- Errors: write-restricted "record not found in this identity's write scope" and "not visible" names no foreign scope. The link refusal does (F6).
- Timing: NOT VERIFIED. Code suggests cost depends on other scopes' rows (the vector widening loop, tools.rs:2069-2083) and that all scopes share one tenant lock (`on_tenant`, server.rs:1576-1600).
- Access signals of global records are shared across scopes (#32 O-3; `signal_key` is the bare uri for global). Not re-verified here.

**Q3. Does the global scope `''` get added to every read? What can a hostile model read and write there?**
- Read: yes, always. `visibility_sql` adds `scope = '' OR scope IN (...)` for every restricted reader (sqlite.rs:309-310). The token's read set cannot exclude G (server.rs:1520-1525 adds only `W`). A hostile scoped model reads all global rows: house rules, persona, protocol, decisions, global memory. `/persona` returns global persona and protocol to every agent in every scope (sqlite.rs:946-950, `by_kind_for_agent` uses the same visibility clause).
- Write to G:
  - Agent-less and agent-labelled full-tenant: yes, by default (server.rs:1459-1475 `Some(String::new())`). They can also write persona and protocol into G (tools.rs:1700-1712: the check is `write_restricted() && !scope_unbound`, so an agent-labelled full-tenant token, which is not write-restricted, is not refused). A planted protocol is read by every agent's boot (F1).
  - Scope-bound: no. `W` is never `''` unless the token was minted with `--scope-write ''`, which makes it a restricted global writer (rows bounded to G).
  - Capped adapter: no (server.rs restricted adapter branch, "does not cover global writes").
  - Uncapped adapter: yes, by `X-DM-Write-Scope: ''`.

**Q4. What does a leaked token cost until revoked?**
- Expiry: none. The `tokens` table has no expiry column (iam.rs:110-126).
- Rate limit: none. No limiter in `src/` (grep for rate, quota, limit, audit: nothing relevant).
- Audit: refusals are printed to stderr as `dmem serve: refused: <message>` (server.rs:1167-1171). The line carries no token id. Auth failures (401) are not logged (server.rs:1177-1210). Scope-crossing attempts that succeed as "not found" are not logged.
- `last_used_ms` is never written (iam.rs:337-339, the comment says so on purpose). An operator cannot see whether a token is in use.
- Revocation: `/admin/revoke` takes a token or a tenant (iam.rs:474-490). A tenant revoke kills every token of that tenant, including scope-bound ones. Suspension is checked on every resolve (iam.rs:340-372). `remove_tenant` revokes all tokens (iam.rs:492-507).
- Immediacy: `resolve()` reads iam.db on every request (iam.rs:336-342), so a revoke takes effect on the next request for every process that reads the same iam.db (WAL). Multi-host copies: NOT VERIFIED. Env tokens need an edit and a restart.
- Strength: 20 random bytes (160 bits), stored as SHA-256 (iam.rs:64-73). Guessing is not the risk; leaking is.

**Q5. Can the adapter header widen scope beyond what its own token allows?**
- Capped adapter: no. Reads are intersected with the cap (`read.retain`), the write scope must be inside the cap, `''` is refused, and the write scope is added to reads only after the cap check (server.rs restricted adapter branch). Covered by scope_isolation attack 6 for non-adapter headers.
- Non-adapter scoped and scope-unbound tokens: headers are ignored for reads. Scope-unbound tokens use `X-DM-Write-Scope` for writes, which is their own full-tenant right (server.rs:1459-1475).
- Uncapped adapter: yes, by design. It reads any scope the header names. The fail-open case is the default: `--adapter` alone mints an uncapped token (F2).

## 4. Findings

Severity is a guess for the #34 threat model (model holds the token). "Repro" means the code path; no test was run.

| ID | Severity | Finding | Code path | Fix (1-2 sentences) |
|---|---|---|---|---|
| F1 | High (design decision: README:86 says the shared pool is shared by design) | An agent label narrows only the `agents/` tree. A labelled full-tenant token can still plant persona and protocol (boot-injected into every agent, read through G), forget and invalidate records in other scopes outside `agents/`, and run `/reindex_*`. | tools.rs:1700-1712 (governance check uses `write_restricted`, which an agent-labelled full-tenant token passes); tools.rs:1540-1558 (guard checks tree only); server.rs:1890-1900 (`with_tenant_unscoped` checks `scope_unbound`, which ignores the agent); tools.rs:2382 (batch checks `full_tenant`) | Make an agent-labelled identity write-restricted (`full_tenant()` false when `agent_view` is set), and refuse persona and protocol kinds for any identity with an agent label. Test: an agent-labelled token's `/import` of kind protocol returns 400; its `/forget` of another scope's row returns 400. Not run. |
| F2 | High, conditional on the adapter being model-reachable | An adapter minted without `--scope-read` is uncapped: any scope by header, including global writes. The default is silent. | iam.rs:405-408 (empty cap stored NULL); main.rs:934 | Refuse `--adapter` without `--scope-read` (or require an explicit `*`), and print the cap at mint. |
| F3 | Medium | No expiry, no per-token rate limit, no audit of auth failures or refusals, `last_used_ms` never written. A leaked token has unlimited, unlogged use until a manual revoke. | iam.rs:110-126, 336-339; server.rs:1167-1171, 1177-1210 | Add an expiry, a per-token budget, and a log line per refusal with a token fingerprint (section 5, R3). |
| F4 | Medium (#9) | No request timeout on the router. The only body bound is 512 KiB. A token can hold the tenant lock with long calls, and that affects every scope in the tenant. | server.rs:38 (MAX_BODY_BYTES), 2401-2444 (router: no timeout layer), 1576 (on_tenant, one lock per tenant). The client has a 15 s timeout only (client.rs:104-108). Repro not run. | Add a tower timeout layer on the router, and a per-token in-flight cap (section 5, R3). |
| F5 | Medium | A full-tenant agent-less token can plant a `skill` record over `/import`. `dmem skills sync` on the operator host then writes it to `~/.claude/skills`. Skill records are the operator's by design, but HTTP lets any full-tenant token set them. | tools.rs:1700-1712 (skill refused only for restricted or agent-view); skills.rs (sync writes files); server.rs test 4468-4502 | Refuse the skill kind over HTTP for every token and keep `skills import` on the operator's local path or an admin-only route. |
| F6 | Low-Medium (OPEN, #38 interim) | Link refusal names whether another scope holds the same title. An existence oracle, and a legitimate own-record link is refused. | tools.rs:2358-2380 (`guard_edge_endpoints`), sqlite.rs:425-433 (`wholly_in_scope`, no reader gate). Test `a_shared_title_link_result_does_not_reveal_another_scopes_record` is `#[ignore]` (tests/scope_isolation.rs:389). Design: docs/design/scope-keyed-edges-01-12-2026.md. | Scope-keyed edges (the design note). Do not patch `guard_edge_endpoints` alone: that would attach an edge that the other scope can see. |
| F7 | Resolved | `neighbors()` walked a foreign seed's edges (#32 FINDING-1). Fixed at HEAD: an invisible seed is dropped before its edges are read. | sqlite.rs:1150-1156. Only one `#[ignore]` remains in tests/scope_isolation.rs (line 389). | none |
| F8 | Low, NOT VERIFIED | Result counts and timing may depend on other scopes' rows: vector widening up to 1024 slots, shared tenant lock, `/recall_explain` vector counts. | tools.rs:2053-2083; server.rs:1576-1600, 1778-1785 | Measure with two scopes (timing and `vector_hits`); if leaky, give each scope its own vector slot ceiling. |
| F9 | Low | A full-tenant token can `link` without an endpoint check (the check returns early for unrestricted identities), creating dangling edges. Not a cross-scope read, but it adds rot. Same as #32 O-4. | tools.rs:2324-2328, 2358-2362 | Run the endpoint check for every identity, or prune on write. |
| F10 | Info (threat-model note) | The token is not a boundary against a shell-capable agent on the same host. The tenant DB and iam.db are plaintext SQLite, 0600 for the owning user. Any agent running as that user reads every scope with no token. | README:145 (0600 statement); DB layout not re-checked at runtime | Run the model in a separate OS user or container with no access to the data dir. NOT VERIFIED on a live host. |

## 5. The three biggest reductions (issue-ready)

**R1. No-global-read tokens (#5).**
- Why: every restricted reader sees global rows (sqlite.rs:309-310). The shared brain is readable by any scoped or adapter token, including a model with a scope of its own. A token that must not see house rules, persona or shared memory has no way to say so.
- Smallest change: a nullable `no_global INTEGER` column on `tokens`, added with the existing ALTER pattern (iam.rs ~58-60) and set by a `--no-global` flag on `admin add`. Carry it into `Identity` (iam.rs:13-27). In `visibility_sql` (sqlite.rs:305-320) drop the `scope = ''` clause when the reader has the flag. Pass it from `restricted_scope_binding` (server.rs:1485).
- Files: src/iam.rs, src/server.rs, src/sqlite.rs, src/main.rs (flag), src/client.rs (admin_add passthrough).
- Test: in tests/scope_isolation.rs, a `no_global` token recalls its own scope's record, does not recall a global record with the same query, and `/persona` returns no global persona. A write to `''` is refused.

**R2. Short-lived child tokens with a subset rule (per-session tokens minted by the adapter).**
- Why: tokens are immortal (no expiry, iam.rs:110-126). A model that leaks one keeps it until someone notices. A per-session token would limit the damage to the session.
- Smallest change: an `expires_ms INTEGER` column (same migration pattern). `resolve()` returns None when `expires_ms` is set and past (iam.rs:340-372). A new route `POST /token/child` (adapter only) takes `ttl_ms`, `scope_read` and `scope_write`. It requires `scope_read` to be a subset of the parent's cap (or the parent to be uncapped with explicit consent, F2), `scope_write` inside the cap, and never sets `adapter` or `is_admin`. The child is written with `mint_scoped_token` (iam.rs:383-428).
- Files: src/iam.rs (schema, resolve, mint), src/server.rs (route, parent cap check), src/main.rs or src/client.rs (optional CLI).
- Test: an expired child gets 401. A child asking for a scope outside the parent's cap gets 403. A child asking for `adapter: true` gets 403. A child with a valid window reads its own scope.

**R3. Per-token budget and an audit trail (F3, F4, #9).**
- Why: there is no limit on what a token does per minute, no record of refused or unauthenticated attempts, and no timeout on long requests (sections 3 Q4, F3, F4).
- Smallest change: (a) a token bucket in `AppState` keyed by the SHA-256 that `resolve()` already computes (`sha256_hex`, iam.rs:64); over budget returns 429. (b) Write `last_used_ms` once per minute per token, not per request (the iam.rs:336-339 cost concern). (c) Log each refusal and each 401 with a fingerprint (first 8 hex of the hash), route and refusal kind, to stderr or an `audit` table in iam.db. (d) Add a tower timeout layer to the router (server.rs:2401-2444) with a value above the longest legitimate recall.
- Files: src/server.rs (`refusal` 1167, `resolve_identity` 1177, `track_requests` 2335, `router_with_state` 2401), src/iam.rs (audit table, `last_used_ms`), src/metrics.rs (counters).
- Test: N+1 requests in one window return 429 on N+1. A refused write produces one audit row with the fingerprint and no token. A request that runs past the timeout returns a timeout status and does not hold the tenant lock afterwards.

Quick first step (not one of the three): F1's fix is a few lines in `full_tenant()` and `refuse_governance_kind()`, and it closes the largest gap in the current model. It needs a design decision first, because README:86 documents the shared pool as shared on purpose.

## 6. NOT VERIFIED

- GitHub issues #5 and #9: the worktree has no GitHub remote (`gh` refused), so the wording used here is from the #34 brief. Not read from the issue tracker.
- The hub partition proxy: its code is in another repo and is not available. What is documented: README:140 (adapter tokens assert reader scopes per request; scoped tokens cannot write global); docs/design/scope-exact-0.3.7.md (the gateway partition tests, 16 passed, 2 failed, 1 xfailed on the 0.3.7 release binary, as recorded there; not re-run here; and the proxy's own ownership lookups `_owns`, `owned_by`, `survives_cut` are marked deletable once the engine does that work). What is not verified: the proxy's header handling, its token storage, and whether it ever forwards a model-supplied scope.
- Repro: no test was run. Every finding is from reading the code at `d52e776`.
- Timing and count channels (F8, Q2): code paths listed, no measurement.
- Multi-host revocation (Q4): the claim that every process sharing iam.db sees a revoke at once rests on the per-request read (iam.rs:340-342) and WAL. Not tested across hosts or copies.
- File permissions on a live host (F10): README:145 says 0600; not checked on disk.
- Whether the metrics token and the root admin token can be revoked at runtime (rows 1 and 8 of section 1): the env path is documented in code comments (iam.rs:247-335), not exercised.
- `/recall_explain`'s vector counts (F8): post-filter behaviour under a flood not measured.
- `skills sync` target and behaviour on the operator host (F5): skills.rs read only at the sync entry point; the file write path not traced line by line.
