# Scope isolation review (ISSUE #32), 01-12-2026

Scope: the engine (`src/tools.rs`, `src/sqlite.rs`, `src/store.rs`), the HTTP routes (`src/server.rs`), the token model (`src/iam.rs`) and the MCP surface (`src/mcp.rs`). Tests: `tests/scope_isolation.rs` (commit `f812240`). Production code was not changed.

Model under test: one tenant, many scopes (`user:<id>`). A token carries `scope_read` (a set), `scope_write` (one scope) and `adapter`. Global rows have scope `''` and are readable by everyone. A scoped reader sees rows whose scope is in its read set, plus global. Writes are stamped with the token's write scope. The code, not a prompt, must enforce this.

## 1. Route-by-route table

Token fields used: `T` = tenant (must be present), `U` = scope-unbound (no grants at all), `A` = adapter flag, `R` = `scope_read`, `W` = `scope_write`, `G` = agent label, `H` = request headers `x-dm-scopes` / `x-dm-write-scope`. "Engine guard" = the check in `LocalMemory` that the route relies on.

### HTTP routes (`src/server.rs`, router at 2390-2428)

| Route | Handler (file:line) | Token fields enforced | Engine guard relied on |
|---|---|---|---|
| GET `/healthz` | server.rs:1658 | none (open) | none |
| GET `/readyz` | server.rs:1668 | detail only with admin or metrics token (`metrics_access` 1702) | none |
| GET `/metrics` | server.rs:1718 | admin or `DM_METRICS_TOKEN`; tenant token 403 (1702-1716) | none (aggregate) |
| GET `/capabilities` | server.rs:1734 | T; echoes own tenant, agent, `U`/`A` flags | none |
| POST `/recall` | server.rs:1758 | T; `scope_binding` (`R`, `W`; `H` only for `A`) | `recall*`, visibility_sql (sqlite.rs:305) |
| POST `/recent` | server.rs:1776 | T, `R` | `recent` gate |
| POST `/persona` | server.rs:1780 | T, `G` (persona set) | `persona_for_limit` |
| POST `/reminders` | server.rs:1792 | T, `R` | `reminders` gate |
| POST `/latest_save` | server.rs:1800 | T, `R` | `latest_save_ms` gated (sqlite.rs:1047) |
| POST `/history` | server.rs:1804 | T, `R` | `history` gated per row (sqlite.rs:1000) |
| POST `/forget` | server.rs:1808 | T, `W` (write-restricted: own scope only) | `mutation_scope`, `guard_mutation_target` (tools.rs:1340, 1348) |
| POST `/remember` | server.rs:1812 | T, `W`; `H` `x-dm-write-scope` only for `U`/`A` (1459-1483) | `effective_write_scope` (tools.rs:1323) |
| POST `/invalidate` | server.rs:1822 | T, `W` | `guard_mutation_target`, `mutation_scope` (tools.rs:1600) |
| POST `/link` | server.rs:1831 | T, `W` | `guard_rel`, `guard_edge_endpoints` (tools.rs:2131-2150) |
| POST `/unlink` | server.rs:1839 | T, `W` | `guard_edge_endpoints` (tools.rs:2110-2115) |
| POST `/edges` | server.rs:1846 | T, `R` | `edges_of` gated (sqlite.rs:1114) |
| POST `/edges_all` | server.rs:1850 | T, `R` | `all_edges` gated, both endpoints (sqlite.rs:1238) |
| POST `/neighbors` | server.rs:1854 | T, `R` | **seed not checked** (sqlite.rs:1142-1180): FINDING-1 |
| POST `/recall_expanded` | server.rs:1861 | T, `R` | `recall_expanded_graph` (tools.rs:2208), traversal gate `scope_visible` (store.rs:202) |
| POST `/reindex_links` | server.rs:1891 | U only, else 403 (`with_tenant_unscoped` 1879-1889) | `guard_batch_graph_maintenance` (tools.rs:2159) |
| POST `/reindex_mentions` | server.rs:1905 | U only, else 403 | `guard_batch_graph_maintenance` |
| POST `/log_decision` | server.rs:1913 | T, `W`, `G` | `effective_write_scope`, `save` |
| POST `/log_lesson` | server.rs:1922 | T, `W`, `G` | as above |
| POST `/log_incident` | server.rs:1930 | T, `W`, `G` | as above |
| POST `/log_runbook` | server.rs:1939 | T, `W`, `G` | as above |
| POST `/log_convention` | server.rs:1947 | T, `W`, `G` | as above |
| POST `/add_reminder` | server.rs:1955 | T, `W`, `G` | as above |
| POST `/import` | server.rs:1979 | T, `W`; scope-bound tokens may not set `created_ms` or raise `importance`; persona, protocol, skill refused (`refuse_governance_kind`) | `import_record_at` (tools.rs:1537) |
| POST `/mcp` | server.rs:2002 | T on every call; the same binding as the routes above; `G` for `initialize` | see section 1b |
| POST `/purge` | server.rs:2170 | U and no `G`, else 403 (2173) | `purge` requires full tenant (tools.rs:1986) |
| GET `/admin/tenants` | server.rs:2095 | admin (`with_admin` 1212) | n/a |
| POST `/admin/tenant` | server.rs:2073 | admin | n/a |
| POST `/admin/tenant_policy` | server.rs:2125 | admin | n/a |
| POST `/admin/revoke` | server.rs:2139 | admin | n/a |
| POST `/admin/rm` | server.rs:2154 | admin | n/a |
| POST `/admin/purge_tenant` | server.rs:2209 | admin (2211) | n/a |
| POST `/admin/purge_scope` | server.rs:2238 | admin (2240); global scope refused (2244) | `purge_scope` (tools.rs:1997) |

Request-body fields such as `scope` or `scopes` are not read as scope. Only the token and the two headers feed `scope_binding` (server.rs:1459). Attack (6) tests this.

### 1b. MCP tools (`src/mcp.rs`, reached through `/mcp` or stdio)

Tool dispatch is `call_tool` (mcp.rs:236). Each arm calls the same `LocalMemory` method as the route, so the same token binding applies.

| Tool | Arm (mcp.rs) | Engine path |
|---|---|---|
| recall (incl. `as_of`, `expand`) | 238 | `recall_as_of`, `recall_expanded_graph` |
| remember | 270 | `remember` |
| log_decision / log_lesson / log_incident | 289 / 296 / 301 | log_* |
| add_reminder | 308 | `add_reminder` |
| forget | 313 | `forget` |
| invalidate | 317 | `invalidate` |
| link / unlink | 326 / 331 | `link` / `unlink` |
| links | 336 | `edges_of` |
| reindex_links | 349 | `reindex_links` (full tenant only) |
| entity | 353 | `import_record` (same uri rule as attack 4) |
| prompts `bootstrap` / `recall` | mcp.rs:427-465 | `persona`, `reminders`, `recall_expanded_graph` |

### 1c. CLI and local paths

| Path | Location | Scope source | Note |
|---|---|---|---|
| Local session, `DM_SCOPE` set | tools.rs:1104-1110 | env `DM_SCOPE` (operator) | reads narrowed to scope + global; writes stamped with it |
| `--scope` / `DM_WRITE_SCOPE` with `DM_SCOPE` | tools.rs:414-421 | flag | refused when it names another scope |
| Local session, no `DM_SCOPE` | tools.rs:1107 | none | full tenant, operator only |
| Remote client (`dmem` against a server) | client.rs (`with_write_scope`, tools.rs:2406) | sends `X-DM-Write-Scope` | enforced by the server, not the client |
| CLI `purge` | main.rs:181 | local only | full tenant |
| CLI `reindex-links` / `reindex-mentions` | main.rs:214, 217 | local only | `guard_batch_graph_maintenance` |
| Hooks (`hook` 79, SessionStart, UserPromptSubmit, PreToolUse) | main.rs / hooks.rs | the session's binding | `recall_quiet` for pre-edit; no signal bump |
| `skills` sync / import | main.rs:297 | operator | skill records refused for any restricted identity |

## 2. Attacks and results

All 18 tests are in `tests/scope_isolation.rs`. 16 pass. 2 are ignored with a FINDING.

| # | Attack | Test | Result |
|---|---|---|---|
| 1 | Keyword recall by another user's exact title, body, uri, folder-scoped recall, quiet recall | `keyword_recall_by_foreign_title_body_or_uri_returns_nothing_of_theirs` | PASS |
| 1 | Vector recall by another user's exact text (A's slot is in the index) | `vector_recall_by_foreign_text_never_returns_a_foreign_row` (zvec) | PASS |
| 2 | Expansion scores, provenance (`via`), links, seeds for foreign titles | `recall_scores_and_expansion_provenance_never_name_a_foreign_record` | PASS |
| 2 | Recall result set unchanged when another scope adds 60 matching records | `score_free_recall_floor_is_unchanged_when_another_scope_adds_matches` | PASS (membership compare; see O-2) |
| 3 | `history`, `edges_of`, `edges_of` on a global node, for a foreign uri | `get_history_and_edges_by_foreign_uri_return_nothing` | PASS |
| 3 | Expansion from a global record through a foreign one (no bridging) | `expansion_from_a_global_record_never_bridges_through_a_foreign_one` | PASS |
| 3 | A link created by another user, seen by a global reader and by `all_edges` | `a_link_created_by_another_scope_is_invisible_to_a_global_reader` | PASS |
| 3 | `neighbors()` seeded with a foreign uri | `neighbors_seeded_with_a_foreign_uri_reveal_no_edge` | **FINDING-1** |
| 4 | Same title and uri in another scope: own row, theirs untouched, global untouched, reads separate | `same_title_write_in_another_scope_makes_its_own_row_and_leaves_theirs` | PASS |
| 4/5 | Link refusal must not depend on another scope's same-titled record | `a_shared_title_link_result_does_not_reveal_another_scopes_record` | **FINDING-2** |
| 5 | forget / invalidate / link / unlink / reindex of a foreign uri | `forget_invalidate_link_unlink_and_reindex_of_a_foreign_uri_are_refused_or_no_op` | PASS |
| 6 | Token with empty `scope_read`: reads global only, writes nothing, counts global only | `empty_scope_read_reads_only_global_and_writes_nothing` | PASS |
| 6 | Body fields and headers (`scope`, `scopes`, `X-DM-Scopes`, `X-DM-Write-Scope: ''`) cannot widen reads or switch the write scope | `http::scope_fields_in_body_or_headers_cannot_widen_or_switch_a_scoped_token` | PASS |
| 6 | Scoped tokens reach no purge or batch route (403) | `http::scoped_tokens_cannot_reach_purge_or_batch_routes` | PASS |
| 7 | Flood: 1100 near-duplicates from another scope, own target still found (hybrid path when zvec is built) | `vector_flood_by_another_scope_does_not_push_out_own_record` | PASS |
| 8 | `counts`, `recent`, `reminders`, `latest_save_ms` carry no foreign data or timing | `counts_recent_reminders_and_latest_save_of_a_scoped_token_carry_no_foreign_data` | PASS |
| 9 | `purge_scope('user:a')`: rows, FTS, vector, edges of A gone; B and global intact | `purge_scope_removes_only_that_scopes_rows_links_and_index_entries` | PASS |
| 10 | Scope tricks `user:a `, `USER:A`, `user:a\0`, `user:%`, `user:_`, `user:1` vs `user:10`, 300-char name; wildcard queries | `scope_name_tricks_and_wildcards_never_cross_read` | PASS |

## 3. Findings

### FINDING-1: `neighbors()` walks a foreign seed's edges (Medium)

- Code: `src/sqlite.rs:1142-1180` (`fn neighbors`). The seeds go straight into the frontier and their edges are queried (`SELECT to_uri ... WHERE from_uri=?1`, line 1153-1154) with no `scope_visible(seed)` check. Only the hits are gated (line 1162-1172). Wrapper: `src/tools.rs:2173`. Route: `src/server.rs:1854` (`neighbors_h`, token `R` only).
- Repro: `tests/scope_isolation.rs::neighbors_seeded_with_a_foreign_uri_reveal_no_edge`. A saves a private record P linked to a global G. B calls `neighbors([P_uri], 1, 10)`, which returns `[G_uri]`.
- Impact: a scoped token can test whether a guessed uri (kind, namespace and title are guessable) exists in another scope, and which visible records it links to. No content or title is returned, so this is an existence and edge oracle.
- Severity guess: Medium.
- Fix: in `sqlite.rs` `neighbors`, skip any seed that fails `scope_visible` before its edges are read (the same rule `neighbors_scored` already applies to traversal, store.rs:150).

### FINDING-2: link refusal depends on another scope's same-titled record (Low-Medium)

- Code: `src/tools.rs:2147` (`guard_edge_endpoints`, fn at 2137): `!self.store.wholly_in_scope(from_uri, ws)? && !self.store.wholly_in_scope(to_uri, ws)?` refuses the edge. `src/sqlite.rs:425-433` (`wholly_in_scope`) counts any live row of the uri in another scope, with no reader gate. Route: `src/server.rs:1831`.
- Repro: `tests/scope_isolation.rs::a_shared_title_link_result_does_not_reveal_another_scopes_record`. B saves its own record "Shared runbook" and links it to a global org. The link succeeds if no other scope holds that title. It is refused with "an edge needs one endpoint that only this identity's write scope holds" if scope A also holds the title. The test runs the same act in two tenants and compares the answers. They differ (true vs false).
- Impact: (a) an existence oracle for another scope's titles; (b) a legitimate link from the writer's own record is refused because of another scope's record.
- Severity guess: Low-Medium.
- Fix: edges belong to the (uri, scope) row that creates them, or the refusal must be identical whether or not a foreign holder exists. A one-line change in `guard_edge_endpoints` is not enough, because allowing the link would attach an edge that scope A can then see on its own record. Needs a design decision (scope-keyed edges).

## 4. Observations (no failing test)

- O-1: no `recall_explain` route or tool exists (no "explain" in `src/`). The closest outputs are `/recall_expanded` riders (score, hop, via, rel) and `links`, both covered by attack 2.
- O-2: hybrid recall tie order between equal-score hits follows HashMap iteration, so it changes between runs. The floor test compares membership, not order, for this reason. Not a scope issue.
- O-3: access signals of a global record are shared by all scopes (`signal_key` is the bare uri for global, sqlite.rs:536). A scope's recalls of a global record change another scope's ranking of it. This is the designed sharing of global records, but it is a weak inference channel about other users' use of shared records.
- O-4: `scope_visible` treats a uri with no row at all as visible (store.rs:202, sqlite.rs:1187). A dangling edge to a never-existing uri is therefore readable. Scoped writers cannot create one: `guard_edge_endpoints` needs both endpoints to exist. Full-tenant writers can: `link` returns before the endpoint check (tools.rs:2138-2140) and `store.link` is `INSERT OR IGNORE` (sqlite.rs:1099-1105). Forget and purge cascade the edges of a uri with no live row left (sqlite.rs:1039-1042 and the purge path).
- O-5: the recall floor writes the query (first 50 characters) and visible hit counts to stderr (tools.rs:1689 and 1813). This is the operator log, not a client response.
- O-7: the `recall_expanded_graph` doc comment (tools.rs:2203-2204) says forgotten endpoints keep their edges. `forget_in` drops them once no live row is left (sqlite.rs:1039-1042), and the comment there says so. Comment-only, no behaviour issue; a reader who trusts the comment will reason wrongly about rider slots. Not changed here (production code).
- O-6: scope strings are validated only at the header (`valid_write_scope`, entry.rs:203). `Iam::mint_scoped_token` (iam.rs:383) stores any string, and the engine accepts any string through `set_scope_context`. A typo in an operator-minted token makes a separate scope. Not reachable from a token.

## 5. Coverage and deviations

- The `dist` run is the one that covers the vector channel. Default features run 15 tests (13 pass, 2 ignored); `--features server` runs 17 (15 pass, 2 ignored). The vector test is gated on `zvec`, and the two HTTP tests on `server`.
- Not re-tested here: `/import` for a scoped token beyond the governance refusals already in the `src/server.rs` unit tests (3328-3462); `/readyz` detail; `/metrics` (tenant tokens are refused, server.rs:1702-1716); admin routes (403 for scoped tokens is covered by `purge` routes only); the stdio MCP transport; the CLI remote client (`src/client.rs`).
- Vector starvation (attack 7): the test checks the outcome the attack targets (own record found, no foreign rows) through the keyword and hybrid paths. It does not demonstrate that the vector channel starves at 1100 flood rows. The vector ceiling (MAX_VECTOR_SLOTS=1024) is documented in `src/tools.rs` (`vector_channel`).
- No production code was changed. The two FINDING tests are ignored, not fixed.

## 6. Test run

`cargo test --features dist --test scope_isolation -- --test-threads=8` (three consecutive runs, the same result each time):

```
test result: ok. 16 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out; finished in 10.51s
```

Ignored with reasons:
- `neighbors_seeded_with_a_foreign_uri_reveal_no_edge`: FINDING-1
- `a_shared_title_link_result_does_not_reveal_another_scopes_record`: FINDING-2

Both ignored tests fail when run with `--ignored`. Default features: `cargo test --locked --test scope_isolation`: 13 passed, 2 ignored. `--features server`: 15 passed, 2 ignored. `cargo check --locked --all-targets` passes with default features and with `--features dist`.

Review: `/code-review high` on the branch found a false pass in the reminder-leak check (it read the title, not the body) and missing positive controls. Both are fixed in the test commit. Its O-4 and O-7 corrections are in this section.
