# Scope-keyed edges (design note for #38)

Status: proposal, S3. No code. Tests already exist: `a_shared_title_link_result_does_not_reveal_another_scopes_record` (ignored, FINDING-2) in tests/scope_isolation.rs.

## Problem
`edges` rows are keyed by `(from_uri, to_uri, rel)` only. A uri can be held by several scopes (same title => same uri). So:
- B links its own record to a global record. If A also holds that uri, the guard (`wholly_in_scope`, src/sqlite.rs) refuses: the refusal tells B that another scope holds the title (title oracle), and B's legitimate link fails.
- Simply allowing it would be worse: the edge is not B's, it is every holder's, so A's graph view would show B's link (B writes into A's view).

## Proposal
1. Add `scope TEXT NOT NULL DEFAULT ''` to `edges`; the key becomes `(from_uri, to_uri, rel, scope)`. `link` stamps the writer's scope (global writer = '').
2. Reads (`edges_of`, `all_edges`, `neighbors`, `neighbors_scored`, `recall_expanded_graph`) return an edge only if its scope is '' or in the reader's read scopes, AND both endpoints are visible (as today).
3. `guard_edge_endpoints` drops `wholly_in_scope`: a scoped writer may link any two endpoints it can SEE; its edge is stamped with its own scope, so it is visible only to readers of that scope. No cross-scope effect, no oracle, uniform answer.
4. `unlink` removes only edges of the writer's scope. Full-tenant (global) unlink removes global edges only; an explicit operator purge removes any.
5. Migration: existing rows get scope '' (global) = today's behaviour, except rows whose both endpoints are wholly one scope S: stamp S (cheap, one pass at open, marker file like `<tenant>.scope-slots`). `purge_scope` also deletes edges of that scope.

## Risks / review points
- Index on (scope) and the read filter cost: edges are small; measure with the #33 harness.
- Downgrade: older binaries ignore the column but show all edges: document like the slots marker.
- `reindex_links`/`reindex_mentions` (full-tenant only) must stamp the scope of the source record.
- Wire/CLI: no API change; `links` output unchanged for global edges.

## Tests first
Un-ignore FINDING-2; add: B's edge invisible to A, A's graph unchanged after B links; unlink by A cannot remove B's edge; purge_scope removes the scope's edges; migration stamps single-scope edges.
