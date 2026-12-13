# Skill import through the root admin route (#43)

A skill record is projected to `~/.claude/skills` by `dmem skills sync`, so `kind=skill` over `/import` from any full-tenant token was code execution on the operator host. SR decision: no tenant token writes a skill over HTTP, full tenant included.
Guard: `on_tenant` marks the request (`LocalMemory::set_http_tenant`) and `refuse_governance_kind` refuses `kind=skill` there; the embedded engine has no mark and still writes.
Operator path: `POST /admin/skills_import`, root admin token only, body = `tenant` plus the `/import` fields with `kind: "skill"`; writes global into an active IAM tenant (404 otherwise).
Remote `dmem skills import` posts each SKILL.md there with the token the client already carries (`DM_TOKEN` or `[server].token`, as for `dmem admin`). No new secret store.
Reads unchanged: `skills sync` and `list` read the local tenant database, not HTTP.
Env-only tenants (`DM_TOKEN_<T>`, not in IAM) are not served by the admin route.

Operator note (SR L-1): give the root admin token to `dmem skills import` through the environment for that one command (`DM_TOKEN=... dmem skills import DIR`), not through `[server].token` in a client config file that stays on disk.
