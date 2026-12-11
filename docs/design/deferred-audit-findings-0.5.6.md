# Audit findings deferred after 0.5.6

The whole-repo audit of the 0.5.6 branch (8 reviewers, each finding checked by a second agent) confirmed 49 findings. 0.5.6 fixes the ones that touch data, access or the release chain. These are the confirmed findings that were **not** fixed in 0.5.6, with the reason in one line. Schedule the ones with a user-visible risk first (marked must/should).

21 findings.

- **Different titles get the same uri, and the later save silently replaces the earlier one** (must, bug) `src/entry.rs:205-232 (slug), src/tools.rs:1559-1563 (remember)`  
  (a) remember('Decision: use WireGuard for all site-to-site tunnels because X ...') then remember('Decision: use WireGuard for all site-to-site tunnels because Y ...'): the first 60 chars match, so same uri, and put() closes the first record. It drops out of recall. (b) Titles '部署 runbook' and '回滚 runbook' both slug to 'runbook'.
- **No connection, header or body timeout, and the body is read before the token is checked** (should, scale) `src/server.rs:2384-2386, 2545-2614, 1727, 1965`  
  Anyone who can reach the port can open about 1000 TCP connections that send nothing, or a header and then one body byte per minute. The server then runs out of file descriptors (the usual 1024 soft limit) and real agents cannot connect. A client can also send 512 KB bodies with no token on many connections. Each body is buffered
- **A healed index's catch-up runs on the one retry thread and is not waited for at shutdown** (should, scale) `src/server.rs:607-621, 845-853, 695-697`  
  Case 1: tenant A's index is down for two days and 5,000 records are saved keyword-only. When A heals, the retry thread spends hours embedding them. Tenant B, whose lock clears in that time, is not retried until A is done. `/readyz` stays 503 for the whole server, because one tenant without vectors is enough to fail it. The comme
- **Every supersede or forget scans the whole full-text table, and expired segments stay indexed** (should, scale) `src/sqlite.rs:622-651 (close_version, insert_version), 1000-1046`  
  Tenant with 20k live records of about 2 KB: each re-save of an existing title, and each forget, reads about 40 MB under the tenant lock. All agents on that tenant wait. Each update of one record also leaves one more expired-but-system-live remainder row in FTS for ever (a status memory edited 100 times has 100 dead FTS rows that
- **Recall that touches a hub record runs several queries per edge for agent-labelled readers** (should, scale) `src/store.rs:120-135 (neighbors_scored); src/sqlite.rs:1114-1140 (edges_of)`  
  reindex_mentions links every record that names an entity to it, so an entity such as the main person or product gets thousands of edges. Say 3000 edges: an agent token that recalls any query matching that entity runs on the order of 3000 x 3 gate queries, roughly 0.5 s or more while holding the tenant lock, on every prompt of ev
- **Hermes gets two recall hooks per turn on CLI and gateway** (should, lean) `src/bootstrap.rs:648-677, 452-480, 598-614`  
  The plugin docstring says it runs on desktop, CLI and gateway, while the shell hook runs on CLI and gateway. On CLI and gateway both fire for one prompt: two dmem processes, two identical recall blocks in the model context (double tokens), and the access signals that rank recall are bumped twice. This was not run against Hermes.
- **OpenCode on Windows: duplicate plugin entries and a bad file URL** (should, bug) `src/bootstrap.rs:1412, 1475`  
  On Windows the path is `C:\Users\a\.config\opencode\plugin\dmem.ts`. It ends with a backslash, so the retain never matches. Each `dmem bootstrap --opencode` adds one more entry, and `--remove` leaves an entry pointing at a deleted file. `file://C:\...` is also not a valid file URL (needs `file:///C:/...`).
- **Rotating DM_ADMIN_TOKEN back to an older value leaves it revoked** (should, bug) `src/iam.rs:228-247`  
  Start with DM_ADMIN_TOKEN=A, then B (A is marked revoked). Then roll the Secret or deploy back to A. The A row already exists with revoked=1, so INSERT OR IGNORE does nothing and the UPDATE only revokes tokens that are not A. A never resolves. The env var is set, so no bootstrap token is minted either. The server then has no wor
- **Release toolchain installer is piped from the network without a checksum** (should, risk) `contrib/release-builder/Dockerfile:23-27`  
  This is the one unpinned executable in the build that makes the signed binary. If sh.rustup.rs or the rustup-init download is tampered with or changed, the image builds the toolchain with it and nothing notices. The image tag only hashes the Dockerfile, so a cached image hides any change.
- **Two embedder features nobody builds or tests (fastembed, model2vec)** (should, lean) `src/embedder.rs, src/tools.rs, Cargo.toml:embedder.rs:93-150, 420-450, 524-575; tools.rs:216-229`  
  The only build in .github/workflows/release.yml is `--features dist`, which has candle only. No CI job builds fastembed or model2vec, so these branches can rot silently. The cfg matrix (`all(candle, not(fastembed))`, `all(model2vec, not(fastembed), not(candle))`) at embedder.rs:13-15, 93-150, 420-450, 524-575 and tools.rs:216-22
- **`dmem import` manifest skip, kind inference and directory walk have no test** (should, missing-test) `src/main.rs:main.rs:752-806 (Import), collect_md ~955, infer_record; config.rs:429-442`  
  Input 1: `dmem import notes/`, then `dmem purge <ns>/` (or forget), then `dmem import notes/` again. Every file is 'unchanged (manifest)', nothing is restored, the exit code is 0. Input 2: import the same directory to a second tenant or server with a different token. Same silent skip. The user must know to add --force. collect_m
- **Release choice in `dmem upgrade` (stable vs pre-release, no downgrade, exact asset name) is untested** (should, missing-test) `src/upgrade.rs:upgrade.rs:272-325 (inside run, no helper); signature tests at 141-215`  
  Input: releases list [v0.5.7-rc1, v0.5.6, v0.5.5, 'nightly'] with current 0.5.6. Right: 'already up to date'. If `!pre && !v.pre.is_empty()` is removed, stable users are moved to the rc; if `latest <= current` becomes `<`, the same version is reinstalled each run; a wrong asset-name rule installs another target's archive that is
- **Admin routes run SQLite (open, write, fsync, up to 5 s busy wait) on a tokio worker** (nice, speed) `src/server.rs:1187-1196, 2036-2115`  
  If another process holds the iam.db write lock, for example `dmem admin` run locally against the same data dir, an `/admin/*` call blocks one runtime worker for up to 5 s. The default worker count is the CPU count, so on a 2-4 core box a few such calls stall unrelated requests. Every other handler in this file uses `spawn_blocki
- **File header comment describes a design this file no longer has** (nice, lean) `src/server.rs:7-10`  
  The file now has a per-tenant slot cache, `spawn_blocking` and a pre-embed gate. A new owner who reads the header will look for sync-in-async code, and might add a blocking call to a handler because the header says that is fine.
- **A forgotten or purged skill stays on disk and keeps loading** (nice, risk) `src/skills.rs:101-125 (sync_to)`  
  Run `dmem forget` (or purge) on a skill record with a wrong or secret-bearing body, then run `dmem skills sync`. The old SKILL.md is still there, Claude Code still loads it, and a purge has left the text in the home folder.
- **Backfill marker is written after the fresh index is created, not before** (nice, risk) `src/tools.rs:839-905`  
  Case 1: the process is killed (OOM, SIGKILL, power-off) after the directory exists but before line 902. The next start sees an existing directory, so `fresh` is false, no marker is written, and the empty index is used for good. Case 2: `store.uris_changed_since(...)` errors (for example SQLITE_BUSY). The `.unwrap_or(true)` treat
- **The CLI/hook open runs the whole backfill inline** (nice, scale) `src/tools.rs:906-911`  
  On a laptop, a hook that fires once per agent turn follows a torn index and quarantine. That first hook then embeds the whole store on the calling thread. If the hook has a timeout it is killed part-way. The checkpoint saves progress, but each turn pays the timeout and the agent waits. Several killed runs also leave the index di
- **Pre-edit hook loads the embedding model on every edit in local mode** (nice, speed) `src/hooks.rs:296-303 (tools.rs 1060-1088)`  
  On a laptop without `dmem service`, Claude Code runs this hook before every Edit, Write and MultiEdit in a repo that has a remote. Each call pays a model load and index open the hook never uses, against a 5s hook timeout. A turn with 20 edits does this 20 times. session_start has the same waste, because it only reads persona and
- **Tokens pushed into argv and shell history by our own output and by migrate** (nice, risk) `src/main.rs:main.rs 899, 285-287; migrate.rs run()`  
  login itself warns that a positional token leaks into shell history and `ps` (audit High #3), yet the admin add output tells operators to do exactly that, and the token is then on screen twice. A copied line puts a fresh tenant token into ~/.bash_history. migrate has no env or prompt route, so the v1 admin token, which is the mo
- **Manual install tells users to download an archive but gives no way to verify it** (nice, risk) `README.md:23`  
  The workflow publishes the archives publicly at once, before sign-release.py adds any .minisig. A user who follows line 23 in that time, or after a hijacked account swaps a file, installs an unsigned or swapped archive. The signing step exists but the doc for the manual path never uses it.
- **Unreferenced image assets and design-tool sources (4.5 MB in the repo)** (nice, lean) `assets/:assets/`  
  I grepped the whole tree (excluding target and .git). The only hits are the .zen files naming each other and the icon PNG as the banner's source. They are design-tool sources. They add weight to every clone and are not part of the build or release archive.

## Notes on a few of them

- No connection, header or body timeout: needs a hyper-util timer (a new direct dependency) and a decision on limits; a reverse proxy in front is the stopgap.
- The full-text delete scans the whole table: the fix is a schema step (key the table by the entry id as rowid, with a one-time rebuild).
- fastembed and model2vec are features no CI job builds: removing them is about 110 lines and 2 dependencies.
- The release image runs `curl sh.rustup.rs | sh`: pin rustup-init by version and sha256.

