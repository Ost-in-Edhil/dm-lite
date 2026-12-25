//! Server mode (feature `server`): a small axum + tokio HTTP API over the database-per-
//! tenant store. Auth is multi-token bearer -> tenant (matching v1 daimon-memory's
//! DAIMON_API_KEY model): each `DM_TOKEN_<TENANT>=secret` env var registers a token that
//! resolves to that tenant. The tenant is resolved PER REQUEST (never via the process-global
//! $DM_TENANT, which would race), and `Memory::open_tenant` opens that tenant's store.
//!
//! Routes mirror the MCP/CLI tool surface. SQLite work runs synchronously inside the async
//! handler (no await held across it); at this scale (tens-to-~100 users over per-tenant
//! SQLite, whose writes serialize anyway) that is correct and simple. A per-tenant Memory
//! cache is a deliberate follow-on, not needed for correctness.

use crate::iam::sha256_hex;
use crate::tools::{EmbedPlan, LocalMemory, Memory};
use anyhow::Result;
use axum::{
    body::Bytes,
    extract::State,
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

type ApiResp = (StatusCode, Json<Value>);

/// Upper bound on any client-supplied `limit`, so an untrusted value cannot balloon a query
/// (the deeper rescoring pool is `limit*2`) or wrap on the `LIMIT ?` cast.
const MAX_LIMIT: usize = 1000;

/// Cap on a request body: these payloads are small (a query, a memory record); a few hundred KB
/// is generous and stops an unbounded-body memory blowup.
const MAX_BODY_BYTES: usize = 512 * 1024;

/// Resolve an `Authorization` header to a caller identity (tenant + optional agent). The seam:
/// BearerAuth now, JWT could drop in later without touching handlers.
pub trait Authenticator: Send + Sync {
    fn identity_for(&self, auth_header: Option<&str>) -> Option<crate::iam::Identity>;

    /// The tenants this authenticator's tokens resolve to, when it can list them (the env
    /// tokens can). `dmem serve` opens these at start-up to judge readiness.
    fn tenants(&self) -> Vec<String> {
        Vec::new()
    }
}

/// Multi-token bearer auth: a token -> (tenant, agent) map built from `DM_TOKEN_<TENANT>` and
/// `DM_TOKEN_<TENANT>__<AGENT>` env vars. Keyed by the SHA-256 of the secret (not the raw
/// secret) so a lookup compares fixed-length digests.
pub struct BearerAuth {
    map: HashMap<String, (String, Option<String>)>,
}

/// Render a parsed (tenant, agent) identity back in the env-var spelling, for error messages.
fn ident_str(i: &(String, Option<String>)) -> String {
    match &i.1 {
        Some(a) => format!("{}__{}", i.0, a),
        None => i.0.clone(),
    }
}

impl BearerAuth {
    /// Build the token-hash -> identity map from the env. `DM_TOKEN_<TENANT>=secret` is an
    /// agent-less token (exactly as before); `DM_TOKEN_<TENANT>__<AGENT>=secret` also carries a
    /// per-agent identity. The FIRST double underscore splits tenant from agent (single
    /// underscores stay part of the tenant name; a trailing `__` means agent-less). Fails fast
    /// on an ambiguous config: the same secret mapping to two different identities would
    /// otherwise resolve nondeterministically (HashMap iteration order), silently breaking
    /// tenant isolation or agent attribution.
    pub fn from_env() -> Result<Self> {
        let mut map: HashMap<String, (String, Option<String>)> = HashMap::new();
        for (k, v) in std::env::vars() {
            if let Some(rest) = k.strip_prefix("DM_TOKEN_") {
                let (tenant_raw, agent_raw) = match rest.split_once("__") {
                    Some((t, a)) => (t, Some(a)),
                    None => (rest, None),
                };
                // Trim like parse_bearer does: a Secret file mounted with a trailing newline.
                let v = v.trim().to_string();
                if tenant_raw.is_empty() || v.is_empty() {
                    continue;
                }
                // Weak env secrets fail FAST (audit Medium #9): env tokens skip IAM's 160-bit
                // minting, so enforce a floor here rather than silently serving a guessable
                // bearer. Same fail-fast posture as the duplicate-secret check below.
                if v.len() < 16 {
                    anyhow::bail!(
                        "DM_TOKEN_{rest} is too short ({} chars): bearer secrets must be at least 16 characters",
                        v.len()
                    );
                }
                let ident = (
                    crate::config::canonical_tenant(tenant_raw),
                    agent_raw.and_then(crate::config::canonical_agent),
                );
                if let Some(prev) = map.insert(sha256_hex(&v), ident.clone()) {
                    if prev != ident {
                        anyhow::bail!(
                            "ambiguous DM_TOKEN config: one bearer secret maps to both '{}' and '{}'",
                            ident_str(&prev),
                            ident_str(&ident)
                        );
                    }
                }
            }
        }
        Ok(BearerAuth { map })
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// Extract the credential from a `Bearer <token>` header (scheme is case-insensitive).
fn parse_bearer(h: &str) -> Option<&str> {
    let (scheme, rest) = h.trim().split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        Some(rest.trim())
    } else {
        None
    }
}

impl Authenticator for BearerAuth {
    fn identity_for(&self, auth_header: Option<&str>) -> Option<crate::iam::Identity> {
        let token = parse_bearer(auth_header?)?;
        // Env tokens are always scope-unbound (full tenant): scoped identities exist only in
        // iam.db, where they can be audited and revoked.
        self.map
            .get(&sha256_hex(token))
            .map(|(tenant, agent)| crate::iam::Identity {
                tenant: Some(tenant.clone()),
                is_admin: false,
                agent: agent.clone(),
                scope_read: None,
                scope_write: None,
                adapter: false,
                no_global: false,
                parent_hash: None,
            })
    }

    fn tenants(&self) -> Vec<String> {
        let mut t: Vec<String> = self
            .map
            .values()
            .map(|(tenant, _)| tenant.clone())
            .collect();
        t.sort();
        t.dedup();
        t
    }
}

/// Shared, per-tenant engine handle. rusqlite Connection is Send but !Sync, so each tenant's
/// engine is behind its own Mutex; the IAM connection (also !Sync) sits behind one Mutex. Held
/// as the `Memory` enum (always the `Local` variant here) so the transport-agnostic MCP
/// dispatch can borrow it directly; the REST handlers borrow the inner engine.
type TenantHandle = Arc<Mutex<Memory>>;

/// One tenant's place in the engine cache: None until the tenant's first open finishes. Its own
/// lock serializes that open (a first open can run the vector-slot migration, which takes a
/// while), so concurrent first requests for the same tenant wait for one open instead of
/// racing two, while every other tenant is served.
type TenantSlot = Arc<Mutex<Option<TenantHandle>>>;

/// A server tenant is always the local engine (`open_tenant` never yields a remote client).
fn local_ref(m: &Memory) -> &LocalMemory {
    match m {
        Memory::Local(l) => l,
        #[cfg(feature = "client")]
        Memory::Remote(_) => unreachable!("server tenant handles are always local"),
    }
}

fn local_mut(m: &mut Memory) -> &mut LocalMemory {
    match m {
        Memory::Local(l) => l,
        #[cfg(feature = "client")]
        Memory::Remote(_) => unreachable!("server tenant handles are always local"),
    }
}

#[derive(Clone)]
struct AppState {
    auth: Arc<dyn Authenticator>,
    /// The IAM connection, opened ONCE at startup (None if it could not be opened). Token
    /// resolution locks it briefly; no per-request open.
    iam: Arc<Mutex<Option<crate::iam::Iam>>>,
    /// Per-tenant engine cache: a request reuses the tenant's open SQLite/zvec handles instead of
    /// re-opening them every call. zvec's Collection is Send + Sync, so this is safe to share.
    /// The map lock is held only to find a tenant's slot, never across an open.
    mem: Arc<Mutex<HashMap<String, TenantSlot>>>,
    /// Whether each opened tenant has a working vector index, recorded when it opens and when
    /// a retry opens it later, so readiness and the pre-embed step never need a tenant lock.
    vectors: Arc<Mutex<HashMap<String, bool>>>,
    /// Tenants without a vector index, and when their index is next retried (see
    /// `AppState::retry_vector_indexes`): a cause that goes away heals without a restart.
    vector_retry: Arc<Mutex<HashMap<String, Retry>>>,
    /// The first retry's wait, doubled after each failed retry up to `VECTOR_RETRY_MAX`.
    vector_retry_base: Duration,
    /// The start-up pass (vector slot migration, then opening every known tenant) is done;
    /// until then `/readyz` is not ready, so a fresh server is judged before it takes traffic.
    started: Arc<AtomicBool>,
    /// The readiness checks that touch the disk (IAM query, data dir probe), cached for
    /// `io_check_ttl` so a probe loop cannot turn into an fsync loop; one caller refreshes
    /// them while the others wait for its result.
    io_checks: Arc<Mutex<Option<IoChecks>>>,
    io_check_ttl: Duration,
    /// Bounds concurrent embedding (separate permits for record bodies and recall queries).
    #[cfg(feature = "zvec")]
    embed_gate: Arc<EmbedGate>,
    /// The embedder every tenant handle is opened with, and the one a request pre-embeds its
    /// texts with before it takes the tenant lock (the same instance, so the vectors agree).
    #[cfg(feature = "zvec")]
    embedder: Arc<dyn crate::embedder::Embedder>,
    /// Requests being handled right now (every route).
    in_flight: Arc<AtomicUsize>,
    /// A stop signal arrived: no new connections, in-flight requests are finishing.
    draining: Arc<AtomicBool>,
    /// The drain is over and the tenants are being flushed and closed: no request may take a
    /// tenant lock or open a tenant any more.
    closing: Arc<AtomicBool>,
    /// SHA-256 of `DM_METRICS_TOKEN`: a bearer that may read `/metrics` and nothing else (the
    /// admin token may too).
    metrics_token: Option<String>,
    /// The last not-ready summary logged by `/readyz` (None = ready), so a probe every few
    /// seconds logs a change once instead of every time.
    readiness_note: Arc<Mutex<Option<String>>>,
    /// The longest a request may take, its body included (None = off; see `parse_request_timeout`).
    request_timeout: Option<Duration>,
    /// The longest a bulk route (`long_route`) may take: a 408 there would invite a retry that
    /// repeats work the server is still doing.
    long_request_timeout: Duration,
    /// Requests per minute per token (and per unauthenticated socket IP); 0 = limiting off.
    rate_per_min: u32,
    /// Per-token and per-IP budgets, refusal-log gates and last-used stamps (see `Ledger`).
    ledger: Arc<Mutex<Ledger>>,
}

/// One readiness check's outcome: Ok(what is fine), Err(why not ready). Neither names a tenant,
/// a path or a secret: `/readyz` answers anyone who can reach the port.
type Check = std::result::Result<String, String>;

/// The `/readyz` verdict: each check, plus details for the server log only (tenant names).
struct Readiness {
    checks: Vec<(&'static str, Check)>,
    detail: Vec<String>,
}

impl Readiness {
    fn ready(&self) -> bool {
        self.checks.iter().all(|(_, c)| c.is_ok())
    }

    fn failing(&self) -> Vec<&'static str> {
        self.checks
            .iter()
            .filter(|(_, c)| c.is_err())
            .map(|(n, _)| *n)
            .collect()
    }
}

/// The disk-touching readiness checks as last computed (`AppState::io_checks`).
#[derive(Clone)]
struct IoChecks {
    at: Instant,
    iam: Check,
    data_dir: Check,
    /// Details for the server log only.
    detail: Vec<String>,
}

/// How long the disk-touching readiness checks are reused (`/readyz` answers anyone who can
/// reach the port, and each fresh check writes and syncs a probe file).
const IO_CHECK_TTL: Duration = Duration::from_secs(2);

/// When a tenant without a vector index is next retried, the wait after a failed retry, and
/// since when (epoch ms) it has been without one: saves from then on have no vector.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(not(feature = "zvec"), allow(dead_code))]
struct Retry {
    next: Instant,
    delay: Duration,
    since_ms: i64,
}

/// What one retry of a tenant's vector index found (`AppState::reopen_for_vectors`).
#[cfg(feature = "zvec")]
enum Reopened {
    /// Still without a vector index.
    Not,
    /// Nothing to do any more (already healed, or the tenant's database is gone).
    Resolved,
    /// The index opened and its handle is in the cache now: the keyword-only handle it replaced
    /// (requests may still hold it), the index, and since when saves went without a vector.
    Healed {
        old: Option<TenantHandle>,
        index: Arc<crate::zvec_index::ZvecIndex>,
        since_ms: i64,
    },
}

/// Tenants whose vector backfill is running on a background thread (`AppState::start_backfill`).
/// `close_tenants` waits for it to empty before it flushes: a backfill rewrites one record's
/// vectors at a time (delete, then insert), and a flush between the two would persist the record
/// with no vector.
#[cfg(feature = "zvec")]
static BACKFILLS: std::sync::OnceLock<Mutex<std::collections::HashSet<String>>> =
    std::sync::OnceLock::new();

#[cfg(feature = "zvec")]
fn backfills() -> &'static Mutex<std::collections::HashSet<String>> {
    BACKFILLS.get_or_init(Default::default)
}

/// How long the re-embedding after a heal waits for requests still on the replaced
/// keyword-only handle (their saves have no vector either) before it starts anyway.
#[cfg(feature = "zvec")]
const HEAL_DRAIN: Duration = Duration::from_secs(60);

/// The first retry of a tenant's vector index waits this long; each failed retry doubles it.
const VECTOR_RETRY_BASE: Duration = Duration::from_secs(5);

/// The longest wait between two retries of one tenant's vector index.
#[cfg_attr(not(feature = "zvec"), allow(dead_code))]
const VECTOR_RETRY_MAX: Duration = Duration::from_secs(300);

/// The wait after a failed retry: double the last one, at least `base`, at most the cap.
#[cfg_attr(not(feature = "zvec"), allow(dead_code))]
fn next_retry_delay(last: Duration, base: Duration) -> Duration {
    (last * 2).max(base).min(VECTOR_RETRY_MAX)
}

/// A counting semaphore for blocking callers (the pre-embed step runs on the blocking pool).
#[cfg_attr(not(feature = "zvec"), allow(dead_code))]
struct Permits {
    free: Mutex<usize>,
    freed: Condvar,
    total: usize,
}

/// One held permit, returned on drop.
struct Permit<'a>(&'a Permits);

#[cfg_attr(not(feature = "zvec"), allow(dead_code))]
impl Permits {
    fn new(n: usize) -> Self {
        let n = n.max(1);
        Self {
            free: Mutex::new(n),
            freed: Condvar::new(),
            total: n,
        }
    }

    /// Wait for a permit: (the permit, how long it took).
    fn acquire(&self) -> (Permit<'_>, Duration) {
        let t = Instant::now();
        let mut free = self.free.lock().unwrap_or_else(|p| p.into_inner());
        while *free == 0 {
            free = self.freed.wait(free).unwrap_or_else(|p| p.into_inner());
        }
        *free -= 1;
        (Permit(self), t.elapsed())
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        *self.0.free.lock().unwrap_or_else(|p| p.into_inner()) += 1;
        self.0.freed.notify_one();
    }
}

/// Bounds the embedding a server runs at once. Embedding moved out of the tenant lock (P0-5),
/// which had also been its only limit (one embed per tenant at a time); each forward pass
/// allocates tens of MB and a save can take 64 of them, so without a bound a burst of long
/// saves could exhaust the memory of a small pod. Record bodies (`DM_EMBED_CONCURRENCY`) and
/// recall queries (`DM_EMBED_QUERY_CONCURRENCY`) have separate permits, so a recall never
/// queues behind long saves. Texts the engine embeds itself under the tenant lock (a re-embed
/// after an invalidation, the slot migration) take no permit: the lock already allows one per
/// tenant.
#[cfg(feature = "zvec")]
struct EmbedGate {
    saves: Permits,
    queries: Permits,
}

/// A request that reached the tenant after shutdown started closing the tenants (503).
#[derive(Debug)]
struct ShuttingDown;

impl std::fmt::Display for ShuttingDown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("server is shutting down")
    }
}

impl std::error::Error for ShuttingDown {}

/// What closing the tenants at shutdown did (`AppState::close_tenants`).
#[derive(Debug, Default)]
struct CloseReport {
    /// Tenants whose vector index was flushed.
    flushed: usize,
    /// Tenants closed (flushed or without an index).
    closed: usize,
    /// Tenants still in their first open (the start-up slot migration; it resumes next start).
    opening: Vec<String>,
    /// Tenants whose lock a request still held at the deadline.
    busy: Vec<String>,
    /// Tenants whose flush failed, with the error.
    failed: Vec<(String, String)>,
}

impl AppState {
    /// The tenant's explicit-write-scope policy, read from IAM on every request (so an admin
    /// change applies to the next request). Env-only serving (IAM unavailable) has no policy
    /// store: false, which the startup warning for that mode says.
    fn requires_explicit_write_scope(&self, tenant: &str) -> Result<bool> {
        let iam = self.iam.lock().unwrap_or_else(|p| p.into_inner());
        match iam.as_ref() {
            Some(iam) => iam.requires_explicit_write_scope(tenant),
            None => Ok(false),
        }
    }

    /// This tenant's cache slot (created empty on first sight). Holds the map lock only for
    /// the lookup.
    fn slot_for(&self, tenant: &str) -> TenantSlot {
        let mut cache = self.mem.lock().unwrap_or_else(|p| p.into_inner());
        cache.entry(tenant.to_string()).or_default().clone()
    }

    /// The cached handle for a tenant, opening (and caching) it on first use. Blocking: call it
    /// on the blocking pool (or a plain thread), never on an async worker. The open runs under
    /// the tenant's OWN slot lock, not the cache-wide one: a first open that migrates a vector
    /// index (a re-embed per scoped record, seconds to minutes on a real embedder) holds up
    /// requests for that tenant only. When the open fails, the slot stays empty and the next
    /// request retries.
    fn memory_for(&self, tenant: &str) -> Result<TenantHandle> {
        if self.closing.load(Ordering::SeqCst) {
            return Err(ShuttingDown.into());
        }
        let slot = self.slot_for(tenant);
        let mut slot = slot.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(h) = slot.as_ref() {
            return Ok(h.clone());
        }
        // A purged tenant is not reopened (that would recreate the files the purge erased).
        // Creating the tenant again sets it active.
        let purged = self
            .iam
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .is_some_and(|iam| matches!(iam.tenant_status(tenant), Ok(Some(s)) if s == "purged"));
        if purged {
            anyhow::bail!("tenant {tenant} was purged");
        }
        #[cfg(feature = "zvec")]
        let opened = LocalMemory::open_tenant_with_embedder(tenant, self.embedder.clone());
        #[cfg(not(feature = "zvec"))]
        let opened = Memory::open_tenant(tenant);
        let local = match opened {
            Ok(l) => l,
            Err(e) => {
                // DM_REQUIRE_VECTORS refused this tenant: it counts as a tenant without a vector
                // index (readiness), and the open is retried by its next request and, without
                // one, on the retry schedule (`retry_vector_indexes`).
                if e.downcast_ref::<crate::tools::VectorIndexRequired>()
                    .is_some()
                {
                    self.note_vectors(tenant, false);
                }
                return Err(e);
            }
        };
        self.note_vectors(tenant, local.has_vector_index());
        #[cfg(feature = "zvec")]
        let index = local.vector_index();
        let handle: TenantHandle = Arc::new(Mutex::new(Memory::Local(local)));
        *slot = Some(handle.clone());
        #[cfg(feature = "zvec")]
        if let Some(index) = index {
            self.start_backfill(tenant, index);
        }
        Ok(handle)
    }

    /// When `tenant`'s index was created fresh while its store had records (a torn index the
    /// open quarantined, or one moved aside by hand), give those records their vectors on a
    /// background thread: the tenant serves meanwhile (records not yet re-embedded are found by
    /// keyword only), readiness is not held up, and each record waits for a save permit like
    /// any other embedding. Once per tenant per process; the marker is removed only after a
    /// complete run, so a stop part-way repeats it on the next start (it is idempotent).
    #[cfg(feature = "zvec")]
    fn start_backfill(&self, tenant: &str, index: Arc<crate::zvec_index::ZvecIndex>) {
        if !LocalMemory::backfill_pending(tenant) {
            return;
        }
        if !backfills()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(tenant.to_string())
        {
            return;
        }
        eprintln!("dmem serve: tenant '{tenant}': its vector index is new but the database has records; rebuilding their vectors in the background");
        let (st, t) = (self.clone(), tenant.to_string());
        std::thread::spawn(move || st.run_backfill(&t, None, &index));
    }

    /// The backfill itself, on the calling thread: every record of `tenant` gets its vectors
    /// (one per save permit; it stops at the next record once the server drains), then the
    /// marker goes. The caller has put `tenant` in `BACKFILLS`; this takes it out at the end.
    /// `start_backfill` and a heal on the retry thread each run it on a thread of their own.
    #[cfg(feature = "zvec")]
    fn run_backfill(
        &self,
        tenant: &str,
        old: Option<TenantHandle>,
        index: &crate::zvec_index::ZvecIndex,
    ) {
        // `old`: a heal's replaced keyword-only handle, whose in-flight saves are waited for first.
        let ok = self.reembed(
            tenant,
            old,
            index,
            i64::MIN / 2,
            "in the database (closed ones have no vector)",
            true,
        );
        if !self.draining.load(Ordering::SeqCst) && !self.closing.load(Ordering::SeqCst) {
            let _ = index.flush();
            // keep the marker when anything failed, so the next start retries
            if ok {
                LocalMemory::finish_backfill(tenant);
                eprintln!("dmem serve: tenant '{tenant}': vector backfill complete");
            } else {
                eprintln!("dmem serve: tenant '{tenant}': vector backfill incomplete, will retry at next start");
            }
        }
        backfills()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(tenant);
    }

    /// Erase a suspended tenant at rest (`/admin/purge_tenant`): close it here, delete its
    /// database and vector index with every file beside them (`erase_tenant_files`), delete its
    /// tokens and mark it `purged` (`Iam::mark_purged`). Only a tenant `/admin/rm` suspended:
    /// an active one is refused, and one already purged is swept again (a retry finds nothing).
    /// Blocking: call it on the blocking pool.
    fn purge_tenant(&self, target: &str) -> Result<PurgeTenant> {
        let t = crate::config::canonical_tenant(target);
        let iam = crate::iam::Iam::open()?;
        let already = match iam.tenant_status(&t)?.as_deref() {
            None => return Ok(PurgeTenant::Unknown),
            Some("active") => return Ok(PurgeTenant::Active),
            Some("purged") => true,
            Some(_) => false,
        };
        #[cfg(feature = "zvec")]
        if backfills()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains(&t)
        {
            return Ok(PurgeTenant::Busy("its vector backfill is still running"));
        }
        // Close the tenant: its cached handle goes, unless a request still holds a copy. The slot
        // lock is kept until the files are gone and the tenant is marked purged, so a request
        // racing the purge waits, then finds `purged` in `memory_for` and does not reopen it.
        let slot = self.slot_for(&t);
        let mut slot = slot.lock().unwrap_or_else(|p| p.into_inner());
        if slot.as_ref().is_some_and(|h| Arc::strong_count(h) > 1) {
            return Ok(PurgeTenant::Busy("a request still has it open"));
        }
        drop(slot.take());
        erase_tenant_files(&t)?;
        iam.mark_purged(&t)?;
        self.mem
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&t);
        self.vectors
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&t);
        self.vector_retry
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&t);
        Ok(if already {
            PurgeTenant::Already
        } else {
            PurgeTenant::Purged
        })
    }

    /// Erase at rest one scope's records in `tenant` (`/admin/purge_scope`,
    /// `LocalMemory::purge_scope`). A tenant IAM does not know, or one already purged, is
    /// unknown; one with no database yet has nothing to erase. Blocking: call it on the
    /// blocking pool.
    /// Write one skill record into `tenant` as the operator (#43, `/admin/skills_import`): global,
    /// no agent view, and not an HTTP tenant request, so the skill guard lets it through. None =
    /// no such active tenant.
    fn import_skill_as_operator(
        &self,
        tenant: &str,
        rec: &ImportReq,
    ) -> Result<Option<serde_json::Value>> {
        let t = crate::config::canonical_tenant(tenant);
        if crate::iam::Iam::open()?.tenant_status(&t)?.as_deref() != Some("active") {
            return Ok(None);
        }
        let handle = self.memory_for(&t)?;
        let mut guard = handle.lock().unwrap_or_else(|p| p.into_inner());
        let local = local_mut(&mut guard);
        local.set_scope_context(Some(""), None);
        local.set_write_refusal(None);
        local.set_agent_view(None);
        local.set_project(None);
        let kind = crate::entry::Kind::from_str(&rec.kind)
            .ok_or_else(|| anyhow::anyhow!("unknown kind: {}", rec.kind))?;
        let ns = if rec.namespace.is_empty() {
            "resources/notes"
        } else {
            &rec.namespace
        };
        let uri = if rec.created_ms > 0 || rec.importance.is_some() {
            local.import_record_at(
                kind,
                ns,
                &rec.title,
                &rec.body,
                rec.created_ms,
                rec.importance,
            )
        } else {
            local.import_record(kind, ns, &rec.title, &rec.body)
        };
        let out = uri.map(|uri| saved(local, uri));
        local.set_scope_context(Some(""), None);
        local.set_agent_view(None);
        local.set_project(None);
        out.map(Some)
    }

    fn purge_scope(&self, tenant: &str, scope: &str) -> Result<Option<crate::sqlite::Purged>> {
        let t = crate::config::canonical_tenant(tenant);
        match crate::iam::Iam::open()?.tenant_status(&t)?.as_deref() {
            None | Some("purged") => return Ok(None),
            Some(_) => {}
        }
        if !tenant_db_exists(&t) {
            return Ok(Some(crate::sqlite::Purged::default()));
        }
        // Open first: opening a tenant can start its backfill, so the check comes after.
        let handle = self.memory_for(&t)?;
        #[cfg(feature = "zvec")]
        if backfills()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains(&t)
        {
            return Err(ShuttingDown.into());
        }
        let mem = handle.lock().unwrap_or_else(|p| p.into_inner());
        #[allow(irrefutable_let_patterns)]
        let Memory::Local(local) = &*mem
        else {
            anyhow::bail!("tenant {t} is not held locally");
        };
        Ok(Some(local.purge_scope(scope)?))
    }

    /// Erase at rest, in one tenant, every record under the namespace prefixes
    /// (`LocalMemory::purge_prefixes_as_operator`). None for a tenant that is unknown or already
    /// purged; `ShuttingDown` while its vector backfill runs. The operator's call
    /// (`POST /admin/purge`), so no identity check here.
    fn purge_prefixes(
        &self,
        tenant: &str,
        prefixes: &[String],
    ) -> Result<Option<crate::sqlite::Purged>> {
        let t = crate::config::canonical_tenant(tenant);
        match crate::iam::Iam::open()?.tenant_status(&t)?.as_deref() {
            None | Some("purged") => return Ok(None),
            Some(_) => {}
        }
        if !tenant_db_exists(&t) {
            return Ok(Some(crate::sqlite::Purged::default()));
        }
        // Open first: opening a tenant can start its backfill, so the check comes after.
        let handle = self.memory_for(&t)?;
        #[cfg(feature = "zvec")]
        if backfills()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains(&t)
        {
            return Err(ShuttingDown.into());
        }
        let mem = handle.lock().unwrap_or_else(|p| p.into_inner());
        #[allow(irrefutable_let_patterns)]
        let Memory::Local(local) = &*mem
        else {
            anyhow::bail!("tenant {t} is not held locally");
        };
        Ok(Some(local.purge_prefixes_as_operator(prefixes)?))
    }

    /// Record whether a tenant has a vector index. One without is put on the retry schedule
    /// (a vector build only: a keyword-only build has nothing to retry).
    fn note_vectors(&self, tenant: &str, ok: bool) {
        self.vectors
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(tenant.to_string(), ok);
        let mut retry = self.vector_retry.lock().unwrap_or_else(|p| p.into_inner());
        if ok {
            retry.remove(tenant);
        } else if cfg!(feature = "zvec") {
            let base = self.vector_retry_base;
            retry.entry(tenant.to_string()).or_insert(Retry {
                next: Instant::now() + base,
                delay: base,
                since_ms: crate::entry::now_ms(),
            });
        }
    }

    /// Retry the vector index of every tenant without one whose retry is due, and return how
    /// many were resolved. Without this, a tenant whose index failed to open (a lock another
    /// process held, a file in the way, a full disk) stayed keyword-only, and `/readyz` 503,
    /// until a restart; with `DM_REQUIRE_VECTORS` only that tenant's next request retried, and
    /// a server that is not ready gets no requests. `dmem serve` runs this every second on a
    /// background thread; a failed retry doubles the tenant's wait (5 s up to 5 min).
    #[cfg(feature = "zvec")]
    fn retry_vector_indexes(&self) -> usize {
        let now = Instant::now();
        let mut due: Vec<String> = {
            let retry = self.vector_retry.lock().unwrap_or_else(|p| p.into_inner());
            retry
                .iter()
                .filter(|(_, r)| r.next <= now)
                .map(|(t, _)| t.clone())
                .collect()
        };
        due.sort();
        let mut resolved = 0;
        for tenant in due {
            if self.draining.load(Ordering::SeqCst) || self.closing.load(Ordering::SeqCst) {
                break;
            }
            match self.reopen_for_vectors(&tenant) {
                Ok(Reopened::Resolved) => resolved += 1,
                Ok(Reopened::Healed {
                    old,
                    index,
                    since_ms,
                }) => {
                    resolved += 1;
                    // A heal that came back with a fresh index (beside records) needs every record
                    // re-embedded, not only those saved meanwhile. That can take hours, so it gets
                    // a thread of its own: this one must go on retrying the other tenants. The
                    // narrower re-embed is bounded and stays inline.
                    if LocalMemory::backfill_pending(&tenant)
                        && backfills()
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .insert(tenant.clone())
                    {
                        let st = self.clone();
                        std::thread::spawn(move || st.run_backfill(&tenant, old, &index));
                    } else {
                        self.reembed_since(&tenant, old, &index, since_ms);
                    }
                }
                Ok(Reopened::Not) => self.back_off_vector_retry(&tenant),
                Err(e) => {
                    if e.downcast_ref::<ShuttingDown>().is_none() {
                        eprintln!(
                            "dmem serve: retrying tenant '{tenant}' vector index failed ({e:#})"
                        );
                    }
                    self.back_off_vector_retry(&tenant);
                }
            }
        }
        resolved
    }

    #[cfg(feature = "zvec")]
    fn back_off_vector_retry(&self, tenant: &str) {
        let mut retry = self.vector_retry.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(r) = retry.get_mut(tenant) {
            r.delay = next_retry_delay(r.delay, self.vector_retry_base);
            r.next = Instant::now() + r.delay;
        }
    }

    /// One retry: open the tenant afresh, under its slot lock (the lock a first open takes; the
    /// tenant's requests wait for it, other tenants do not). When the new handle has a vector
    /// index it replaces the keyword-only one in the cache (requests already holding the old
    /// handle finish on it); otherwise the new handle is dropped and nothing changes.
    #[cfg(feature = "zvec")]
    fn reopen_for_vectors(&self, tenant: &str) -> Result<Reopened> {
        let slot = self.slot_for(tenant);
        let mut slot = slot.lock().unwrap_or_else(|p| p.into_inner());
        if self.closing.load(Ordering::SeqCst) {
            return Err(ShuttingDown.into());
        }
        if self.tenant_has_vectors(tenant) {
            self.vector_retry
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(tenant);
            return Ok(Reopened::Resolved);
        }
        if slot.is_none() && !tenant_db_exists(tenant) {
            self.vectors
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(tenant);
            self.vector_retry
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(tenant);
            return Ok(Reopened::Resolved);
        }
        let local = match LocalMemory::open_tenant_with_embedder(tenant, self.embedder.clone()) {
            Ok(l) => l,
            // the open already logged why the index is unavailable
            Err(e)
                if e.downcast_ref::<crate::tools::VectorIndexRequired>()
                    .is_some() =>
            {
                return Ok(Reopened::Not)
            }
            Err(e) => return Err(e),
        };
        let Some(index) = local.vector_index() else {
            return Ok(Reopened::Not);
        };
        if self.closing.load(Ordering::SeqCst) {
            return Err(ShuttingDown.into());
        }
        let since_ms = self
            .vector_retry
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(tenant)
            .map(|r| r.since_ms)
            .unwrap_or_else(crate::entry::now_ms);
        let old = slot.replace(Arc::new(Mutex::new(Memory::Local(local))));
        self.note_vectors(tenant, true);
        eprintln!(
            "dmem serve: tenant '{tenant}' vector index opened on retry; hybrid recall is back"
        );
        Ok(Reopened::Healed {
            old,
            index,
            since_ms,
        })
    }

    /// After a heal: give every uri written while the tenant had no vector index its vectors
    /// again, so hybrid recall (which gates on cosine) finds those records. Waits first for the
    /// requests still on the replaced keyword-only handle (up to `HEAL_DRAIN`), then works on
    /// its own connection without the tenant lock, one uri per save permit, so the tenant's
    /// requests and other saves go on meanwhile. A save of the same uri racing it can leave that
    /// record's vector one version behind (the record itself is always read from the database).
    /// Records saved keyword-only before this process started are not covered: `dmem
    /// reindex_embeddings`, with the server stopped, re-embeds everything.
    #[cfg(feature = "zvec")]
    fn reembed_since(
        &self,
        tenant: &str,
        old: Option<TenantHandle>,
        index: &crate::zvec_index::ZvecIndex,
        since_ms: i64,
    ) {
        self.reembed(
            tenant,
            old,
            index,
            since_ms,
            "written without a vector index",
            false,
        );
    }

    /// `reembed_since`, naming in its log what the uris are (a heal's: "written without a vector
    /// index"; a backfill's: every uri the store holds, closed ones included).
    #[cfg(feature = "zvec")]
    fn reembed(
        &self,
        tenant: &str,
        old: Option<TenantHandle>,
        index: &crate::zvec_index::ZvecIndex,
        since_ms: i64,
        what: &str,
        resume: bool,
    ) -> bool {
        if let Some(old) = old {
            let end = Instant::now() + HEAL_DRAIN;
            while Arc::strong_count(&old) > 1
                && Instant::now() < end
                && !self.draining.load(Ordering::SeqCst)
            {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        let store = match crate::config::db_path(tenant)
            .and_then(|p| crate::sqlite::SqliteStore::open(&p))
        {
            Ok(s) => s,
            Err(e) => {
                eprintln!("dmem serve: tenant '{tenant}': cannot re-embed the records saved without a vector index ({e:#})");
                return false;
            }
        };
        // a second of slack: `since_ms` and the rows' times come from the same clock, in ms
        let uris = match store.uris_changed_since(since_ms - 1000) {
            Ok(u) => u,
            Err(e) => {
                eprintln!("dmem serve: tenant '{tenant}': cannot list the records saved without a vector index ({e:#})");
                return false;
            }
        };
        // A backfill resumes after the last uri a previous run finished (the CLI's checkpoint file).
        let progress = if resume {
            crate::config::vector_dir(tenant)
                .ok()
                .map(|d| crate::tools::backfill_progress(&d))
        } else {
            None
        };
        let done_through = progress
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .filter(|s| !s.is_empty());
        let (mut vectors, mut failed) = (0usize, 0usize);
        for uri in uris
            .iter()
            .filter(|u| done_through.as_deref().is_none_or(|d| u.as_str() > d))
        {
            if self.draining.load(Ordering::SeqCst) || self.closing.load(Ordering::SeqCst) {
                eprintln!("dmem serve: tenant '{tenant}': stopping; re-embedding after the heal is incomplete");
                return false;
            }
            let (_permit, waited) = self.embed_gate.saves.acquire();
            crate::metrics::embed_permit_wait(crate::metrics::EmbedPool::Save, waited);
            match crate::tools::resync_uri_vectors(&store, index, &*self.embedder, uri) {
                Ok(n) => vectors += n,
                Err(e) => {
                    failed += 1;
                    crate::metrics::zvec_failure(crate::metrics::ZvecOp::Upsert);
                    eprintln!("dmem serve: tenant '{tenant}': re-embedding {uri} failed ({e:#})");
                }
            }
            // checkpoint only while nothing failed, so a failed uri is retried, not skipped
            if failed == 0 {
                if let Some(p) = &progress {
                    crate::tools::write_slot_checkpoint(p, uri);
                }
            }
        }
        if !uris.is_empty() {
            eprintln!(
                "dmem serve: tenant '{tenant}': re-embedded {vectors} record(s) of {} uri(s) {what}{}",
                uris.len(),
                if failed > 0 { format!(" ({failed} failed)") } else { String::new() }
            );
        }
        failed == 0
    }

    /// Every tenant a token can reach: the env tokens' tenants and IAM's active tenants.
    #[cfg_attr(not(feature = "zvec"), allow(dead_code))]
    fn known_tenants(&self) -> Vec<String> {
        let mut out = self.auth.tenants();
        let iam = self.iam.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(iam) = iam.as_ref() {
            match iam.list() {
                Ok(rows) => out.extend(
                    rows.into_iter()
                        .filter(|r| r.status == "active")
                        .map(|r| r.tenant),
                ),
                Err(e) => eprintln!(
                    "dmem serve: could not list IAM tenants for the start-up checks ({e:#})"
                ),
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// Start-up: open every known tenant that has a database (tenants never written to have
    /// nothing to judge, and opening them would create files), so `/readyz` judges each
    /// tenant's vector index before the server takes traffic instead of at its first request.
    /// Returns how many it opened.
    #[cfg(feature = "zvec")]
    fn open_known_tenants(&self) -> usize {
        let mut opened = 0;
        let tenants = self.known_tenants();
        // An unclean stop leaves every open index dirty: probe them all first, a few at a time,
        // so readiness waits for the slowest wave, not for the sum of every probe.
        let dirs: Vec<std::path::PathBuf> = tenants
            .iter()
            .filter(|t| tenant_db_exists(t))
            .filter_map(|t| crate::config::vector_dir(t).ok())
            .collect();
        let started = Instant::now();
        let probed = crate::zvec_index::probe_many(&dirs);
        if probed > 0 {
            eprintln!(
                "dmem serve: probed {probed} vector index(es) left open by an unclean stop in {:.1} s",
                started.elapsed().as_secs_f64()
            );
        }
        for tenant in tenants {
            if self.draining.load(Ordering::SeqCst) {
                break;
            }
            let judged = self
                .vectors
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .contains_key(&tenant);
            if judged || !tenant_db_exists(&tenant) {
                continue;
            }
            match self.memory_for(&tenant) {
                Ok(_) => opened += 1,
                Err(e) => eprintln!(
                    "dmem serve: tenant '{tenant}' could not be opened at start-up ({e:#})"
                ),
            }
        }
        opened
    }

    /// Does this (opened) tenant have a vector index? Unknown (not opened yet) reads as no.
    #[cfg_attr(not(feature = "zvec"), allow(dead_code))]
    fn tenant_has_vectors(&self, tenant: &str) -> bool {
        self.vectors
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(tenant)
            .copied()
            .unwrap_or(false)
    }

    /// Embed a request's texts BEFORE it takes the tenant lock (P0-5): the model is the slow
    /// part of a save (a long body is up to 64 windows; one took 93.6 s on a small server),
    /// and a request holding the lock through it stalled every other request on the tenant.
    /// Skipped for a tenant without a vector index (nothing would use the vectors), and the
    /// record bodies are skipped for a request that cannot write. Each part waits for a permit
    /// of its own pool first (`EmbedGate`), and gives it back before the tenant lock.
    #[cfg(feature = "zvec")]
    fn pre_embed(
        &self,
        tenant: &str,
        mut plan: EmbedPlan,
        can_write: bool,
    ) -> crate::tools::PreEmbedded {
        use crate::metrics::{embed_permit_wait, EmbedPool};
        use crate::tools::PreEmbedded;
        if !can_write {
            plan.docs.clear();
        }
        let mut pre = PreEmbedded::default();
        if plan.is_empty() || !self.tenant_has_vectors(tenant) {
            return pre;
        }
        if !plan.queries.is_empty() {
            let queries = EmbedPlan {
                docs: Vec::new(),
                queries: std::mem::take(&mut plan.queries),
            };
            let (_permit, waited) = self.embed_gate.queries.acquire();
            embed_permit_wait(EmbedPool::Query, waited);
            pre.merge(PreEmbedded::compute(&*self.embedder, &queries));
        }
        if !plan.docs.is_empty() {
            let (_permit, waited) = self.embed_gate.saves.acquire();
            embed_permit_wait(EmbedPool::Save, waited);
            pre.merge(PreEmbedded::compute(&*self.embedder, &plan));
        }
        pre
    }

    /// Shutdown, after the drain: flush every cached tenant's vector index and close it (its
    /// SQLite connection and index close when the last reference goes). From here on no request
    /// may open a tenant or take a tenant lock (`closing`). A tenant still in its first open
    /// (the start-up slot migration) is left alone: the migration is checkpointed and resumes on
    /// the next start. A tenant whose lock a request still holds is waited for until `deadline`,
    /// then skipped.
    fn close_tenants(&self, deadline: Instant) -> CloseReport {
        use std::sync::TryLockError;
        self.closing.store(true, Ordering::SeqCst);
        // Backfills stop at their next record once `closing` is set: let them, so no record is
        // flushed half rewritten (see `BACKFILLS`). Bounded by the stop's deadline.
        #[cfg(feature = "zvec")]
        while !backfills()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty()
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        let mut report = CloseReport::default();
        let slots: Vec<(String, TenantSlot)> = {
            let cache = self.mem.lock().unwrap_or_else(|p| p.into_inner());
            let mut v: Vec<_> = cache.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            v.sort_by(|a, b| a.0.cmp(&b.0));
            v
        };
        for (tenant, slot) in slots {
            let handle = match slot.try_lock() {
                Ok(mut g) => g.take(),
                Err(TryLockError::Poisoned(p)) => p.into_inner().take(),
                Err(TryLockError::WouldBlock) => {
                    report.opening.push(tenant);
                    continue;
                }
            };
            let Some(handle) = handle else { continue };
            let guard = loop {
                match handle.try_lock() {
                    Ok(g) => break Some(g),
                    Err(TryLockError::Poisoned(p)) => break Some(p.into_inner()),
                    Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    Err(TryLockError::WouldBlock) => break None,
                }
            };
            let Some(guard) = guard else {
                report.busy.push(tenant);
                continue;
            };
            match local_ref(&guard).flush_vectors() {
                Ok(true) => report.flushed += 1,
                Ok(false) => {}
                Err(e) => {
                    crate::metrics::zvec_failure(crate::metrics::ZvecOp::Flush);
                    report.failed.push((tenant.clone(), format!("{e:#}")));
                }
            }
            report.closed += 1;
        }
        report
    }

    /// The readiness checks that touch the disk: the IAM database (open, still at its path,
    /// readable) and a probe file in the data dir. Reused for `io_check_ttl`; the caller that
    /// finds them stale refreshes them while holding the cache lock, so concurrent probes wait
    /// for that one result instead of each writing a probe file.
    fn io_checks(&self) -> IoChecks {
        let mut cache = self.io_checks.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(c) = cache
            .as_ref()
            .filter(|c| c.at.elapsed() < self.io_check_ttl)
        {
            return c.clone();
        }
        let mut detail = Vec::new();
        let iam = {
            let iam = self.iam.lock().unwrap_or_else(|p| p.into_inner());
            match iam.as_ref() {
                None => Err("IAM database not open (serving env tokens only)".to_string()),
                Some(i) => i.healthy().map(|_| "ok".to_string()).map_err(|e| {
                    detail.push(format!("iam: {e:#}"));
                    "IAM database unreadable".to_string()
                }),
            }
        };
        let data_dir = probe_data_dir()
            .map(|_| "writable".to_string())
            .map_err(|e| {
                detail.push(format!("data dir: {e:#}"));
                "data dir not writable".to_string()
            });
        let fresh = IoChecks {
            at: Instant::now(),
            iam,
            data_dir,
            detail,
        };
        *cache = Some(fresh.clone());
        fresh
    }

    /// The readiness checks behind `GET /readyz` (blocking: the disk checks, cached briefly).
    /// Not ready when: IAM is not open (env-only serving) or its database file is gone or
    /// unreadable; the embedder is the placeholder ("degraded: placeholder embedder": the model
    /// did not load, and `DM_REQUIRE_MODEL=0` let the server start); a known tenant
    /// has no vector index; the data dir cannot be written; the start-up pass has not finished;
    /// or a stop signal arrived. The start-up pass opens every known tenant with a database,
    /// so each is judged before the server takes traffic; a tenant without a vector index is
    /// retried on a schedule, and readiness returns when its index opens.
    fn readiness(&self) -> Readiness {
        let mut checks: Vec<(&'static str, Check)> = Vec::new();
        let io = self.io_checks();
        #[cfg_attr(not(feature = "zvec"), allow(unused_mut))]
        let mut detail = io.detail;
        checks.push(("iam", io.iam));
        #[cfg(feature = "zvec")]
        {
            let name = self.embedder.name();
            checks.push((
                "embedder",
                if name == "hash" {
                    // only under DM_REQUIRE_MODEL=0: otherwise the server does not start on it
                    Err("degraded: placeholder embedder (the placeholder hash embedder is active: the embedding model \
                         did not load, and DM_REQUIRE_MODEL=0 allows it)"
                        .to_string())
                } else {
                    Ok(name.to_string())
                },
            ));
            let (with, mut without) = {
                let v = self.vectors.lock().unwrap_or_else(|p| p.into_inner());
                let without: Vec<String> = v
                    .iter()
                    .filter(|(_, ok)| !**ok)
                    .map(|(t, _)| t.clone())
                    .collect();
                (v.len() - without.len(), without)
            };
            without.sort();
            checks.push((
                "vectors",
                if without.is_empty() {
                    Ok(format!("{with} open tenant(s), each with a vector index"))
                } else {
                    detail.push(format!(
                        "tenants without a vector index: {}",
                        without.join(", ")
                    ));
                    Err(format!(
                        "{} tenant(s) without a vector index",
                        without.len()
                    ))
                },
            ));
        }
        #[cfg(not(feature = "zvec"))]
        {
            checks.push(("embedder", Ok("none (keyword-only build)".to_string())));
            checks.push(("vectors", Ok("none (keyword-only build)".to_string())));
        }
        checks.push(("data_dir", io.data_dir));
        checks.push((
            "startup",
            if self.started.load(Ordering::SeqCst) {
                Ok("done".to_string())
            } else {
                Err("start-up checks still running (opening known tenants)".to_string())
            },
        ));
        checks.push((
            "shutdown",
            if self.draining.load(Ordering::SeqCst) {
                Err("shutting down".to_string())
            } else {
                Ok("ok".to_string())
            },
        ));
        Readiness { checks, detail }
    }

    /// Log a readiness change once (a probe polls every few seconds).
    fn note_readiness(&self, r: &Readiness) {
        let now = if r.ready() {
            None
        } else {
            let mut parts: Vec<String> = r
                .checks
                .iter()
                .filter_map(|(n, c)| c.as_ref().err().map(|why| format!("{n}: {why}")))
                .collect();
            parts.extend(r.detail.iter().cloned());
            Some(parts.join("; "))
        };
        let mut last = self
            .readiness_note
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if *last != now {
            match &now {
                Some(why) => eprintln!("dmem serve: not ready: {why}"),
                None if last.is_some() => eprintln!("dmem serve: ready"),
                None => {}
            }
            *last = now;
        }
    }

    /// The `/metrics` exposition (blocking: readiness runs its checks).
    fn metrics_text(&self) -> String {
        let ready = self.readiness();
        self.note_readiness(&ready);
        let tenants_open = {
            let cache = self.mem.lock().unwrap_or_else(|p| p.into_inner());
            // a slot whose lock is held is mid-open: not open yet
            cache
                .values()
                .filter(|slot| slot.try_lock().map(|g| g.is_some()).unwrap_or(false))
                .count()
        };
        let tenants_without_vectors = self
            .vectors
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .filter(|ok| !**ok)
            .count();
        #[cfg(feature = "zvec")]
        let (embedder, embed_permits) = (
            Some(self.embedder.name()),
            Some((self.embed_gate.saves.total, self.embed_gate.queries.total)),
        );
        #[cfg(not(feature = "zvec"))]
        let (embedder, embed_permits) = (None, None);
        crate::metrics::render(&crate::metrics::Gauges {
            ready: ready.ready(),
            shutting_down: self.draining.load(Ordering::SeqCst),
            in_flight: self.in_flight.load(Ordering::SeqCst),
            tenants_open,
            tenants_without_vectors,
            embedder,
            embed_permits,
        })
    }
}

/// Can the server still write its data dir (and the tenant databases' directory)? Creates,
/// writes, syncs and removes a probe file in each. A read-only remount or a full disk fails it.
fn probe_data_dir() -> Result<()> {
    let data = crate::config::data_dir()?;
    let mut dirs = vec![data.clone()];
    let tenants = data.join("tenants");
    if tenants.is_dir() {
        dirs.push(tenants);
    }
    for d in dirs {
        probe_dir(&d).map_err(|e| anyhow::anyhow!("{}: {e}", d.display()))?;
    }
    Ok(())
}

/// Numbers the readiness probe files, so each probe has a name of its own.
static PROBE_SEQ: AtomicUsize = AtomicUsize::new(0);

/// Create a new probe file in `dir` (never an existing path, never through a symlink), write
/// and sync it, then remove it.
fn probe_dir(dir: &std::path::Path) -> std::io::Result<()> {
    use std::io::Write;
    for _ in 0..3 {
        let probe = dir.join(format!(
            ".readyz-probe-{}-{}",
            std::process::id(),
            PROBE_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = match opts.open(&probe) {
            Ok(f) => f,
            // a name already taken (a stale probe, or something planted there): not ours to
            // touch; take the next name
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let r = f.write_all(b"ok").and_then(|_| f.sync_all());
        drop(f);
        let _ = std::fs::remove_file(&probe);
        return r;
    }
    Err(std::io::Error::other("no free probe file name"))
}

/// Does `tenant` have a database file? (Without creating the tenants dir, as `db_path` would.)
#[cfg_attr(not(feature = "zvec"), allow(dead_code))]
fn tenant_db_exists(tenant: &str) -> bool {
    crate::config::data_dir()
        .map(|d| {
            d.join("tenants")
                .join(format!("{}.db", crate::config::canonical_tenant(tenant)))
                .exists()
        })
        .unwrap_or(false)
}

fn err(code: StatusCode, msg: &str) -> ApiResp {
    (code, Json(json!({ "error": msg })))
}

/// Log the full error chain server-side; return a generic body. Never leak internals (the
/// anyhow chain includes absolute DB paths) to clients, even authenticated ones.
fn internal(e: anyhow::Error) -> ApiResp {
    eprintln!("dmem serve: handler error: {e:#}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

/// As `internal`, but for the typed-save routes where the failure is usually client input.
fn bad_request(e: anyhow::Error) -> ApiResp {
    eprintln!("dmem serve: handler error: {e:#}");
    err(StatusCode::BAD_REQUEST, "invalid request")
}

/// A disk or database fault is the server's failure, not bad client input: it must answer 5xx.
fn is_storage_err(e: &anyhow::Error) -> bool {
    e.chain()
        .any(|c| c.is::<rusqlite::Error>() || c.is::<std::io::Error>())
}

/// An engine guard's refusal (`tools::Refusal`): 400 carrying its message, on every route. The
/// message names the rule that refused and nothing internal, so the caller can act on it; any
/// other failure keeps the route's generic body.
/// What `/admin/purge_tenant` found and did.
enum PurgeTenant {
    Purged,
    /// Purged before: its files were swept again.
    Already,
    /// Still active: `/admin/rm` comes first.
    Active,
    Unknown,
    /// Could not be closed now; the caller retries.
    Busy(&'static str),
}

/// Delete every file of tenant `t` under the data directory: in `tenants/` and `vectors/`,
/// the entries named `t` or starting `t.` (the database with its -wal and -shm, the vector
/// index, its markers, and any index a torn open or a rebuild set aside, which are copies of
/// the data too). A tenant name has no `.`, so `t.` never starts another tenant's name.
fn erase_tenant_files(t: &str) -> Result<()> {
    let data = crate::config::data_dir()?;
    for dir in [data.join("tenants"), data.join("vectors")] {
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        for ent in rd {
            let ent = ent?;
            let name = ent.file_name().to_string_lossy().into_owned();
            if name != t && !name.starts_with(&format!("{t}.")) {
                continue;
            }
            let path = ent.path();
            if ent.file_type()?.is_dir() {
                std::fs::remove_dir_all(&path)
            } else {
                std::fs::remove_file(&path)
            }
            .map_err(|e| anyhow::anyhow!("remove {}: {e}", path.display()))?;
        }
        std::fs::File::open(&dir)?.sync_all()?;
    }
    Ok(())
}

fn refusal(e: &anyhow::Error) -> Option<ApiResp> {
    let r = e.downcast_ref::<crate::tools::Refusal>()?;
    eprintln!("dmem serve: refused: {r}");
    Some(err(StatusCode::BAD_REQUEST, r.message()))
}

/// Resolve the bearer token to an identity: the IAM token DB first (revocation/suspension
/// enforced), then the env-token fallback. None = unknown/revoked/suspended. Uses the startup
/// IAM handle (locked briefly); if IAM was unavailable at startup the map is None and only env
/// tokens resolve, which was logged loudly then (a stale IAM no longer silently fails per request).
fn resolve_identity(st: &AppState, headers: &HeaderMap) -> Option<crate::iam::Identity> {
    let h = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok())?;
    resolve_header(st, h)
}

/// `resolve_identity` for an `Authorization` header value already in hand.
fn resolve_header(st: &AppState, h: &str) -> Option<crate::iam::Identity> {
    #[cfg(test)]
    RESOLVES.with(|c| c.set(c.get() + 1));
    let token = parse_bearer(h)?;
    let iam = st.iam.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(iam) = iam.as_ref() {
        if let Some(id) = iam.resolve(token) {
            return Some(id);
        }
    }
    let id = st.auth.identity_for(Some(h))?;
    // An env token must not outlive `/admin/rm`: a tenant IAM marks suspended or purged is shut
    // out here too (a tenant IAM does not know stays served, as env-only tenants always were).
    if let (Some(iam), Some(t)) = (iam.as_ref(), id.tenant.as_deref()) {
        match iam.tenant_status(t) {
            Ok(Some(s)) if s != "active" => return None,
            Ok(_) => {}
            // Deliberate fail-open: env tokens survive an IAM outage. Count it, say so rarely.
            Err(_) => {
                static IAM_STATUS_FAILS: std::sync::atomic::AtomicU64 =
                    std::sync::atomic::AtomicU64::new(0);
                let n = IAM_STATUS_FAILS.fetch_add(1, Ordering::Relaxed) + 1;
                if iam_fail_should_log(n) {
                    eprintln!(
                        "dmem: IAM status read failed {n} time(s); env tokens are served meanwhile"
                    );
                }
            }
        }
    }
    Some(id)
}

/// Log the first IAM status failure and then every 100th (shortcut: by count, not by time; add a clock if logs stay noisy).
fn iam_fail_should_log(n: u64) -> bool {
    n == 1 || n % 100 == 0
}

/// Run `f` only for a valid ADMIN token (403 for a member, 401 for none).
fn with_admin(
    st: &AppState,
    headers: &HeaderMap,
    f: impl FnOnce() -> Result<serde_json::Value>,
) -> ApiResp {
    match resolve_identity(st, headers) {
        Some(id) if id.is_admin => match f() {
            Ok(v) => (StatusCode::OK, Json(v)),
            Err(e) => refusal(&e).unwrap_or_else(|| internal(e)),
        },
        Some(_) => err(StatusCode::FORBIDDEN, "admin token required"),
        None => err(StatusCode::UNAUTHORIZED, "invalid or missing bearer token"),
    }
}

#[derive(Deserialize)]
struct RecallReq {
    query: String,
    #[serde(default)]
    limit: Option<usize>,
    /// bitemporal: recall the store as of this epoch-ms (system time)
    #[serde(default)]
    as_of: Option<i64>,
    /// bitemporal: facts valid at this epoch-ms; defaults to `as_of` when absent (older clients).
    #[serde(default)]
    valid: Option<i64>,
    /// namespace prefixes to restrict the hit set to (knowledge plane file scope)
    #[serde(default)]
    namespaces: Option<Vec<String>>,
    /// keyword relevance only, without the access-signal bump (`LocalMemory::recall_quiet`):
    /// for lookups that are not reads, such as the pre-edit hook. Ignored with `as_of`.
    #[serde(default)]
    quiet: bool,
}

#[derive(Deserialize)]
struct RememberReq {
    text: String,
    #[serde(default)]
    namespace: Option<String>,
    /// bitemporal valid interval (application time); absent = now / open
    #[serde(default)]
    valid_from: Option<i64>,
    #[serde(default)]
    valid_to: Option<i64>,
}

#[derive(Deserialize)]
struct InvalidateReq {
    uri: String,
    /// epoch-ms from which the fact is no longer true
    valid_to: i64,
}

#[derive(Deserialize)]
struct LinkReq {
    from: String,
    to: String,
    rel: String,
}

#[derive(Deserialize)]
struct EdgesReq {
    uri: String,
}

#[derive(Deserialize)]
struct EdgesAllReq {
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct NeighborsReq {
    seeds: Vec<String>,
    #[serde(default)]
    depth: Option<usize>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct RecallExpandedReq {
    query: String,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    depth: Option<usize>,
}

#[derive(Deserialize)]
struct DecisionReq {
    title: String,
    #[serde(default)]
    context: String,
    decision: String,
    #[serde(default)]
    rationale: String,
    #[serde(default)]
    namespace: Option<String>,
}

#[derive(Deserialize)]
struct LessonReq {
    title: String,
    lesson: String,
    #[serde(default)]
    namespace: Option<String>,
}

#[derive(Deserialize)]
struct IncidentReq {
    title: String,
    impact: String,
    #[serde(default)]
    resolution: String,
    #[serde(default)]
    namespace: Option<String>,
}

#[derive(Deserialize)]
struct RunbookReq {
    title: String,
    steps: String,
    #[serde(default)]
    namespace: Option<String>,
}

#[derive(Deserialize)]
struct ConventionReq {
    title: String,
    rule: String,
    #[serde(default)]
    namespace: Option<String>,
}

#[derive(Deserialize)]
struct ReminderReq {
    title: String,
    text: String,
    #[serde(default)]
    namespace: Option<String>,
}

#[derive(Deserialize)]
struct RecentReq {
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct PersonaReq {
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct HistoryReq {
    uri: String,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct ForgetReq {
    uri: String,
}

/// The reply to a successful save: its uri, and the scope it was stamped with. The scope is
/// additive (older clients read only `uri`); a client that named a write scope checks it, so a
/// write that did not land where it asked is never reported as done.
fn saved(m: &LocalMemory, uri: String) -> serde_json::Value {
    json!({ "uri": uri, "scope": m.stamped_scope() })
}

fn ns_or<'a>(ns: &'a Option<String>, default: &'a str) -> &'a str {
    ns.as_deref().filter(|s| !s.is_empty()).unwrap_or(default)
}

/// Auth, get the request's (cached) tenant handle, run the blocking `f` on the blocking pool, and
/// JSON-encode its result. `f` receives the token's agent identity (None for agent-less and
/// legacy tokens) alongside the tenant's memory: the tenant handle is CACHED PER TENANT and
/// shared by every agent on it (one shared memory), so the agent must ride the request, never
/// the handle. `client_err` maps a failure to 400 (bad input) instead of 500. `f` runs under the
/// tenant's Mutex via spawn_blocking, so SQLite/zvec work never blocks an async worker and
/// same-tenant requests serialize (SQLite writes serialize anyway) while different tenants run
/// in parallel. The embedding model does NOT run under that Mutex: a route that embeds names
/// its texts up front (`with_tenant_plan`) and they are embedded before the lock is taken.
/// (Admin tokens have no tenant -> 401 here.)
/// A request's scope binding: the write scope stamped on its writes (None = writes refused),
/// the read set (None = full tenant), and, when writes are refused for a reason other than a
/// read-only token, that reason (the tenant requires an explicit write scope the request did
/// not name; an adapter named a write scope outside its token's cap).
#[derive(Debug, PartialEq)]
struct ScopeBinding {
    write: Option<String>,
    read: Option<Vec<String>>,
    write_refusal: Option<String>,
}

/// The answer to an `X-DM-Write-Scope` header the server cannot use as a scope.
const INVALID_WRITE_SCOPE: &str =
    "X-DM-Write-Scope must be one scope of printable ASCII text without commas ('' = global)";

/// The `X-DM-Write-Scope` header, as sent.
#[derive(Debug, PartialEq)]
enum WriteScopeHeader {
    Absent,
    /// The scope, trimmed; "" = a deliberate global write.
    Named(String),
    /// Present but not a usable scope: bytes outside printable ASCII, a comma, or the header
    /// repeated. Never read as "absent": that would land the write in the token's default
    /// scope (global, for a full-tenant token), which is exactly what naming a scope avoids.
    Invalid,
}

/// The code project a request names in `X-DM-Project`: a ranking hint, so a missing, repeated
/// or invalid value is simply no project (never a refusal, unlike the write scope).
fn project_header(headers: &HeaderMap) -> Option<String> {
    let mut values = headers.get_all(crate::project::PROJECT_HEADER).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let v = first.to_str().ok()?.trim();
    crate::project::valid_id(v).then(|| v.to_string())
}

fn write_scope_header(headers: &HeaderMap) -> WriteScopeHeader {
    let mut values = headers.get_all("x-dm-write-scope").iter();
    let Some(v) = values.next() else {
        return WriteScopeHeader::Absent;
    };
    if values.next().is_some() {
        return WriteScopeHeader::Invalid;
    }
    match v.to_str().map(str::trim) {
        Ok(s) if crate::entry::valid_write_scope(s) => WriteScopeHeader::Named(s.to_string()),
        _ => WriteScopeHeader::Invalid,
    }
}

/// Per-request scope binding derived from the token (+ scope headers).
///
/// Scope-unbound tokens (every pre-scope token) read the full tenant and, with no
/// `X-DM-Write-Scope`, write global - byte-identical to the pre-scope server - unless the
/// tenant requires an explicit write scope (`require_explicit_write_scope`), in which case a
/// request without the header cannot write at all. With the header, the token's writes are
/// stamped with the named scope ('' = a deliberate global write) on any tenant; naming a scope
/// only narrows what a full-tenant token could already write, and it is what `dmem --scope`
/// sends. Reads are unchanged either way (`X-DM-Scopes` is ignored for these tokens).
/// Non-adapter scoped tokens asserting scope headers are silently ignored (Q1): their grants
/// are static.
fn scope_binding(
    id: &crate::iam::Identity,
    headers: &HeaderMap,
    require_explicit_write_scope: bool,
) -> ScopeBinding {
    let header = write_scope_header(headers);
    if header == WriteScopeHeader::Invalid {
        // `on_tenant` answers 400 before binding; fail closed here all the same.
        let read = if id.scope_unbound() {
            None
        } else {
            restricted_scope_binding(id, &WriteScopeHeader::Absent, headers)
                .0
                 .1
        };
        return ScopeBinding {
            write: None,
            read,
            write_refusal: Some(INVALID_WRITE_SCOPE.into()),
        };
    }
    if id.scope_unbound() {
        return match header {
            WriteScopeHeader::Named(w) => ScopeBinding {
                write: Some(w),
                read: None,
                write_refusal: None,
            },
            _ if require_explicit_write_scope => ScopeBinding {
                write: None,
                read: None,
                write_refusal: Some(crate::tools::EXPLICIT_WRITE_SCOPE_REQUIRED.into()),
            },
            _ => ScopeBinding {
                write: Some(String::new()),
                read: None,
                write_refusal: None,
            },
        };
    }
    let ((write, read), write_refusal) = restricted_scope_binding(id, &header, headers);
    ScopeBinding {
        write,
        read,
        write_refusal,
    }
}

/// The (write, read) binding of a scope-bound token: an adapter's per-request assertion, or a
/// plain scoped token's static grants; plus the reason writes are refused when an adapter
/// asserted a write scope its token may not use.
#[allow(clippy::type_complexity)]
fn restricted_scope_binding(
    id: &crate::iam::Identity,
    header: &WriteScopeHeader,
    headers: &HeaderMap,
) -> ((Option<String>, Option<Vec<String>>), Option<String>) {
    if id.adapter {
        // Q1: the adapter asserts the READER's scope set per request; an absent header means
        // global-only (fail closed). Token-level scope_read, when present, caps the set.
        let mut read: Vec<String> = headers
            .get("x-dm-scopes")
            .and_then(|v| v.to_str().ok())
            .map(|s| {
                s.split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        if let Some(cap) = &id.scope_read {
            read.retain(|s| cap.contains(s));
        }
        // Adapter writes are explicit per request too: header absent = this request is
        // read-only; an empty value = deliberate GLOBAL write (Q3's explicit promotion path).
        let write = match header {
            WriteScopeHeader::Named(w) => Some(w.clone()),
            _ => None,
        };
        // A capped adapter's cap bounds its writes too: the write scope joins the read set
        // below, so an uncapped write scope would let it read (and write) any scope just by
        // naming it. A scope outside the cap, or global (promotion is an uncapped adapter's
        // job), leaves this request read-only, with the reason for its writes.
        if let (Some(cap), Some(w)) = (&id.scope_read, write.as_deref()) {
            let refusal = if w.is_empty() {
                Some("this adapter token's scope cap does not cover global writes".to_string())
            } else if !cap.iter().any(|c| c == w) {
                Some(format!(
                    "write scope '{w}' is outside this adapter token's scope cap"
                ))
            } else {
                None
            };
            if refusal.is_some() {
                return ((None, Some(read)), refusal);
            }
        }
        if let Some(w) = write.as_deref().filter(|w| !w.is_empty()) {
            if !read.iter().any(|s| s == w) {
                read.push(w.to_string());
            }
        }
        return ((write, Some(read)), None);
    }
    // Plain scope-bound token: static grants. Missing scope_read = global-only (fail closed);
    // the write scope is always readable so engine-side mutation guards can see their target.
    let mut read = id.scope_read.clone().unwrap_or_default();
    if let Some(w) = id.scope_write.as_deref().filter(|w| !w.is_empty()) {
        if !read.iter().any(|s| s == w) {
            read.push(w.to_string());
        }
    }
    ((id.scope_write.clone(), Some(read)), None)
}

async fn with_tenant<F>(st: &AppState, headers: &HeaderMap, client_err: bool, f: F) -> ApiResp
where
    F: FnOnce(&LocalMemory, Option<String>) -> Result<serde_json::Value> + Send + 'static,
{
    with_tenant_plan(st, headers, client_err, EmbedPlan::default, f).await
}

/// As `with_tenant`, for a request that embeds: `plan` names the texts (record bodies to save,
/// recall queries), and they are embedded before the tenant lock is taken (see
/// `AppState::pre_embed`). It runs after authentication, on the blocking pool.
async fn with_tenant_plan<P, F>(
    st: &AppState,
    headers: &HeaderMap,
    client_err: bool,
    plan: P,
    f: F,
) -> ApiResp
where
    P: FnOnce() -> EmbedPlan + Send + 'static,
    F: FnOnce(&LocalMemory, Option<String>) -> Result<serde_json::Value> + Send + 'static,
{
    match on_tenant(st, headers, plan, move |m, agent| f(local_ref(m), agent)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)),
        Ok(Err(e)) => {
            if let Some(resp) = refusal(&e) {
                resp
            } else if client_err && !is_storage_err(&e) {
                bad_request(e)
            } else {
                internal(e)
            }
        }
        Err(resp) => resp,
    }
}

/// The per-request core shared by `with_tenant` and the MCP route: resolve the bearer to a
/// tenant identity, take the tenant's cached handle, bind this request's scope + agent context
/// under the tenant lock on the blocking pool, run `f`, reset the context. `Err` is an already
/// rendered response (401 for a missing/unknown/admin token, 500 for an unopenable tenant or a
/// failed task); `Ok` carries `f`'s own outcome for the caller to shape.
async fn on_tenant<T, P, F>(
    st: &AppState,
    headers: &HeaderMap,
    plan: P,
    f: F,
) -> std::result::Result<Result<T>, ApiResp>
where
    T: Send + 'static,
    P: FnOnce() -> EmbedPlan + Send + 'static,
    F: FnOnce(&Memory, Option<String>) -> Result<T> + Send + 'static,
{
    let id = match resolve_identity(st, headers) {
        Some(id) if id.tenant.is_some() => id,
        _ => {
            return Err(err(
                StatusCode::UNAUTHORIZED,
                "invalid or missing bearer token",
            ))
        }
    };
    // A write scope the server cannot use is refused outright, whatever the token: reading
    // it as "no header" would land the request's writes in the token's default scope.
    if write_scope_header(headers) == WriteScopeHeader::Invalid {
        eprintln!("dmem serve: refused: {INVALID_WRITE_SCOPE}");
        return Err(err(StatusCode::BAD_REQUEST, INVALID_WRITE_SCOPE));
    }
    let tenant = id.tenant.clone().expect("checked above");
    let agent = id.agent.clone();
    // The tenant policy only concerns scope-unbound tokens; skip the lookup for the others.
    let unbound = id.scope_unbound();
    let policy = if unbound {
        st.requires_explicit_write_scope(&tenant)
            .map_err(internal)?
    } else {
        false
    };
    let binding = scope_binding(&id, headers, policy);
    let no_global = id.no_global;
    let project = project_header(headers);
    let st = st.clone();
    let out =
        tokio::task::spawn_blocking(move || -> std::result::Result<Result<T>, anyhow::Error> {
            // Opened (and on first use migrated) here on the blocking pool, never on an async
            // worker, and under this tenant's own slot only: see `memory_for`.
            let handle = st.memory_for(&tenant)?;
            // The model runs here, before the tenant lock: the lock covers only the SQLite work and
            // the vector upsert, so a long save no longer stalls the tenant's other requests.
            #[cfg(feature = "zvec")]
            let pre = st.pre_embed(&tenant, plan(), binding.write.is_some());
            #[cfg(not(feature = "zvec"))]
            let _ = plan;
            if st.closing.load(Ordering::SeqCst) {
                return Err(ShuttingDown.into());
            }
            let waited = Instant::now();
            let mut guard = handle.lock().unwrap_or_else(|p| p.into_inner());
            crate::metrics::lock_wait(waited.elapsed());
            // Again under the lock: a stop may have begun while this request waited for it.
            // `close_tenants` sets `closing` before it takes this same lock to flush, so a request
            // that finds it clear here runs before that flush, and one that finds it set never
            // writes after it.
            if st.closing.load(Ordering::SeqCst) {
                return Err(ShuttingDown.into());
            }
            let held = Instant::now();
            // Bind this request's scope context, run, then RESET: the handle is cached per
            // tenant and the next request must never inherit a previous caller's context.
            let local = local_mut(&mut guard);
            local.set_scope_context(binding.write.as_deref(), binding.read);
            local.set_no_global(no_global);
            local.set_write_refusal(binding.write_refusal);
            local.set_scope_unbound(unbound);
            local.set_http_tenant(true);
            local.set_agent_view(agent.clone());
            local.set_project(project);
            #[cfg(feature = "zvec")]
            local.set_pre_embedded(pre);
            let r = f(&guard, agent);
            let local = local_mut(&mut guard);
            local.set_scope_context(Some(""), None);
            local.set_no_global(false);
            local.set_write_refusal(None);
            local.set_scope_unbound(false);
            local.set_http_tenant(false);
            local.set_agent_view(None);
            local.set_project(None);
            #[cfg(feature = "zvec")]
            local.clear_pre_embedded();
            drop(guard);
            crate::metrics::lock_hold(held.elapsed());
            Ok(r)
        })
        .await
        .map_err(|e| internal(anyhow::anyhow!("memory task failed: {e}")))?;
    out.map_err(|e| {
        if e.downcast_ref::<ShuttingDown>().is_some() {
            err(StatusCode::SERVICE_UNAVAILABLE, "server is shutting down")
        } else {
            internal(e)
        }
    })
}

async fn healthz() -> ApiResp {
    (StatusCode::OK, Json(json!({ "status": "ok" })))
}

/// `GET /readyz` (no token: it is what an orchestrator probes): 200 when this server should
/// take traffic, 503 with the failing checks otherwise (see `AppState::readiness`). Without a
/// token the body is each check's name and `pass` or `fail`, nothing more; the admin token or
/// `DM_METRICS_TOKEN` also gets each check's detail (the embedder's name, how many tenants,
/// why IAM is out). No body names a tenant, path or the version; the server log has those.
/// `/healthz` stays a plain liveness answer.
async fn readyz_h(State(st): State<AppState>, headers: HeaderMap) -> ApiResp {
    let (r, detailed) = match tokio::task::spawn_blocking(move || {
        let detailed = headers.contains_key(AUTHORIZATION) && metrics_access(&st, &headers).is_ok();
        let r = st.readiness();
        st.note_readiness(&r);
        (r, detailed)
    })
    .await
    {
        Ok(r) => r,
        Err(e) => return internal(anyhow::anyhow!("readiness task failed: {e}")),
    };
    let checks: serde_json::Map<String, Value> = r
        .checks
        .iter()
        .map(|(n, c)| {
            let shown = match (detailed, c) {
                (true, Ok(v) | Err(v)) => v.as_str(),
                (false, Ok(_)) => "pass",
                (false, Err(_)) => "fail",
            };
            (n.to_string(), json!(shown))
        })
        .collect();
    if r.ready() {
        (
            StatusCode::OK,
            Json(json!({ "status": "ready", "checks": checks })),
        )
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "not ready", "failing": r.failing(), "checks": checks })),
        )
    }
}

/// May this request read the metrics (and the readiness details)? The admin token or
/// `DM_METRICS_TOKEN` may; the refusal is 403 for any other valid token, 401 for none.
/// Blocking (the IAM lookup).
fn metrics_access(st: &AppState, headers: &HeaderMap) -> std::result::Result<(), ApiResp> {
    let presented = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_bearer);
    if presented.is_some_and(|t| st.metrics_token.as_deref() == Some(sha256_hex(t).as_str())) {
        return Ok(());
    }
    match resolve_identity(st, headers) {
        Some(id) if id.is_admin => Ok(()),
        Some(_) => Err(err(
            StatusCode::FORBIDDEN,
            "admin or metrics token required",
        )),
        None => Err(err(
            StatusCode::UNAUTHORIZED,
            "invalid or missing bearer token",
        )),
    }
}

/// `GET /metrics`: Prometheus text exposition (lock wait and hold, request latency per route,
/// embedding time before and under the tenant lock, the active embedder, vector-index
/// failures, readiness). Aggregate only, no tenant names. Readable with the admin token or
/// `DM_METRICS_TOKEN`; a tenant token gets 403.
async fn metrics_h(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(refused) = metrics_access(&st, &headers) {
        return refused.into_response();
    }
    match tokio::task::spawn_blocking(move || st.metrics_text()).await {
        Ok(text) => (
            [(
                axum::http::header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            text,
        )
            .into_response(),
        Err(e) => internal(anyhow::anyhow!("metrics task failed: {e}")).into_response(),
    }
}

/// `GET /capabilities` (any tenant token): what this server supports, so a client can check
/// before it relies on a feature an older server would silently ignore. Servers before 0.3.7
/// answer 404 here. `write_scope`: `X-DM-Write-Scope` is understood; `write_scope_header`:
/// THIS token's writes follow it (a scope-unbound or adapter token), where a plain scoped
/// token always writes to its own scope. Authenticated, so the version is not advertised to
/// anyone who can reach the port.
async fn capabilities_h(State(st): State<AppState>, headers: HeaderMap) -> ApiResp {
    match resolve_identity(&st, &headers) {
        Some(id) if id.tenant.is_some() => (
            StatusCode::OK,
            Json(json!({
                "version": env!("CARGO_PKG_VERSION"),
                "write_scope": true,
                "write_scope_header": id.scope_unbound() || id.adapter,
                // `POST /purge` and `/admin/purge_tenant` erase at rest (0.4.4).
                "purge": true,
                // Whether `/purge` accepts this token (full tenant, no agent identity), and the
                // agent it carries, so a caller can tell at start rather than on its first purge.
                "purge_allowed": id.scope_unbound() && id.agent.is_none(),
                "agent": id.agent,
                // `/admin/purge_scope` (0.4.4), and the tenant this token belongs to, which it names.
                "purge_scope": true,
                // `POST /admin/purge` (0.5.10): the operator erases namespace prefixes in one tenant.
                "purge_admin_prefix": true,
                "lint": true,
                "tenant": id.tenant,
                "quiet_recall": true,
            })),
        ),
        _ => err(StatusCode::UNAUTHORIZED, "invalid or missing bearer token"),
    }
}

async fn recall_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RecallReq>,
) -> ApiResp {
    // an as-of recall is keyword-only: nothing to embed
    // a quiet recall is keyword-only too
    let plan = if req.as_of.is_none() && !req.quiet {
        EmbedPlan::query(req.query.clone())
    } else {
        EmbedPlan::default()
    };
    with_tenant_plan(
        &st,
        &headers,
        false,
        move || plan,
        move |m, _agent| {
            let limit = req.limit.unwrap_or(6).min(MAX_LIMIT);
            let prefixes = req.namespaces.clone().unwrap_or_default();
            let hits = match req.as_of {
                Some(ts) => m.recall_as_of(&req.query, limit, ts, req.valid.unwrap_or(ts))?,
                None if req.quiet => m.recall_quiet(&req.query, limit)?,
                None if prefixes.is_empty() => m.recall(&req.query, limit)?,
                None => m.recall_in(&req.query, limit, &prefixes)?,
            };
            Ok(json!(hits))
        },
    )
    .await
}

/// `/recall` with its explanation (`dmem recall --explain`). Takes the `/recall` body; only
/// `query` and `limit` are used, and the reader's gates are those of `/recall`.
async fn recall_explain_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RecallReq>,
) -> ApiResp {
    let plan = EmbedPlan::query(req.query.clone());
    with_tenant_plan(
        &st,
        &headers,
        false,
        move || plan,
        move |m, _agent| {
            let (_, ex) = m.recall_explain(&req.query, req.limit.unwrap_or(6).min(MAX_LIMIT))?;
            Ok(json!(ex))
        },
    )
    .await
}

async fn recent_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RecentReq>,
) -> ApiResp {
    with_tenant(&st, &headers, false, move |m, _agent| {
        Ok(json!(m.recent(req.limit.unwrap_or(10).min(MAX_LIMIT))?))
    })
    .await
}

async fn persona_h(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> ApiResp {
    // The token's agent identity picks the persona set: an agent gets shared governance + its
    // own agents/<agent>/ records; an agent-less token keeps the legacy everything.
    // Optional `limit` per kind; no body or no field keeps the old top 5.
    let limit = serde_json::from_slice::<PersonaReq>(&body)
        .ok()
        .and_then(|r| r.limit)
        .unwrap_or(5)
        .clamp(1, crate::tools::BOOT_ALL);
    with_tenant(&st, &headers, false, move |m, agent| {
        Ok(json!(m.persona_for_limit(agent.as_deref(), limit)?))
    })
    .await
}

async fn reminders_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RecentReq>,
) -> ApiResp {
    // /reminders is the SoT inventory endpoint: default to the FULL open list. A small default
    // here silently truncated the backlog (a dated hospital appointment fell off the top-5 by
    // importance, 23-07-2026). Budgeted surfaces (session-start greet, MCP bootstrap) pass their
    // own explicit small limits.
    with_tenant(&st, &headers, false, move |m, _agent| {
        Ok(json!(m.reminders(
            req.limit.unwrap_or(MAX_LIMIT).min(MAX_LIMIT)
        )?))
    })
    .await
}

async fn latest_save_h(State(st): State<AppState>, headers: HeaderMap) -> ApiResp {
    with_tenant(&st, &headers, false, |m, _agent| {
        Ok(json!({ "latest_save_ms": m.latest_save_ms()? }))
    })
    .await
}

async fn history_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<HistoryReq>,
) -> ApiResp {
    with_tenant(&st, &headers, false, move |m, _agent| {
        Ok(json!(m.history(
            &req.uri,
            req.limit.unwrap_or(20).min(MAX_LIMIT)
        )?))
    })
    .await
}

async fn forget_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ForgetReq>,
) -> ApiResp {
    with_tenant(&st, &headers, false, move |m, _agent| {
        Ok(json!({ "forgotten": m.forget(&req.uri)? }))
    })
    .await
}

async fn remember_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RememberReq>,
) -> ApiResp {
    // client_err: a bad valid interval (valid_to <= valid_from) is client input -> 400, not 500.
    let plan = EmbedPlan::doc(req.text.clone());
    with_tenant_plan(
        &st,
        &headers,
        true,
        move || plan,
        move |m, agent| {
            let uri = m.remember(
                &req.text,
                ns_or(&req.namespace, "resources/notes"),
                req.valid_from,
                req.valid_to,
                agent.as_deref(),
            )?;
            Ok(saved(m, uri))
        },
    )
    .await
}

async fn invalidate_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<InvalidateReq>,
) -> ApiResp {
    // client_err: a non-positive cut is client input -> 400 (consistent with the other write
    // handlers); genuine storage faults are rare and accept the same generic 400 those do.
    with_tenant(&st, &headers, true, move |m, _agent| {
        Ok(json!({ "invalidated": m.invalidate(&req.uri, req.valid_to)? }))
    })
    .await
}

async fn link_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<LinkReq>,
) -> ApiResp {
    with_tenant(&st, &headers, true, move |m, _agent| {
        m.link(&req.from, &req.to, &req.rel)?;
        Ok(json!({ "linked": 1 }))
    })
    .await
}

async fn unlink_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<LinkReq>,
) -> ApiResp {
    with_tenant(&st, &headers, true, move |m, _agent| {
        Ok(json!({ "unlinked": m.unlink(&req.from, &req.to, &req.rel)? }))
    })
    .await
}

async fn edges_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<EdgesReq>,
) -> ApiResp {
    with_tenant(&st, &headers, false, move |m, _agent| {
        Ok(json!(m.edges_of(&req.uri)?))
    })
    .await
}

#[derive(Deserialize)]
struct LintReq {
    #[serde(default)]
    stale_days: Option<i64>,
    #[serde(default)]
    similar: Option<f64>,
}

/// Read only, but it reads the whole store: a full-tenant token only (a scoped one gets 403).
async fn lint_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<LintReq>,
) -> ApiResp {
    with_tenant_unscoped(&st, &headers, true, move |m, _agent| {
        let mut o = crate::lint::LintOpts::default();
        if let Some(d) = req.stale_days {
            o.stale_days = d.clamp(1, 36_500);
        }
        if let Some(f) = req.similar {
            o.similar = f.clamp(0.3, 1.0);
        }
        Ok(json!(m.lint(&o)?))
    })
    .await
}

async fn edges_all_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<EdgesAllReq>,
) -> ApiResp {
    with_tenant(&st, &headers, false, move |m, _agent| {
        Ok(json!(m.all_edges(req.limit.unwrap_or(5000).min(50_000))?))
    })
    .await
}

async fn neighbors_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<NeighborsReq>,
) -> ApiResp {
    with_tenant(&st, &headers, false, move |m, _agent| {
        Ok(json!(m.neighbors(
            &req.seeds,
            req.depth.unwrap_or(1).min(5),
            req.limit.unwrap_or(50).min(MAX_LIMIT)
        )?))
    })
    .await
}

async fn recall_expanded_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RecallExpandedReq>,
) -> ApiResp {
    let plan = EmbedPlan::query(req.query.clone());
    with_tenant_plan(&st, &headers, false, move || plan, move |m, _agent| {
        // Split shape so clients can render the graph's contribution distinguishably; older
        // clients that expected a flat array must upgrade alongside the server (single-admin
        // deployment; the hook path degrades to plain /recall on a decode failure).
        // `riders` (scored, with hop/via/rel provenance) and `links` (edges internal to the
        // result set) are additive: pre-provenance clients keep reading seeds+neighbors.
        let g =
            m.recall_expanded_graph(&req.query, req.limit.unwrap_or(6).min(MAX_LIMIT), req.depth.unwrap_or(1).min(5))?;
        let neighbors: Vec<&crate::entry::Entry> = g.riders.iter().map(|r| &r.entry).collect();
        Ok(json!({ "seeds": g.seeds, "neighbors": neighbors, "riders": g.riders, "links": g.links }))
    })
    .await
}

/// As `with_tenant`, but only for FULL-TENANT identities: batch graph maintenance under a
/// scoped identity would rebuild/prune from a partial view of the store and damage the graph.
async fn with_tenant_unscoped<F>(
    st: &AppState,
    headers: &HeaderMap,
    client_err: bool,
    f: F,
) -> ApiResp
where
    F: FnOnce(&LocalMemory, Option<String>) -> Result<serde_json::Value> + Send + 'static,
{
    if let Some(id) = resolve_identity(st, headers) {
        if id.tenant.is_some() && !id.scope_unbound() {
            return err(
                StatusCode::FORBIDDEN,
                "full-tenant token required for this operation",
            );
        }
    }
    with_tenant(st, headers, client_err, f).await
}

async fn reindex_links_h(State(st): State<AppState>, headers: HeaderMap) -> ApiResp {
    with_tenant_unscoped(&st, &headers, true, move |m, _agent| {
        let (linked, pruned) = m.reindex_links()?;
        Ok(json!({ "linked": linked, "pruned": pruned }))
    })
    .await
}

#[derive(Deserialize)]
struct ReindexMentionsReq {
    #[serde(default)]
    dry_run: bool,
}

async fn reindex_mentions_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ReindexMentionsReq>,
) -> ApiResp {
    with_tenant_unscoped(&st, &headers, true, move |m, _agent| {
        let (found, added) = m.reindex_mentions(req.dry_run)?;
        Ok(json!({ "found": found, "added": added }))
    })
    .await
}

async fn decision_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DecisionReq>,
) -> ApiResp {
    let plan = EmbedPlan::doc(crate::tools::decision_body(
        &req.title,
        &req.context,
        &req.decision,
        &req.rationale,
    ));
    with_tenant_plan(
        &st,
        &headers,
        true,
        move || plan,
        move |m, agent| {
            let ns = ns_or(&req.namespace, "resources/notes");
            Ok(saved(
                m,
                m.log_decision(
                    &req.title,
                    &req.context,
                    &req.decision,
                    &req.rationale,
                    ns,
                    agent.as_deref(),
                )?,
            ))
        },
    )
    .await
}

async fn lesson_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<LessonReq>,
) -> ApiResp {
    let plan = EmbedPlan::doc(crate::tools::lesson_body(&req.title, &req.lesson));
    with_tenant_plan(
        &st,
        &headers,
        true,
        move || plan,
        move |m, agent| {
            Ok(saved(
                m,
                m.log_lesson(
                    &req.title,
                    &req.lesson,
                    ns_or(&req.namespace, "agent/lessons"),
                    agent.as_deref(),
                )?,
            ))
        },
    )
    .await
}

async fn incident_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<IncidentReq>,
) -> ApiResp {
    let plan = EmbedPlan::doc(crate::tools::incident_body(
        &req.title,
        &req.impact,
        &req.resolution,
    ));
    with_tenant_plan(
        &st,
        &headers,
        true,
        move || plan,
        move |m, agent| {
            let ns = ns_or(&req.namespace, "resources/incidents");
            Ok(saved(
                m,
                m.log_incident(
                    &req.title,
                    &req.impact,
                    &req.resolution,
                    ns,
                    agent.as_deref(),
                )?,
            ))
        },
    )
    .await
}

async fn runbook_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RunbookReq>,
) -> ApiResp {
    let plan = EmbedPlan::doc(crate::tools::runbook_body(&req.title, &req.steps));
    with_tenant_plan(
        &st,
        &headers,
        true,
        move || plan,
        move |m, agent| {
            Ok(saved(
                m,
                m.log_runbook(
                    &req.title,
                    &req.steps,
                    ns_or(&req.namespace, "resources/runbooks"),
                    agent.as_deref(),
                )?,
            ))
        },
    )
    .await
}

async fn convention_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ConventionReq>,
) -> ApiResp {
    let plan = EmbedPlan::doc(crate::tools::convention_body(&req.title, &req.rule));
    with_tenant_plan(
        &st,
        &headers,
        true,
        move || plan,
        move |m, agent| {
            Ok(saved(
                m,
                m.log_convention(
                    &req.title,
                    &req.rule,
                    ns_or(&req.namespace, "resources/conventions"),
                    agent.as_deref(),
                )?,
            ))
        },
    )
    .await
}

async fn reminder_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ReminderReq>,
) -> ApiResp {
    let plan = EmbedPlan::doc(crate::tools::reminder_body(&req.title, &req.text));
    with_tenant_plan(
        &st,
        &headers,
        true,
        move || plan,
        move |m, agent| {
            Ok(saved(
                m,
                m.add_reminder(
                    &req.title,
                    &req.text,
                    ns_or(&req.namespace, "agent/reminders"),
                    agent.as_deref(),
                )?,
            ))
        },
    )
    .await
}

#[derive(Deserialize)]
struct ImportReq {
    kind: String,
    #[serde(default)]
    namespace: String,
    title: String,
    #[serde(default)]
    body: String,
    /// original creation time (migration); 0/absent = now
    #[serde(default)]
    created_ms: i64,
    /// original importance (migration); absent = kind default
    #[serde(default)]
    importance: Option<i64>,
}

async fn import_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ImportReq>,
) -> ApiResp {
    let plan = EmbedPlan::doc(req.body.clone());
    with_tenant_plan(
        &st,
        &headers,
        true,
        move || plan,
        move |m, _agent| {
            let kind = crate::entry::Kind::from_str(&req.kind)
                .ok_or_else(|| anyhow::anyhow!("unknown kind: {}", req.kind))?;
            let ns = if req.namespace.is_empty() {
                "resources/notes"
            } else {
                &req.namespace
            };
            let uri = if req.created_ms > 0 || req.importance.is_some() {
                m.import_record_at(
                    kind,
                    ns,
                    &req.title,
                    &req.body,
                    req.created_ms,
                    req.importance,
                )?
            } else {
                m.import_record(kind, ns, &req.title, &req.body)?
            };
            Ok(saved(m, uri))
        },
    )
    .await
}

/// `POST /mcp`: the MCP streamable-HTTP transport (protocol 2025-03-26), stateless. One JSON-RPC
/// request or notification per call, dispatched through the same `mcp::handle` as stdio so the
/// tool surface cannot drift between transports. A request gets its JSON-RPC reply as
/// `application/json`; a notification (no `id`) gets 202 with an empty body. No session id: the
/// bearer is the session. The body is taken raw (not the Json extractor) so that auth runs
/// BEFORE any parsing, and a malformed body answers as JSON-RPC (400 + parse error) rather than
/// the extractor's rejection.
async fn mcp_h(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    // A body that never becomes a JSON-RPC request: 400 carrying the null-id error object.
    fn rejected(code: i64, message: &str) -> (StatusCode, Option<Value>) {
        (
            StatusCode::BAD_REQUEST,
            Some(crate::mcp::protocol_error(code, message)),
        )
    }
    // The texts a tool call will embed, read from the body after authentication (on_tenant
    // runs the plan after it has resolved the token).
    let plan_body = body.clone();
    let plan = move || {
        serde_json::from_slice::<Value>(&plan_body)
            .map(|v| crate::mcp::embed_plan(&v))
            .unwrap_or_default()
    };
    let out = on_tenant(&st, &headers, plan, move |m, agent| {
        let req = match serde_json::from_slice::<Value>(&body) {
            Ok(v) if v.is_object() => v,
            Ok(_) => return Ok(rejected(crate::mcp::INVALID_REQUEST, "invalid request")),
            Err(_) => return Ok(rejected(crate::mcp::PARSE_ERROR, "parse error")),
        };
        // `instructions` (persona + protocols) rides only on `initialize`, as on stdio. Rendered
        // per call from the token's agent view (one server serves many tenants and agents), not
        // once per process.
        let instructions = if req.get("method").and_then(|v| v.as_str()) == Some("initialize") {
            local_ref(m)
                .persona_for(agent.as_deref())
                .ok()
                .filter(|p| !p.is_empty())
                .map(|p| crate::render::render_instructions(&p))
                .filter(|s| !s.is_empty())
        } else {
            None
        };
        Ok(match crate::mcp::handle(m, &instructions, &req) {
            Some(resp) => (StatusCode::OK, Some(resp)),
            None => (StatusCode::ACCEPTED, None),
        })
    })
    .await;
    match out {
        Ok(Ok((status, Some(v)))) => (status, Json(v)).into_response(),
        Ok(Ok((status, None))) => status.into_response(),
        Ok(Err(e)) => internal(e).into_response(),
        Err(resp) => resp.into_response(),
    }
}

// --- admin (IAM) routes: require the root admin token ---

#[derive(Deserialize)]
struct AdminAddReq {
    tenant: String,
    #[serde(default)]
    display: String,
    #[serde(default)]
    label: String,
    /// Optional per-agent identity label for the minted token (None = agent-less).
    #[serde(default)]
    agent: Option<String>,
    /// Scope primitive (all optional; omitting every one mints a full-tenant token exactly
    /// as before). `scope_read`: scopes this token may read (global always included).
    /// `scope_write`: the single scope stamped on its writes (omit = read-only when any
    /// scope field is set). `adapter`: may assert the reader's scopes per request (Q1).
    #[serde(default)]
    scope_read: Option<Vec<String>>,
    #[serde(default)]
    scope_write: Option<String>,
    #[serde(default)]
    adapter: bool,
    /// With `adapter` and no `scope_read`: the adapter is uncapped on purpose (#42 F2).
    #[serde(default)]
    adapter_uncapped: bool,
    /// With `scope_read`: the token's reads drop the global scope (#39).
    #[serde(default)]
    no_global: bool,
}

#[derive(Deserialize)]
struct AdminTargetReq {
    target: String,
}

async fn admin_add_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AdminAddReq>,
) -> ApiResp {
    with_admin(&st, &headers, || {
        let iam = crate::iam::Iam::open()?;
        let scoped =
            req.scope_read.is_some() || req.scope_write.is_some() || req.adapter || req.no_global;
        let (tenant, token) = if scoped {
            let t = crate::config::canonical_tenant(&req.tenant);
            let tok = iam.mint_scoped_token(
                &req.tenant,
                &req.label,
                req.agent.as_deref(),
                req.scope_read.as_deref().unwrap_or(&[]),
                req.scope_write.as_deref(),
                req.adapter,
                req.adapter_uncapped,
                req.no_global,
            )?;
            (t, tok)
        } else {
            iam.create_tenant(&req.tenant, &req.display, &req.label, req.agent.as_deref())?
        };
        Ok(
            json!({ "tenant": tenant, "token": token, "agent": req.agent.as_deref().and_then(crate::config::canonical_agent), "no_global": req.no_global }),
        )
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChildTokenReq {
    ttl_secs: u64,
    scope_read: Vec<String>,
    #[serde(default)]
    scope_write: Option<String>,
    #[serde(default)]
    label: Option<String>,
    /// Narrowing only: true makes the child no_global; false under a no_global parent is refused.
    #[serde(default)]
    no_global: Option<bool>,
}

/// POST /token/child (#40): an adapter mints a short-lived child token narrower than itself.
/// Tenant, agent and adapter come from the parent (a body naming them is refused, not ignored).
/// The answer is no-store, so no cache or proxy keeps the token.
async fn child_token_h(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(req) = serde_json::from_slice::<ChildTokenReq>(&body) else {
        return err(StatusCode::BAD_REQUEST, "invalid child token request").into_response();
    };
    let Some(token) = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_bearer)
    else {
        return err(StatusCode::UNAUTHORIZED, "invalid or missing bearer token").into_response();
    };
    if req.no_global == Some(false)
        && resolve_identity(&st, &headers).is_some_and(|id| id.no_global)
    {
        return err(
            StatusCode::BAD_REQUEST,
            "a child of a no_global token is no_global",
        )
        .into_response();
    }
    let iam = st.iam.lock().unwrap_or_else(|p| p.into_inner());
    let Some(iam) = iam.as_ref() else {
        return err(StatusCode::SERVICE_UNAVAILABLE, "iam unavailable").into_response();
    };
    let minted = iam.mint_child(
        token,
        &req.scope_read,
        req.scope_write.as_deref(),
        req.ttl_secs,
        req.label.as_deref().unwrap_or(""),
        req.no_global == Some(true),
    );
    let mut resp = match minted {
        Ok((tok, expires_ms)) => (
            StatusCode::OK,
            Json(json!({"token": tok, "expires_ms": expires_ms})),
        )
            .into_response(),
        Err(e) => match e.downcast_ref::<crate::iam::ChildRefusal>() {
            Some(r) => err(
                StatusCode::from_u16(r.status).unwrap_or(StatusCode::BAD_REQUEST),
                &r.msg,
            )
            .into_response(),
            None => internal(e).into_response(),
        },
    };
    resp.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    resp
}

async fn admin_list_h(State(st): State<AppState>, headers: HeaderMap) -> ApiResp {
    with_admin(&st, &headers, || {
        let iam = crate::iam::Iam::open()?;
        let children = iam.list_children()?;
        let rows: Vec<_> = iam
            .list()?
            .into_iter()
            .map(|r| {
                // #40: each tenant's live child tokens (prefix only, never the token or full hash)
                let kids: Vec<_> = children.iter().filter(|k| k.tenant == r.tenant).collect();
                json!({
                    "tenant": r.tenant,
                    "status": r.status,
                    "tokens": r.tokens,
                    "agents": r.agents,
                    "require_explicit_write_scope": r.require_explicit_write_scope,
                    "children": kids,
                })
            })
            .collect();
        Ok(json!(rows))
    })
}

#[derive(Deserialize)]
struct AdminPolicyReq {
    tenant: String,
    /// Absent = report the current policy without changing it.
    #[serde(default)]
    require_explicit_write_scope: Option<bool>,
}

/// Read or set a tenant's write-scope policy: with `require_explicit_write_scope` on, every
/// write by a full-tenant token must name its scope in `X-DM-Write-Scope` ('' = global).
async fn admin_policy_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AdminPolicyReq>,
) -> ApiResp {
    with_admin(&st, &headers, || {
        let iam = crate::iam::Iam::open()?;
        if let Some(on) = req.require_explicit_write_scope {
            iam.set_requires_explicit_write_scope(&req.tenant, on)?;
        }
        let tenant = crate::config::canonical_tenant(&req.tenant);
        if !iam.list()?.iter().any(|r| r.tenant == tenant) {
            return Err(crate::tools::Refusal::new(format!("unknown tenant '{tenant}'")).into());
        }
        Ok(
            json!({ "tenant": tenant, "require_explicit_write_scope": iam.requires_explicit_write_scope(&tenant)? }),
        )
    })
}

async fn admin_revoke_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AdminTargetReq>,
) -> ApiResp {
    with_admin(&st, &headers, || {
        let iam = crate::iam::Iam::open()?;
        let n = iam.revoke(&req.target)?;
        if n == 0
            && st
                .auth
                .tenants()
                .contains(&crate::config::canonical_tenant(&req.target))
        {
            return Err(crate::tools::Refusal::new(format!(
                "tenant '{}' is served from DM_TOKEN_* env vars, not IAM: remove those and restart",
                req.target
            ))
            .into());
        }
        Ok(json!({ "revoked": n }))
    })
}

async fn admin_rm_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AdminTargetReq>,
) -> ApiResp {
    with_admin(&st, &headers, || {
        let iam = crate::iam::Iam::open()?;
        iam.remove_tenant(&req.target)?;
        Ok(json!({ "removed": req.target }))
    })
}

#[derive(Deserialize)]
struct PurgeReq {
    namespaces: Vec<String>,
}

/// `POST /purge`: erase at rest, in the caller's tenant, every record under the namespace
/// prefixes (`LocalMemory::purge`). A full-tenant token with no agent identity only: erasure is
/// never by scope, and an agent's view hides other agents' records it would erase.
async fn purge_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PurgeReq>,
) -> ApiResp {
    let id = resolve_identity(&st, &headers);
    if let Some(id) = &id {
        if id.tenant.is_some() && (!id.scope_unbound() || id.agent.is_some()) {
            return err(
                StatusCode::FORBIDDEN,
                "a purge needs a full-tenant token without an agent identity",
            );
        }
    }
    if req.namespaces.is_empty() {
        return err(
            StatusCode::BAD_REQUEST,
            "namespaces: name at least one prefix",
        );
    }
    for p in &req.namespaces {
        if let Err(e) = crate::sqlite::purge_prefix(p) {
            return err(StatusCode::BAD_REQUEST, &e.to_string());
        }
    }
    // Open the tenant before the check: opening can start its backfill (a failed open is
    // reported by `with_tenant` below).
    #[cfg(feature = "zvec")]
    if let Some(t) = id.as_ref().and_then(|i| i.tenant.as_deref()) {
        let (st2, t) = (st.clone(), crate::config::canonical_tenant(t));
        let busy = tokio::task::spawn_blocking(move || {
            let _ = st2.memory_for(&t);
            backfills()
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .contains(&t)
        })
        .await
        .unwrap_or(false);
        if busy {
            return err(
                StatusCode::SERVICE_UNAVAILABLE,
                "this tenant's vector backfill is still running; try again later",
            );
        }
    }
    with_tenant(&st, &headers, false, move |m, _agent| {
        let p = m.purge(&req.namespaces)?;
        Ok(json!({ "purged": p.versions, "records": p.uris.len() }))
    })
    .await
}

/// `POST /admin/purge_tenant`: erase a tenant `/admin/rm` suspended (`AppState::purge_tenant`).
/// 409 while it is active, 404 when unknown, 503 when it cannot be closed now.
async fn admin_purge_tenant_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AdminTargetReq>,
) -> ApiResp {
    match resolve_identity(&st, &headers) {
        Some(id) if id.is_admin => {}
        Some(_) => return err(StatusCode::FORBIDDEN, "admin token required"),
        None => return err(StatusCode::UNAUTHORIZED, "invalid or missing bearer token"),
    }
    let target = req.target.clone();
    let done = tokio::task::spawn_blocking(move || st.purge_tenant(&target)).await;
    match done {
        Ok(Ok(PurgeTenant::Purged)) => (
            StatusCode::OK,
            Json(json!({ "purged": true, "tenant": req.target })),
        ),
        Ok(Ok(PurgeTenant::Already)) => (
            StatusCode::OK,
            Json(json!({ "purged": false, "tenant": req.target })),
        ),
        Ok(Ok(PurgeTenant::Active)) => err(
            StatusCode::CONFLICT,
            "the tenant is active: suspend it with /admin/rm first",
        ),
        Ok(Ok(PurgeTenant::Unknown)) => err(StatusCode::NOT_FOUND, "no such tenant"),
        Ok(Ok(PurgeTenant::Busy(why))) => err(
            StatusCode::SERVICE_UNAVAILABLE,
            &format!("the tenant cannot be closed now ({why}); try again"),
        ),
        Ok(Err(e)) => internal(e),
        Err(e) => internal(anyhow::anyhow!("purge_tenant task: {e}")),
    }
}

#[derive(Deserialize)]
struct PurgeScopeReq {
    tenant: String,
    scope: String,
}

#[derive(Deserialize)]
struct AdminSkillImportReq {
    tenant: String,
    #[serde(flatten)]
    rec: ImportReq,
}

/// `POST /admin/skills_import` (#43): the operator's skill import, the one HTTP path that writes a
/// skill record. Root admin token only (a tenant or member token gets 403). The record fields are
/// `/import`'s and `kind` must be `skill`; 404 for a tenant that is not active.
async fn admin_skills_import_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AdminSkillImportReq>,
) -> ApiResp {
    match resolve_identity(&st, &headers) {
        Some(id) if id.is_admin => {}
        Some(_) => return err(StatusCode::FORBIDDEN, "admin token required"),
        None => return err(StatusCode::UNAUTHORIZED, "invalid or missing bearer token"),
    }
    if req.rec.kind != "skill" {
        return err(
            StatusCode::BAD_REQUEST,
            "this route imports skill records only (kind: skill)",
        );
    }
    let done =
        tokio::task::spawn_blocking(move || st.import_skill_as_operator(&req.tenant, &req.rec))
            .await;
    match done {
        Ok(Ok(Some(v))) => (StatusCode::OK, Json(v)),
        Ok(Ok(None)) => err(StatusCode::NOT_FOUND, "no such active tenant"),
        Ok(Err(e)) if e.downcast_ref::<ShuttingDown>().is_some() => err(
            StatusCode::SERVICE_UNAVAILABLE,
            "the tenant is busy (a vector backfill, or the server is stopping); try again",
        ),
        Ok(Err(e)) => refusal(&e).unwrap_or_else(|| internal(e)),
        Err(e) => internal(anyhow::anyhow!("skills_import task: {e}")),
    }
}

/// `POST /admin/purge_scope`: erase at rest, in one tenant, every record of exactly one scope
/// (`AppState::purge_scope`). Admin only: an adapter may retract within the scopes it asserts,
/// but erasing is not undone. The global scope is refused (400); 404 for an unknown tenant;
/// 503 while the tenant's vector backfill runs or the server is stopping.
async fn admin_purge_scope_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PurgeScopeReq>,
) -> ApiResp {
    match resolve_identity(&st, &headers) {
        Some(id) if id.is_admin => {}
        Some(_) => return err(StatusCode::FORBIDDEN, "admin token required"),
        None => return err(StatusCode::UNAUTHORIZED, "invalid or missing bearer token"),
    }
    if req.scope.is_empty() {
        return err(
            StatusCode::BAD_REQUEST,
            "scope: the global scope cannot be purged by scope",
        );
    }
    let done = tokio::task::spawn_blocking(move || st.purge_scope(&req.tenant, &req.scope)).await;
    match done {
        Ok(Ok(Some(p))) => (
            StatusCode::OK,
            Json(json!({ "purged": p.versions, "records": p.uris.len() })),
        ),
        Ok(Ok(None)) => err(StatusCode::NOT_FOUND, "no such tenant"),
        Ok(Err(e)) if e.downcast_ref::<ShuttingDown>().is_some() => err(
            StatusCode::SERVICE_UNAVAILABLE,
            "the tenant is busy (a vector backfill, or the server is stopping); try again",
        ),
        Ok(Err(e)) => internal(e),
        Err(e) => internal(anyhow::anyhow!("purge_scope task: {e}")),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PurgePrefixReq {
    tenant: String,
    namespaces: Vec<String>,
}

/// `POST /admin/purge`: erase at rest, in ONE named tenant, every record under the namespace
/// prefixes (`AppState::purge_prefixes`): the operator's way to erase one person's documents in a
/// shared tenant, where `/purge` needs a full-tenant token and `/admin/purge_scope` erases a whole
/// scope. Admin token only (the `/admin/` check refuses a member before the body is read). 400 for
/// no prefix, more than 64, one longer than 1,024 bytes, or a prefix `purge_prefix` refuses
/// (empty, `/`, a leading `/`, an empty, `.` or `..` segment); 404 for an unknown tenant; 503
/// while the tenant's vector backfill runs or the server is stopping. A prefix matches whole
/// path segments. A repeat answers 200 with nothing erased. One log line a call: the tenant, the
/// number of prefixes, the records erased and a short hash of the prefixes, never their text.
async fn admin_purge_prefix_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PurgePrefixReq>,
) -> ApiResp {
    match resolve_identity(&st, &headers) {
        Some(id) if id.is_admin => {}
        Some(_) => return err(StatusCode::FORBIDDEN, "admin token required"),
        None => return err(StatusCode::UNAUTHORIZED, "invalid or missing bearer token"),
    }
    if req.tenant.trim().is_empty() {
        return err(StatusCode::BAD_REQUEST, "tenant: name the tenant");
    }
    let canon = match crate::tools::LocalMemory::canonical_operator_prefixes(&req.namespaces) {
        Ok(c) => c,
        Err(e) => return err(StatusCode::BAD_REQUEST, &e.to_string()),
    };
    let tenant = crate::config::canonical_tenant(&req.tenant);
    let n_prefixes = canon.len();
    let hash = prefixes_hash(&canon);
    let done = tokio::task::spawn_blocking({
        let (st, t) = (st.clone(), tenant.clone());
        move || st.purge_prefixes(&t, &canon)
    })
    .await;
    let who = escape_log_field(&tenant);
    match done {
        Ok(Ok(Some(p))) => {
            emit_admin_line(&format!(
                "dmem serve: purge_prefix tenant={who} prefixes={n_prefixes} records={} hash={hash}",
                p.uris.len()
            ));
            (
                StatusCode::OK,
                Json(json!({ "purged": p.versions, "records": p.uris.len() })),
            )
        }
        Ok(Ok(None)) => err(StatusCode::NOT_FOUND, "no such tenant"),
        Ok(Err(e)) if e.downcast_ref::<ShuttingDown>().is_some() => err(
            StatusCode::SERVICE_UNAVAILABLE,
            "the tenant is busy (a vector backfill, or the server is stopping); try again",
        ),
        Ok(Err(e)) => {
            // Rows may be gone before the failure (the erase, then the rebuild), so the audit
            // trail names the attempt: the count of records is not known.
            emit_admin_line(&format!(
                "dmem serve: purge_prefix tenant={who} prefixes={n_prefixes} outcome=error hash={hash}"
            ));
            refusal(&e).unwrap_or_else(|| internal(e))
        }
        Err(e) => {
            emit_admin_line(&format!(
                "dmem serve: purge_prefix tenant={who} prefixes={n_prefixes} outcome=error hash={hash}"
            ));
            internal(anyhow::anyhow!("purge_prefix task: {e}"))
        }
    }
}

/// First 8 hex of a keyed SHA-256 of the canonical prefix list (each prefix as `<length>:<text>`,
/// so no two lists encode alike). The key is random per server process: two lines of one run with
/// the same list show the same hash, but nobody who only reads the log can test a guessed prefix
/// (a prefix carries a person's id) against it.
fn prefixes_hash(canon: &[String]) -> String {
    static KEY: std::sync::OnceLock<Option<[u8; 16]>> = std::sync::OnceLock::new();
    let key = KEY.get_or_init(|| {
        let mut k = [0u8; 16];
        getrandom::getrandom(&mut k).ok().map(|_| k)
    });
    prefixes_hash_with(*key, canon)
}

/// `none` when there is no key: an unkeyed hash of a person-id prefix could be tested against a
/// guess, so the line carries nothing instead.
fn prefixes_hash_with(key: Option<[u8; 16]>, canon: &[String]) -> String {
    let Some(key) = key else {
        return "none".to_string();
    };
    let mut buf = key.to_vec();
    for p in canon {
        buf.extend_from_slice(format!("{}:{p};", p.len()).as_bytes());
    }
    crate::config::sha256_hex_bytes(&buf)[..8].to_string()
}

/// Assemble the router. `/healthz` is open; every other route requires a valid bearer token. `iam`
/// is the startup-opened IAM handle (None if it could not be opened), shared for token resolution;
/// the per-tenant memory cache starts empty and fills on first use. `/mcp` is POST-only: a GET
/// answers 405 from the router itself (no server-initiated messages, so no event stream).
pub fn router(auth: Arc<dyn Authenticator>, iam: Option<crate::iam::Iam>) -> Router {
    router_with_state(app_state(auth, iam))
}

fn app_state(auth: Arc<dyn Authenticator>, iam: Option<crate::iam::Iam>) -> AppState {
    AppState {
        auth,
        iam: Arc::new(Mutex::new(iam)),
        mem: Arc::new(Mutex::new(HashMap::new())),
        vectors: Arc::new(Mutex::new(HashMap::new())),
        vector_retry: Arc::new(Mutex::new(HashMap::new())),
        vector_retry_base: VECTOR_RETRY_BASE,
        // A router without `run_blocking`'s start-up pass has nothing pending.
        started: Arc::new(AtomicBool::new(true)),
        io_checks: Arc::new(Mutex::new(None)),
        io_check_ttl: IO_CHECK_TTL,
        #[cfg(feature = "zvec")]
        embed_gate: Arc::new(EmbedGate {
            saves: Permits::new(crate::config::embed_concurrency()),
            queries: Permits::new(crate::config::embed_query_concurrency()),
        }),
        #[cfg(feature = "zvec")]
        embedder: crate::tools::shared_embedder(),
        in_flight: Arc::new(AtomicUsize::new(0)),
        draining: Arc::new(AtomicBool::new(false)),
        closing: Arc::new(AtomicBool::new(false)),
        metrics_token: metrics_token_from_env()
            .ok()
            .flatten()
            .map(|t| sha256_hex(&t)),
        readiness_note: Arc::new(Mutex::new(None)),
        request_timeout: std::env::var("DM_REQUEST_TIMEOUT_SECS")
            .ok()
            .and_then(|v| parse_request_timeout(&v).ok())
            .unwrap_or(Some(DEFAULT_REQUEST_TIMEOUT)),
        long_request_timeout: timeout_from_env(
            "DM_LONG_REQUEST_TIMEOUT_SECS",
            DEFAULT_LONG_REQUEST_TIMEOUT,
            3600,
        ),
        rate_per_min: std::env::var("DM_RATE_PER_MIN")
            .ok()
            .and_then(|v| parse_rate_per_min(&v).ok())
            .unwrap_or(DEFAULT_RATE_PER_MIN),
        ledger: Arc::new(Mutex::new(Ledger::new())),
    }
}

/// `DM_METRICS_TOKEN`: a scrape-only bearer for `/metrics` (unset or empty = only the admin
/// token may read it). At least 16 characters, like the `DM_TOKEN_*` secrets.
fn metrics_token_from_env() -> Result<Option<String>> {
    match std::env::var("DM_METRICS_TOKEN") {
        Ok(t) if t.is_empty() => Ok(None),
        Ok(t) if t.len() < 16 => {
            anyhow::bail!("DM_METRICS_TOKEN is too short ({} chars): bearer secrets must be at least 16 characters", t.len())
        }
        Ok(t) => Ok(Some(t)),
        Err(_) => Ok(None),
    }
}

/// Counts a request in `AppState::in_flight` for as long as it is handled (dropped with the
/// request, so a cancelled one is uncounted too).
struct InFlight(Arc<AtomicUsize>);

impl InFlight {
    fn enter(n: &Arc<AtomicUsize>) -> Self {
        n.fetch_add(1, Ordering::SeqCst);
        InFlight(n.clone())
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn track_requests(
    State(st): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let _in_flight = InFlight::enter(&st.in_flight);
    // the route pattern, never the raw path (bounded label set)
    let route = route_label(req.extensions());
    let peer = peer_key(peer_addr(req.extensions()));
    let fp = presented_hash(req.headers());
    let auth = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let t = Instant::now();
    let resp = next.run(req).await;
    let status = resp.status().as_u16();
    crate::metrics::request(&route, status, t.elapsed());
    let ctx = resp.extensions().get::<Refused>().cloned();
    log_refusal(
        &st,
        status,
        &route,
        &peer,
        fp.as_deref(),
        auth.as_deref(),
        ctx.as_ref(),
    );
    resp
}

/// The matched route template of a request (`unmatched` when none matched).
fn route_label(ext: &axum::http::Extensions) -> String {
    ext.get::<axum::extract::MatchedPath>()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "unmatched".to_string())
}

/// SHA-256 of the bearer token a request presents, if it presents one: the fingerprint source.
fn presented_hash(headers: &HeaderMap) -> Option<String> {
    let h = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok())?;
    parse_bearer(h).map(sha256_hex)
}

/// The peer bucket key of an unauthenticated request: its socket address, or for IPv6 its /64 prefix
/// (one host cannot open a fresh bucket per address). `ip:none` when the peer is unknown.
pub(crate) fn peer_key(peer: Option<std::net::IpAddr>) -> String {
    // A dual-stack listener reports IPv4 clients as ::ffff:a.b.c.d; key those as IPv4, not one /64.
    match peer.map(|ip| ip.to_canonical()) {
        None => "ip:none".to_string(),
        Some(std::net::IpAddr::V4(a)) => format!("ip:{a}"),
        Some(std::net::IpAddr::V6(a)) => {
            let g = a.segments();
            format!("ip:{:x}:{:x}:{:x}:{:x}::/64", g[0], g[1], g[2], g[3])
        }
    }
}

/// The socket address a request arrived from, when the connection recorded one.
fn peer_addr(ext: &axum::http::Extensions) -> Option<std::net::IpAddr> {
    ext.get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip())
}

/// Take one request from `key`'s budget. The rate 0 turns every budget off.
fn admit(st: &AppState, side: Side, key: &str, per_min: u32) -> std::result::Result<(), u64> {
    if st.rate_per_min == 0 {
        return Ok(());
    }
    let mut l = st.ledger.lock().unwrap_or_else(|p| p.into_inner());
    l.admit(side, key, per_min, Instant::now())
}

/// What `require_token` tells the refusal log: whether the token resolved, and its tenant.
#[derive(Clone, Debug)]
struct Refused {
    resolved: bool,
    tenant: Option<String>,
}

/// Mark a refusal sent before the body is read: it ends an HTTP/1 connection (the unread body
/// would otherwise break the next request on it), and carries what the refusal log needs.
fn early(
    mut r: Response,
    v: axum::http::Version,
    resolved: bool,
    tenant: Option<String>,
) -> Response {
    if v <= axum::http::Version::HTTP_11 {
        r.headers_mut().insert(
            axum::http::header::CONNECTION,
            axum::http::HeaderValue::from_static("close"),
        );
    }
    r.extensions_mut().insert(Refused { resolved, tenant });
    r
}

/// 429 with `Retry-After` in whole seconds.
fn too_many(retry_secs: u64) -> Response {
    let mut resp = err(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded").into_response();
    if let Ok(v) = axum::http::HeaderValue::from_str(&retry_secs.to_string()) {
        resp.headers_mut()
            .insert(axum::http::header::RETRY_AFTER, v);
    }
    resp
}

/// Stamp a token's last-used time at most once a minute. The write runs on the blocking pool after
/// the response decision; its failure is ignored, so a stamp never fails a request.
fn stamp_last_used(st: &AppState, hash: &str) {
    let due = {
        let mut l = st.ledger.lock().unwrap_or_else(|p| p.into_inner());
        l.write_due(hash, Instant::now())
    };
    if !due {
        return;
    }
    let iam = st.iam.clone();
    let hash = hash.to_string();
    let now_ms = crate::entry::now_ms();
    tokio::task::spawn_blocking(move || {
        let iam = iam.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(iam) = iam.as_ref() {
            let _ = iam.touch_last_used(&hash, now_ms);
        }
    });
}

/// Print one refusal line for a 401, 403 or 429 (`refusal_line`). A 401 is limited per socket IP
/// and a 429 per token, to one line a minute with a count; a 403 is one line a minute per token too.
/// The tenant comes only from a token that resolves.
fn log_refusal(
    st: &AppState,
    status: u16,
    route: &str,
    peer: &str,
    fp: Option<&str>,
    auth: Option<&str>,
    ctx: Option<&Refused>,
) {
    // The tenant comes only from a token that resolves; the gate key is the token for a resolved
    // token and the peer for one that did not (so an unauthenticated flood gates per peer).
    let resolved = || auth.and_then(|h| resolve_header(st, h));
    match status {
        401 => {
            let per_peer = format!("401 {peer}");
            // The global gate first (at most one 401 line per window overall), then the per-peer one.
            let keys = [
                ("401 *", REFUSAL_GLOBAL_EVERY),
                (per_peer.as_str(), REFUSAL_LOG_EVERY),
            ];
            if let Some(n) = refusal_gate_all(st, &keys) {
                emit_refusal(&refusal_line(401, route, fp, None, Some(n)));
            }
        }
        403 | 429 => {
            // Gate first: the line prints once a minute, so most refusals cost no lookup. A
            // refusal from `require_token` says whether its token resolved and its tenant; one from a
            // handler is keyed by the token it carries and resolved only when its line prints.
            let by_token = ctx.map_or(fp.is_some(), |c| c.resolved);
            let key = if by_token {
                format!("{status} {}", fp.unwrap_or("none"))
            } else {
                format!("{status} {peer}")
            };
            if let Some(n) = refusal_gate(st, &key) {
                let tenant = match ctx {
                    Some(c) => c.tenant.clone(),
                    None => resolved().and_then(|id| id.tenant),
                };
                emit_refusal(&refusal_line(status, route, fp, tenant.as_deref(), Some(n)));
            }
        }
        _ => {}
    }
}

fn refusal_gate(st: &AppState, key: &str) -> Option<u32> {
    let mut l = st.ledger.lock().unwrap_or_else(|p| p.into_inner());
    l.log_due(key, Instant::now())
}

/// `refusal_gate` over several keys (`Ledger::log_due_all`).
fn refusal_gate_all(st: &AppState, keys: &[(&str, Duration)]) -> Option<u32> {
    let mut l = st.ledger.lock().unwrap_or_else(|p| p.into_inner());
    l.log_due_all(keys, Instant::now())
}

/// Refuses a request BEFORE its body is read, as the handlers' body extractors run after this: no
/// valid bearer is 401, and a token that is not the root admin on `/admin/*` is 403 (the same
/// answers the handlers give). So an unauthenticated or unprivileged client cannot make the
/// server read a large body. The routes that answer without a token (or check their own) pass.
async fn require_token(
    State(st): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let path = req.uri().path();
    let ver = req.version();
    let open = matches!(path, "/healthz" | "/readyz" | "/metrics" | "/capabilities");
    if !open {
        match resolve_identity(&st, req.headers()) {
            None => {
                // A token that resolves to nothing charges its socket IP, never a token's bucket.
                let key = peer_key(peer_addr(req.extensions()));
                if let Err(retry) = admit(&st, Side::Peer, &key, ANON_RATE_PER_MIN) {
                    return early(too_many(retry), ver, false, None);
                }
                return early(
                    err(StatusCode::UNAUTHORIZED, "invalid or missing bearer token")
                        .into_response(),
                    ver,
                    false,
                    None,
                );
            }
            Some(id) => {
                // After auth and before any tenant lock: the token's own budget, then its stamp.
                if let Some(hash) = presented_hash(req.headers()) {
                    if let Err(retry) = admit(
                        &st,
                        Side::Token,
                        &bucket_key(&hash, id.parent_hash.as_deref()),
                        st.rate_per_min,
                    ) {
                        return early(too_many(retry), ver, true, id.tenant.clone());
                    }
                    // A child's row is in child_tokens, not tokens: stamping it would update nothing.
                    if id.parent_hash.is_none() {
                        stamp_last_used(&st, &hash);
                    }
                }
                if path.starts_with("/admin/") && !id.is_admin {
                    return early(
                        err(StatusCode::FORBIDDEN, "admin token required").into_response(),
                        ver,
                        true,
                        id.tenant.clone(),
                    );
                }
            }
        }
    }
    next.run(req).await
}

/// Reads the body under the request timeout, then runs the handler under it (or the long limit for a
/// bulk route, `long_route`). A timeout is 408: a stalled body or a slow handler alike. Scope: a
/// timeout fires only at an `.await`. A handler's synchronous work (SQLite, the embedder under a std
/// lock) is not interrupted, so this bounds the body read and the awaits, not CPU-bound work. A write
/// that ran to its end before the cut is fully applied; the client gets 408 and must not assume
/// either outcome. Runs after `require_token`, so only an authenticated client's body is read.
async fn enforce_request_timeout(
    State(st): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let (parts, body) = req.into_parts();
    let path = parts.uri.path();
    let limit = if long_route(path) {
        Some(st.long_request_timeout)
    } else {
        st.request_timeout
    };
    // Bodies no route reads are passed on untouched: the open probes, GET and HEAD, and a
    // declared length of 0.
    let no_body = parts.method == axum::http::Method::GET
        || parts.method == axum::http::Method::HEAD
        || (parts
            .headers
            .get(axum::http::header::CONTENT_LENGTH)
            .is_some_and(|v| v == "0")
            && !parts
                .headers
                .contains_key(axum::http::header::TRANSFER_ENCODING));
    let passthrough =
        no_body || matches!(path, "/healthz" | "/readyz" | "/metrics" | "/capabilities");
    let body = if passthrough {
        body
    } else {
        let bytes = match within(
            st.request_timeout,
            axum::body::to_bytes(body, MAX_BODY_BYTES),
        )
        .await
        {
            None => return err(StatusCode::REQUEST_TIMEOUT, "request timed out").into_response(),
            Some(Err(_)) => {
                return err(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body too large or unreadable",
                )
                .into_response()
            }
            Some(Ok(bytes)) => bytes,
        };
        axum::body::Body::from(bytes)
    };
    let req = axum::extract::Request::from_parts(parts, body);
    match within(limit, next.run(req)).await {
        Some(resp) => resp,
        None => err(StatusCode::REQUEST_TIMEOUT, "request timed out").into_response(),
    }
}

/// Runs `f` under `limit` (None = no limit): None when the limit passed first.
async fn within<F: std::future::Future>(limit: Option<Duration>, f: F) -> Option<F::Output> {
    match limit {
        Some(d) => tokio::time::timeout(d, f).await.ok(),
        None => Some(f.await),
    }
}

/// Open, and so migrate, every tenant whose vector index predates per-scope slots, one after
/// the other, caching each handle for the requests that follow. `dmem serve` runs this on a
/// background thread as it starts listening: a request for a tenant under migration waits for
/// it (on that tenant's slot), every other tenant is served at once, and `/healthz` answers
/// throughout, so a health monitor does not restart the service mid-way (and if something
/// does, the migration resumes from its checkpoint).
#[cfg(feature = "zvec")]
fn migrate_pending_vector_indexes(st: &AppState) {
    let pending = match crate::tools::tenants_pending_slot_migration() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("dmem serve: could not list tenants for the vector slot migration ({e:#}); each migrates on its first request");
            return;
        }
    };
    for tenant in pending {
        if st.draining.load(Ordering::SeqCst) {
            eprintln!("dmem serve: shutting down; the vector slot migration of '{tenant}' and later tenants runs on the next start");
            return;
        }
        eprintln!("dmem serve: migrating tenant '{tenant}' vector index to per-scope slots (its requests wait; other tenants are served)");
        match st.memory_for(&tenant) {
            Ok(_) => eprintln!("dmem serve: tenant '{tenant}' vector index ready"),
            Err(e) => eprintln!("dmem serve: tenant '{tenant}' could not be opened ({e:#}); retried on its next request"),
        }
    }
}

/// `dmem serve`'s background thread: the start-up pass (the vector slot migration, then every
/// known tenant opened so readiness judges it), then, once a second until a stop, the retries
/// of tenants without a vector index. `/readyz` is not ready until the start-up pass is done.
#[cfg(feature = "zvec")]
fn background(st: &AppState) {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    // A panic here is a bug, but it must neither keep the server not ready for good nor end
    // the retries: it is logged, the pass counts as done, and the next tick runs as usual.
    match catch_unwind(AssertUnwindSafe(|| {
        migrate_pending_vector_indexes(st);
        st.open_known_tenants()
    })) {
        Ok(opened) => {
            eprintln!("dmem serve: start-up checks done ({opened} known tenant(s) opened)")
        }
        Err(_) => eprintln!(
            "dmem serve: the start-up checks failed (see the panic above); serving without them"
        ),
    }
    st.started.store(true, Ordering::SeqCst);
    while !st.draining.load(Ordering::SeqCst) && !st.closing.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_secs(1));
        if catch_unwind(AssertUnwindSafe(|| st.retry_vector_indexes())).is_err() {
            eprintln!("dmem serve: a vector index retry failed (see the panic above); retrying on schedule");
        }
    }
}

/// Test-only handlers the timeout and all-or-nothing tests run through the real middleware stack.
#[cfg(test)]
async fn test_slow_h() -> ApiResp {
    tokio::time::sleep(Duration::from_secs(10)).await;
    (StatusCode::OK, Json(serde_json::json!({})))
}

#[cfg(test)]
async fn test_slow_write_h(State(st): State<AppState>, headers: HeaderMap) -> ApiResp {
    let r = with_tenant(&st, &headers, false, |m, agent| {
        m.remember(
            "d9 marker record",
            "resources/notes",
            None,
            None,
            agent.as_deref(),
        )?;
        Ok(serde_json::json!({"written": true}))
    })
    .await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    r
}

fn router_with_state(state: AppState) -> Router {
    let r = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz_h))
        .route("/metrics", get(metrics_h))
        .route("/capabilities", get(capabilities_h))
        .route("/recall", post(recall_h))
        .route("/recall_explain", post(recall_explain_h))
        .route("/recent", post(recent_h))
        .route("/persona", post(persona_h))
        .route("/reminders", post(reminders_h))
        .route("/latest_save", post(latest_save_h))
        .route("/history", post(history_h))
        .route("/forget", post(forget_h))
        .route("/purge", post(purge_h))
        .route("/remember", post(remember_h))
        .route("/invalidate", post(invalidate_h))
        .route("/link", post(link_h))
        .route("/unlink", post(unlink_h))
        .route("/edges", post(edges_h))
        .route("/edges_all", post(edges_all_h))
        .route("/lint", post(lint_h))
        .route("/neighbors", post(neighbors_h))
        .route("/recall_expanded", post(recall_expanded_h))
        .route("/reindex_links", post(reindex_links_h))
        .route("/reindex_mentions", post(reindex_mentions_h))
        .route("/log_decision", post(decision_h))
        .route("/log_lesson", post(lesson_h))
        .route("/log_incident", post(incident_h))
        .route("/log_runbook", post(runbook_h))
        .route("/log_convention", post(convention_h))
        .route("/add_reminder", post(reminder_h))
        .route("/import", post(import_h))
        .route("/mcp", post(mcp_h))
        .route("/admin/tenant", post(admin_add_h))
        .route("/admin/tenants", get(admin_list_h))
        .route("/admin/tenant_policy", post(admin_policy_h))
        .route("/admin/revoke", post(admin_revoke_h))
        .route("/admin/rm", post(admin_rm_h))
        .route("/admin/purge_tenant", post(admin_purge_tenant_h))
        .route("/admin/purge_scope", post(admin_purge_scope_h))
        .route("/admin/purge", post(admin_purge_prefix_h))
        .route("/admin/skills_import", post(admin_skills_import_h))
        .route("/token/child", post(child_token_h));
    #[cfg(test)]
    let r = r
        .route("/test/slow", post(test_slow_h))
        .route("/test/slow_write", post(test_slow_write_h));
    r.layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
        // the last layer is the outermost: the token check runs first, then the body read
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            enforce_request_timeout,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_token,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            track_requests,
        ))
        .with_state(state)
}

/// TLS choice for the server: bring-your-own cert/key, or generate a self-signed pair.
pub struct TlsOpts {
    pub cert: Option<String>,
    pub key: Option<String>,
    pub generate: bool,
    /// Extra SAN entries for the generated cert (`--tls-san`): the public names clients use.
    pub sans: Vec<String>,
}

/// SAN list for the generated cert: localhost, the bind host when it is a real name (a
/// `0.0.0.0` bind names nothing a client could connect to), then the operator's `--tls-san`
/// entries, deduplicated in order. Without the public name here, a client that pins the cert
/// via `ca_cert` still fails hostname verification, which is what used to push people to
/// disable verification altogether.
fn self_signed_sans(addr: &str, extra: &[String]) -> Vec<String> {
    let host = addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(addr);
    let mut sans = vec!["localhost".to_string()];
    if !host.is_empty() && host != "0.0.0.0" && host != "localhost" {
        sans.push(host.to_string());
    }
    for s in extra {
        let s = s.trim();
        if !s.is_empty() && !sans.iter().any(|x| x == s) {
            sans.push(s.to_string());
        }
    }
    sans
}

/// A self-signed cert + key (PEM) under `<data>/tls/`, so clients can pin the cert via
/// `ca_cert`. An earlier pair is reused when its SAN list (`sans.txt`, written last) matches
/// and both files parse, so a restart does not break pinned clients. Otherwise a new pair is
/// written (key first) and a failed write is an error.
fn generate_self_signed(addr: &str, extra_sans: &[String]) -> Result<(String, String)> {
    let sans = self_signed_sans(addr, extra_sans);
    let tdir = crate::config::data_dir().ok().map(|d| d.join("tls"));
    if let Some(t) = &tdir {
        let read = |n: &str| std::fs::read_to_string(t.join(n));
        if let (Ok(c), Ok(k), Ok(s)) = (read("cert.pem"), read("key.pem"), read("sans.txt")) {
            if s.trim() == sans.join("\n")
                && c.contains("BEGIN CERTIFICATE")
                && rcgen::KeyPair::from_pem(&k).is_ok()
            {
                eprintln!(
                    "dmem serve: reusing self-signed cert at {} (SANs: {})",
                    t.join("cert.pem").display(),
                    sans.join(", ")
                );
                return Ok((c, k));
            }
        }
    }
    let ck = rcgen::generate_simple_self_signed(sans.clone())
        .map_err(|e| anyhow::anyhow!("rcgen: {e}"))?;
    let cert_pem = ck.cert.pem();
    let key_pem = ck.key_pair.serialize_pem();
    if let Some(tdir) = tdir {
        std::fs::create_dir_all(&tdir)
            .map_err(|e| anyhow::anyhow!("create {}: {e}", tdir.display()))?;
        let cpath = tdir.join("cert.pem");
        // the private key is a secret: 0600, unlike the (public) cert beside it; written first
        crate::config::write_secret(&tdir.join("key.pem"), &key_pem)
            .map_err(|e| anyhow::anyhow!("write {}: {e}", tdir.join("key.pem").display()))?;
        std::fs::write(&cpath, &cert_pem)
            .map_err(|e| anyhow::anyhow!("write {}: {e}", cpath.display()))?;
        // The certificate is public (clients copy it to pin it): readable by all, as before the
        // server's 077 umask. The key beside it stays 0600.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cpath, std::fs::Permissions::from_mode(0o644))
                .map_err(|e| anyhow::anyhow!("chmod {}: {e}", cpath.display()))?;
        }
        std::fs::write(tdir.join("sans.txt"), sans.join("\n"))
            .map_err(|e| anyhow::anyhow!("write sans.txt: {e}"))?;
        eprintln!(
            "dmem serve: generated self-signed cert at {} (SANs: {})",
            cpath.display(),
            sans.join(", ")
        );
        eprintln!(
            "           clients: copy that file and run `dmem login <url> --ca-cert <file>`;"
        );
        eprintln!("           if the name clients use is missing from the SANs, restart with --tls-san <name>.");
    }
    Ok((cert_pem, key_pem))
}

/// Bind `addr` and serve. With TLS (cert/key or generate) it serves HTTPS; otherwise plain
/// HTTP with a loud warning. Tokens come from the environment.
/// Operator overrides for the fail-closed startup defaults (security audit 11-08-2026).
#[derive(Default)]
pub struct HardeningOpts {
    pub allow_insecure_http: bool,
    pub allow_env_only: bool,
    /// `--rate-per-min`; overrides `DM_RATE_PER_MIN` when given.
    pub rate_per_min: Option<u32>,
}

/// Loopback = 127.0.0.0/8, ::1, or the literal `localhost` host part.
fn is_loopback_addr(addr: &str) -> bool {
    let host = addr
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(addr)
        .trim_matches(['[', ']']);
    host == "localhost" || host == "::1" || host.starts_with("127.")
}

/// How long a stop waits for in-flight requests (`DM_SHUTDOWN_GRACE_SECS`, default 15 s, at
/// most an hour). After it, a stop can take up to 7 s more (1 s backing up the TLS drain,
/// `CLOSE_BUDGET` for a tenant lock a straggler holds, 1 s for the runtime to let go) plus the
/// flushes, so the service manager's stop timeout must be at least the grace plus 10 s, and an
/// orchestrator's termination grace period must also cover its pre-stop sleep: the default 30 s
/// fits a 5 s pre-stop with the default 15 s grace.
fn shutdown_grace() -> Duration {
    parse_shutdown_grace(std::env::var("DM_SHUTDOWN_GRACE_SECS").ok().as_deref())
}

const DEFAULT_SHUTDOWN_GRACE: Duration = Duration::from_secs(15);

/// After the drain: how long closing the tenants waits for a tenant lock a straggling request
/// still holds before it skips that tenant.
const CLOSE_BUDGET: Duration = Duration::from_secs(5);

/// The longest a request may take, its body included, so a stalled client (a body that never
/// finishes, a slowloris) holds its connection and task for at most this long. Above a
/// legitimate recall. `DM_REQUEST_TIMEOUT_SECS` overrides it (0 = off, 1-3600).
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// The limit for the bulk routes (`long_route`); `DM_LONG_REQUEST_TIMEOUT_SECS` overrides it.
const DEFAULT_LONG_REQUEST_TIMEOUT: Duration = Duration::from_secs(3600);

fn timeout_from_env(var: &str, default: Duration, max: u64) -> Duration {
    let v = std::env::var(var).unwrap_or_default();
    match v.trim() {
        "" => default,
        s => match s.parse::<u64>() {
            Ok(n) if (1..=max).contains(&n) => Duration::from_secs(n),
            _ => {
                eprintln!(
                    "dmem serve: {var}={s:?} is not 1-{max} seconds; using {}s",
                    default.as_secs()
                );
                default
            }
        },
    }
}

/// How long a client may take to send a request's header line and headers (a slowloris holds its
/// connection until then). `DM_HEADER_TIMEOUT_SECS` overrides it (1-60).
const DEFAULT_HEADER_TIMEOUT: Duration = Duration::from_secs(10);

fn header_timeout() -> Duration {
    timeout_from_env("DM_HEADER_TIMEOUT_SECS", DEFAULT_HEADER_TIMEOUT, 60)
}

/// The routes that do bulk work and may run past the request timeout.
fn long_route(path: &str) -> bool {
    matches!(
        path,
        "/import" | "/purge" | "/reindex_links" | "/reindex_mentions"
    ) || path.starts_with("/admin/")
}

/// Requests per minute for each token (`DM_RATE_PER_MIN`, `--rate-per-min`); 0 turns limiting off.
const DEFAULT_RATE_PER_MIN: u32 = 600;
/// Burst per bucket: the bucket holds at most this many requests (or `per_min`, if lower).
const RATE_BURST: u32 = 120;
/// Requests per minute for each socket IP that sends a request no token resolves for.
const ANON_RATE_PER_MIN: u32 = 60;
/// A ledger entry idle this long is dropped; at its cap the oldest idle entry is evicted.
const LEDGER_IDLE: Duration = Duration::from_secs(600);
/// Caps per map. Tokens: one per live user, so about 10,000 users fit with room.
/// Peers and refusal gates are bounded by what an unauthenticated flood can create.
const TOKEN_CAP: usize = 100_000;
const PEER_CAP: usize = 10_000;
/// Token gates share the token cap (a gate per refused token); peer gates are bounded by a flood.
const GATE_CAP: usize = 10_000;
/// All anonymous requests together, per minute: many source addresses cannot each take a fresh
/// per-address burst. A new address at the peer cap is charged to this budget alone.
const ANON_GLOBAL_PER_MIN: u32 = 1_200;
/// A token's last-used stamp is written at most this often.
const LAST_USED_EVERY: Duration = Duration::from_secs(60);
/// A refusal kind (401 per IP, 429 per token) is logged at most this often, with a count.
const REFUSAL_LOG_EVERY: Duration = Duration::from_secs(60);
/// Across ALL peers, at most one 401 line this often: a flood from many addresses cannot print a line
/// per new address (the per-peer gate alone would).
const REFUSAL_GLOBAL_EVERY: Duration = Duration::from_secs(10);

/// One token's bucket: tokens left, and when its last-used stamp was written. The time it was last
/// seen lives in the `Book` that holds it.
#[derive(Debug)]
pub(crate) struct Entry {
    tokens: f64,
    last_write: Option<Instant>,
}

/// Which bucket map a key lives in. Token and peer buckets never share a map or a cap, so no flood
/// of unauthenticated peers can evict a token's bucket (that would reset its burst).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Side {
    Token,
    Peer,
}

/// One refusal kind's log gate: when its line last printed, and the refusals held back since.
#[derive(Debug)]
struct Gate {
    printed: Option<Instant>,
    held: u32,
}

#[derive(Debug)]
struct Slot<T> {
    v: T,
    seen: Instant,
    seq: u64,
}

/// A capped map that also keeps its keys in order of last use, so evicting the oldest or dropping
/// the idle costs O(log n), not a scan of the whole map under the ledger lock.
#[derive(Debug)]
pub(crate) struct Book<T> {
    map: HashMap<String, Slot<T>>,
    order: std::collections::BTreeMap<(Instant, u64), String>,
    next: u64,
    cap: usize,
}

impl<T> Book<T> {
    fn new(cap: usize) -> Self {
        Book {
            map: HashMap::new(),
            order: std::collections::BTreeMap::new(),
            next: 0,
            cap,
        }
    }
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
    #[cfg(test)]
    pub(crate) fn contains_key(&self, k: &str) -> bool {
        self.map.contains_key(k)
    }
    pub(crate) fn get(&self, k: &str) -> Option<&T> {
        self.map.get(k).map(|s| &s.v)
    }
    #[cfg(test)]
    pub(crate) fn keys(&self) -> impl Iterator<Item = &String> {
        self.map.keys()
    }
    fn full_for(&self, k: &str) -> bool {
        !self.map.contains_key(k) && self.map.len() >= self.cap
    }
    /// The value for `key`, created by `init` if new (the oldest goes first at the cap), marked
    /// seen at `now`. Also returns when it was seen before (`now` for a new one).
    fn touch(&mut self, key: &str, now: Instant, init: impl FnOnce() -> T) -> (&mut T, Instant) {
        if self.full_for(key) {
            if let Some((_, old)) = self.order.pop_first() {
                self.map.remove(&old);
            }
        }
        self.next += 1;
        let seq = self.next;
        let slot = self.map.entry(key.to_string()).or_insert_with(|| Slot {
            v: init(),
            seen: now,
            seq: 0,
        });
        let prev = slot.seen;
        self.order.remove(&(slot.seen, slot.seq));
        slot.seen = now;
        slot.seq = seq;
        self.order.insert((now, seq), key.to_string());
        (&mut slot.v, prev)
    }
    /// Drop everything not seen within `idle`.
    fn drop_idle(&mut self, now: Instant, idle: Duration) {
        while let Some((&(seen, _), _)) = self.order.first_key_value() {
            if now.saturating_duration_since(seen) < idle {
                break;
            }
            if let Some((_, k)) = self.order.pop_first() {
                self.map.remove(&k);
            }
        }
    }
}

/// Refill `tokens` for `elapsed`, then take one. Err = whole seconds until one is free.
fn draw(tokens: &mut f64, elapsed: Duration, per_min: u32) -> std::result::Result<(), u64> {
    let burst = per_min.min(RATE_BURST) as f64;
    let rate = per_min as f64 / 60.0;
    *tokens = (*tokens + elapsed.as_secs_f64() * rate).min(burst);
    if *tokens >= 1.0 {
        *tokens -= 1.0;
        Ok(())
    } else {
        Err((((1.0 - *tokens) / rate).ceil() as u64).max(1))
    }
}

/// Peer-side gates (an address, or the 401 kinds) live apart from token gates, so a flood of
/// addresses cannot evict a token's gate.
fn is_peer_gate(key: &str) -> bool {
    key.starts_with("401 ") || key.contains("ip:")
}

/// The state behind `AppState::ledger`: token buckets (keyed by a token's SHA-256, only once it
/// resolved), peer buckets (keyed by `peer_key`), the one global anonymous budget, and the refusal
/// gates. Each map has its own cap. Every method takes `now`, so tests drive the clock.
#[derive(Debug)]
pub(crate) struct Ledger {
    pub(crate) tokens: Book<Entry>,
    pub(crate) peers: Book<Entry>,
    gates: Book<Gate>,
    peer_gates: Book<Gate>,
    anon: Option<(f64, Instant)>,
    last_prune: Option<Instant>,
}

impl Ledger {
    pub(crate) fn new() -> Self {
        Self::with_caps(TOKEN_CAP, PEER_CAP, TOKEN_CAP, GATE_CAP)
    }

    #[cfg(test)]
    pub(crate) fn with_cap(cap: usize) -> Self {
        Self::with_caps(cap, cap, cap, cap)
    }

    fn with_caps(tokens: usize, peers: usize, token_gates: usize, peer_gates: usize) -> Self {
        Ledger {
            tokens: Book::new(tokens),
            peers: Book::new(peers),
            gates: Book::new(token_gates),
            peer_gates: Book::new(peer_gates),
            anon: None,
            last_prune: None,
        }
    }

    /// Drop idle entries and gates, at most once a minute.
    fn prune(&mut self, now: Instant) {
        if self
            .last_prune
            .is_some_and(|p| now.saturating_duration_since(p) < Duration::from_secs(60))
        {
            return;
        }
        self.last_prune = Some(now);
        self.tokens.drop_idle(now, LEDGER_IDLE);
        self.peers.drop_idle(now, LEDGER_IDLE);
        self.gates.drop_idle(now, LEDGER_IDLE);
        self.peer_gates.drop_idle(now, LEDGER_IDLE);
    }

    /// Take one request from `key`'s bucket on `side`. Err = the whole seconds until one is free.
    /// A request is never refused for a cap, but a new peer at its cap is charged to the global
    /// anonymous budget only: evicting an exhausted bucket for it would reset that address's budget.
    pub(crate) fn admit(
        &mut self,
        side: Side,
        key: &str,
        per_min: u32,
        now: Instant,
    ) -> std::result::Result<(), u64> {
        if per_min == 0 {
            return Ok(());
        }
        self.prune(now);
        let burst = per_min.min(RATE_BURST) as f64;
        if side == Side::Token {
            let (e, prev) = self.tokens.touch(key, now, || Entry {
                tokens: burst,
                last_write: None,
            });
            return draw(&mut e.tokens, now.saturating_duration_since(prev), per_min);
        }
        // The global anonymous budget first, on a copy: a request it refuses spends nothing of the
        // address's own budget, and the global budget is spent only by a request that is admitted.
        let (t0, prev) = self
            .anon
            .unwrap_or((ANON_GLOBAL_PER_MIN.min(RATE_BURST) as f64, now));
        let mut t = t0;
        let r = draw(
            &mut t,
            now.saturating_duration_since(prev),
            ANON_GLOBAL_PER_MIN,
        );
        if r.is_err() {
            self.anon = Some((t, now));
            return r;
        }
        // At the peer cap one address has no bucket, so it can use up the global budget alone (it
        // would get 401 anyway); it never evicts an address that has one.
        if !self.peers.full_for(key) {
            let (e, prev) = self.peers.touch(key, now, || Entry {
                tokens: burst,
                last_write: None,
            });
            draw(&mut e.tokens, now.saturating_duration_since(prev), per_min)?;
        }
        self.anon = Some((t, now));
        Ok(())
    }

    /// Is a last-used stamp due for token `key` (at most one per `LAST_USED_EVERY`)? Marks it written.
    /// An entry made here (its bucket was evicted meanwhile) starts with a full burst.
    pub(crate) fn write_due(&mut self, key: &str, now: Instant) -> bool {
        self.prune(now);
        let (e, _) = self.tokens.touch(key, now, || Entry {
            tokens: RATE_BURST as f64,
            last_write: None,
        });
        let due = e
            .last_write
            .is_none_or(|w| now.saturating_duration_since(w) >= LAST_USED_EVERY);
        if due {
            e.last_write = Some(now);
        }
        due
    }

    fn gate_book(&mut self, key: &str) -> &mut Book<Gate> {
        if is_peer_gate(key) {
            &mut self.peer_gates
        } else {
            &mut self.gates
        }
    }

    /// Should a refusal line for `key` print now (at most one per `REFUSAL_LOG_EVERY`)? Some(n) =
    /// print it with `count=n`, the refusals counted since the last line (this one included).
    pub(crate) fn log_due(&mut self, key: &str, now: Instant) -> Option<u32> {
        self.log_due_all(&[(key, REFUSAL_LOG_EVERY)], now)
    }

    /// Gate one line on several keys, each with its own interval. It prints only when every key is
    /// due, and then restarts them all; `count` is the refusals held back at the FIRST key since its
    /// last print, this one included. Otherwise every key counts this refusal as held back.
    pub(crate) fn log_due_all(&mut self, keys: &[(&str, Duration)], now: Instant) -> Option<u32> {
        self.prune(now);
        let ready = keys.iter().all(|(k, every)| {
            self.gate_book(k)
                .get(k)
                .and_then(|g| g.printed)
                .is_none_or(|p| now.saturating_duration_since(p) >= *every)
        });
        let new = || Gate {
            printed: None,
            held: 0,
        };
        if ready {
            let mut count = 0;
            for (i, (k, _)) in keys.iter().enumerate() {
                let (g, _) = self.gate_book(k).touch(k, now, new);
                if i == 0 {
                    count = g.held + 1;
                }
                g.printed = Some(now);
                g.held = 0;
            }
            return Some(count);
        }
        for (k, _) in keys {
            self.gate_book(k).touch(k, now, new).0.held += 1;
        }
        None
    }
}

/// The ledger key for a token's bucket. A child token charges its PARENT's bucket: `parent_hash`
/// is the parent's hash (`Identity::parent_hash`, set only for a child token), so siblings share one budget.
pub(crate) fn bucket_key(own_hash: &str, parent_hash: Option<&str>) -> String {
    parent_hash.unwrap_or(own_hash).to_string()
}

/// The `DM_RATE_PER_MIN` / `--rate-per-min` value: a whole number, 0 = off. Anything else is an error.
pub(crate) fn parse_rate_per_min(v: &str) -> Result<u32> {
    v.trim().parse::<u32>().map_err(|_| {
        anyhow::anyhow!(
            "DM_RATE_PER_MIN={:?} is not a whole number of requests per minute (0 = off)",
            v.trim()
        )
    })
}

/// The `DM_REQUEST_TIMEOUT_SECS` value: 0 = off (None), 1-3600 seconds. Anything else is an error.
fn parse_request_timeout(v: &str) -> Result<Option<Duration>> {
    match v.trim().parse::<u64>() {
        Ok(0) => Ok(None),
        Ok(n) if n <= 3600 => Ok(Some(Duration::from_secs(n))),
        _ => anyhow::bail!(
            "DM_REQUEST_TIMEOUT_SECS={:?} is not 0 (off) or 1-3600 seconds",
            v.trim()
        ),
    }
}

/// A value for one `key=value` field of a log line: printable ASCII as it is, anything else
/// (a space, a newline) as its Unicode escape, so a value can never break the line.
fn escape_log_field(v: &str) -> String {
    v.chars()
        .map(|c| {
            if c.is_ascii_graphic() {
                c.to_string()
            } else {
                c.escape_unicode().to_string()
            }
        })
        .collect()
}

/// The one refusal line: kind, matched route template, first 8 hex of the token's hash, tenant,
/// and `count=` for a gated kind. Never a token, a header, a body or a query string.
pub(crate) fn refusal_line(
    kind: u16,
    route: &str,
    fp_hash: Option<&str>,
    tenant: Option<&str>,
    count: Option<u32>,
) -> String {
    let fp: String = fp_hash
        .map(|h| h.chars().take(8).collect())
        .unwrap_or_else(|| "none".to_string());
    // A tenant id is escaped (a newline or space would break the line); canonical ids never hold one.
    let tenant: String = tenant.map_or_else(|| "none".to_string(), escape_log_field);
    let mut line = format!("dmem serve: refused kind={kind} route={route} fp={fp} tenant={tenant}");
    if let Some(n) = count {
        line.push_str(&format!(" count={n}"));
    }
    line
}

/// Print one admin-action line to stderr (and, under test, record it for the test to read).
fn emit_admin_line(line: &str) {
    eprintln!("{line}");
    #[cfg(test)]
    ADMIN_LINES.with(|r| r.borrow_mut().push(line.to_string()));
}

#[cfg(test)]
thread_local! {
    /// Admin-action lines this thread printed, for the tests.
    static ADMIN_LINES: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Print a refusal line to stderr (and, under test, record it for the test to read).
fn emit_refusal(line: &str) {
    eprintln!("{line}");
    #[cfg(test)]
    REFUSALS.with(|r| r.borrow_mut().push(line.to_string()));
}

#[cfg(test)]
thread_local! {
    /// How many times this thread resolved an Authorization header, for the tests.
    pub(crate) static RESOLVES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
thread_local! {
    /// Refusal lines this thread printed, for the tests (a test runs its requests on its own thread).
    pub(crate) static REFUSALS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn parse_shutdown_grace(v: Option<&str>) -> Duration {
    match v.map(str::trim).filter(|s| !s.is_empty()) {
        None => DEFAULT_SHUTDOWN_GRACE,
        Some(s) => match s.parse::<u64>() {
            Ok(n) if n <= 3600 => Duration::from_secs(n),
            _ => {
                eprintln!(
                    "dmem serve: DM_SHUTDOWN_GRACE_SECS={s:?} is not 0-3600 seconds; using {}s",
                    DEFAULT_SHUTDOWN_GRACE.as_secs()
                );
                DEFAULT_SHUTDOWN_GRACE
            }
        },
    }
}

/// Resolves when the process is asked to stop: SIGTERM (a service manager, an orchestrator
/// moving the workload) or SIGINT (ctrl-c). Returns the signal's name.
async fn stop_signal() -> &'static str {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => tokio::select! {
                _ = term.recv() => "SIGTERM",
                _ = tokio::signal::ctrl_c() => "SIGINT",
            },
            Err(e) => {
                eprintln!("dmem serve: cannot watch SIGTERM ({e}); only ctrl-c stops the server gracefully");
                let _ = tokio::signal::ctrl_c().await;
                "SIGINT"
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        "ctrl-c"
    }
}

/// Wait for a server future to finish draining, at most `limit`.
async fn drain<F>(server: std::pin::Pin<&mut F>, limit: Duration) -> Result<()>
where
    F: std::future::Future<Output = std::io::Result<()>>,
{
    match tokio::time::timeout(limit, server).await {
        Ok(r) => r.map_err(|e| anyhow::anyhow!("serve: {e}")),
        Err(_) => {
            eprintln!(
                "dmem serve: requests still in flight after {}s; closing their connections",
                limit.as_secs()
            );
            Ok(())
        }
    }
}

/// Serve plain HTTP until `stop` resolves, then stop accepting, let in-flight requests finish
/// (at most `grace`) and return.
async fn serve_plain<S>(
    listener: tokio::net::TcpListener,
    app: Router,
    stop: S,
    grace: Duration,
) -> Result<()>
where
    S: std::future::Future<Output = ()>,
{
    let std_listener = listener
        .into_std()
        .map_err(|e| anyhow::anyhow!("serve: {e}"))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| anyhow::anyhow!("serve: {e}"))?;
    let mut server = axum_server::from_tcp(std_listener);
    server
        .http_builder()
        .http1()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(header_timeout());
    let handle = axum_server::Handle::new();
    let server = server
        .handle(handle.clone())
        .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>());
    tokio::pin!(server);
    tokio::select! {
        r = &mut server => return r.map_err(|e| anyhow::anyhow!("serve: {e}")),
        _ = stop => {}
    }
    // As the TLS listener: stop accepting at once, wait `grace` for open connections, then close.
    handle.graceful_shutdown(Some(grace));
    drain(server, grace + Duration::from_secs(1)).await
}

/// The HTTPS config: the operator's cert/key, or a fresh self-signed pair (`--tls-generate`);
/// None serves plain HTTP. It installs the process TLS provider first (`crate::tls`), so a
/// client that offers the X25519MLKEM768 hybrid gets it and one without ML-KEM a classical group.
async fn tls_config(
    addr: &str,
    tls: &TlsOpts,
) -> Result<Option<axum_server::tls_rustls::RustlsConfig>> {
    crate::tls::install_provider();
    Ok(if let (Some(c), Some(k)) = (&tls.cert, &tls.key) {
        Some(
            axum_server::tls_rustls::RustlsConfig::from_pem_file(c, k)
                .await
                .map_err(|e| anyhow::anyhow!("load TLS cert/key: {e}"))?,
        )
    } else if tls.generate {
        let (cert_pem, key_pem) = generate_self_signed(addr, &tls.sans)?;
        Some(
            axum_server::tls_rustls::RustlsConfig::from_pem(
                cert_pem.into_bytes(),
                key_pem.into_bytes(),
            )
            .await
            .map_err(|e| anyhow::anyhow!("self-signed TLS: {e}"))?,
        )
    } else {
        None
    })
}

/// As `serve_plain`, over TLS, on a listener the caller already holds. A test that wants a free port binds port
/// 0 and passes the listener in, so the port is never released and re-bound between choosing it
/// and serving on it (another process could take it in that gap).
async fn serve_tls_on<S>(
    listener: std::net::TcpListener,
    cfg: axum_server::tls_rustls::RustlsConfig,
    app: Router,
    stop: S,
    grace: Duration,
) -> Result<()>
where
    S: std::future::Future<Output = ()>,
{
    listener
        .set_nonblocking(true)
        .map_err(|e| anyhow::anyhow!("serve (tls): {e}"))?;
    let mut server = axum_server::from_tcp_rustls(listener, cfg);
    server
        .http_builder()
        .http1()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(header_timeout());
    let handle = axum_server::Handle::new();
    let server = server
        .handle(handle.clone())
        .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>());
    tokio::pin!(server);
    tokio::select! {
        r = &mut server => return r.map_err(|e| anyhow::anyhow!("serve (tls): {e}")),
        _ = stop => {}
    }
    // axum-server stops accepting at once, waits `grace` for open connections, then closes
    // the rest itself; the extra second only backs that up.
    handle.graceful_shutdown(Some(grace));
    drain(server, grace + Duration::from_secs(1)).await
}

/// Set the process umask to 077 and return the previous mask. `dmem serve` creates the tenant
/// databases with their `-wal`/`-shm` files, `iam.db`'s `-wal`/`-shm`, the vector index, the
/// TLS key and anything restored into the data dir; under a common 022 umask most of those
/// were world-readable (the databases themselves are chmod 0600 at open, their siblings and
/// the vector files were not). With 077 everything the server creates is owner-only; only the
/// public TLS certificate is widened again, on purpose (clients copy it).
#[cfg(unix)]
fn restrict_umask() -> u32 {
    // SAFETY: umask(2) only swaps the process file-mode creation mask; it cannot fail.
    unsafe { libc::umask(0o077) as u32 }
}

/// The serve env the server validates before it opens anything: the rate (a flag wins) and the
/// request timeout. Unset is the default; an empty or non-numeric value is an error.
fn serve_limits(rate_flag: Option<u32>) -> Result<u32> {
    // Only an absent variable is "unset"; an empty, blank or non-UTF-8 one is an error.
    let env = |k: &str| match std::env::var(k) {
        Ok(v) => Ok(Some(v)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(e) => Err(anyhow::anyhow!("{k}: {e}")),
    };
    let rate = match (rate_flag, env("DM_RATE_PER_MIN")?) {
        (Some(n), _) => n,
        (None, Some(v)) => parse_rate_per_min(&v)?,
        (None, None) => DEFAULT_RATE_PER_MIN,
    };
    if let Some(v) = env("DM_REQUEST_TIMEOUT_SECS")? {
        parse_request_timeout(&v)?;
    }
    Ok(rate)
}

pub fn run_blocking(addr: &str, tls: TlsOpts, hardening: HardeningOpts) -> Result<()> {
    // Validated before anything is opened: a bad value is a startup error, never a silent default.
    let rate = serve_limits(hardening.rate_per_min)?;
    if rate == 0 {
        eprintln!(
            "dmem serve: rate limiting is OFF (rate 0): no per-token or per-IP budget applies"
        );
    }
    // First, before any file is created: everything this process writes is owner-only.
    #[cfg(unix)]
    {
        let previous = restrict_umask();
        if previous & 0o077 != 0o077 {
            eprintln!(
                "dmem serve: umask {previous:03o} -> 077 (files the server creates are owner-only)"
            );
        }
    }
    // Fail closed on a cleartext public bind (audit High #2): a non-loopback address without
    // TLS puts bearer tokens and memory content on the wire. Loopback keeps the old default.
    // A half-configured pair is a misconfiguration, not "no TLS": fail loudly instead of
    // silently serving plain HTTP (2nd-opinion follow-up: `--tls-cert` alone previously
    // counted as "has TLS" for the bind guard while the serve path fell through to HTTP).
    if tls.cert.is_some() != tls.key.is_some() {
        anyhow::bail!("--tls-cert and --tls-key must be given together (or use --tls-generate)");
    }
    let has_tls = (tls.cert.is_some() && tls.key.is_some()) || tls.generate;
    if !is_loopback_addr(addr) && !has_tls && !hardening.allow_insecure_http {
        anyhow::bail!(
            "refusing to serve plain HTTP on non-loopback {addr}: add --tls-cert/--tls-key or \
             --tls-generate, or override explicitly with --allow-insecure-http"
        );
    }
    let auth = BearerAuth::from_env()?;
    metrics_token_from_env()?;
    // Load the embedding model before serving (and before IAM mints anything), so the FIRST
    // recall does not pay the model load on a request. No-op without the vector feature.
    #[cfg(feature = "zvec")]
    crate::tools::warm_embedder();
    // The model is required (DM_REQUIRE_MODEL): a model that did not load leaves the
    // keyword-equivalent placeholder in its place, and every recall degrades. Opted out
    // (DM_REQUIRE_MODEL=0), the placeholder runs with a warning and /readyz reports it.
    #[cfg(feature = "zvec")]
    let embedder_name = Some(crate::tools::shared_embedder().name());
    #[cfg(not(feature = "zvec"))]
    let embedder_name: Option<&str> = None;
    crate::tools::enforce_model_requirement(embedder_name)
        .map_err(|e| anyhow::anyhow!("refusing to start: {e:#}"))?;
    #[cfg(not(feature = "zvec"))]
    if crate::config::require_vectors() {
        anyhow::bail!("DM_REQUIRE_VECTORS is set, but this dmem build has no vector index (keyword-only); refusing to start");
    }
    // IAM: open ONCE here (shared by the router for token resolution), ensure a bootstrap root
    // admin token, and print it once if newly generated. If IAM cannot be opened, run env-only and
    // say so loudly: token revocation is then not enforced until IAM recovers (no silent per-request
    // open swallowing the failure as before).
    // A weak DM_ADMIN_TOKEN stops the start: ignoring it would leave the previous admin token live.
    crate::iam::check_admin_env_token(std::env::var_os("DM_ADMIN_TOKEN").as_deref())?;
    let iam = match crate::iam::Iam::open() {
        Ok(iam) => {
            match iam.ensure_admin() {
                Ok(Some(token)) => {
                    let dir = crate::config::data_dir()
                        .map(|d| d.display().to_string())
                        .unwrap_or_default();
                    eprintln!("dmem serve: generated ROOT ADMIN token (save it, shown once):");
                    eprintln!("    {token}");
                    eprintln!("  also written to {dir}/admin.token (0600)");
                    eprintln!("  wire the admin client: dmem login {addr} {token}  then `dmem admin add <tenant>`");
                }
                Ok(None) => {}
                Err(e) => eprintln!("dmem serve: IAM init warning ({e:#})"),
            }
            // DM_ADMIN_TOKEN supplies the admin token, so nothing was minted, printed or
            // written above. A bootstrap token from a start before it was set still works
            // until revoked; point at it without showing it.
            if std::env::var_os("DM_ADMIN_TOKEN").is_some() {
                if let Some(p) = iam.admin_token_path().filter(|p| p.exists()) {
                    eprintln!(
                        "dmem serve: DM_ADMIN_TOKEN is set, but {} holds a bootstrap admin token from an earlier \
                         start; it stays valid until revoked (`dmem admin revoke <that token>`), then delete the file.",
                        p.display()
                    );
                }
            }
            Some(iam)
        }
        Err(e) if hardening.allow_env_only => {
            eprintln!("dmem serve: IAM unavailable ({e:#}); serving with env tokens only (--allow-env-only) - token revocation/suspension and tenant write-scope policies are NOT enforced until IAM is reachable.");
            None
        }
        // Fail closed (audit Medium #8): without the explicit override, an unopenable IAM db
        // means revoked tokens could come back to life via the env fallback - refuse instead.
        Err(e) => anyhow::bail!(
            "IAM database unavailable ({e:#}); refusing to start (revocation would not be \
             enforced). Fix the IAM db, or start with --allow-env-only to accept that risk."
        ),
    };
    if auth.is_empty() {
        eprintln!(
            "dmem serve: tip - create tenants with the admin token (`dmem admin add <tenant>`), \
             or set DM_TOKEN_<tenant>=<secret> for a quick static token."
        );
    }
    let mut state = app_state(Arc::new(auth), iam);
    state.rate_per_min = rate;
    #[cfg(feature = "zvec")]
    {
        eprintln!(
            "dmem serve: embedding at most {} record bod(ies) and {} recall quer(ies) at once \
             (DM_EMBED_CONCURRENCY, DM_EMBED_QUERY_CONCURRENCY)",
            state.embed_gate.saves.total, state.embed_gate.queries.total
        );
        // Not ready until the start-up pass has judged every known tenant.
        state.started.store(false, Ordering::SeqCst);
    }
    let grace = shutdown_grace();
    let rt = tokio::runtime::Runtime::new()?;
    let served = rt.block_on(async move {
        let app = router_with_state(state.clone());
        // SIGTERM/SIGINT: stop accepting, drain in-flight requests (up to `grace`), then flush
        // and close every tenant (below). Before 0.3.8 a stop was a crash-stop on the TLS path.
        let st = state.clone();
        let stop = async move {
            let name = stop_signal().await;
            st.draining.store(true, Ordering::SeqCst);
            eprintln!(
                "dmem serve: {name} received: accepting no new connections; draining {} in-flight request(s) (up to {}s)",
                st.in_flight.load(Ordering::SeqCst),
                grace.as_secs()
            );
        };
        // Bind first (a name like `localhost:PORT` resolves here), so a taken port fails before
        // a certificate is written or any start-up work runs.
        let listener = std::net::TcpListener::bind(addr).map_err(|e| anyhow::anyhow!("bind {addr}: {e}"))?;
        let cfg = tls_config(addr, &tls).await?;
        #[cfg(feature = "zvec")]
        {
            let st = state.clone();
            std::thread::spawn(move || background(&st));
        }
        match cfg {
            Some(cfg) => {
                eprintln!("dmem serve: listening on https://{addr}");
                serve_tls_on(listener, cfg, app, stop, grace).await?;
            }
            None => {
                eprintln!("dmem serve: WARNING serving plain HTTP on http://{addr} (no TLS).");
                eprintln!("           use --tls-cert/--tls-key or --tls-generate for HTTPS.");
                listener.set_nonblocking(true).map_err(|e| anyhow::anyhow!("bind {addr}: {e}"))?;
                let listener = tokio::net::TcpListener::from_std(listener).map_err(|e| anyhow::anyhow!("bind {addr}: {e}"))?;
                serve_plain(listener, app, stop, grace).await?;
            }
        }
        // Drained: flush every open tenant's vector index and close it.
        let st = state.clone();
        let report = tokio::task::spawn_blocking(move || st.close_tenants(Instant::now() + CLOSE_BUDGET))
            .await
            .map_err(|e| anyhow::anyhow!("closing tenants: {e}"))?;
        eprintln!(
            "dmem serve: closed {} tenant(s), vector index flushed for {}",
            report.closed, report.flushed
        );
        for t in &report.opening {
            eprintln!("dmem serve: tenant '{t}' was still opening (the start-up migration resumes next start); not flushed");
        }
        for t in &report.busy {
            eprintln!("dmem serve: tenant '{t}' was still busy after {}s; not flushed", CLOSE_BUDGET.as_secs());
        }
        for (t, e) in &report.failed {
            eprintln!("dmem serve: flushing tenant '{t}' failed ({e})");
        }
        eprintln!("dmem serve: shutdown complete");
        Ok::<(), anyhow::Error>(())
    });
    // A request still running past the grace and the close budget is abandoned here instead of
    // holding the exit open.
    rt.shutdown_timeout(Duration::from_secs(1));
    served
}

#[cfg(test)]
mod tests {
    #[test]
    fn storage_faults_are_not_client_errors() {
        use super::is_storage_err;
        let io = anyhow::Error::new(std::io::Error::other("disk full")).context("put");
        assert!(is_storage_err(&io));
        assert!(is_storage_err(&anyhow::Error::new(
            rusqlite::Error::QueryReturnedNoRows
        )));
        assert!(!is_storage_err(&anyhow::anyhow!("title too long")));
    }

    #[test]
    fn iam_fail_log_is_first_then_every_hundredth() {
        use super::iam_fail_should_log as f;
        assert!(f(1) && !f(2) && !f(99) && f(100) && !f(101) && f(200));
    }

    #[test]
    fn self_signed_sans_cover_bind_host_and_operator_names() {
        use super::self_signed_sans;
        // wildcard bind names nothing: only localhost + the operator's public name
        assert_eq!(
            self_signed_sans("0.0.0.0:8077", &["dmem.example.net".into()]),
            vec!["localhost", "dmem.example.net"]
        );
        // explicit bind host is included; duplicates from --tls-san are dropped
        assert_eq!(
            self_signed_sans("192.0.2.5:8077", &["192.0.2.5".into(), " ".into()]),
            vec!["localhost", "192.0.2.5"]
        );
        assert_eq!(self_signed_sans("localhost:1", &[]), vec!["localhost"]);
    }

    #[test]
    fn generated_cert_is_reused_across_restarts_until_the_sans_change() {
        let _g = env_lock();
        let dir = crate::testutil::tmp_dir("tls");
        std::env::set_var("DM_DATA_DIR", dir.path());
        let first = generate_self_signed("127.0.0.1:8077", &[]).unwrap();
        let again = generate_self_signed("127.0.0.1:8077", &[]).unwrap();
        assert_eq!(first, again, "a restart keeps the pinned certificate");
        let wider = generate_self_signed("127.0.0.1:8077", &["dmem.example.net".into()]).unwrap();
        assert_ne!(first.0, wider.0, "a new SAN needs a new certificate");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn loopback_addr_detection() {
        for ok in [
            "127.0.0.1:8077",
            "127.9.9.9:80",
            "localhost:8077",
            "[::1]:8077",
        ] {
            assert!(is_loopback_addr(ok), "{ok} is loopback");
        }
        for bad in [
            "0.0.0.0:8077",
            "198.51.100.64:8077",
            "203.0.113.1:8077",
            "memory.example.com:443",
        ] {
            assert!(!is_loopback_addr(bad), "{bad} is not loopback");
        }
    }

    use super::*;
    use axum::body::Body;
    const SKILL_REFUSAL: &str = "skill records are set by the operator: run `dmem skills import <dir>` on the operator host";
    use axum::http::Request;
    use tower::ServiceExt; // for `oneshot`

    // These tests mutate process-global env (DM_DATA_DIR, DM_TOKEN_*). Cargo runs tests in a
    // binary multithreaded, so they must serialize on this lock; any future env-reading test
    // in this binary must take it too (through `env_lock`).
    // The crate-wide test env lock (see `config::TEST_ENV_LOCK`), not one of this module's own.
    use crate::config::TEST_ENV_LOCK as ENV_LOCK;

    /// POST a JSON body as `tok` with extra headers; (status, parsed body or Null).
    async fn post_as(
        app: &Router,
        uri: &str,
        tok: &str,
        body: serde_json::Value,
        hdrs: &[(&str, &str)],
    ) -> (StatusCode, serde_json::Value) {
        let mut b = Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {tok}"));
        for (k, v) in hdrs {
            b = b.header(*k, *v);
        }
        let resp = app
            .clone()
            .oneshot(b.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    /// Take `ENV_LOCK`, opted out of the model requirement (`DM_REQUIRE_MODEL=0`), as a
    /// development server would: these tests open tenants on the shared embedder, which is the
    /// placeholder on a host without the model or in a build without one, and none of them is
    /// about the requirement (the process tests are). Set under the lock, in every test, so no
    /// test depends on which ran before it.
    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        let g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("DM_REQUIRE_MODEL", "0");
        g
    }

    /// A fresh isolated data dir + IAM with one tenant: (dir, iam, full-tenant token, adapter token).
    fn scope_fixture(tag: &str) -> (std::path::PathBuf, crate::iam::Iam, String, String) {
        let dir = crate::testutil::tmp_path(tag);
        std::env::set_var("DM_DATA_DIR", &dir);
        std::fs::create_dir_all(&dir).unwrap();
        let iam = crate::iam::Iam::open_at(&dir.join("iam.db")).unwrap();
        let (_t, full) = iam.create_tenant(tag, "", "", None).unwrap();
        let adapter = iam
            .mint_scoped_token(tag, "bridge", None, &[], None, true, true, false)
            .unwrap();
        (dir, iam, full, adapter)
    }

    /// Scopes holding a live row of `uri`, read straight from the tenant db (sorted).
    fn live_scopes_on_disk(dir: &std::path::Path, tenant: &str, uri: &str) -> Vec<String> {
        let c =
            rusqlite::Connection::open(dir.join("tenants").join(format!("{tenant}.db"))).unwrap();
        let mut st = c
            .prepare(
                "SELECT scope FROM entries WHERE uri=?1 AND system_to_ms IS NULL ORDER BY scope",
            )
            .unwrap();
        st.query_map([uri], |r| r.get::<_, String>(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    }

    // #39: a `no_global` token (minted through the admin route) reads only its own scopes; the
    // global scope '' drops out of every read. Writes are never widened by the flag.
    /// Tenant `tag`: a global record (full token), a room record (room:ng39 writer), and four
    /// tokens: no_global read-only, a plain room reader, a no_global writer for room:ng39, and
    /// a plain room writer. Returns (router, global uri, room uri, tokens).
    async fn no_global_fixture(tag: &str) -> (Router, String, String, [String; 4]) {
        let (_dir, iam, full, _bridge) = scope_fixture(tag);
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let (st, g) = post_as(
            &app,
            "/remember",
            &full,
            json!({"text": "ng39 shared handbook"}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{g}");
        let mint = |label: &str, write: Option<&str>, no_global: bool| {
            let app = app.clone();
            let admin = admin.clone();
            let body = json!({"tenant": tag, "label": label, "scope_read": ["room:ng39"], "scope_write": write, "no_global": no_global});
            async move {
                let (st, v) = post_as(&app, "/admin/tenant", &admin, body, &[]).await;
                assert_eq!(st, StatusCode::OK, "{v}");
                v["token"].as_str().unwrap().to_string()
            }
        };
        let plain = mint("plain", None, false).await;
        let ng = mint("noglob", None, true).await;
        let room = mint("room", Some("room:ng39"), false).await;
        let ngw = mint("noglobw", Some("room:ng39"), true).await;
        let (st, r) = post_as(
            &app,
            "/remember",
            &room,
            json!({"text": "ng39 own room note"}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{r}");
        let global = g["uri"].as_str().unwrap().to_string();
        let own = r["uri"].as_str().unwrap().to_string();
        (app, global, own, [plain, ng, room, ngw])
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn no_global_token_cannot_read_the_global_scope() {
        let _g = env_lock();
        let (app, global, _own, [_plain, ng, _room, _ngw]) = no_global_fixture("ng39read").await;
        let (s, v) = post_as(
            &app,
            "/recall",
            &ng,
            json!({"query": "ng39 shared handbook", "limit": 10}),
            &[],
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert!(
            v.as_array()
                .unwrap()
                .iter()
                .all(|e| e["uri"] != global.as_str()),
            "no_global token recalled the global record: {v}"
        );
        let (s, v) = post_as(&app, "/recent", &ng, json!({"limit": 50}), &[]).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert!(
            v.as_array()
                .unwrap()
                .iter()
                .all(|e| e["uri"] != global.as_str()),
            "no_global token listed the global record: {v}"
        );
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn no_global_token_still_reads_its_own_scope() {
        let _g = env_lock();
        let (app, _global, own, [_plain, ng, _room, _ngw]) = no_global_fixture("ng39own").await;
        let (s, v) = post_as(
            &app,
            "/recall",
            &ng,
            json!({"query": "ng39 own room note", "limit": 10}),
            &[],
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert!(
            v.as_array()
                .unwrap()
                .iter()
                .any(|e| e["uri"] == own.as_str()),
            "no_global token lost its own scope: {v}"
        );
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn plain_restricted_token_still_reads_the_global_scope() {
        let _g = env_lock();
        let (app, global, _own, [plain, _ng, _room, _ngw]) = no_global_fixture("ng39plain").await;
        let (s, v) = post_as(
            &app,
            "/recall",
            &plain,
            json!({"query": "ng39 shared handbook", "limit": 10}),
            &[],
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert!(
            v.as_array()
                .unwrap()
                .iter()
                .any(|e| e["uri"] == global.as_str()),
            "a plain restricted token lost the global record: {v}"
        );
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn no_global_token_does_not_widen_writes() {
        let _g = env_lock();
        let (app, _global, _own, [_plain, ng, _room, ngw]) = no_global_fixture("ng39write").await;
        let (s, v) = post_as(
            &app,
            "/remember",
            &ng,
            json!({"text": "ng39 read-only write"}),
            &[],
        )
        .await;
        assert_ne!(s, StatusCode::OK, "a read-only no_global token wrote: {v}");
        let (s, v) = post_as(
            &app,
            "/remember",
            &ngw,
            json!({"text": "ng39 writer note", "scope": ""}),
            &[],
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(
            v["scope"], "room:ng39",
            "a no_global writer stamped a foreign scope: {v}"
        );
    }

    /// The admin mint echoes the flag (a client checks it before it trusts the token), and the
    /// two shapes that would make a no_global token useless or unsafe are refused at the route.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn admin_mint_echoes_no_global_and_refuses_the_unsafe_shapes() {
        let _g = env_lock();
        let (_dir, iam, _full, _bridge) = scope_fixture("ng39echo");
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        for (label, no_global) in [("ng", true), ("plain", false)] {
            let body = json!({"tenant": "ng39echo", "label": label, "scope_read": ["room:ng39"], "no_global": no_global});
            let (s, v) = post_as(&app, "/admin/tenant", &admin, body, &[]).await;
            assert_eq!(s, StatusCode::OK, "{v}");
            if no_global {
                assert_eq!(v["no_global"], true, "{v}");
            } else {
                assert_ne!(v["no_global"], true, "{v}");
            }
        }
        let body = json!({"tenant": "ng39echo", "label": "nosr", "no_global": true});
        let (s, v) = post_as(&app, "/admin/tenant", &admin, body, &[]).await;
        assert_ne!(
            s,
            StatusCode::OK,
            "no_global without scope_read minted: {v}"
        );
        let body = json!({"tenant": "ng39echo", "label": "gw", "scope_read": ["room:ng39"], "scope_write": "", "no_global": true});
        let (s, v) = post_as(&app, "/admin/tenant", &admin, body, &[]).await;
        assert_ne!(
            s,
            StatusCode::OK,
            "no_global minted the global write scope: {v}"
        );
    }

    /// A capped adapter with no_global (#39): its reads drop the global scope like any token's.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn capped_adapter_no_global_reads_no_global() {
        let _g = env_lock();
        let (_dir, iam, full, _bridge) = scope_fixture("ng39adp");
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let (st, g) = post_as(
            &app,
            "/remember",
            &full,
            json!({"text": "ng39 adapter handbook"}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{g}");
        let body = json!({"tenant": "ng39adp", "label": "bridge", "adapter": true, "scope_read": ["room:ng39"], "no_global": true});
        let (st, v) = post_as(&app, "/admin/tenant", &admin, body, &[]).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let adapter = v["token"].as_str().unwrap().to_string();
        let (st, v) = post_as(
            &app,
            "/recall",
            &adapter,
            json!({"query": "ng39 adapter handbook", "limit": 10}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert!(
            v.as_array().unwrap().iter().all(|e| e["uri"] != g["uri"]),
            "a no_global adapter recalled the global record: {v}"
        );
    }

    /// #40: a capped adapter of `tenant`, minted through the admin route; its token.
    async fn capped_adapter(
        app: &Router,
        admin: &str,
        tenant: &str,
        scopes: &[&str],
        no_global: bool,
    ) -> String {
        let body = json!({"tenant": tenant, "label": "bridge", "adapter": true, "scope_read": scopes, "no_global": no_global});
        let (st, v) = post_as(app, "/admin/tenant", admin, body, &[]).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        v["token"].as_str().unwrap().to_string()
    }

    /// #40: the child route answers only to an adapter; a child-minted child is refused.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn child_token_route_is_for_adapters_only() {
        let _g = env_lock();
        let (_dir, iam, full, _bridge) = scope_fixture("c40adp");
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        let plain = iam
            .mint_scoped_token(
                "c40adp",
                "plain",
                None,
                &["room:c40".to_string()],
                None,
                false,
                false,
                false,
            )
            .unwrap();
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let adapter = capped_adapter(&app, &admin, "c40adp", &["room:c40"], false).await;
        let body = json!({"ttl_secs": 600, "scope_read": ["room:c40"]});
        let (st, v) = post_as(&app, "/token/child", &adapter, body.clone(), &[]).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert!(v["token"].as_str().is_some_and(|t| !t.is_empty()), "{v}");
        assert!(v["expires_ms"].as_i64().is_some(), "{v}");
        let child = v["token"].as_str().unwrap().to_string();
        let (st, v) = post_as(&app, "/token/child", &child, body.clone(), &[]).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "a child minted a child: {v}");
        for (who, tok) in [
            ("plain scoped", &plain),
            ("full tenant", &full),
            ("admin", &admin),
        ] {
            let (st, v) = post_as(&app, "/token/child", tok, body.clone(), &[]).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "{who} minted a child: {v}");
        }
    }

    /// #40: a child reads its own scope, never another one the parent could read.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn child_token_reads_only_its_own_scope() {
        let _g = env_lock();
        let (_dir, iam, _full, _bridge) = scope_fixture("c40rd");
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        let wa = iam
            .mint_scoped_token(
                "c40rd",
                "wa",
                None,
                &["room:c40a".to_string()],
                Some("room:c40a"),
                false,
                false,
                false,
            )
            .unwrap();
        let wb = iam
            .mint_scoped_token(
                "c40rd",
                "wb",
                None,
                &["room:c40b".to_string()],
                Some("room:c40b"),
                false,
                false,
                false,
            )
            .unwrap();
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let adapter = capped_adapter(&app, &admin, "c40rd", &["room:c40a"], false).await;
        let (st, a) = post_as(&app, "/remember", &wa, json!({"text": "c40 own note"}), &[]).await;
        assert_eq!(st, StatusCode::OK, "{a}");
        let (st, b) = post_as(
            &app,
            "/remember",
            &wb,
            json!({"text": "c40 other note"}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{b}");
        let (st, c) = post_as(
            &app,
            "/token/child",
            &adapter,
            json!({"ttl_secs": 600, "scope_read": ["room:c40a"]}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{c}");
        let child = c["token"].as_str().unwrap().to_string();
        let (st, v) = post_as(&app, "/recent", &child, json!({"limit": 50}), &[]).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let uris: Vec<&str> = v
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["uri"].as_str())
            .collect();
        assert!(
            uris.contains(&a["uri"].as_str().unwrap()),
            "the child cannot read its own scope: {v}"
        );
        assert!(
            !uris.contains(&b["uri"].as_str().unwrap()),
            "the child read a scope outside its own: {v}"
        );
    }

    /// #40: scope, ttl and body refusals, each with its status; the valid mint first.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn child_token_refusals_have_their_statuses() {
        let _g = env_lock();
        let (_dir, iam, _full, _bridge) = scope_fixture("c40ref");
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let adapter = capped_adapter(&app, &admin, "c40ref", &["room:c40a"], false).await;
        let (st, v) = post_as(
            &app,
            "/token/child",
            &adapter,
            json!({"ttl_secs": 600, "scope_read": ["room:c40a"]}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let cases: [(&str, serde_json::Value, StatusCode); 11] = [
            (
                "read outside the cap",
                json!({"ttl_secs": 600, "scope_read": ["room:c40b"]}),
                StatusCode::FORBIDDEN,
            ),
            (
                "one bad scope in the list",
                json!({"ttl_secs": 600, "scope_read": ["room:c40a", "room:c40b"]}),
                StatusCode::FORBIDDEN,
            ),
            (
                "empty read set",
                json!({"ttl_secs": 600, "scope_read": []}),
                StatusCode::BAD_REQUEST,
            ),
            (
                "empty scope entry",
                json!({"ttl_secs": 600, "scope_read": [""]}),
                StatusCode::BAD_REQUEST,
            ),
            (
                "write outside the read set",
                json!({"ttl_secs": 600, "scope_read": ["room:c40a"], "scope_write": "room:c40b"}),
                StatusCode::FORBIDDEN,
            ),
            (
                "global write",
                json!({"ttl_secs": 600, "scope_read": ["room:c40a"], "scope_write": ""}),
                StatusCode::BAD_REQUEST,
            ),
            (
                "ttl 0",
                json!({"ttl_secs": 0, "scope_read": ["room:c40a"]}),
                StatusCode::BAD_REQUEST,
            ),
            (
                "ttl 86401",
                json!({"ttl_secs": 86401, "scope_read": ["room:c40a"]}),
                StatusCode::BAD_REQUEST,
            ),
            (
                "adapter in the body",
                json!({"ttl_secs": 600, "scope_read": ["room:c40a"], "adapter": true}),
                StatusCode::BAD_REQUEST,
            ),
            (
                "tenant in the body",
                json!({"ttl_secs": 600, "scope_read": ["room:c40a"], "tenant": "other"}),
                StatusCode::BAD_REQUEST,
            ),
            (
                "agent in the body",
                json!({"ttl_secs": 600, "scope_read": ["room:c40a"], "agent": "other"}),
                StatusCode::BAD_REQUEST,
            ),
        ];
        for (what, body, want) in cases {
            let (st, v) = post_as(&app, "/token/child", &adapter, body, &[]).await;
            assert_eq!(st, want, "{what}: {v}");
        }
    }

    /// #40: a child's lifetime ends on its own clock: refused once its ttl has passed.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn expired_child_token_gets_401() {
        let _g = env_lock();
        let (_dir, iam, _full, _bridge) = scope_fixture("c40exp");
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let adapter = capped_adapter(&app, &admin, "c40exp", &["room:c40a"], false).await;
        let (st, v) = post_as(
            &app,
            "/token/child",
            &adapter,
            json!({"ttl_secs": 1, "scope_read": ["room:c40a"]}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let child = v["token"].as_str().unwrap().to_string();
        let (st, v) = post_as(&app, "/recent", &child, json!({"limit": 5}), &[]).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let (st, v) = post_as(&app, "/recent", &child, json!({"limit": 5}), &[]).await;
        assert_eq!(
            st,
            StatusCode::UNAUTHORIZED,
            "an expired child still reads: {v}"
        );
    }

    /// #40: a no_global parent gives a child that never reads the global scope; a body that
    /// names no_global=false is refused, no_global=true is allowed.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn no_global_parent_gives_a_no_global_child() {
        let _g = env_lock();
        let (_dir, iam, full, _bridge) = scope_fixture("c40ng");
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        let wn = iam
            .mint_scoped_token(
                "c40ng",
                "wn",
                None,
                &["room:c40n".to_string()],
                Some("room:c40n"),
                false,
                false,
                false,
            )
            .unwrap();
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let adapter = capped_adapter(&app, &admin, "c40ng", &["room:c40n"], true).await;
        let (st, g) = post_as(
            &app,
            "/remember",
            &full,
            json!({"text": "c40 global handbook"}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{g}");
        let (st, r) = post_as(
            &app,
            "/remember",
            &wn,
            json!({"text": "c40 room note"}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{r}");
        let (st, v) = post_as(
            &app,
            "/token/child",
            &adapter,
            json!({"ttl_secs": 600, "scope_read": ["room:c40n"], "no_global": false}),
            &[],
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "no_global=false under a no_global parent: {v}"
        );
        let (st, v) = post_as(
            &app,
            "/token/child",
            &adapter,
            json!({"ttl_secs": 600, "scope_read": ["room:c40n"]}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let child = v["token"].as_str().unwrap().to_string();
        let (st, v) = post_as(&app, "/recent", &child, json!({"limit": 50}), &[]).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let uris: Vec<&str> = v
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["uri"].as_str())
            .collect();
        assert!(
            uris.contains(&r["uri"].as_str().unwrap()),
            "the child cannot read its own room: {v}"
        );
        assert!(
            !uris.contains(&g["uri"].as_str().unwrap()),
            "a no_global child read the global scope: {v}"
        );
    }

    /// #40: `X-DM-Scopes` cannot widen a child past its own scope_read (the header is ignored).
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn child_token_ignores_x_dm_scopes() {
        let _g = env_lock();
        let (_dir, iam, _full, _bridge) = scope_fixture("c40hdr");
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        let wa = iam
            .mint_scoped_token(
                "c40hdr",
                "wa",
                None,
                &["room:c40a".to_string()],
                Some("room:c40a"),
                false,
                false,
                false,
            )
            .unwrap();
        let wb = iam
            .mint_scoped_token(
                "c40hdr",
                "wb",
                None,
                &["room:c40b".to_string()],
                Some("room:c40b"),
                false,
                false,
                false,
            )
            .unwrap();
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let adapter = capped_adapter(&app, &admin, "c40hdr", &["room:c40a"], false).await;
        let (st, a) = post_as(
            &app,
            "/remember",
            &wa,
            json!({"text": "c40hdr own note"}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{a}");
        let (st, b) = post_as(
            &app,
            "/remember",
            &wb,
            json!({"text": "c40hdr other note"}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{b}");
        let (st, c) = post_as(
            &app,
            "/token/child",
            &adapter,
            json!({"ttl_secs": 600, "scope_read": ["room:c40a"]}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{c}");
        let child = c["token"].as_str().unwrap().to_string();
        let (st, v) = post_as(
            &app,
            "/recent",
            &child,
            json!({"limit": 50}),
            &[("x-dm-scopes", "room:c40b")],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let uris: Vec<&str> = v
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["uri"].as_str())
            .collect();
        assert!(
            uris.contains(&a["uri"].as_str().unwrap()),
            "the child lost its own scope: {v}"
        );
        assert!(
            !uris.contains(&b["uri"].as_str().unwrap()),
            "X-DM-Scopes widened a child: {v}"
        );
    }

    /// #40: a body `no_global: true` on a plain (not no_global) parent gives a no_global child.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn no_global_body_makes_a_plain_parents_child_no_global() {
        let _g = env_lock();
        let (_dir, iam, full, _bridge) = scope_fixture("c40ngb");
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        let wr = iam
            .mint_scoped_token(
                "c40ngb",
                "wr",
                None,
                &["room:c40g".to_string()],
                Some("room:c40g"),
                false,
                false,
                false,
            )
            .unwrap();
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let adapter = capped_adapter(&app, &admin, "c40ngb", &["room:c40g"], false).await;
        let (st, g) = post_as(
            &app,
            "/remember",
            &full,
            json!({"text": "c40ngb global handbook"}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{g}");
        let (st, r) = post_as(
            &app,
            "/remember",
            &wr,
            json!({"text": "c40ngb room note"}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{r}");
        let (st, c) = post_as(
            &app,
            "/token/child",
            &adapter,
            json!({"ttl_secs": 600, "scope_read": ["room:c40g"], "no_global": true}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{c}");
        let child = c["token"].as_str().unwrap().to_string();
        let (st, v) = post_as(&app, "/recent", &child, json!({"limit": 50}), &[]).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let uris: Vec<&str> = v
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["uri"].as_str())
            .collect();
        assert!(
            uris.contains(&r["uri"].as_str().unwrap()),
            "the child cannot read its room: {v}"
        );
        assert!(
            !uris.contains(&g["uri"].as_str().unwrap()),
            "no_global=true child read the global scope: {v}"
        );
    }

    /// #40: suspending a tenant (`/admin/rm`) refuses its live child with 401 on a real route.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn suspended_tenant_refuses_its_child_token() {
        let _g = env_lock();
        let (_dir, iam, _full, _bridge) = scope_fixture("c40sus");
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let adapter = capped_adapter(&app, &admin, "c40sus", &["room:c40a"], false).await;
        let (st, c) = post_as(
            &app,
            "/token/child",
            &adapter,
            json!({"ttl_secs": 600, "scope_read": ["room:c40a"]}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{c}");
        let child = c["token"].as_str().unwrap().to_string();
        let (st, v) = post_as(&app, "/recent", &child, json!({"limit": 5}), &[]).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let (st, v) = post_as(&app, "/admin/rm", &admin, json!({"target": "c40sus"}), &[]).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let (st, v) = post_as(&app, "/recent", &child, json!({"limit": 5}), &[]).await;
        assert_eq!(
            st,
            StatusCode::UNAUTHORIZED,
            "a suspended tenant's child still reads: {v}"
        );
    }

    /// #40: the admin token list shows each tenant's live children (expires_ms, parent label, an
    /// 8-hex hash prefix, scopes) and never prints a child's token or its full hash.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn admin_list_shows_live_child_tokens_by_prefix() {
        let _g = env_lock();
        let (_dir, iam, _full, _bridge) = scope_fixture("c40lst");
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let adapter = capped_adapter(&app, &admin, "c40lst", &["room:c40a"], false).await;
        let (st, c) = post_as(
            &app,
            "/token/child",
            &adapter,
            json!({"ttl_secs": 600, "scope_read": ["room:c40a"]}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{c}");
        let child = c["token"].as_str().unwrap().to_string();
        let expires = c["expires_ms"].as_i64().unwrap();
        let (st, body, _) = get_as(&app, "/admin/tenants", Some(&admin)).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let rows: serde_json::Value = serde_json::from_str(&body).unwrap();
        let row = rows
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["tenant"] == "c40lst")
            .unwrap();
        let kids = row["children"].as_array().unwrap();
        assert_eq!(kids.len(), 1, "the live child is listed: {body}");
        let k = &kids[0];
        assert_eq!(k["expires_ms"].as_i64(), Some(expires), "{body}");
        assert_eq!(k["parent_label"], "bridge", "{body}");
        assert_eq!(k["scope_read"], json!(["room:c40a"]), "{body}");
        let prefix = k["prefix"].as_str().unwrap();
        assert_eq!(prefix.len(), 8, "{body}");
        assert_eq!(prefix, &crate::iam::sha256_hex(&child)[..8], "{body}");
        assert!(!body.contains(&child), "a child token is printed: {body}");
        assert!(
            !body.contains(&crate::iam::sha256_hex(&child)),
            "a child's full hash is printed: {body}"
        );
    }

    /// #40: 256 live children per parent; the 257th is 429.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn child_token_257th_live_child_is_429() {
        let _g = env_lock();
        let (_dir, iam, _full, _bridge) = scope_fixture("c40cap");
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        // 257 mints from one token are far over the 120 burst; this test is about the 256 cap.
        std::env::set_var("DM_RATE_PER_MIN", "0");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        std::env::remove_var("DM_RATE_PER_MIN");
        let adapter = capped_adapter(&app, &admin, "c40cap", &["room:c40a"], false).await;
        let body = json!({"ttl_secs": 600, "scope_read": ["room:c40a"]});
        for i in 0..256 {
            let (st, v) = post_as(&app, "/token/child", &adapter, body.clone(), &[]).await;
            assert_eq!(st, StatusCode::OK, "child {i}: {v}");
        }
        let (st, v) = post_as(&app, "/token/child", &adapter, body, &[]).await;
        assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "{v}");
    }

    /// S1 (#41, #40): a child's request stamps nothing (its row is in child_tokens, not tokens); the
    /// parent's own request still stamps.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_child_request_stamps_no_last_used_and_its_parent_still_does() {
        let _g = env_lock();
        let (dir, iam, _full, _bridge) = scope_fixture("s1stamp");
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        let st = app_state(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let ledger = st.ledger.clone();
        let app = router_with_state(st);
        let parent = capped_adapter(&app, &admin, "s1stamp", &["room:s1"], false).await;
        let body = json!({"ttl_secs": 600, "scope_read": ["room:s1"]});
        let (s, v) = post_as(&app, "/token/child", &parent, body, &[]).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let child = v["token"].as_str().unwrap().to_string();
        let (s, v) = post_as(&app, "/recall", &child, json!({"query": "x"}), &[]).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert!(
            !ledger
                .lock()
                .unwrap()
                .tokens
                .contains_key(&sha256_hex(&child)),
            "a child's request creates no last-used entry"
        );
        let reader = crate::iam::Iam::open_at(&dir.join("iam.db")).unwrap();
        for _ in 0..100 {
            if reader.last_used_ms(&parent).is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            reader.last_used_ms(&parent).is_some(),
            "the parent's own request still stamps"
        );
    }

    /// S2 (#41): 50 distinct peers within one window print at most one 401 line overall.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_401_flood_from_many_peers_prints_one_line_in_a_window() {
        let _g = env_lock();
        let (_dir, iam, _full, _bridge) = scope_fixture("s2flood");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        refusal_lines();
        for i in 0..50u8 {
            let junk = format!("dmem_spread_{i:04}_wwwwwwwwwwwwwwwww");
            let peer = std::net::SocketAddr::from(([203, 0, 113, i], 4000));
            send_from(
                &app,
                "POST",
                "/recall",
                Some(&junk),
                Some(peer),
                json!({"query": "x"}),
            )
            .await;
        }
        let lines = refusal_lines();
        assert_eq!(
            lines.len(),
            1,
            "50 peers in one window print one 401 line: {lines:?}"
        );
    }

    /// N2: an empty or blank serve limit is a startup error, like any non-numeric value; unset is the default.
    #[test]
    fn an_empty_serve_limit_env_is_a_startup_error_and_unset_is_the_default() {
        let _g = env_lock();
        std::env::remove_var("DM_RATE_PER_MIN");
        std::env::remove_var("DM_REQUEST_TIMEOUT_SECS");
        assert_eq!(serve_limits(None).unwrap(), DEFAULT_RATE_PER_MIN);
        for v in ["", "  "] {
            std::env::set_var("DM_RATE_PER_MIN", v);
            assert!(
                serve_limits(None).is_err(),
                "DM_RATE_PER_MIN={v:?} must be an error"
            );
            std::env::remove_var("DM_RATE_PER_MIN");
            std::env::set_var("DM_REQUEST_TIMEOUT_SECS", v);
            assert!(
                serve_limits(None).is_err(),
                "DM_REQUEST_TIMEOUT_SECS={v:?} must be an error"
            );
            std::env::remove_var("DM_REQUEST_TIMEOUT_SECS");
        }
    }

    /// N4: a tenant id printed in a refusal line cannot break the line (no newline, no space).
    #[test]
    fn a_refusal_line_escapes_a_tenant_with_a_newline_or_space() {
        let line = refusal_line(403, "/x", None, Some("evil\nforged line"), None);
        assert_eq!(
            line.rsplit(" tenant=").next(),
            Some("evil\\u{a}forged\\u{20}line"),
            "{line:?}"
        );
    }

    /// #41 + #40: a child charges its parent's rate budget. Children A and B of one adapter share the
    /// parent's bucket: once A spends the last of it, B, A and the parent itself are all refused.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn children_of_one_parent_share_the_parents_rate_budget() {
        let _g = env_lock();
        let (_dir, iam, _full, _bridge) = scope_fixture("c41rate");
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        std::env::set_var("DM_RATE_PER_MIN", "3");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        std::env::remove_var("DM_RATE_PER_MIN");
        let parent = capped_adapter(&app, &admin, "c41rate", &["room:c41"], false).await;
        let body = json!({"ttl_secs": 600, "scope_read": ["room:c41"]});
        // The budget is 3: two mints (each spends the parent's budget) and child A's read.
        let mut kids = Vec::new();
        for _ in 0..2 {
            let (st, v) = post_as(&app, "/token/child", &parent, body.clone(), &[]).await;
            assert_eq!(st, StatusCode::OK, "{v}");
            kids.push(v["token"].as_str().unwrap().to_string());
        }
        let (a, b) = (&kids[0], &kids[1]);
        let (st, v) = post_as(&app, "/recall", a, json!({"query": "x"}), &[]).await;
        assert_eq!(
            st,
            StatusCode::OK,
            "child A spends the last of the shared budget: {v}"
        );
        let (st, v) = post_as(&app, "/recall", b, json!({"query": "x"}), &[]).await;
        assert_eq!(
            st,
            StatusCode::TOO_MANY_REQUESTS,
            "child B shares the parent's bucket: {v}"
        );
        let (st, v) = post_as(&app, "/recall", a, json!({"query": "x"}), &[]).await;
        assert_eq!(
            st,
            StatusCode::TOO_MANY_REQUESTS,
            "child A is refused too: {v}"
        );
        let (st, v) = post_as(&app, "/recall", &parent, json!({"query": "x"}), &[]).await;
        assert_eq!(
            st,
            StatusCode::TOO_MANY_REQUESTS,
            "the parent itself is refused: {v}"
        );
    }

    /// #40: a child mint answers no-store, so no cache or proxy keeps the token.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn child_token_response_is_no_store() {
        let _g = env_lock();
        let (_dir, iam, _full, _bridge) = scope_fixture("c40ns");
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let adapter = capped_adapter(&app, &admin, "c40ns", &["room:c40a"], false).await;
        let req = Request::builder()
            .method("POST")
            .uri("/token/child")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {adapter}"))
            .body(Body::from(
                json!({"ttl_secs": 600, "scope_read": ["room:c40a"]}).to_string(),
            ))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
    }

    /// `/recall_explain` reads through `/recall`'s gates and explains that recall: its kept hits,
    /// in final-rank order, are `/recall`'s results; another room never sees a room's record (in
    /// its title, uri or scope); and no token is refused.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn recall_explain_reads_through_the_same_gates_over_http() {
        let _g = env_lock();
        let (_dir, iam, full, bridge) = scope_fixture("explainx");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let (st, v) = post_as(&app, "/import", &full, json!({"kind": "runbook", "namespace": "resources/workspace", "title": "zxq shared runbook", "body": "zxq shared runbook: operator curated steps"}), &[]).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let room_a = [
            ("x-dm-scopes", "room:abc123"),
            ("x-dm-write-scope", "room:abc123"),
        ];
        let (st, v) = post_as(&app, "/import", &bridge, json!({"kind": "runbook", "namespace": "resources/workspace", "title": "zxq secret salary", "body": "zxq secret salary band for the lead role"}), &room_a).await;
        assert_eq!(st, StatusCode::OK, "{v}");

        let room_b = [("x-dm-scopes", "room:other")];
        let (st, ex) = post_as(
            &app,
            "/recall_explain",
            &bridge,
            json!({"query": "zxq", "limit": 10}),
            &room_b,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{ex}");
        assert!(
            !ex.to_string().contains("secret") && !ex.to_string().contains("abc123"),
            "room a's record never reaches room b: {ex}"
        );
        let (st, plain) = post_as(
            &app,
            "/recall",
            &bridge,
            json!({"query": "zxq", "limit": 10}),
            &room_b,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let mut kept: Vec<&serde_json::Value> = ex["hits"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|h| !h["final_rank"].is_null())
            .collect();
        kept.sort_by_key(|h| h["final_rank"].as_u64().unwrap());
        let kept_uris: Vec<&str> = kept.iter().map(|h| h["uri"].as_str().unwrap()).collect();
        let plain_uris: Vec<&str> = plain
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["uri"].as_str().unwrap())
            .collect();
        assert_eq!(kept_uris, plain_uris);

        let req = Request::builder()
            .method("POST")
            .uri("/recall_explain")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(r#"{"query":"zxq"}"#))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // E4 over the wire, on the release embedder when built with it: the gateway integration
    // case `test_room_save_does_not_hide_a_global_record_elsewhere`. A room re-saving a global
    // runbook's kind/namespace/title (same uri, newer row) must not hide the global record from
    // another room - neither in get()-based hydration nor by overwriting its vector. The global
    // body shares the query's words: in hybrid mode cosine is the recall floor and only the
    // body is embedded, so a body unrelated to the query (the hub fixture's bare "operator
    // curated", cosine ~0.53 against the title query) is floored out with no shadow at all.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn room_save_does_not_hide_a_global_record_over_http() {
        let _g = env_lock();
        let (_dir, iam, full, bridge) = scope_fixture("shadowx");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let t = |body: &str| json!({"kind": "runbook", "namespace": "resources/workspace", "title": "zzh shared runbook", "body": body});
        let global_body = "zzh shared runbook: operator curated steps";
        let (st, v) = post_as(&app, "/import", &full, t(global_body), &[]).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let g = v["uri"].as_str().unwrap().to_string();
        let room_a = [
            ("x-dm-scopes", "room:abc123"),
            ("x-dm-write-scope", "room:abc123"),
        ];
        let (st, v) = post_as(&app, "/import", &bridge, t("room shadow"), &room_a).await;
        assert_eq!(
            (st, v["uri"].as_str()),
            (StatusCode::OK, Some(g.as_str())),
            "same uri: {v}"
        );

        let (st, v) = post_as(
            &app,
            "/recall",
            &bridge,
            json!({"query": "zzh shared runbook", "limit": 10}),
            &[("x-dm-scopes", "room:other")],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let hits = v.as_array().cloned().unwrap_or_default();
        assert!(
            hits.iter().any(|h| h["uri"].as_str() == Some(g.as_str())
                && h["scope"] == ""
                && h["body"] == global_body),
            "room b finds the global record: {v}"
        );
        assert!(
            hits.iter().all(|h| h["scope"] != "room:abc123"),
            "room a's record never reaches room b: {v}"
        );
        // room a itself still reads its own record under the uri
        let (_, v) = post_as(
            &app,
            "/recall",
            &bridge,
            json!({"query": "zzh shared runbook room shadow", "limit": 10}),
            &room_a,
        )
        .await;
        assert!(
            v.as_array().is_some_and(|a| a
                .iter()
                .any(|h| h["uri"].as_str() == Some(g.as_str()) && h["scope"] == "room:abc123")),
            "{v}"
        );
        std::env::remove_var("DM_DATA_DIR");
    }

    // E1 over the wire: an adapter writing as room a retracts exactly room a's row of a uri
    // room b also holds (the operator-surface case), and gets an error for a uri it holds no
    // row of - never a silent close of another audience's record.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn scoped_forget_over_http_is_scope_exact() {
        let _g = env_lock();
        let (dir, iam, full, bridge) = scope_fixture("forgetx");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let note = |body: &str| json!({"kind": "runbook", "namespace": "resources/notes", "title": "zzy shared title", "body": body});
        let room_b = [("x-dm-scopes", "room:b"), ("x-dm-write-scope", "room:b")];
        let room_a = [("x-dm-scopes", "room:a"), ("x-dm-write-scope", "room:a")];
        let (st, v) = post_as(&app, "/import", &bridge, note("room B notes"), &room_b).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let uri = v["uri"].as_str().unwrap().to_string();
        let (st, v) = post_as(&app, "/import", &bridge, note("room A notes"), &room_a).await;
        assert_eq!(
            (st, v["uri"].as_str()),
            (StatusCode::OK, Some(uri.as_str()))
        );
        assert_eq!(
            live_scopes_on_disk(&dir, "forgetx", &uri),
            vec!["room:a", "room:b"]
        );

        let (st, v) = post_as(&app, "/forget", &bridge, json!({"uri": uri}), &room_a).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["forgotten"], 1, "room a's row only: {v}");
        assert_eq!(
            live_scopes_on_disk(&dir, "forgetx", &uri),
            vec!["room:b"],
            "room b's record survives"
        );
        // room a has nothing left under this uri: refused
        let (st, _) = post_as(&app, "/forget", &bridge, json!({"uri": uri}), &room_a).await;
        assert_ne!(st, StatusCode::OK);
        assert_eq!(live_scopes_on_disk(&dir, "forgetx", &uri), vec!["room:b"]);
        // invalidate follows the same rule
        let cut = crate::entry::now_ms() + 60_000;
        let (st, _) = post_as(
            &app,
            "/invalidate",
            &bridge,
            json!({"uri": uri, "valid_to": cut}),
            &room_a,
        )
        .await;
        assert_ne!(st, StatusCode::OK, "room a cannot cut room b's segment");
        // the full-tenant token is unchanged: it closes whatever is live
        let (st, v) = post_as(&app, "/forget", &full, json!({"uri": uri}), &[]).await;
        assert_eq!((st, v["forgotten"].as_u64()), (StatusCode::OK, Some(1)));
        assert!(live_scopes_on_disk(&dir, "forgetx", &uri).is_empty());
        std::env::remove_var("DM_DATA_DIR");
    }

    // E5 over the wire: an adapter writing as room a links its own record to a global one, but
    // cannot wire two global records together, nor create a free-text rel; it can remove a
    // legacy free-text edge. Refusals answer 400 with the rule that refused. The full-tenant
    // token is unchanged.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn edge_ownership_over_http() {
        let _g = env_lock();
        let (_dir, iam, full, bridge) = scope_fixture("edgex");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let rec = |title: &str| json!({"kind": "runbook", "namespace": "resources/workspace", "title": title, "body": format!("{title} body")});
        let room_a = [("x-dm-scopes", "room:a"), ("x-dm-write-scope", "room:a")];
        let uri_of = |v: &serde_json::Value| v["uri"].as_str().unwrap().to_string();
        let (_, v) = post_as(&app, "/import", &full, rec("global one"), &[]).await;
        let g1 = uri_of(&v);
        let (_, v) = post_as(&app, "/import", &full, rec("global two"), &[]).await;
        let g2 = uri_of(&v);
        let (st, v) = post_as(&app, "/import", &bridge, rec("room a own"), &room_a).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let own = uri_of(&v);

        let (st, v) = post_as(
            &app,
            "/link",
            &bridge,
            json!({"from": own, "to": g1, "rel": "about"}),
            &room_a,
        )
        .await;
        assert_eq!(
            (st, &v["linked"]),
            (StatusCode::OK, &json!(1)),
            "own -> global is allowed: {v}"
        );
        let (st, v) = post_as(
            &app,
            "/link",
            &bridge,
            json!({"from": g1, "to": g2, "rel": "about"}),
            &room_a,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(
            v["error"].as_str().is_some_and(
                |m| m.contains("edge endpoint not found (or not visible to this identity)")
            ),
            "{v}"
        );
        let (st, v) = post_as(
            &app,
            "/link",
            &bridge,
            json!({"from": own, "to": g2, "rel": "Relates To"}),
            &room_a,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(
            v["error"]
                .as_str()
                .is_some_and(|m| m.starts_with("invalid rel")),
            "{v}"
        );

        // the full-tenant token keeps any label and any endpoints
        let (st, _) = post_as(
            &app,
            "/link",
            &full,
            json!({"from": g1, "to": g2, "rel": "about"}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = post_as(
            &app,
            "/link",
            &full,
            json!({"from": own, "to": g2, "rel": "legacy free text"}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        // room a may not cut the operator's global edge, but may remove the free-text edge on
        // its own record
        let (st, _) = post_as(
            &app,
            "/unlink",
            &bridge,
            json!({"from": g1, "to": g2, "rel": "about"}),
            &room_a,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, v) = post_as(
            &app,
            "/unlink",
            &bridge,
            json!({"from": own, "to": g2, "rel": "legacy free text"}),
            &room_a,
        )
        .await;
        assert_eq!((st, &v["unlinked"]), (StatusCode::OK, &json!(1)), "{v}");
        let (_, v) = post_as(&app, "/edges", &full, json!({"uri": g1}), &[]).await;
        assert_eq!(
            v.as_array().map(|a| a.len()),
            Some(2),
            "own->g1 and g1->g2 remain: {v}"
        );
        std::env::remove_var("DM_DATA_DIR");
    }

    fn id(
        scope_read: Option<Vec<String>>,
        scope_write: Option<&str>,
        adapter: bool,
    ) -> crate::iam::Identity {
        crate::iam::Identity {
            tenant: Some("t".into()),
            is_admin: false,
            agent: None,
            scope_read,
            scope_write: scope_write.map(str::to_string),
            adapter,
            no_global: false,
            parent_hash: None,
        }
    }

    fn hdrs(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, v.parse().unwrap());
        }
        h
    }

    #[test]
    fn scope_binding_applies_the_explicit_write_scope_policy_to_unbound_tokens_only() {
        let b = |w: Option<&str>, r: Option<Vec<&str>>, missing: bool| ScopeBinding {
            write: w.map(str::to_string),
            read: r.map(|v| v.into_iter().map(str::to_string).collect()),
            write_refusal: missing.then(|| crate::tools::EXPLICIT_WRITE_SCOPE_REQUIRED.to_string()),
        };
        let full = id(None, None, false);
        // no policy, no header: global writer, full tenant - the pre-scope server
        assert_eq!(
            scope_binding(&full, &hdrs(&[]), false),
            b(Some(""), None, false)
        );
        // policy, no header: writes refused with the policy reason, reads unchanged
        assert_eq!(scope_binding(&full, &hdrs(&[]), true), b(None, None, true));
        // the header names the scope, with or without the policy; X-DM-Scopes stays ignored
        for policy in [false, true] {
            assert_eq!(
                scope_binding(&full, &hdrs(&[("x-dm-write-scope", "")]), policy),
                b(Some(""), None, false)
            );
            let h = hdrs(&[
                ("x-dm-write-scope", " room:x "),
                ("x-dm-scopes", "user:bob"),
            ]);
            assert_eq!(
                scope_binding(&full, &h, policy),
                b(Some("room:x"), None, false)
            );
        }
        // scope-bound tokens are untouched by the policy (they never write global by default)
        let bridge = id(None, None, true);
        assert_eq!(
            scope_binding(&bridge, &hdrs(&[]), true),
            b(None, Some(vec![]), false),
            "adapter without header: read-only, old reason"
        );
        let h = hdrs(&[("x-dm-scopes", "room:a"), ("x-dm-write-scope", "room:a")]);
        assert_eq!(
            scope_binding(&bridge, &h, true),
            b(Some("room:a"), Some(vec!["room:a"]), false)
        );
        let alice = id(Some(vec!["user:alice".into()]), Some("user:alice"), false);
        let h = hdrs(&[("x-dm-write-scope", "")]);
        assert_eq!(
            scope_binding(&alice, &h, true),
            b(Some("user:alice"), Some(vec!["user:alice"]), false),
            "static grants: header ignored"
        );
    }

    /// A header value the server cannot read as text (bytes >= 0x80 pass HeaderValue but not
    /// to_str()).
    fn raw_hdr(name: &'static str, bytes: &[u8]) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(name, axum::http::HeaderValue::from_bytes(bytes).unwrap());
        h
    }

    #[test]
    fn an_unusable_write_scope_header_never_reads_as_absent() {
        // Before: to_str() failed on `room:caf\xc3\xa9`, the header counted as absent, and a
        // full-tenant token on a non-policy tenant wrote GLOBAL (a policy tenant said "requires
        // an explicit write scope"). Now: Invalid, and the binding refuses writes.
        let bad = [
            raw_hdr("x-dm-write-scope", "room:caf\u{e9}".as_bytes()),
            hdrs(&[("x-dm-write-scope", "room:a,room:b")]),
            {
                let mut h = hdrs(&[("x-dm-write-scope", "room:a")]);
                h.append("x-dm-write-scope", "room:b".parse().unwrap());
                h
            },
        ];
        for h in &bad {
            assert_eq!(write_scope_header(h), WriteScopeHeader::Invalid, "{h:?}");
            for policy in [false, true] {
                let got = scope_binding(&id(None, None, false), h, policy);
                assert_eq!(
                    (got.write, got.read),
                    (None, None),
                    "{h:?}: no write scope, full-tenant reads"
                );
                assert_eq!(got.write_refusal.as_deref(), Some(INVALID_WRITE_SCOPE));
            }
            let got = scope_binding(&id(None, None, true), h, false);
            assert_eq!(
                (got.write, got.write_refusal.as_deref()),
                (None, Some(INVALID_WRITE_SCOPE)),
                "adapters too"
            );
        }
        assert_eq!(write_scope_header(&hdrs(&[])), WriteScopeHeader::Absent);
        assert_eq!(
            write_scope_header(&hdrs(&[("x-dm-write-scope", " room:x ")])),
            WriteScopeHeader::Named("room:x".into())
        );
        assert_eq!(
            write_scope_header(&hdrs(&[("x-dm-write-scope", "")])),
            WriteScopeHeader::Named(String::new())
        );
    }

    #[test]
    fn a_capped_adapter_writes_only_inside_its_cap() {
        let r = |v: &[&str]| Some(v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let capped = id(Some(vec!["room:a".into(), "room:b".into()]), None, true);
        // inside the cap: stamped, and the read set stays within the cap
        let h = hdrs(&[
            ("x-dm-scopes", "room:a,user:bob"),
            ("x-dm-write-scope", "room:a"),
        ]);
        let got = scope_binding(&capped, &h, false);
        assert_eq!(
            (got.write.as_deref(), got.read, got.write_refusal),
            (Some("room:a"), r(&["room:a"]), None)
        );
        // outside the cap: read-only with the reason, and the named scope is NOT readable
        // (before: write user:bob and read [room:a, user:bob] - any scope, just by naming it)
        let h = hdrs(&[("x-dm-scopes", "room:a"), ("x-dm-write-scope", "user:bob")]);
        let got = scope_binding(&capped, &h, false);
        assert_eq!((got.write, got.read), (None, r(&["room:a"])));
        assert_eq!(
            got.write_refusal.as_deref(),
            Some("write scope 'user:bob' is outside this adapter token's scope cap")
        );
        // global promotion is an uncapped adapter's job
        let h = hdrs(&[("x-dm-scopes", "room:a"), ("x-dm-write-scope", "")]);
        let got = scope_binding(&capped, &h, false);
        assert_eq!((got.write, got.read), (None, r(&["room:a"])));
        assert!(got
            .write_refusal
            .is_some_and(|m| m.contains("does not cover global writes")));
        // no header: read-only with the plain reason, as before
        let got = scope_binding(&capped, &hdrs(&[("x-dm-scopes", "room:b")]), false);
        assert_eq!(
            (got.write, got.read, got.write_refusal),
            (None, r(&["room:b"]), None)
        );
        // an uncapped adapter is unchanged: any scope, '' promotes (a read-restricted global
        // writer, which the engine bounds to the global rows)
        let open = id(None, None, true);
        let got = scope_binding(
            &open,
            &hdrs(&[("x-dm-scopes", "room:a"), ("x-dm-write-scope", "user:bob")]),
            false,
        );
        assert_eq!(
            (got.write.as_deref(), got.read),
            (Some("user:bob"), r(&["room:a", "user:bob"]))
        );
        let got = scope_binding(
            &open,
            &hdrs(&[("x-dm-scopes", "room:a"), ("x-dm-write-scope", "")]),
            false,
        );
        assert_eq!((got.write.as_deref(), got.read), (Some(""), r(&["room:a"])));
    }

    /// Scope and body of every live row whose body is `body`, straight from the tenant db.
    fn live_rows_with_body(dir: &std::path::Path, tenant: &str, body: &str) -> Vec<String> {
        let c =
            rusqlite::Connection::open(dir.join("tenants").join(format!("{tenant}.db"))).unwrap();
        let mut st = c
            .prepare(
                "SELECT scope FROM entries WHERE body=?1 AND system_to_ms IS NULL ORDER BY scope",
            )
            .unwrap();
        st.query_map([body], |r| r.get::<_, String>(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    }

    // E6 over the wire: a tenant with `require_explicit_write_scope` refuses full-token writes
    // that name no scope (400 with the policy message, nothing saved), honours '' (global) and
    // a named scope, and leaves reads, scoped tokens and other tenants alone. The policy is an
    // admin setting that applies from the next request.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn explicit_write_scope_policy_over_http() {
        let _g = env_lock();
        let (dir, iam, full, bridge) = scope_fixture("policyx");
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("a fresh data dir mints a bootstrap admin token");
        let (_t, other_full) = iam.create_tenant("policyy", "", "", None).unwrap();
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let remember = |text: &str| json!({"text": text, "namespace": "resources/notes"});
        const POLICY_MSG: &str = crate::tools::EXPLICIT_WRITE_SCOPE_REQUIRED;

        // policy off (the default): unchanged
        let (st, _) = post_as(
            &app,
            "/remember",
            &full,
            remember("zq before the policy"),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        // only the admin sets the policy
        let set = |on: bool| json!({"tenant": "PolicyX", "require_explicit_write_scope": on});
        let (st, _) = post_as(&app, "/admin/tenant_policy", &full, set(true), &[]).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, v) = post_as(&app, "/admin/tenant_policy", &admin, set(true), &[]).await;
        assert_eq!(
            (st, &v["tenant"], &v["require_explicit_write_scope"]),
            (StatusCode::OK, &json!("policyx"), &json!(true)),
            "{v}"
        );
        let (st, v) = post_as(
            &app,
            "/admin/tenant_policy",
            &admin,
            json!({"tenant": "nosuch", "require_explicit_write_scope": true}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");

        // no header: 400 with the policy message, and nothing saved
        let (st, v) = post_as(&app, "/remember", &full, remember("zq no header"), &[]).await;
        assert_eq!(
            (st, v["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some(POLICY_MSG)),
            "{v}"
        );
        assert!(live_rows_with_body(&dir, "policyx", "zq no header").is_empty());
        // '' = a deliberate global write; a named scope is stamped
        let (st, v) = post_as(
            &app,
            "/remember",
            &full,
            remember("zq explicit global"),
            &[("x-dm-write-scope", "")],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(
            live_rows_with_body(&dir, "policyx", "zq explicit global"),
            vec![""]
        );
        let (st, v) = post_as(
            &app,
            "/remember",
            &full,
            remember("zq room x note"),
            &[("x-dm-write-scope", "room:x")],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(
            live_rows_with_body(&dir, "policyx", "zq room x note"),
            vec!["room:x"]
        );
        let room_uri = v["uri"].as_str().unwrap().to_string();

        // every write route refuses the same way; reads are unchanged (full tenant, no header)
        let typed = json!({"kind": "runbook", "namespace": "resources/notes", "title": "zq typed", "body": "b"});
        for (path, body) in [
            ("/import", typed),
            ("/log_decision", json!({"title": "zq d", "decision": "x"})),
            ("/forget", json!({"uri": room_uri})),
            (
                "/invalidate",
                json!({"uri": room_uri, "valid_to": crate::entry::now_ms() + 60_000}),
            ),
            (
                "/link",
                json!({"from": room_uri, "to": room_uri, "rel": "about"}),
            ),
        ] {
            let (st, v) = post_as(&app, path, &full, body, &[]).await;
            assert_eq!(
                (st, v["error"].as_str()),
                (StatusCode::BAD_REQUEST, Some(POLICY_MSG)),
                "{path}: {v}"
            );
        }
        assert_eq!(
            live_rows_with_body(&dir, "policyx", "zq room x note"),
            vec!["room:x"],
            "nothing retracted"
        );
        let (st, v) = post_as(&app, "/history", &full, json!({"uri": room_uri}), &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            v.as_array()
                .is_some_and(|a| a.len() == 1 && a[0]["scope"] == "room:x"),
            "full-tenant read of a room row: {v}"
        );

        // MCP over HTTP: the write tool reports the refusal in-band, and works with the header
        let mcp = |text: &str| json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "remember", "arguments": {"text": text}}});
        let (st, v) = post_as(&app, "/mcp", &full, mcp("zq via mcp"), &[]).await;
        assert_eq!(
            (st, &v["result"]["isError"]),
            (StatusCode::OK, &json!(true)),
            "{v}"
        );
        assert!(
            v["result"]["content"][0]["text"]
                .as_str()
                .is_some_and(|t| t.contains(POLICY_MSG)),
            "{v}"
        );
        let (_, v) = post_as(
            &app,
            "/mcp",
            &full,
            mcp("zq via mcp"),
            &[("x-dm-write-scope", "room:x")],
        )
        .await;
        assert_eq!(v["result"]["isError"], json!(false), "{v}");
        assert_eq!(
            live_rows_with_body(&dir, "policyx", "zq via mcp"),
            vec!["room:x"]
        );

        // the adapter keeps its own rules: read-only without a header (old reason), stamped with one
        let (st, v) = post_as(&app, "/remember", &bridge, remember("zq bridge none"), &[]).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(
            v["error"]
                .as_str()
                .is_some_and(|m| m.starts_with("this identity has no write scope")),
            "{v}"
        );
        let (st, _) = post_as(
            &app,
            "/remember",
            &bridge,
            remember("zq bridge room"),
            &[("x-dm-write-scope", "room:b")],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            live_rows_with_body(&dir, "policyx", "zq bridge room"),
            vec!["room:b"]
        );

        // a non-policy tenant is unchanged: no header lands global; a named scope is honoured
        let (st, _) = post_as(
            &app,
            "/remember",
            &other_full,
            remember("zq other tenant"),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            live_rows_with_body(&dir, "policyy", "zq other tenant"),
            vec![""]
        );
        let (st, _) = post_as(
            &app,
            "/remember",
            &other_full,
            remember("zq other scoped"),
            &[("x-dm-write-scope", "room:y")],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            live_rows_with_body(&dir, "policyy", "zq other scoped"),
            vec!["room:y"]
        );

        // the admin listing shows the policy; turning it off applies to the next request
        let list = Request::builder()
            .method("GET")
            .uri("/admin/tenants")
            .header("authorization", format!("Bearer {admin}"))
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(list).await.unwrap();
        let rows: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .unwrap();
        let flag = |t: &str| {
            rows.as_array()
                .unwrap()
                .iter()
                .find(|r| r["tenant"] == t)
                .unwrap()["require_explicit_write_scope"]
                .clone()
        };
        assert_eq!(
            (flag("policyx"), flag("policyy")),
            (json!(true), json!(false)),
            "{rows}"
        );
        let (st, v) = post_as(
            &app,
            "/admin/tenant_policy",
            &admin,
            json!({"tenant": "policyx"}),
            &[],
        )
        .await;
        assert_eq!(
            (st, &v["require_explicit_write_scope"]),
            (StatusCode::OK, &json!(true)),
            "read without a change: {v}"
        );
        let (st, _) = post_as(&app, "/admin/tenant_policy", &admin, set(false), &[]).await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = post_as(
            &app,
            "/remember",
            &full,
            remember("zq after the policy"),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            live_rows_with_body(&dir, "policyx", "zq after the policy"),
            vec![""]
        );
        std::env::remove_var("DM_DATA_DIR");
    }

    /// Every row (live or closed) stored under `uri`, as (scope, importance, created_ms).
    fn rows_on_disk(dir: &std::path::Path, tenant: &str, uri: &str) -> Vec<(String, i64, i64)> {
        let c =
            rusqlite::Connection::open(dir.join("tenants").join(format!("{tenant}.db"))).unwrap();
        let mut st = c
            .prepare("SELECT scope, importance, created_ms FROM entries WHERE uri=?1 ORDER BY id")
            .unwrap();
        st.query_map([uri], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    }

    // E7 over the wire: the /import migration form (created_ms / importance) goes through the
    // scope and namespace guards. Before, it ignored the write scope and landed GLOBAL, which
    // let an adapter plant a high-importance rule for every room.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn import_migration_form_goes_through_the_guards_over_http() {
        let _g = env_lock();
        let (dir, iam, full, bridge) = scope_fixture("importx");
        let alice = iam
            .mint_scoped_token(
                "importx",
                "alice",
                None,
                &["user:alice".to_string()],
                Some("user:alice"),
                false,
                false,
                false,
            )
            .unwrap();
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let room_a = [("x-dm-scopes", "room:a"), ("x-dm-write-scope", "room:a")];
        let imp = |kind: &str, ns: &str, title: &str, extra: serde_json::Value| {
            let mut b = json!({"kind": kind, "namespace": ns, "title": title, "body": "b"});
            for (k, v) in extra.as_object().unwrap() {
                b[k] = v.clone();
            }
            b
        };
        let uri = |ns: &str, kind: Kind, title: &str| crate::entry::make_uri(ns, kind, title);
        use crate::entry::Kind;
        let t0: i64 = 1_600_000_000_000;

        // adapter as room a, importance above the kind default: 400, and never global
        let (st, v) = post_as(
            &app,
            "/import",
            &bridge,
            imp(
                "chunk",
                "resources/docs",
                "zi raised",
                json!({"importance": 50}),
            ),
            &room_a,
        )
        .await;
        assert_eq!(
            (st, v["error"].as_str()),
            (
                StatusCode::BAD_REQUEST,
                Some("importance is set by the operator")
            ),
            "{v}"
        );
        let (st, _) = post_as(
            &app,
            "/import",
            &bridge,
            imp(
                "protocol",
                "agent/protocol",
                "zi rule",
                json!({"importance": 99}),
            ),
            &room_a,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(rows_on_disk(
            &dir,
            "importx",
            &uri("resources/docs", Kind::Chunk, "zi raised")
        )
        .is_empty());
        assert!(rows_on_disk(
            &dir,
            "importx",
            &uri("agent/protocol", Kind::Protocol, "zi rule")
        )
        .is_empty());
        // at or below the default: lands in room a (the ignored-scope bug put it in global)
        let (st, v) = post_as(
            &app,
            "/import",
            &bridge,
            imp(
                "memory",
                "resources/notes",
                "zi low",
                json!({"importance": 50}),
            ),
            &room_a,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(
            rows_on_disk(
                &dir,
                "importx",
                &uri("resources/notes", Kind::Memory, "zi low")
            )
            .iter()
            .map(|r| (r.0.as_str(), r.1))
            .collect::<Vec<_>>(),
            vec![("room:a", 50)]
        );

        // adapter with no write scope plus created_ms: 400, nothing saved
        let (st, v) = post_as(
            &app,
            "/import",
            &bridge,
            imp(
                "memory",
                "resources/notes",
                "zi old",
                json!({"created_ms": t0}),
            ),
            &[("x-dm-scopes", "room:a")],
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(rows_on_disk(
            &dir,
            "importx",
            &uri("resources/notes", Kind::Memory, "zi old")
        )
        .is_empty());
        // with a write scope, backdating is still the operator's
        let (st, v) = post_as(
            &app,
            "/import",
            &bridge,
            imp(
                "memory",
                "resources/notes",
                "zi old",
                json!({"created_ms": t0}),
            ),
            &room_a,
        )
        .await;
        assert_eq!(
            (st, v["error"].as_str()),
            (
                StatusCode::BAD_REQUEST,
                Some("created_ms is set by the operator")
            ),
            "{v}"
        );
        let (st, _) = post_as(
            &app,
            "/import",
            &alice,
            imp(
                "memory",
                "resources/notes",
                "zi old",
                json!({"created_ms": t0}),
            ),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "a plain scoped token too");
        assert!(rows_on_disk(
            &dir,
            "importx",
            &uri("resources/notes", Kind::Memory, "zi old")
        )
        .is_empty());
        // a scoped identity importing into another agent's tree via created_ms: 400
        let (st, _) = post_as(
            &app,
            "/import",
            &bridge,
            imp(
                "persona",
                "agents/analyst",
                "zi planted",
                json!({"created_ms": t0}),
            ),
            &room_a,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _) = post_as(
            &app,
            "/import",
            &alice,
            imp(
                "persona",
                "agents/analyst",
                "zi planted",
                json!({"created_ms": t0, "importance": 95}),
            ),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(rows_on_disk(
            &dir,
            "importx",
            &uri("agents/analyst", Kind::Persona, "zi planted")
        )
        .is_empty());

        // the full-tenant token is unchanged: the migration keeps created_ms and importance
        let (st, v) = post_as(
            &app,
            "/import",
            &full,
            imp(
                "protocol",
                "agent/protocol",
                "zi migrated",
                json!({"created_ms": t0, "importance": 99}),
            ),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(
            rows_on_disk(
                &dir,
                "importx",
                &uri("agent/protocol", Kind::Protocol, "zi migrated")
            ),
            vec![(String::new(), 99, t0)]
        );
        std::env::remove_var("DM_DATA_DIR");
    }

    // E7 with E6 on: the full-tenant migration import needs the explicit header too.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn import_migration_form_needs_the_explicit_write_scope_on_a_policy_tenant() {
        let _g = env_lock();
        let (dir, iam, full, bridge) = scope_fixture("importp");
        iam.set_requires_explicit_write_scope("importp", true)
            .unwrap();
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let t0: i64 = 1_600_000_000_000;
        let body = json!({"kind": "memory", "namespace": "resources/notes", "title": "zp migrated", "body": "b", "created_ms": t0, "importance": 80});
        let u =
            crate::entry::make_uri("resources/notes", crate::entry::Kind::Memory, "zp migrated");
        let (st, v) = post_as(&app, "/import", &full, body.clone(), &[]).await;
        assert_eq!(
            (st, v["error"].as_str()),
            (
                StatusCode::BAD_REQUEST,
                Some(crate::tools::EXPLICIT_WRITE_SCOPE_REQUIRED)
            ),
            "{v}"
        );
        assert!(rows_on_disk(&dir, "importp", &u).is_empty());
        let (st, v) = post_as(
            &app,
            "/import",
            &full,
            body.clone(),
            &[("x-dm-write-scope", "")],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(
            rows_on_disk(&dir, "importp", &u),
            vec![(String::new(), 80, t0)],
            "'' named: the migration as before"
        );
        // a full-tenant token that names a room writes AS that room, and keeps the operator
        // levers there (0.3.8; 0.3.7 refused them)
        let (st, v) = post_as(
            &app,
            "/import",
            &full,
            body,
            &[("x-dm-write-scope", "room:x")],
        )
        .await;
        assert_eq!(
            (st, v["scope"].as_str()),
            (StatusCode::OK, Some("room:x")),
            "{v}"
        );
        assert_eq!(
            rows_on_disk(&dir, "importp", &u),
            vec![(String::new(), 80, t0), ("room:x".to_string(), 80, t0)]
        );
        let backdated = json!({"kind": "memory", "namespace": "resources/notes", "title": "zp room", "body": "b", "created_ms": t0});
        let room = crate::entry::make_uri("resources/notes", crate::entry::Kind::Memory, "zp room");
        // an adapter writing as the room still may not backdate
        let (st, v) = post_as(
            &app,
            "/import",
            &bridge,
            backdated.clone(),
            &[("x-dm-scopes", "room:x"), ("x-dm-write-scope", "room:x")],
        )
        .await;
        assert_eq!(
            (st, v["error"].as_str()),
            (
                StatusCode::BAD_REQUEST,
                Some("created_ms is set by the operator")
            ),
            "{v}"
        );
        assert!(rows_on_disk(&dir, "importp", &room).is_empty());
        let (st, v) = post_as(
            &app,
            "/import",
            &full,
            backdated,
            &[("x-dm-write-scope", "room:x")],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(
            rows_on_disk(&dir, "importp", &room),
            vec![("room:x".to_string(), 60, t0)]
        );
        std::env::remove_var("DM_DATA_DIR");
    }

    // The operator's import into a named scope: a scope-unbound full-tenant token that names a
    // room in `X-DM-Write-Scope` (`dmem --scope room:a migrate`) keeps both migration levers,
    // and the row is stamped with exactly that room. The same token could already write the
    // record global, which reaches further. Scope-bound tokens and adapters writing as the
    // room are refused as before, and nothing else widens: the `agents/` tree stays closed to
    // a room writer.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn operator_import_keeps_the_migration_levers_in_a_named_scope_over_http() {
        let _g = env_lock();
        let (dir, iam, full, bridge) = scope_fixture("importo");
        let alice = iam
            .mint_scoped_token(
                "importo",
                "alice",
                None,
                &["room:a".to_string()],
                Some("room:a"),
                false,
                false,
                false,
            )
            .unwrap();
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        use crate::entry::Kind;
        let imp = |kind: &str, ns: &str, title: &str, extra: serde_json::Value| {
            let mut b = json!({"kind": kind, "namespace": ns, "title": title, "body": "b"});
            for (k, v) in extra.as_object().unwrap() {
                b[k] = v.clone();
            }
            b
        };
        let uri = |kind: Kind, title: &str| crate::entry::make_uri("resources/notes", kind, title);
        let valid_from = |u: &str| -> i64 {
            let c = rusqlite::Connection::open(dir.join("tenants").join("importo.db")).unwrap();
            c.query_row("SELECT valid_from_ms FROM entries WHERE uri=?1", [u], |r| {
                r.get(0)
            })
            .unwrap()
        };
        let t0: i64 = 1_600_000_000_000;
        let room_a = [("x-dm-write-scope", "room:a")];

        // backdated into room a: the row is room a's, with the original creation and valid time
        let (st, v) = post_as(
            &app,
            "/import",
            &full,
            imp(
                "memory",
                "resources/notes",
                "zo dated",
                json!({"created_ms": t0}),
            ),
            &room_a,
        )
        .await;
        assert_eq!(
            (st, v["scope"].as_str()),
            (StatusCode::OK, Some("room:a")),
            "{v}"
        );
        let dated = uri(Kind::Memory, "zo dated");
        assert_eq!(
            rows_on_disk(&dir, "importo", &dated),
            vec![("room:a".to_string(), 60, t0)]
        );
        assert_eq!(valid_from(&dated), t0);
        // importance above the kind default: kept
        let (st, v) = post_as(
            &app,
            "/import",
            &full,
            imp(
                "memory",
                "resources/notes",
                "zo raised",
                json!({"importance": 95}),
            ),
            &room_a,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let raised = rows_on_disk(&dir, "importo", &uri(Kind::Memory, "zo raised"));
        assert_eq!(
            raised
                .iter()
                .map(|r| (r.0.as_str(), r.1))
                .collect::<Vec<_>>(),
            vec![("room:a", 95)]
        );
        // both levers at once
        let (st, v) = post_as(
            &app,
            "/import",
            &full,
            imp(
                "memory",
                "resources/notes",
                "zo both",
                json!({"created_ms": t0, "importance": 90}),
            ),
            &room_a,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(
            rows_on_disk(&dir, "importo", &uri(Kind::Memory, "zo both")),
            vec![("room:a".to_string(), 90, t0)]
        );

        // a scope-bound token writing room a, and an adapter asserting room a: still refused
        let adapter = [("x-dm-scopes", "room:a"), ("x-dm-write-scope", "room:a")];
        for (who, tok, hdrs) in [
            ("scoped token", &alice, &[][..]),
            ("adapter", &bridge, &adapter[..]),
        ] {
            let raised = format!("zo {who} raised");
            let (st, v) = post_as(
                &app,
                "/import",
                tok,
                imp(
                    "memory",
                    "resources/notes",
                    &raised,
                    json!({"importance": 95}),
                ),
                hdrs,
            )
            .await;
            assert_eq!(
                (st, v["error"].as_str()),
                (
                    StatusCode::BAD_REQUEST,
                    Some("importance is set by the operator")
                ),
                "{who}: {v}"
            );
            let dated = format!("zo {who} dated");
            let (st, v) = post_as(
                &app,
                "/import",
                tok,
                imp(
                    "memory",
                    "resources/notes",
                    &dated,
                    json!({"created_ms": t0}),
                ),
                hdrs,
            )
            .await;
            assert_eq!(
                (st, v["error"].as_str()),
                (
                    StatusCode::BAD_REQUEST,
                    Some("created_ms is set by the operator")
                ),
                "{who}: {v}"
            );
            assert!(
                rows_on_disk(&dir, "importo", &uri(Kind::Memory, &raised)).is_empty(),
                "{who}"
            );
            assert!(
                rows_on_disk(&dir, "importo", &uri(Kind::Memory, &dated)).is_empty(),
                "{who}"
            );
        }

        // only the E7 levers widen: the operator writing as a room stays out of the agents/ tree
        let (st, v) = post_as(
            &app,
            "/import",
            &full,
            imp(
                "persona",
                "agents/analyst",
                "zo planted",
                json!({"created_ms": t0}),
            ),
            &room_a,
        )
        .await;
        assert_eq!(
            (st, v["error"].as_str()),
            (
                StatusCode::BAD_REQUEST,
                Some("scoped identities cannot write into the agents/ tree")
            ),
            "{v}"
        );
        assert!(rows_on_disk(
            &dir,
            "importo",
            &crate::entry::make_uri("agents/analyst", Kind::Persona, "zo planted")
        )
        .is_empty());

        // the full-tenant token writing global ('' named, or no header): unchanged
        for (title, hdrs) in [
            ("zo global named", &[("x-dm-write-scope", "")][..]),
            ("zo global default", &[][..]),
        ] {
            let (st, v) = post_as(
                &app,
                "/import",
                &full,
                imp(
                    "protocol",
                    "agent/protocol",
                    title,
                    json!({"created_ms": t0, "importance": 99}),
                ),
                hdrs,
            )
            .await;
            assert_eq!(
                (st, v["scope"].as_str()),
                (StatusCode::OK, Some("")),
                "{title}: {v}"
            );
            let u = crate::entry::make_uri("agent/protocol", Kind::Protocol, title);
            assert_eq!(
                rows_on_disk(&dir, "importo", &u),
                vec![(String::new(), 99, t0)],
                "{title}"
            );
        }
        std::env::remove_var("DM_DATA_DIR");
    }

    // E6 end to end over TCP: the remote client's write scope (`--scope` / DM_WRITE_SCOPE)
    // travels as X-DM-Write-Scope and satisfies the tenant policy; without it the client
    // surfaces the server's 400 and its message.
    #[cfg(feature = "client")]
    #[test]
    fn remote_client_write_scope_satisfies_the_policy_end_to_end() {
        let _g = env_lock();
        let (dir, iam, full, _bridge) = scope_fixture("policyc");
        iam.set_requires_explicit_write_scope("policyc", true)
            .unwrap();
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let server = std::thread::spawn(move || {
            rt.block_on(async move {
                let l = tokio::net::TcpListener::from_std(listener).unwrap();
                axum::serve(l, app)
                    .with_graceful_shutdown(async move {
                        let _ = tokio::task::spawn_blocking(move || stop_rx.recv()).await;
                    })
                    .await
                    .unwrap();
            })
        });
        let link = crate::config::ServerLink {
            url: format!("http://{addr}"),
            token: full,
            insecure: false,
            ca_cert: None,
            client_cert: None,
            client_key: None,
        };
        let client = |ws: Option<&str>| {
            crate::client::RemoteClient::new(&link)
                .unwrap()
                .with_write_scope(ws.map(str::to_string))
                .unwrap()
        };

        let e = client(None)
            .remember("zq client unscoped", "resources/notes", None, None)
            .expect_err("policy refuses");
        let msg = format!("{e:#}");
        assert!(
            msg.contains("400") && msg.contains(crate::tools::EXPLICIT_WRITE_SCOPE_REQUIRED),
            "{msg}"
        );
        client(Some("room:x"))
            .remember("zq client room", "resources/notes", None, None)
            .unwrap();
        client(Some(""))
            .remember("zq client global", "resources/notes", None, None)
            .unwrap();
        // reads carry the header too and stay full-tenant
        let rows = client(Some("room:x")).recent(50).unwrap();
        assert!(
            rows.iter().any(|h| h.scope.is_empty()) && rows.iter().any(|h| h.scope == "room:x"),
            "{rows:?}"
        );
        let _ = stop_tx.send(());
        server.join().unwrap();
        assert!(live_rows_with_body(&dir, "policyc", "zq client unscoped").is_empty());
        assert_eq!(
            live_rows_with_body(&dir, "policyc", "zq client room"),
            vec!["room:x"]
        );
        assert_eq!(
            live_rows_with_body(&dir, "policyc", "zq client global"),
            vec![""]
        );
        std::env::remove_var("DM_DATA_DIR");
    }

    // A read-restricted GLOBAL writer over the wire, in both forms: an adapter promoting with
    // `X-DM-Write-Scope: ''` while asserting a restricted `X-DM-Scopes`, and a plain token
    // minted with a '' write scope. Before, the engine took either for a full-tenant writer:
    // it retracted and cut records it cannot read, planted operator-importance and backdated
    // records, and wrote into an agent's persona tree.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn read_restricted_global_writers_are_bounded_over_http() {
        let _g = env_lock();
        let (dir, iam, full, bridge) = scope_fixture("rgwx");
        let alice_g = iam
            .mint_scoped_token(
                "rgwx",
                "alice-global",
                None,
                &["user:alice".to_string()],
                Some(""),
                false,
                false,
                false,
            )
            .unwrap();
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let rec = |title: &str, body: &str| json!({"kind": "runbook", "namespace": "resources/workspace", "title": title, "body": body});
        let room_b = [("x-dm-scopes", "room:b"), ("x-dm-write-scope", "room:b")];
        let bob = [
            ("x-dm-scopes", "user:bob"),
            ("x-dm-write-scope", "user:bob"),
        ];
        let (_, v) = post_as(
            &app,
            "/import",
            &bridge,
            rec("zr hidden", "room b salary review"),
            &room_b,
        )
        .await;
        let hidden = v["uri"].as_str().unwrap().to_string();
        post_as(
            &app,
            "/import",
            &bridge,
            rec("zr hidden", "bob salary review"),
            &bob,
        )
        .await;
        let (_, v) = post_as(&app, "/import", &bridge, rec("zr b one", "b1"), &room_b).await;
        let b1 = v["uri"].as_str().unwrap().to_string();
        let (_, v) = post_as(&app, "/import", &bridge, rec("zr b two", "b2"), &room_b).await;
        let b2 = v["uri"].as_str().unwrap().to_string();
        let (st, _) = post_as(
            &app,
            "/link",
            &full,
            json!({"from": b1, "to": b2, "rel": "about"}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let t0: i64 = 1_600_000_000_000;

        let promote = [("x-dm-scopes", "room:a"), ("x-dm-write-scope", "")];
        for (who, tok, hdrs) in [
            ("adapter", &bridge, &promote[..]),
            ("token", &alice_g, &[][..]),
        ] {
            let (st, v) = post_as(&app, "/forget", tok, json!({"uri": hidden}), hdrs).await;
            assert_eq!(
                (st, v["error"].as_str()),
                (
                    StatusCode::BAD_REQUEST,
                    Some("record not found in this identity's write scope")
                ),
                "{who}: {v}"
            );
            let (st, _) = post_as(
                &app,
                "/invalidate",
                tok,
                json!({"uri": hidden, "valid_to": crate::entry::now_ms() + 60_000}),
                hdrs,
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{who}");
            for path in ["/unlink", "/link"] {
                let (st, v) = post_as(
                    &app,
                    path,
                    tok,
                    json!({"from": b1, "to": b2, "rel": "about"}),
                    hdrs,
                )
                .await;
                assert_eq!(st, StatusCode::BAD_REQUEST, "{who} {path}: {v}");
            }
            let planted = json!({"kind": "protocol", "namespace": "agent/protocol", "title": "zr planted", "body": "b", "importance": 99});
            let (st, v) = post_as(&app, "/import", tok, planted, hdrs).await;
            assert_eq!(
                (st, v["error"].as_str()),
                (
                    StatusCode::BAD_REQUEST,
                    Some("importance is set by the operator")
                ),
                "{who}"
            );
            let old = json!({"kind": "memory", "namespace": "resources/notes", "title": "zr old", "body": "b", "created_ms": t0});
            let (st, v) = post_as(&app, "/import", tok, old, hdrs).await;
            assert_eq!(
                (st, v["error"].as_str()),
                (
                    StatusCode::BAD_REQUEST,
                    Some("created_ms is set by the operator")
                ),
                "{who}"
            );
            let persona = json!({"kind": "persona", "namespace": "agents/analyst", "title": "zr analyst persona", "body": "I am the analyst"});
            let (st, v) = post_as(&app, "/import", tok, persona, hdrs).await;
            assert_eq!(
                (st, v["error"].as_str()),
                (
                    StatusCode::BAD_REQUEST,
                    Some("scoped identities cannot write into the agents/ tree")
                ),
                "{who}"
            );
            // what it may do: save global (the promotion path), and the reply says so
            let (st, v) = post_as(
                &app,
                "/remember",
                tok,
                json!({"text": format!("zr promoted by {who}")}),
                hdrs,
            )
            .await;
            assert_eq!(
                (st, v["scope"].as_str()),
                (StatusCode::OK, Some("")),
                "{who}: {v}"
            );
            assert_eq!(
                live_rows_with_body(&dir, "rgwx", &format!("zr promoted by {who}")),
                vec![""]
            );
        }
        assert_eq!(
            live_scopes_on_disk(&dir, "rgwx", &hidden),
            vec!["room:b", "user:bob"],
            "nothing retracted"
        );
        let (_, v) = post_as(&app, "/edges", &full, json!({"uri": b1}), &[]).await;
        assert_eq!(
            v.as_array().map(|a| a.len()),
            Some(1),
            "the edge between room b's records stays: {v}"
        );
        for uri in [
            crate::entry::make_uri("agent/protocol", crate::entry::Kind::Protocol, "zr planted"),
            crate::entry::make_uri("resources/notes", crate::entry::Kind::Memory, "zr old"),
            crate::entry::make_uri(
                "agents/analyst",
                crate::entry::Kind::Persona,
                "zr analyst persona",
            ),
        ] {
            assert!(rows_on_disk(&dir, "rgwx", &uri).is_empty(), "{uri}");
        }
        std::env::remove_var("DM_DATA_DIR");
    }

    // A capped adapter over the wire: its token cap bounds its writes as well as its reads.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_capped_adapter_stays_inside_its_cap_over_http() {
        let _g = env_lock();
        let (dir, iam, full, _bridge) = scope_fixture("capx");
        let capped = iam
            .mint_scoped_token(
                "capx",
                "capped",
                None,
                &["room:a".to_string()],
                None,
                true,
                false,
                false,
            )
            .unwrap();
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let (st, _) = post_as(
            &app,
            "/remember",
            &full,
            json!({"text": "zc bob private salary"}),
            &[("x-dm-write-scope", "user:bob")],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let as_bob = [("x-dm-scopes", "room:a"), ("x-dm-write-scope", "user:bob")];
        let (st, v) = post_as(
            &app,
            "/remember",
            &capped,
            json!({"text": "zc planted in bob"}),
            &as_bob,
        )
        .await;
        assert_eq!(
            (st, v["error"].as_str()),
            (
                StatusCode::BAD_REQUEST,
                Some("write scope 'user:bob' is outside this adapter token's scope cap")
            ),
            "{v}"
        );
        assert!(live_rows_with_body(&dir, "capx", "zc planted in bob").is_empty());
        let (st, v) = post_as(
            &app,
            "/recall",
            &capped,
            json!({"query": "zc bob private salary", "limit": 10}),
            &as_bob,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            v.as_array()
                .is_some_and(|a| a.iter().all(|h| h["scope"] != "user:bob")),
            "naming user:bob does not make it readable: {v}"
        );
        let (st, v) = post_as(
            &app,
            "/remember",
            &capped,
            json!({"text": "zc promoted"}),
            &[("x-dm-scopes", "room:a"), ("x-dm-write-scope", "")],
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(
            v["error"]
                .as_str()
                .is_some_and(|m| m.contains("global writes")),
            "{v}"
        );
        let (st, v) = post_as(
            &app,
            "/remember",
            &capped,
            json!({"text": "zc room a note"}),
            &[("x-dm-scopes", "room:a"), ("x-dm-write-scope", "room:a")],
        )
        .await;
        assert_eq!(
            (st, v["scope"].as_str()),
            (StatusCode::OK, Some("room:a")),
            "{v}"
        );
        std::env::remove_var("DM_DATA_DIR");
    }

    // An X-DM-Write-Scope the server cannot use answers 400 on every route and token type, and
    // never falls back to the token's default scope (global for a full-tenant token).
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn an_unusable_write_scope_header_is_refused_over_http() {
        let _g = env_lock();
        let (dir, iam, full, bridge) = scope_fixture("badhdr");
        let (_t, policy_full) = iam.create_tenant("badhdp", "", "", None).unwrap();
        iam.set_requires_explicit_write_scope("badhdp", true)
            .unwrap();
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        // a valid header opens both tenants, so the refusals below are checked on disk
        for tok in [&full, &policy_full] {
            let (st, _) = post_as(
                &app,
                "/remember",
                tok,
                json!({"text": "zb valid note"}),
                &[("x-dm-write-scope", "room:ok")],
            )
            .await;
            assert_eq!(st, StatusCode::OK);
        }
        for value in ["room:caf\u{e9}", "room:a,room:b"] {
            for (path, body) in [
                ("/remember", json!({"text": "zb cafe note"})),
                ("/recall", json!({"query": "zb cafe"})),
            ] {
                let (st, v) =
                    post_as(&app, path, &full, body, &[("x-dm-write-scope", value)]).await;
                assert_eq!(
                    (st, v["error"].as_str()),
                    (StatusCode::BAD_REQUEST, Some(INVALID_WRITE_SCOPE)),
                    "{value:?} {path}: {v}"
                );
            }
            let (st, v) = post_as(
                &app,
                "/remember",
                &policy_full,
                json!({"text": "zb cafe note"}),
                &[("x-dm-write-scope", value)],
            )
            .await;
            assert_eq!(
                (st, v["error"].as_str()),
                (StatusCode::BAD_REQUEST, Some(INVALID_WRITE_SCOPE)),
                "not the policy message: {v}"
            );
            let (st, _) = post_as(
                &app,
                "/remember",
                &bridge,
                json!({"text": "zb cafe note"}),
                &[("x-dm-scopes", "room:a"), ("x-dm-write-scope", value)],
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST);
        }
        assert!(
            live_rows_with_body(&dir, "badhdr", "zb cafe note").is_empty(),
            "never stored global"
        );
        assert!(live_rows_with_body(&dir, "badhdp", "zb cafe note").is_empty());
        std::env::remove_var("DM_DATA_DIR");
    }

    // Batch graph maintenance is full-tenant only on every surface: MCP's reindex_links used to
    // run for any token (an adapter, a read-only one, a full token on a policy tenant that
    // named no scope) and wire records of other audiences together.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn reindex_is_full_tenant_only_over_mcp_and_rest() {
        let _g = env_lock();
        let (_dir, iam, full, bridge) = scope_fixture("reidx");
        iam.set_requires_explicit_write_scope("reidx", true)
            .unwrap();
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let global = [("x-dm-write-scope", "")];
        let (_, v) = post_as(
            &app,
            "/remember",
            &full,
            json!({"text": "zk target note"}),
            &global,
        )
        .await;
        let target = v["uri"].as_str().unwrap().to_string();
        post_as(
            &app,
            "/remember",
            &full,
            json!({"text": "zk room b links [[zk target note]]"}),
            &[("x-dm-write-scope", "room:b")],
        )
        .await;
        let mcp = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "reindex_links", "arguments": {}}});
        let tool_text = |v: &serde_json::Value| {
            v["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or("")
                .to_string()
        };
        let edges = |app: Router, full: String, target: String| async move {
            post_as(&app, "/edges", &full, json!({"uri": target}), &[])
                .await
                .1
                .as_array()
                .map(|a| a.len())
                .unwrap_or(0)
        };
        for (tok, hdrs, reason) in [
            (
                &bridge,
                &[("x-dm-scopes", "room:a"), ("x-dm-write-scope", "room:a")][..],
                "batch graph maintenance needs a full-tenant token writing global",
            ),
            (
                &bridge,
                &[("x-dm-scopes", "room:a"), ("x-dm-write-scope", "")][..],
                "batch graph maintenance needs a full-tenant token writing global",
            ),
            (&bridge, &[][..], "this identity has no write scope"),
            (&full, &[][..], crate::tools::EXPLICIT_WRITE_SCOPE_REQUIRED),
        ] {
            let (st, v) = post_as(&app, "/mcp", tok, mcp.clone(), hdrs).await;
            assert_eq!(
                (st, &v["result"]["isError"]),
                (StatusCode::OK, &json!(true)),
                "{v}"
            );
            assert!(tool_text(&v).contains(reason), "{v}");
        }
        assert_eq!(
            edges(app.clone(), full.clone(), target.clone()).await,
            1,
            "the refused calls wrote nothing: the one edge is the one the save derived"
        );
        let (st, v) = post_as(&app, "/reindex_links", &full, json!({}), &[]).await;
        assert_eq!(
            (st, v["error"].as_str()),
            (
                StatusCode::BAD_REQUEST,
                Some(crate::tools::EXPLICIT_WRITE_SCOPE_REQUIRED)
            ),
            "{v}"
        );
        let (st, _) = post_as(
            &app,
            "/reindex_links",
            &bridge,
            json!({}),
            &[("x-dm-scopes", "room:a"), ("x-dm-write-scope", "")],
        )
        .await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "REST still refuses scope-bound tokens up front"
        );
        // a full-tenant token writing global ('' named on this policy tenant) runs it
        let (st, v) = post_as(&app, "/mcp", &full, mcp.clone(), &global).await;
        assert_eq!(
            (st, &v["result"]["isError"]),
            (StatusCode::OK, &json!(false)),
            "{v}"
        );
        assert_eq!(edges(app.clone(), full.clone(), target.clone()).await, 1);
        let (st, _) = post_as(&app, "/reindex_links", &full, json!({}), &global).await;
        assert_eq!(st, StatusCode::OK);
        std::env::remove_var("DM_DATA_DIR");
    }

    // The vector-slot migration runs at start-up for every tenant that needs it, caching the
    // migrated handle; a tenant whose first open is still running holds up only itself.
    #[cfg(feature = "zvec")]
    #[test]
    fn pending_vector_indexes_migrate_at_start_up_and_block_only_their_own_tenant() {
        use crate::embedder::Embedder;
        use crate::store::MemoryStore;
        let _g = env_lock();
        let dir = crate::testutil::tmp_dir("migr");
        std::env::set_var("DM_DATA_DIR", dir.path());
        // a 0.3.6-format tenant: a room row after a global row under one uri, and ONE vector for
        // the uri under the bare key, holding the room's text
        let vdir = crate::config::vector_dir("migr").unwrap();
        let uri = crate::entry::make_uri(
            "resources/workspace",
            crate::entry::Kind::Runbook,
            "zm shared",
        );
        {
            let s =
                crate::sqlite::SqliteStore::open(&crate::config::db_path("migr").unwrap()).unwrap();
            let mut e = crate::entry::Entry::new_now(
                uri.clone(),
                crate::entry::Kind::Runbook,
                "resources/workspace".into(),
                "zm shared".into(),
                "operator steps".into(),
                vec![],
                60,
                uri.clone(),
            );
            s.put(&e).unwrap();
            e.scope = "room:a".into();
            e.body = "room draft".into();
            s.put(&e).unwrap();
            let idx = crate::zvec_index::ZvecIndex::open(&vdir).unwrap();
            idx.upsert_chunks(
                &uri,
                "",
                &crate::embedder::HashEmbedder::new().embed_chunks("room draft"),
            )
            .unwrap();
        }
        // a tenant with no vector index yet is not pending
        crate::sqlite::SqliteStore::open(&crate::config::db_path("fresh").unwrap()).unwrap();
        assert_eq!(
            crate::tools::tenants_pending_slot_migration().unwrap(),
            vec!["migr".to_string()]
        );

        let st = app_state(Arc::new(BearerAuth::from_env().unwrap()), None);
        migrate_pending_vector_indexes(&st);
        assert!(
            crate::tools::tenants_pending_slot_migration()
                .unwrap()
                .is_empty(),
            "migrated, marker written"
        );
        let cached = st
            .slot_for("migr")
            .lock()
            .unwrap()
            .clone()
            .expect("the start-up pass cached the handle");
        assert!(
            Arc::ptr_eq(&cached, &st.memory_for("migr").unwrap()),
            "the first request reuses it: no second open"
        );

        // a tenant whose first open is under way (its slot is held) does not hold up another
        let busy = st.slot_for("busy");
        let held = busy.lock().unwrap();
        let st2 = st.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(st2.memory_for("other").is_ok());
        });
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(60)),
            Ok(true),
            "another tenant opens meanwhile"
        );
        drop(held);
        assert!(st.memory_for("busy").is_ok());
        std::env::remove_var("DM_DATA_DIR");
    }

    // GET /capabilities: what the server supports, for the token that asks (401 without one).
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn capabilities_route_reports_write_scope_support_per_token() {
        let _g = env_lock();
        let (_dir, iam, full, bridge) = scope_fixture("capsx");
        let alice = iam
            .mint_scoped_token(
                "capsx",
                "alice",
                None,
                &["user:alice".to_string()],
                Some("user:alice"),
                false,
                false,
                false,
            )
            .unwrap();
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let get = |tok: Option<&str>| {
            let mut b = Request::builder().method("GET").uri("/capabilities");
            if let Some(t) = tok {
                b = b.header("authorization", format!("Bearer {t}"));
            }
            b.body(Body::empty()).unwrap()
        };
        let resp = app.clone().oneshot(get(None)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        for (tok, honoured) in [(&full, true), (&bridge, true), (&alice, false)] {
            let resp = app.clone().oneshot(get(Some(tok))).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let v: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(resp.into_body(), 1 << 20)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(
                (&v["write_scope"], &v["write_scope_header"]),
                (&json!(true), &json!(honoured)),
                "{v}"
            );
            assert_eq!(v["quiet_recall"], json!(true), "{v}");
            assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
        }
        std::env::remove_var("DM_DATA_DIR");
    }

    /// Serve `app` on a free loopback port on its own runtime thread: (base url, stop, join).
    #[cfg(feature = "client")]
    fn serve_on_loopback(
        app: Router,
    ) -> (
        String,
        std::sync::mpsc::Sender<()>,
        std::thread::JoinHandle<()>,
    ) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let join = std::thread::spawn(move || {
            rt.block_on(async move {
                let l = tokio::net::TcpListener::from_std(listener).unwrap();
                axum::serve(l, app)
                    .with_graceful_shutdown(async move {
                        let _ = tokio::task::spawn_blocking(move || stop_rx.recv()).await;
                    })
                    .await
                    .unwrap();
            })
        });
        (format!("http://{addr}"), stop_tx, join)
    }

    // A 0.3.7 client against an older server: `--scope` is refused BEFORE anything is sent
    // (the old server would ignore the header and store the write globally, or retract every
    // scope's rows on a forget), and `dmem admin policy` names the version problem.
    #[cfg(feature = "client")]
    #[test]
    fn client_refuses_scoped_writes_to_a_server_older_than_0_3_7() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let writes = Arc::new(AtomicUsize::new(0));
        // the pre-0.3.7 surface: saves and forget, no /capabilities, no /admin/tenant_policy
        let w = writes.clone();
        let w2 = writes.clone();
        let old = Router::new()
            .route(
                "/remember",
                post(move || async move {
                    w.fetch_add(1, Ordering::SeqCst);
                    Json(json!({"uri": "daimon://resources/notes/memory/x"}))
                }),
            )
            .route(
                "/forget",
                post(move || async move {
                    w2.fetch_add(1, Ordering::SeqCst);
                    Json(json!({"forgotten": 2}))
                }),
            );
        let (url, stop, join) = serve_on_loopback(old);
        let link = crate::config::ServerLink {
            url,
            token: "tok-0123456789abcdef".into(),
            insecure: false,
            ca_cert: None,
            client_cert: None,
            client_key: None,
        };
        let scoped = crate::client::RemoteClient::new(&link)
            .unwrap()
            .with_write_scope(Some("room:x".into()))
            .unwrap();
        for e in [
            scoped
                .remember("a room note", "resources/notes", None, None)
                .expect_err("refused"),
            scoped
                .forget("daimon://resources/notes/memory/x")
                .expect_err("refused"),
        ] {
            assert!(format!("{e:#}").contains("older than 0.3.7"), "{e:#}");
        }
        assert_eq!(
            writes.load(Ordering::SeqCst),
            0,
            "nothing reached the old server"
        );
        // without --scope, the old server works as before
        let plain = crate::client::RemoteClient::new(&link).unwrap();
        plain
            .remember("a global note", "resources/notes", None, None)
            .unwrap();
        assert_eq!(writes.load(Ordering::SeqCst), 1);
        let e = plain
            .admin_policy("workspace", Some(true))
            .expect_err("no such route on the old server");
        assert!(
            format!("{e:#}").contains("older than 0.3.7")
                && format!("{e:#}").contains("upgrade the server"),
            "{e:#}"
        );
        let _ = stop.send(());
        join.join().unwrap();
    }

    // The save reply's scope must match `--scope`, or the client reports where the record went
    // instead of "stored" (a proxy that rewrote the header, a server that lost it).
    #[cfg(feature = "client")]
    #[test]
    fn client_reports_a_save_that_did_not_land_in_the_requested_scope() {
        let caps = || async {
            Json(json!({"version": "0.3.7", "write_scope": true, "write_scope_header": true}))
        };
        let app = Router::new()
            .route("/capabilities", get(caps))
            .route(
                "/remember",
                post(|| async {
                    Json(json!({"uri": "daimon://resources/notes/memory/x", "scope": ""}))
                }),
            )
            .route(
                "/log_lesson",
                post(|| async { Json(json!({"uri": "daimon://agent/lessons/agent_lesson/y"})) }),
            );
        let (url, stop, join) = serve_on_loopback(app);
        let link = crate::config::ServerLink {
            url,
            token: "tok-0123456789abcdef".into(),
            insecure: false,
            ca_cert: None,
            client_cert: None,
            client_key: None,
        };
        let c = crate::client::RemoteClient::new(&link)
            .unwrap()
            .with_write_scope(Some("room:x".into()))
            .unwrap();
        let e = c
            .remember("a room note", "resources/notes", None, None)
            .expect_err("landed elsewhere");
        assert!(
            format!("{e:#}").contains("in scope '', not the requested 'room:x'"),
            "{e:#}"
        );
        let e = c
            .log_lesson("t", "l", "agent/lessons")
            .expect_err("unconfirmed");
        assert!(
            format!("{e:#}").contains("did not report the scope"),
            "{e:#}"
        );
        let _ = stop.send(());
        join.join().unwrap();
    }

    // A quiet recall goes only to a server that answers one: an older server would run a full
    // recall (an embedding and a signal bump) for every edit the pre-edit hook sees.
    #[cfg(feature = "client")]
    #[test]
    fn client_sends_a_quiet_recall_only_to_a_server_that_answers_one() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        for (quiet, want_calls) in [(false, 0usize), (true, 1)] {
            let recalls = Arc::new(AtomicUsize::new(0));
            let r = recalls.clone();
            let caps = move || async move {
                Json(
                    json!({"version": if quiet { "0.5.0" } else { "0.4.0" }, "write_scope": true, "quiet_recall": quiet}),
                )
            };
            let app = Router::new().route("/capabilities", get(caps)).route(
                "/recall",
                post(move || {
                    r.fetch_add(1, Ordering::SeqCst);
                    async { Json(json!([])) }
                }),
            );
            let (url, stop, join) = serve_on_loopback(app);
            let link = crate::config::ServerLink {
                url,
                token: "tok-0123456789abcdef".into(),
                insecure: false,
                ca_cert: None,
                client_cert: None,
                client_key: None,
            };
            let c = crate::client::RemoteClient::new(&link).unwrap();
            assert!(c.recall_quiet("install", 10).unwrap().is_empty());
            assert!(c.recall_quiet("install", 10).unwrap().is_empty());
            assert_eq!(
                recalls.load(Ordering::SeqCst),
                want_calls * 2,
                "quiet_recall={quiet}"
            );
            let _ = stop.send(());
            join.join().unwrap();
        }
    }

    // Against this server: a plain scope-bound token cannot be pointed at another scope with
    // `--scope` (the server would ignore it); nothing is written.
    #[cfg(feature = "client")]
    #[test]
    fn client_refuses_scope_for_a_scope_bound_token() {
        let _g = env_lock();
        let (dir, iam, _full, _bridge) = scope_fixture("boundc");
        let alice = iam
            .mint_scoped_token(
                "boundc",
                "alice",
                None,
                &["user:alice".to_string()],
                Some("user:alice"),
                false,
                false,
                false,
            )
            .unwrap();
        let (url, stop, join) =
            serve_on_loopback(router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam)));
        let link = crate::config::ServerLink {
            url,
            token: alice,
            insecure: false,
            ca_cert: None,
            client_cert: None,
            client_key: None,
        };
        let e = crate::client::RemoteClient::new(&link)
            .unwrap()
            .with_write_scope(Some("room:x".into()))
            .unwrap()
            .remember("zq alice via scope", "resources/notes", None, None)
            .expect_err("refused");
        assert!(
            format!("{e:#}").contains("bound to its own write scope"),
            "{e:#}"
        );
        let uri = crate::client::RemoteClient::new(&link)
            .unwrap()
            .remember("zq alice plain", "resources/notes", None, None)
            .unwrap();
        assert!(uri.starts_with("daimon://"));
        let _ = stop.send(());
        join.join().unwrap();
        assert!(live_rows_with_body(&dir, "boundc", "zq alice via scope").is_empty());
        assert_eq!(
            live_rows_with_body(&dir, "boundc", "zq alice plain"),
            vec!["user:alice"]
        );
        std::env::remove_var("DM_DATA_DIR");
    }

    #[test]
    fn bearer_resolves_tenant() {
        let _g = env_lock();
        std::env::set_var("DM_TOKEN_ACME", "secret123-0123456789");
        let a = BearerAuth::from_env().unwrap();
        let id = a
            .identity_for(Some("Bearer secret123-0123456789"))
            .expect("token resolves");
        assert_eq!(id.tenant.as_deref(), Some("acme"));
        assert!(
            id.agent.is_none(),
            "plain DM_TOKEN_<TENANT> stays agent-less"
        );
        assert!(!id.is_admin);
        // case-insensitive scheme
        assert_eq!(
            a.identity_for(Some("bearer secret123-0123456789"))
                .unwrap()
                .tenant
                .as_deref(),
            Some("acme")
        );
        assert!(a.identity_for(Some("Bearer nope")).is_none());
        assert!(a.identity_for(Some("Basic secret123-0123456789")).is_none());
        assert!(a.identity_for(None).is_none());
        std::env::remove_var("DM_TOKEN_ACME");
    }

    #[test]
    fn env_token_agent_forms_parse() {
        let _g = env_lock();
        std::env::set_var("DM_TOKEN_WORKSPACE__ASSISTANT", "agtok1-0123456789abc"); // tenant + agent
        std::env::set_var("DM_TOKEN_MY_TENANT__ANALYST", "agtok2-0123456789abc"); // single underscores stay in the tenant
        std::env::set_var("DM_TOKEN_EDGE__", "agtok3-0123456789abc"); // trailing __ = agent-less
        std::env::set_var("DM_TOKEN___GHOST", "agtok4-0123456789abc"); // empty tenant = ignored
        std::env::set_var("DM_TOKEN_T2__A__B", "agtok5-0123456789abc"); // FIRST __ splits; the rest is the agent
        let a = BearerAuth::from_env().unwrap();

        let id = a
            .identity_for(Some("Bearer agtok1-0123456789abc"))
            .expect("agent token resolves");
        assert_eq!(id.tenant.as_deref(), Some("workspace"));
        assert_eq!(
            id.agent.as_deref(),
            Some("assistant"),
            "env agent label is canonicalized (lowercase)"
        );
        assert!(!id.is_admin);

        let id = a.identity_for(Some("Bearer agtok2-0123456789abc")).unwrap();
        assert_eq!(
            id.tenant.as_deref(),
            Some("my_tenant"),
            "single underscores belong to the tenant"
        );
        assert_eq!(id.agent.as_deref(), Some("analyst"));

        let id = a.identity_for(Some("Bearer agtok3-0123456789abc")).unwrap();
        assert_eq!(id.tenant.as_deref(), Some("edge"));
        assert!(id.agent.is_none(), "trailing __ means agent-less");

        assert!(
            a.identity_for(Some("Bearer agtok4-0123456789abc"))
                .is_none(),
            "empty tenant is skipped"
        );

        let id = a.identity_for(Some("Bearer agtok5-0123456789abc")).unwrap();
        assert_eq!(id.tenant.as_deref(), Some("t2"));
        assert_eq!(
            id.agent.as_deref(),
            Some("a__b"),
            "only the first __ splits"
        );

        for k in [
            "DM_TOKEN_WORKSPACE__ASSISTANT",
            "DM_TOKEN_MY_TENANT__ANALYST",
            "DM_TOKEN_EDGE__",
            "DM_TOKEN___GHOST",
            "DM_TOKEN_T2__A__B",
        ] {
            std::env::remove_var(k);
        }
    }

    #[test]
    fn duplicate_secret_to_different_tenants_fails_fast() {
        let _g = env_lock();
        std::env::set_var("DM_TOKEN_ACME", "shared-0123456789abc");
        std::env::set_var("DM_TOKEN_GLOBEX", "shared-0123456789abc");
        let r = BearerAuth::from_env();
        assert!(r.is_err(), "same secret -> two tenants must be rejected");
        std::env::remove_var("DM_TOKEN_ACME");
        std::env::remove_var("DM_TOKEN_GLOBEX");
    }

    #[test]
    fn duplicate_secret_to_different_agents_fails_fast() {
        let _g = env_lock();
        std::env::set_var("DM_TOKEN_ACME2__ASSISTANT", "shared2-0123456789ab");
        std::env::set_var("DM_TOKEN_ACME2__DEVIN", "shared2-0123456789ab");
        let r = BearerAuth::from_env();
        assert!(
            r.is_err(),
            "same secret -> same tenant but two agents must be rejected (attribution)"
        );
        std::env::remove_var("DM_TOKEN_ACME2__ASSISTANT");
        std::env::remove_var("DM_TOKEN_ACME2__DEVIN");
    }

    #[test]
    fn memory_cache_reuses_one_handle_per_tenant() {
        let _g = env_lock();
        let dir = crate::testutil::tmp_dir("cache");
        std::env::set_var("DM_DATA_DIR", dir.path());
        let st = app_state(Arc::new(BearerAuth::from_env().unwrap()), None);
        let a1 = st.memory_for("tenant_a").unwrap();
        let a2 = st.memory_for("tenant_a").unwrap();
        let b1 = st.memory_for("tenant_b").unwrap();
        assert!(
            Arc::ptr_eq(&a1, &a2),
            "same tenant must reuse the cached handle"
        );
        assert!(
            !Arc::ptr_eq(&a1, &b1),
            "different tenants must get different handles"
        );
        std::env::remove_var("DM_DATA_DIR");
    }

    #[tokio::test]
    async fn recall_route_authorizes_and_returns_hits() {
        let _g = env_lock();
        let dir = crate::testutil::tmp_dir("srv");
        std::env::set_var("DM_DATA_DIR", dir.path());
        std::env::set_var("DM_TOKEN_T1SRV", "tok1-0123456789abcde");
        // seed a record into tenant t1srv
        let m = Memory::open_tenant("t1srv").unwrap();
        m.remember(
            "the vector substrate is zvec",
            "resources/notes",
            None,
            None,
            None,
        )
        .unwrap();

        let app = router(Arc::new(BearerAuth::from_env().unwrap()), None);

        // missing token -> 401
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/recall")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"query":"vector","limit":5}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // valid token -> 200 + the seeded record
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/recall")
                    .header("content-type", "application/json")
                    .header("authorization", "Bearer tok1-0123456789abcde")
                    .body(Body::from(r#"{"query":"vector substrate","limit":5}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let s = String::from_utf8_lossy(&body);
        assert!(
            s.contains("zvec"),
            "expected the seeded record in body: {s}"
        );

        std::env::remove_var("DM_TOKEN_T1SRV");
        std::env::remove_var("DM_DATA_DIR");
    }

    // Full save->recall round-trip over the HTTP API (not just a pre-seeded store): POST /remember,
    // then POST /recall and assert the just-saved record comes back. Closes the integration gap that
    // unit tests over the in-process store do not cover.
    #[tokio::test]
    async fn remember_then_recall_round_trip_over_http() {
        let _g = env_lock();
        let dir = crate::testutil::tmp_dir("rt");
        std::env::set_var("DM_DATA_DIR", dir.path());
        std::env::set_var("DM_TOKEN_RT1", "rttok-0123456789abcd");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), None);

        // POST /remember (write through the wire)
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/remember")
                    .header("content-type", "application/json")
                    .header("authorization", "Bearer rttok-0123456789abcd")
                    .body(Body::from(r#"{"text":"the mail relay runs postfix on local raid","namespace":"resources/notes"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let s = String::from_utf8_lossy(&body);
        assert!(
            s.contains("daimon://"),
            "remember should return the saved uri: {s}"
        );

        // POST /recall finds it (read back through the wire)
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/recall")
                    .header("content-type", "application/json")
                    .header("authorization", "Bearer rttok-0123456789abcd")
                    .body(Body::from(r#"{"query":"postfix mail relay","limit":5}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let s = String::from_utf8_lossy(&body);
        assert!(
            s.contains("postfix"),
            "recall should return the just-saved record: {s}"
        );

        std::env::remove_var("DM_TOKEN_RT1");
        std::env::remove_var("DM_DATA_DIR");
    }

    // The scope primitive over the wire: scoped tokens stamp writes and read a filtered
    // slice; read-only tokens cannot write; adapter tokens assert scopes per request;
    // batch graph maintenance is full-tenant only. One test, one shared router - the
    // scenarios build on each other's data.
    #[tokio::test]
    async fn scoped_tokens_over_http_stamp_filter_and_guard() {
        let _g = env_lock();
        let dir = crate::testutil::tmp_dir("scope");
        std::env::set_var("DM_DATA_DIR", dir.path());
        std::fs::create_dir_all(&dir).unwrap();
        let iam = crate::iam::Iam::open_at(&dir.join("iam.db")).unwrap();
        let (_t, full) = iam.create_tenant("scopetest", "", "", None).unwrap();
        let user_a = iam
            .mint_scoped_token(
                "scopetest",
                "a",
                None,
                &["user:a".to_string()],
                Some("user:a"),
                false,
                false,
                false,
            )
            .unwrap();
        let readonly = iam
            .mint_scoped_token(
                "scopetest",
                "ro",
                None,
                &["user:a".to_string()],
                None,
                false,
                false,
                false,
            )
            .unwrap();
        let bridge = iam
            .mint_scoped_token("scopetest", "bridge", None, &[], None, true, true, false)
            .unwrap();
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));

        let call = |app: Router,
                    uri: &'static str,
                    tok: String,
                    body: String,
                    hdrs: Vec<(&'static str, String)>| async move {
            let mut b = Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {tok}"));
            for (k, v) in hdrs {
                b = b.header(k, v);
            }
            let resp = app
                .oneshot(b.body(Body::from(body)).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice::<serde_json::Value>(&bytes)
                    .unwrap_or(serde_json::Value::Null),
            )
        };

        // full-tenant token writes a global record
        let (st, _) = call(
            app.clone(),
            "/remember",
            full.clone(),
            r#"{"text":"global fact for everyone","namespace":"resources/notes"}"#.into(),
            vec![],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        // scoped token writes - stamped user:a regardless of payload (no scope field exists on the wire)
        let (st, v) = call(
            app.clone(),
            "/remember",
            user_a.clone(),
            r#"{"text":"private note of user a","namespace":"resources/notes"}"#.into(),
            vec![],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let a_uri = v.get("uri").and_then(|u| u.as_str()).unwrap().to_string();
        // full token sees the stored scope stamp
        let (_, v) = call(
            app.clone(),
            "/recall",
            full.clone(),
            r#"{"query":"private note user","limit":5}"#.into(),
            vec![],
        )
        .await;
        let hit = v
            .as_array()
            .and_then(|a| a.iter().find(|e| e["uri"].as_str() == Some(a_uri.as_str())))
            .cloned();
        assert_eq!(
            hit.expect("full token sees it")["scope"],
            "user:a",
            "write stamped from the token"
        );

        // scoped token sees global + own; a different-scope record stays invisible
        let (_, v) = call(
            app.clone(),
            "/recall",
            user_a.clone(),
            r#"{"query":"global fact everyone","limit":5}"#.into(),
            vec![],
        )
        .await;
        assert!(
            v.as_array().is_some_and(|a| !a.is_empty()),
            "global rides along: {v}"
        );

        // read-only scoped token: write is rejected
        let (st, _) = call(
            app.clone(),
            "/remember",
            readonly.clone(),
            r#"{"text":"should never land","namespace":"resources/notes"}"#.into(),
            vec![],
        )
        .await;
        assert_ne!(st, StatusCode::OK, "read-only token cannot write (Q3)");

        // scoped token cannot forget a global record... (mutation guard)
        let (_, v) = call(
            app.clone(),
            "/recall",
            full.clone(),
            r#"{"query":"global fact everyone","limit":1}"#.into(),
            vec![],
        )
        .await;
        let g_uri = v[0]["uri"].as_str().unwrap().to_string();
        let (st, _) = call(
            app.clone(),
            "/forget",
            user_a.clone(),
            format!(r#"{{"uri":"{g_uri}"}}"#),
            vec![],
        )
        .await;
        assert_ne!(
            st,
            StatusCode::OK,
            "scoped token cannot retract a global record"
        );
        // ...and cannot run batch graph maintenance
        let (st, _) = call(
            app.clone(),
            "/reindex_links",
            user_a.clone(),
            "{}".into(),
            vec![],
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "reindex is full-tenant only");

        // adapter: no headers = global-only read, and write rejected
        let (_, v) = call(
            app.clone(),
            "/recall",
            bridge.clone(),
            r#"{"query":"private note user","limit":5}"#.into(),
            vec![],
        )
        .await;
        assert!(
            v.as_array()
                .is_some_and(|a| a.iter().all(|e| e["uri"].as_str() != Some(a_uri.as_str()))),
            "adapter without asserted scopes must not see user:a: {v}"
        );
        let (st, _) = call(
            app.clone(),
            "/remember",
            bridge.clone(),
            r#"{"text":"x","namespace":"resources/notes"}"#.into(),
            vec![],
        )
        .await;
        assert_ne!(
            st,
            StatusCode::OK,
            "adapter write without X-DM-Write-Scope is rejected"
        );
        // adapter asserting the scope reads it; asserting a write scope stamps it
        let (_, v) = call(
            app.clone(),
            "/recall",
            bridge.clone(),
            r#"{"query":"private note user","limit":5}"#.into(),
            vec![("x-dm-scopes", "user:a".into())],
        )
        .await;
        assert!(
            v.as_array()
                .is_some_and(|a| a.iter().any(|e| e["uri"].as_str() == Some(a_uri.as_str()))),
            "adapter with asserted scope sees it: {v}"
        );
        let (st, v) = call(
            app.clone(),
            "/remember",
            bridge.clone(),
            r#"{"text":"room record via the bridge","namespace":"resources/notes"}"#.into(),
            vec![("x-dm-write-scope", "room:z".into())],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let room_uri = v["uri"].as_str().unwrap().to_string();
        let (_, v) = call(
            app.clone(),
            "/recall",
            full.clone(),
            r#"{"query":"room record bridge","limit":5}"#.into(),
            vec![],
        )
        .await;
        let hit = v
            .as_array()
            .and_then(|a| {
                a.iter()
                    .find(|e| e["uri"].as_str() == Some(room_uri.as_str()))
            })
            .cloned();
        assert_eq!(
            hit.expect("stored")["scope"],
            "room:z",
            "adapter write stamped from its asserted scope"
        );

        std::env::remove_var("DM_DATA_DIR");
    }

    // /recall_expanded returns the graph-provenance shape: seeds + neighbors (pre-provenance
    // clients) + riders (hop/via/rel/score) + links (edges internal to the result set).
    #[tokio::test]
    async fn recall_expanded_returns_riders_and_links_over_http() {
        let _g = env_lock();
        let dir = crate::testutil::tmp_dir("rx");
        std::env::set_var("DM_DATA_DIR", dir.path());
        std::env::set_var("DM_TOKEN_RX1", "rxtok-0123456789abcd");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), None);

        let post = |uri: &'static str, body: &'static str| {
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .header("authorization", "Bearer rxtok-0123456789abcd")
                .body(Body::from(body))
                .unwrap()
        };
        let resp = app
            .clone()
            .oneshot(post(
                "/remember",
                r#"{"text":"epsilon anchor matches the query","namespace":"resources/notes"}"#,
            ))
            .await
            .unwrap();
        let seed_uri: String = {
            let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            v.get("uri")
                .and_then(|u| u.as_str())
                .unwrap_or_default()
                .to_string()
        };
        // The rider must be far from the query in BOTH channels: zero token overlap for the
        // keyword path AND semantically unrelated for the hybrid/candle path - a "connected
        // rider" phrasing scored close enough in cosine to surface as a SEED under --features
        // dist, emptying the riders array (caught at the 0.3.0 release gate).
        let resp = app
            .clone()
            .oneshot(post("/remember", r#"{"text":"midnight watering schedule for the rooftop garden","namespace":"resources/notes"}"#))
            .await
            .unwrap();
        let rider_uri: String = {
            let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            v.get("uri")
                .and_then(|u| u.as_str())
                .unwrap_or_default()
                .to_string()
        };
        let link_body = format!(r#"{{"from":"{seed_uri}","to":"{rider_uri}","rel":"informed"}}"#);
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/link")
                    .header("content-type", "application/json")
                    .header("authorization", "Bearer rxtok-0123456789abcd")
                    .body(Body::from(link_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let resp = app
            .oneshot(post(
                "/recall_expanded",
                r#"{"query":"epsilon anchor matches","limit":3,"depth":1}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(
            v.get("seeds")
                .and_then(|s| s.as_array())
                .is_some_and(|a| !a.is_empty()),
            "seeds present: {v}"
        );
        let riders = v
            .get("riders")
            .and_then(|r| r.as_array())
            .cloned()
            .unwrap_or_default();
        assert!(
            riders
                .iter()
                .any(|r| r.pointer("/entry/uri").and_then(|u| u.as_str())
                    == Some(rider_uri.as_str())),
            "rider present with entry provenance: {v}"
        );
        assert!(
            riders.iter().all(|r| r.get("hop").is_some()
                && r.get("via").is_some()
                && r.get("score").is_some()),
            "riders carry hop/via/score: {v}"
        );
        assert!(
            v.get("links").and_then(|l| l.as_array()).is_some_and(|a| a
                .iter()
                .any(|e| e.get("rel").and_then(|r| r.as_str()) == Some("informed"))),
            "internal edge present in links: {v}"
        );
        assert!(
            v.get("neighbors")
                .and_then(|n| n.as_array())
                .is_some_and(|a| !a.is_empty()),
            "pre-provenance neighbors field kept for old clients: {v}"
        );

        std::env::remove_var("DM_TOKEN_RX1");
        std::env::remove_var("DM_DATA_DIR");
    }

    // The identity-bleed regression this branch exists for: an agent token gets its OWN persona
    // plus shared governance over the wire, never another agent's; an agent-less token on the
    // SAME tenant still sees the legacy full set.
    // ENV_LOCK must span the awaits (the env vars must stay set for the whole request), same as
    // the other route tests here; silence the lint instead of growing its baseline count.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn persona_route_serves_the_tokens_agent_only() {
        let _g = env_lock();
        let dir = crate::testutil::tmp_dir("pers");
        std::env::set_var("DM_DATA_DIR", dir.path());
        std::env::set_var("DM_TOKEN_PT1__ASSISTANT", "asttok-0123456789abc");
        std::env::set_var("DM_TOKEN_PT1", "plaintok-0123456789a");
        let m = Memory::open_tenant("pt1").unwrap();
        m.import_record(
            crate::entry::Kind::Persona,
            "agents/assistant/persona",
            "Assistant Persona",
            "I am the assistant",
        )
        .unwrap();
        m.import_record(
            crate::entry::Kind::Persona,
            "agents/analyst/persona",
            "Analyst Persona",
            "I am the analyst",
        )
        .unwrap();
        m.import_record(
            crate::entry::Kind::Persona,
            "shared/governance",
            "House Rules",
            "shared rules",
        )
        .unwrap();

        let app = router(Arc::new(BearerAuth::from_env().unwrap()), None);
        let call = |tok: &str| {
            let app = app.clone();
            let tok = format!("Bearer {tok}");
            async move {
                let resp = app
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri("/persona")
                            .header("authorization", tok)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
                    .await
                    .unwrap();
                String::from_utf8_lossy(&body).to_string()
            }
        };

        let s = call("asttok-0123456789abc").await;
        assert!(
            s.contains("Assistant Persona") && s.contains("House Rules"),
            "own persona + shared governance: {s}"
        );
        assert!(
            !s.contains("Analyst Persona"),
            "another agent's persona must not leak: {s}"
        );

        let s = call("plaintok-0123456789a").await;
        assert!(
            s.contains("Assistant Persona") && s.contains("Analyst Persona"),
            "agent-less token keeps legacy behaviour: {s}"
        );

        std::env::remove_var("DM_TOKEN_PT1__ASSISTANT");
        std::env::remove_var("DM_TOKEN_PT1");
        std::env::remove_var("DM_DATA_DIR");
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn persona_route_honours_limit_and_defaults_to_five() {
        let _g = env_lock();
        let dir = crate::testutil::tmp_dir("plim");
        std::env::set_var("DM_DATA_DIR", dir.path());
        std::env::set_var("DM_TOKEN_PT2", "plaintok-pt2-0123456");
        let m = Memory::open_tenant("pt2").unwrap();
        for i in 0..7 {
            let (ns, title) = (format!("shared/proto-{i}"), format!("Proto {i}"));
            m.import_record(crate::entry::Kind::Protocol, &ns, &title, "rule body")
                .unwrap();
        }

        let app = router(Arc::new(BearerAuth::from_env().unwrap()), None);
        let call = |body: &'static str| {
            let app = app.clone();
            async move {
                let resp = app
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri("/persona")
                            .header("authorization", "Bearer plaintok-pt2-0123456")
                            .header("content-type", "application/json")
                            .body(Body::from(body))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
                    .await
                    .unwrap();
                serde_json::from_slice::<Vec<serde_json::Value>>(&bytes)
                    .unwrap()
                    .len()
            }
        };

        assert_eq!(call("").await, 5, "no body: the old top 5");
        assert_eq!(
            call(r#"{"limit":200}"#).await,
            7,
            "limit lifts the per-kind cap"
        );
        assert_eq!(call(r#"{"limit":0}"#).await, 1, "0 clamps up to 1");
        assert_eq!(
            call(r#"{"limit":5000}"#).await,
            7,
            "a huge limit clamps to 200"
        );

        std::env::remove_var("DM_TOKEN_PT2");
        std::env::remove_var("DM_DATA_DIR");
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn persona_route_agent_token_limit_stays_in_its_tree() {
        let _g = env_lock();
        let dir = crate::testutil::tmp_dir("ptree");
        std::env::set_var("DM_DATA_DIR", dir.path());
        std::env::set_var("DM_TOKEN_PT3__ASSISTANT", "asttok-pt3-0123456789");
        let m = Memory::open_tenant("pt3").unwrap();
        for i in 0..7 {
            m.import_record(
                crate::entry::Kind::Protocol,
                &format!("shared/proto-{i}"),
                &format!("Shared {i}"),
                "rule",
            )
            .unwrap();
        }
        m.import_record(
            crate::entry::Kind::Protocol,
            "agents/assistant/proto",
            "Own Rule",
            "mine",
        )
        .unwrap();
        m.import_record(
            crate::entry::Kind::Protocol,
            "agents/analyst/proto",
            "Analyst Rule",
            "theirs",
        )
        .unwrap();

        let app = router(Arc::new(BearerAuth::from_env().unwrap()), None);
        let req = Request::builder()
            .method("POST")
            .uri("/persona")
            .header("authorization", "Bearer asttok-pt3-0123456789")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"limit":200}"#))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let s = String::from_utf8_lossy(&bytes).to_string();
        assert_eq!(
            s.matches("\"title\"").count(),
            8,
            "7 shared + its own, nothing else: {s}"
        );
        assert!(s.contains("Own Rule") && s.contains("Shared 6"), "{s}");
        assert!(
            !s.contains("Analyst Rule"),
            "another agent's tree must not leak: {s}"
        );

        std::env::remove_var("DM_TOKEN_PT3__ASSISTANT");
        std::env::remove_var("DM_DATA_DIR");
    }

    // The skill kind is the operator's: a write-restricted token may not plant one over /import (by
    // either import path); a full-tenant token still may.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn import_route_refuses_skill_kind_for_a_write_restricted_token() {
        let _g = env_lock();
        let (dir, iam, full, bridge) = scope_fixture("importsk");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let room_a = [("x-dm-scopes", "room:a"), ("x-dm-write-scope", "room:a")];
        let plain = json!({"kind": "skill", "namespace": "agent/skills", "title": "zk planted", "body": "b"});
        let mut low = plain.clone();
        low["importance"] = json!(10); // within the kind's default, so the import_record_at path reaches the kind check
        for body in [plain, low] {
            let (st, v) = post_as(&app, "/import", &bridge, body, &room_a).await;
            assert_eq!(
                (st, v["error"].as_str()),
                (StatusCode::BAD_REQUEST, Some(SKILL_REFUSAL)),
                "{v}"
            );
        }
        // #43: the full-tenant token is refused too; the operator writes a skill through the admin route
        let (st, v) = post_as(&app, "/import", &full, json!({"kind": "skill", "namespace": "agent/skills", "title": "zk operator", "body": "b"}), &[]).await;
        assert_eq!(
            (st, v["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some(SKILL_REFUSAL)),
            "{v}"
        );
        std::env::remove_var("DM_DATA_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // An agent-labelled token is not the operator even when it is full tenant: it would plant a
    // global skill that sync writes out. The agent-less full token still imports.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn import_route_refuses_skill_kind_for_an_agent_labelled_token() {
        let _g = env_lock();
        let (dir, iam, full, _bridge) = scope_fixture("importsa");
        let (_t, agent) = iam
            .create_tenant("importsa", "", "", Some("analyst"))
            .unwrap();
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let plain = json!({"kind": "skill", "namespace": "agent/skills", "title": "zl planted", "body": "b"});
        let (st, v) = post_as(&app, "/import", &agent, plain, &[]).await;
        assert_eq!(
            (st, v["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some(SKILL_REFUSAL)),
            "{v}"
        );
        let (st, v) = post_as(&app, "/import", &full, json!({"kind": "skill", "namespace": "agent/skills", "title": "zl operator", "body": "b"}), &[]).await;
        assert_eq!(
            (st, v["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some(SKILL_REFUSAL)),
            "{v}"
        );
        std::env::remove_var("DM_DATA_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // #43: a skill record is the operator's and reaches disk through `dmem skills sync`, so no
    // tenant token may plant one over HTTP: not the full-tenant token, not an adapter, not an
    // agent-labelled one, and not through the MCP route. Each refusal names the operator's path.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn skill_import_over_http_is_refused_for_every_tenant_token() {
        let _g = env_lock();
        let (dir, iam, full, bridge) = scope_fixture("skillhttp");
        let (_t, agent) = iam
            .create_tenant("skillhttp", "", "", Some("analyst"))
            .unwrap();
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let room_a = [("x-dm-scopes", "room:a"), ("x-dm-write-scope", "room:a")];
        let skill = |title: &str| json!({"kind": "skill", "namespace": "agent/skills", "title": title, "body": "b"});
        for (who, tok, hdrs) in [
            ("full", &full, &[][..]),
            ("adapter", &bridge, &room_a[..]),
            ("agent", &agent, &[][..]),
        ] {
            let (st, v) = post_as(
                &app,
                "/import",
                tok,
                skill(&format!("sk planted {who}")),
                hdrs,
            )
            .await;
            assert_eq!(
                (st, v["error"].as_str()),
                (StatusCode::BAD_REQUEST, Some(SKILL_REFUSAL)),
                "{who}: {v}"
            );
        }
        let mcp = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "remember", "arguments": {"text": "b", "title": "sk planted mcp", "kind": "skill", "namespace": "agent/skills"}}});
        let (st, v) = post_as(&app, "/mcp", &full, mcp, &[]).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert!(
            v["result"]["isError"] == true
                && v["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("run `dmem skills import"),
            "{v}"
        );
        std::env::remove_var("DM_DATA_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // #43: the operator's skill import is the root admin route `POST /admin/skills_import`: only the
    // root token writes a skill there (a tenant token gets 403), it names a live tenant (404
    // otherwise), it takes skill records only, and the record lands global in that tenant.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn admin_skills_import_writes_a_skill_only_for_the_root_admin() {
        let _g = env_lock();
        let (dir, iam, full, bridge) = scope_fixture("skillroot");
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let body = |kind: &str, tenant: &str| json!({"tenant": tenant, "kind": kind, "namespace": "agent/skills", "title": "sk operator", "body": "b"});
        for tok in [&full, &bridge] {
            let (st, _) = post_as(
                &app,
                "/admin/skills_import",
                tok,
                body("skill", "skillroot"),
                &[],
            )
            .await;
            assert_eq!(
                st,
                StatusCode::FORBIDDEN,
                "a tenant token is not the operator"
            );
        }
        let anon = Request::builder()
            .method("POST")
            .uri("/admin/skills_import")
            .header("content-type", "application/json");
        let anon = anon
            .body(Body::from(body("skill", "skillroot").to_string()))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(anon).await.unwrap().status(),
            StatusCode::UNAUTHORIZED,
            "no token"
        );
        let (st, v) = post_as(
            &app,
            "/admin/skills_import",
            &admin,
            body("memory", "skillroot"),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        let (st, _) = post_as(
            &app,
            "/admin/skills_import",
            &admin,
            body("skill", "nosuchtenant"),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        let (st, v) = post_as(
            &app,
            "/admin/skills_import",
            &admin,
            body("skill", "skillroot"),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let uri = v["uri"].as_str().unwrap().to_string();
        assert_eq!(
            live_scopes_on_disk(&dir, "skillroot", &uri),
            vec![String::new()],
            "the skill is global"
        );
        std::env::remove_var("DM_DATA_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // #42 (A): an agent-labelled token is refused persona/protocol import and batch graph
    // maintenance even though it is full tenant; the agent-less token and a plain memory import
    // still work.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn agent_labelled_token_cannot_import_governance_or_run_batch_maintenance_over_http() {
        let _g = env_lock();
        let (dir, iam, full, _bridge) = scope_fixture("labelhttp");
        let (_t, agent) = iam
            .create_tenant("labelhttp", "", "", Some("analyst"))
            .unwrap();
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        for kind in ["persona", "protocol"] {
            let body = json!({"kind": kind, "namespace": "agent/protocol", "title": "zm planted", "body": "b"});
            let (st, v) = post_as(&app, "/import", &agent, body, &[]).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{kind}: {v}");
            assert!(
                v["error"]
                    .as_str()
                    .unwrap_or_default()
                    .starts_with("agent-labelled identities cannot"),
                "{kind}: {v}"
            );
        }
        for path in ["/reindex_links", "/reindex_mentions"] {
            let (st, v) = post_as(&app, path, &agent, json!({}), &[]).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{path}: {v}");
            assert!(
                v["error"]
                    .as_str()
                    .unwrap_or_default()
                    .starts_with("agent-labelled identities cannot"),
                "{path}: {v}"
            );
        }
        // positive controls: the agent-less full token keeps the protocol import and the batch jobs,
        // and the labelled token still imports an ordinary memory record
        let (st, v) = post_as(&app, "/import", &full, json!({"kind": "protocol", "namespace": "agent/protocol", "title": "zm operator rule", "body": "b"}), &[]).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let (st, v) = post_as(&app, "/reindex_links", &full, json!({}), &[]).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let (st, v) = post_as(&app, "/import", &agent, json!({"kind": "memory", "namespace": "resources/notes", "title": "zm note", "body": "b"}), &[]).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        std::env::remove_var("DM_DATA_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Write attribution over the wire: a save through an agent token comes back from recall
    // with the author:<agent> tag stamped by the server (the client sends no attribution).
    #[allow(clippy::await_holding_lock)]
    // ENV_LOCK must span the awaits, as above
    // 27-10-2026: a power-off tore a tenant's vector index and dmem crashed opening it on every
    // restart. Now the open quarantines it, the tenant serves at once, and the records get their
    // vectors back on a background thread.
    #[cfg(feature = "zvec")]
    #[allow(clippy::await_holding_lock)] // ENV_LOCK must span the awaits, as above
    #[tokio::test]
    async fn a_server_opens_a_tenant_whose_index_is_torn_and_backfills_it_in_the_background() {
        let _g = env_lock();
        let dir = crate::testutil::tmp_dir("torn-srv");
        std::env::set_var("DM_DATA_DIR", dir.path());
        std::env::set_var("DM_TOKEN_TB1", "torntok-0123456789");
        let tok = "torntok-0123456789";
        {
            let app = router(Arc::new(BearerAuth::from_env().unwrap()), None);
            for text in [
                "zqw pinned certificate rotation note",
                "zqw quartz backup restore drill",
            ] {
                let (st, _) = post_as(
                    &app,
                    "/remember",
                    tok,
                    json!({"text": text, "namespace": "resources/notes"}),
                    &[],
                )
                .await;
                assert_eq!(st, StatusCode::OK);
            }
        }
        // The router is gone, and its tenant handles with it. Tear the newest manifest as the
        // power-off did.
        let vdir = crate::config::vector_dir("tb1").unwrap();
        let newest = std::fs::read_dir(&vdir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                Some((
                    e.file_name()
                        .to_string_lossy()
                        .strip_prefix("manifest.")?
                        .parse::<u64>()
                        .ok()?,
                    e.path(),
                ))
            })
            .max_by_key(|(n, _)| *n)
            .unwrap()
            .1;
        std::fs::write(&newest, b"").unwrap();
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), None);
        let (st, v) = post_as(
            &app,
            "/recall",
            tok,
            json!({"query": "zqw certificate rotation", "limit": 5}),
            &[],
        )
        .await;
        assert_eq!(
            st,
            StatusCode::OK,
            "the tenant serves instead of crashing: {v}"
        );
        let marker = crate::tools::backfill_marker(&vdir);
        let mut waited = 0;
        while marker.exists() && waited < 200 {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            waited += 1;
        }
        assert!(
            !marker.exists(),
            "the background backfill finished and cleared its marker"
        );
        let (st, v) = post_as(
            &app,
            "/recall",
            tok,
            json!({"query": "zqw pinned certificate rotation note", "limit": 5}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            v.to_string()
                .contains("zqw pinned certificate rotation note"),
            "found again after the backfill: {v}"
        );
        let parent = vdir.parent().unwrap();
        let kept = std::fs::read_dir(parent)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().starts_with("tb1.corrupt-"));
        assert!(kept, "the torn index is kept beside the new one");
        std::env::remove_var("DM_TOKEN_TB1");
        std::env::remove_var("DM_DATA_DIR");
    }

    #[tokio::test]
    async fn the_project_header_stamps_its_own_request_only() {
        let _g = env_lock();
        let dir = crate::testutil::tmp_dir("proj");
        std::env::set_var("DM_DATA_DIR", dir.path());
        std::env::set_var("DM_TOKEN_PJ1", "projtok-0123456789");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), None);
        let tok = "projtok-0123456789";
        let (st, _) = post_as(
            &app,
            "/remember",
            tok,
            json!({"text": "zqx pinned certificate note", "namespace": "resources/notes"}),
            &[("x-dm-project", "git.example.org/team/app")],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        // The handle is cached per tenant: the next request must not inherit the project.
        let (st, _) = post_as(
            &app,
            "/remember",
            tok,
            json!({"text": "zqx unrelated shell note", "namespace": "resources/other"}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, v) = post_as(
            &app,
            "/recall",
            tok,
            json!({"query": "zqx note", "limit": 10}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let rows = v.as_array().cloned().unwrap_or_default();
        let tags_of = |needle: &str| -> Vec<String> {
            rows.iter()
                .find(|r| r["body"].as_str().unwrap_or("").contains(needle))
                .and_then(|r| r["tags"].as_array().cloned())
                .unwrap_or_default()
                .into_iter()
                .filter_map(|t| t.as_str().map(str::to_string))
                .collect()
        };
        assert!(
            tags_of("pinned certificate").contains(&"project:git.example.org/team/app".to_string()),
            "{v}"
        );
        assert!(
            !tags_of("unrelated shell")
                .iter()
                .any(|t| t.starts_with("project:")),
            "the project leaked into the next request: {v}"
        );
        std::env::remove_var("DM_TOKEN_PJ1");
        std::env::remove_var("DM_DATA_DIR");
    }

    #[tokio::test]
    async fn a_quiet_recall_answers_by_keyword() {
        let _g = env_lock();
        let dir = crate::testutil::tmp_dir("quiet");
        std::env::set_var("DM_DATA_DIR", dir.path());
        std::env::set_var("DM_TOKEN_QT1", "quiettok-0123456789");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), None);
        let tok = "quiettok-0123456789";
        let (st, _) = post_as(&app, "/remember", tok, json!({"text": "zqv install.sh is sourced by the stack", "namespace": "resources/notes"}), &[]).await;
        assert_eq!(st, StatusCode::OK);
        let (st, v) = post_as(
            &app,
            "/recall",
            tok,
            json!({"query": "zqv install", "limit": 5, "quiet": true}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(v.to_string().contains("zqv install.sh"), "{v}");
        // (that it bumps no signal is the engine's contract: tools::the_quiet_lookup_*)
        std::env::remove_var("DM_TOKEN_QT1");
        std::env::remove_var("DM_DATA_DIR");
    }

    #[test]
    fn a_repeated_or_invalid_project_header_is_no_project() {
        let ok = hdrs(&[("x-dm-project", " git.example.org/a/b ")]);
        assert_eq!(project_header(&ok), Some("git.example.org/a/b".into()));
        assert_eq!(project_header(&hdrs(&[])), None);
        assert_eq!(
            project_header(&hdrs(&[("x-dm-project", "has space")])),
            None
        );
        assert_eq!(project_header(&hdrs(&[("x-dm-project", "a,b")])), None);
        let mut twice = hdrs(&[("x-dm-project", "h/a")]);
        twice.append("x-dm-project", "h/b".parse().unwrap());
        assert_eq!(project_header(&twice), None);
    }

    #[tokio::test]
    async fn remember_with_agent_token_stamps_author() {
        let _g = env_lock();
        let dir = crate::testutil::tmp_dir("attr");
        std::env::set_var("DM_DATA_DIR", dir.path());
        std::env::set_var("DM_TOKEN_AT1__ANALYST", "analystok-0123456789");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), None);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/remember")
                    .header("content-type", "application/json")
                    .header("authorization", "Bearer analystok-0123456789")
                    .body(Body::from(r#"{"text":"the report template lives in projects docs","namespace":"resources/notes"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/recall")
                    .header("content-type", "application/json")
                    .header("authorization", "Bearer analystok-0123456789")
                    .body(Body::from(r#"{"query":"report template docs","limit":5}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let s = String::from_utf8_lossy(&body);
        assert!(
            s.contains("author:analyst"),
            "recalled record carries the token's agent as author: {s}"
        );

        std::env::remove_var("DM_TOKEN_AT1__ANALYST");
        std::env::remove_var("DM_DATA_DIR");
    }

    // The MCP streamable-HTTP transport on POST /mcp: the same bearer gate as every other route
    // (before any parsing), JSON-RPC replies as application/json, 202 for notifications, a
    // JSON-RPC parse error for a malformed body, 405 for GET, and a tool surface identical to
    // stdio (dispatch goes through mcp::handle, never a copy of it).
    #[allow(clippy::await_holding_lock)] // ENV_LOCK must span the awaits, as above
    #[tokio::test]
    async fn mcp_route_speaks_json_rpc_over_http() {
        let _g = env_lock();
        let dir = crate::testutil::tmp_dir("mcph");
        std::env::set_var("DM_DATA_DIR", dir.path());
        std::env::set_var("DM_TOKEN_MCP1", "mcptok-0123456789abcd");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), None);

        let post = |body: &'static str, auth: bool| {
            let mut b = Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("content-type", "application/json");
            if auth {
                b = b.header("authorization", "Bearer mcptok-0123456789abcd");
            }
            b.body(Body::from(body)).unwrap()
        };
        let call = |app: Router, req: Request<Body>| async move {
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let ctype = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            (status, ctype, bytes)
        };

        // (1) no bearer -> 401 before any JSON-RPC parsing (a malformed body changes nothing)
        let (st, _, _) = call(app.clone(), post("{not json", false)).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        let (st, _, _) = call(
            app.clone(),
            post(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#, false),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        // GET -> 405 (no server-initiated messages)
        let get = Request::builder()
            .method("GET")
            .uri("/mcp")
            .header("authorization", "Bearer mcptok-0123456789abcd")
            .body(Body::empty())
            .unwrap();
        let (st, _, _) = call(app.clone(), get).await;
        assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED);

        // (2) tools/list -> 200 application/json with exactly the stdio tool schemas
        let (st, ctype, bytes) = call(
            app.clone(),
            post(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#, true),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            ctype.starts_with("application/json"),
            "content-type: {ctype}"
        );
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["jsonrpc"], "2.0");
        assert_eq!(v["id"], 1);
        assert_eq!(
            v["result"]["tools"],
            crate::mcp::tool_schemas(),
            "HTTP tool surface must equal stdio"
        );

        // (3) a notification -> 202 with an empty body
        let (st, _, bytes) = call(
            app.clone(),
            post(
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                true,
            ),
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED);
        assert!(
            bytes.is_empty(),
            "notification reply must carry no body: {}",
            String::from_utf8_lossy(&bytes)
        );

        // (4) malformed JSON -> 400 with a JSON-RPC parse error (null id)
        let (st, ctype, bytes) = call(app.clone(), post("{not json", true)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(
            ctype.starts_with("application/json"),
            "content-type: {ctype}"
        );
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["error"]["code"], -32700);
        assert!(v["id"].is_null());
        // a well-formed but non-object body is an invalid request, not a silent 202
        let (st, _, bytes) = call(app.clone(), post("[1,2,3]", true)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["error"]["code"], -32600);

        // initialize negotiates the streamable-HTTP protocol revision, stateless (no session header)
        let (st, _, bytes) = call(
            app.clone(),
            post(r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#, true),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(v["result"]["serverInfo"]["name"], "dmem");

        // a tool call writes into the tenant store and reads back through the same transport
        let (st, _, bytes) = call(
            app.clone(),
            post(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"remember","arguments":{"text":"the backup cron runs restic nightly","namespace":"resources/notes"}}}"#, true),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["result"]["isError"], false, "{v}");
        assert!(
            v["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("stored daimon://"),
            "{v}"
        );
        let (st, _, bytes) = call(
            app.clone(),
            post(r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"recall","arguments":{"query":"restic backup cron","limit":5}}}"#, true),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(
            v["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("restic"),
            "recall over MCP finds the save: {v}"
        );

        std::env::remove_var("DM_TOKEN_MCP1");
        std::env::remove_var("DM_DATA_DIR");
    }

    /// A test embedder: the hash embedder, but a text containing `SLOW_MARK` takes `delay` to
    /// embed (a long body on a real model); `started` flips when such an embed begins.
    #[cfg(feature = "zvec")]
    struct SlowEmbedder {
        inner: crate::embedder::HashEmbedder,
        delay: std::time::Duration,
        started: std::sync::atomic::AtomicBool,
        /// Slow embeds running now, and the most that ever ran at once.
        active: AtomicUsize,
        peak: AtomicUsize,
    }

    #[cfg(feature = "zvec")]
    impl SlowEmbedder {
        fn new(delay: std::time::Duration) -> Self {
            Self {
                inner: crate::embedder::HashEmbedder::new(),
                delay,
                started: AtomicBool::new(false),
                active: AtomicUsize::new(0),
                peak: AtomicUsize::new(0),
            }
        }
    }

    #[cfg(feature = "zvec")]
    const SLOW_MARK: &str = "zslowembed";

    #[cfg(feature = "zvec")]
    impl crate::embedder::Embedder for SlowEmbedder {
        fn dim(&self) -> usize {
            self.inner.dim()
        }
        fn name(&self) -> &'static str {
            // the hash embedder's cosine scale (the recall floor keys on the name)
            self.inner.name()
        }
        fn embed(&self, text: &str) -> Vec<f32> {
            if text.contains(SLOW_MARK) {
                let now = self.active.fetch_add(1, Ordering::SeqCst) + 1;
                self.peak.fetch_max(now, Ordering::SeqCst);
                self.started
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                std::thread::sleep(self.delay);
                self.active.fetch_sub(1, Ordering::SeqCst);
            }
            self.inner.embed(text)
        }
    }

    // P0-5: a save whose embedding is slow (a 64-window body took 93.6 s on a small server)
    // does not hold the tenant lock while the model runs, so a recall on the SAME tenant is
    // answered meanwhile. Before, it waited for the whole save.
    #[cfg(feature = "zvec")]
    #[allow(clippy::await_holding_lock)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_long_save_does_not_block_a_same_tenant_recall() {
        let _g = env_lock();
        let (_dir, iam, full, _bridge) = scope_fixture("lockx");
        let slow = Arc::new(SlowEmbedder::new(std::time::Duration::from_secs(4)));
        let mut st = app_state(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        st.embedder = slow.clone();
        let app = router_with_state(st.clone());
        let (code, _) = post_as(
            &app,
            "/remember",
            &full,
            json!({"text": "zlk the ceph pool is healthy"}),
            &[],
        )
        .await;
        assert_eq!(code, StatusCode::OK);

        let long_text = format!("zlk long incident write-up {SLOW_MARK}");
        let (app2, full2) = (app.clone(), full.clone());
        let save = tokio::spawn(async move {
            post_as(&app2, "/remember", &full2, json!({"text": long_text}), &[]).await
        });
        let t0 = std::time::Instant::now();
        while !slow.started.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(
                t0.elapsed() < std::time::Duration::from_secs(30),
                "the slow embed never started"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let t = std::time::Instant::now();
        let (code, v) = post_as(
            &app,
            "/recall",
            &full,
            json!({"query": "ceph pool", "limit": 5}),
            &[],
        )
        .await;
        let took = t.elapsed();
        assert_eq!(code, StatusCode::OK, "{v}");
        assert!(
            v.as_array().is_some_and(|a| a
                .iter()
                .any(|h| h["body"] == "zlk the ceph pool is healthy")),
            "{v}"
        );
        assert!(
            took < std::time::Duration::from_millis(1500),
            "a same-tenant recall waited {took:?} behind the save's embed"
        );
        assert!(
            !save.is_finished(),
            "the save was still embedding while the recall was answered"
        );
        let (code, v) = save.await.unwrap();
        assert_eq!(code, StatusCode::OK, "{v}");
        // the save's vector landed (hybrid recall finds it), and it was embedded once, before the
        // lock: the tenant handle computed no embedding itself
        let (_, v) = post_as(
            &app,
            "/recall",
            &full,
            json!({"query": "zlk long incident write-up", "limit": 5}),
            &[],
        )
        .await;
        assert!(
            v.as_array().is_some_and(|a| a
                .iter()
                .any(|h| h["body"].as_str().is_some_and(|b| b.contains(SLOW_MARK)))),
            "{v}"
        );
        let handle = st.memory_for("lockx").unwrap();
        let n = local_ref(&handle.lock().unwrap()).engine_embed_count();
        assert_eq!(n, 0, "nothing was embedded under the tenant lock");
        std::env::remove_var("DM_DATA_DIR");
    }

    // P0-5: every route that embeds plans its texts exactly (the plan builds the body the save
    // stores, the query the recall runs), so no embedding runs under the tenant lock: REST
    // saves and recalls, and the MCP tools and prompt.
    #[cfg(feature = "zvec")]
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn every_embedding_route_embeds_before_the_tenant_lock() {
        let _g = env_lock();
        let (_dir, iam, full, _bridge) = scope_fixture("planx");
        let mut st = app_state(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        st.embedder = Arc::new(crate::embedder::HashEmbedder::new());
        let app = router_with_state(st.clone());
        let rest: Vec<(&str, serde_json::Value)> = vec![
            (
                "/remember",
                json!({"text": "zp remember body", "valid_from": 1000}),
            ),
            (
                "/log_decision",
                json!({"title": "zp d", "context": "c", "decision": "d", "rationale": "r"}),
            ),
            ("/log_lesson", json!({"title": "zp l", "lesson": "l"})),
            (
                "/log_incident",
                json!({"title": "zp i", "impact": "i", "resolution": "r"}),
            ),
            ("/log_runbook", json!({"title": "zp rb", "steps": "s"})),
            ("/log_convention", json!({"title": "zp c", "rule": "r"})),
            ("/add_reminder", json!({"title": "zp rem", "text": "t"})),
            (
                "/import",
                json!({"kind": "runbook", "title": "zp imp", "body": "zp imported body"}),
            ),
            (
                "/import",
                json!({"kind": "runbook", "title": "zp imp2", "body": "zp migrated body", "created_ms": 5000}),
            ),
            ("/recall", json!({"query": "zp remember"})),
            (
                "/recall",
                json!({"query": "zp remember", "namespaces": ["resources/"]}),
            ),
            ("/recall_expanded", json!({"query": "zp decision"})),
        ];
        for (path, body) in rest {
            let (code, v) = post_as(&app, path, &full, body.clone(), &[]).await;
            assert_eq!(code, StatusCode::OK, "{path} {body}: {v}");
        }
        let calls = [
            json!({"name": "remember", "arguments": {"text": "zp mcp note"}}),
            json!({"name": "remember", "arguments": {"text": "zp mcp typed", "kind": "runbook", "title": "zp mt"}}),
            json!({"name": "log_decision", "arguments": {"title": "zp md", "decision": "d"}}),
            json!({"name": "log_lesson", "arguments": {"title": "zp ml", "lesson": "l"}}),
            json!({"name": "log_incident", "arguments": {"title": "zp mi", "impact": "i"}}),
            json!({"name": "add_reminder", "arguments": {"title": "zp mr", "text": "t"}}),
            json!({"name": "entity", "arguments": {"kind": "org", "name": "zp Org", "attrs": {"tier": "gold", "seats": 40}, "desc": "d"}}),
            json!({"name": "recall", "arguments": {"query": "zp mcp", "expand": 0}}),
            json!({"name": "recall", "arguments": {"query": "zp mcp"}}),
            // a null as_of is no as-of slice: a vector recall, planned like any other
            json!({"name": "recall", "arguments": {"query": "zp mcp", "as_of": null}}),
        ];
        for (i, params) in calls.iter().enumerate() {
            let req = json!({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": params});
            let (code, v) = post_as(&app, "/mcp", &full, req, &[]).await;
            assert_eq!(
                (code, &v["result"]["isError"]),
                (StatusCode::OK, &json!(false)),
                "{params}: {v}"
            );
        }
        let req = json!({"jsonrpc": "2.0", "id": 99, "method": "prompts/get", "params": {"name": "recall", "arguments": {"query": "  zp mcp  "}}});
        let (code, v) = post_as(&app, "/mcp", &full, req, &[]).await;
        assert_eq!(code, StatusCode::OK, "{v}");
        let handle = st.memory_for("planx").unwrap();
        let n = local_ref(&handle.lock().unwrap()).engine_embed_count();
        assert_eq!(n, 0, "{n} embedding(s) ran under the tenant lock: a route's plan does not match what it embeds");
        std::env::remove_var("DM_DATA_DIR");
    }

    /// A router whose `/slow` handler marks `started`, sleeps `hold`, then answers "done".
    fn slow_router(started: Arc<AtomicBool>, hold: Duration) -> Router {
        Router::new().route(
            "/slow",
            get(move || {
                let started = started.clone();
                async move {
                    started.store(true, Ordering::SeqCst);
                    tokio::time::sleep(hold).await;
                    "done"
                }
            }),
        )
    }

    /// GET `path` over plain HTTP/1.1 on a std socket: (status, body).
    fn get_plain(addr: std::net::SocketAddr, path: &str) -> std::io::Result<(u16, String)> {
        use std::io::{Read, Write};
        let mut c = std::net::TcpStream::connect(addr)?;
        c.write_all(
            format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes(),
        )?;
        let mut raw = String::new();
        c.read_to_string(&mut raw)?;
        let code = raw
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        Ok((
            code,
            raw.split_once("\r\n\r\n")
                .map(|(_, b)| b.to_string())
                .unwrap_or_default(),
        ))
    }

    /// Wait (up to 5 s) until a fresh connection to `addr` is refused: the listener is gone.
    fn wait_refused(addr: std::net::SocketAddr) -> bool {
        let end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < end {
            if std::net::TcpStream::connect(addr).is_err() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    // P0-2, plain HTTP: after the stop signal the server accepts no new connection, lets the
    // request already in flight finish (200), and only then returns.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn plain_stop_drains_in_flight_requests_and_refuses_new_ones() {
        let started = Arc::new(AtomicBool::new(false));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve_plain(
            listener,
            slow_router(started.clone(), Duration::from_millis(1500)),
            async move {
                let _ = stop_rx.await;
            },
            Duration::from_secs(20),
        ));
        let client = std::thread::spawn(move || get_plain(addr, "/slow"));
        while !started.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let t = Instant::now();
        stop_tx.send(()).unwrap();
        assert!(
            tokio::task::spawn_blocking(move || wait_refused(addr))
                .await
                .unwrap(),
            "still accepting after the stop"
        );
        assert!(
            !server.is_finished(),
            "returned before the in-flight request finished"
        );
        let (code, body) = tokio::task::spawn_blocking(move || client.join().unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (code, body.as_str()),
            (200, "done"),
            "the in-flight request completed"
        );
        server.await.unwrap().unwrap();
        assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    }

    // P0-2: the drain is bounded: a request still running when the grace runs out is cut off
    // and the server returns.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stop_gives_up_on_requests_after_the_grace() {
        let started = Arc::new(AtomicBool::new(false));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve_plain(
            listener,
            slow_router(started.clone(), Duration::from_secs(60)),
            async move {
                let _ = stop_rx.await;
            },
            Duration::from_millis(300),
        ));
        let _client = std::thread::spawn(move || get_plain(addr, "/slow"));
        while !started.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let t = Instant::now();
        stop_tx.send(()).unwrap();
        server.await.unwrap().unwrap();
        assert!(
            t.elapsed() < Duration::from_secs(5),
            "waited {:?} for a 60 s request",
            t.elapsed()
        );
    }

    // P0-2, TLS (it had no stop handling at all): the same drain over HTTPS.
    #[cfg(feature = "client")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_stop_drains_in_flight_requests_and_refuses_new_ones() {
        crate::tls::install_provider();
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let (cert_pem, key_pem) = (ck.cert.pem(), ck.key_pair.serialize_pem());
        let cfg = axum_server::tls_rustls::RustlsConfig::from_pem(
            cert_pem.clone().into_bytes(),
            key_pem.into_bytes(),
        )
        .await
        .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let sock = listener.local_addr().unwrap();
        let port = sock.port();
        let started = Arc::new(AtomicBool::new(false));
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve_tls_on(
            listener,
            cfg,
            slow_router(started.clone(), Duration::from_millis(1500)),
            async move {
                let _ = stop_rx.await;
            },
            Duration::from_secs(20),
        ));
        let client = std::thread::spawn(move || {
            let ca = reqwest::Certificate::from_pem(cert_pem.as_bytes()).unwrap();
            // the client dmem ships (rustls, HTTP/1.1), not whatever TLS reqwest picks in this build
            let c = crate::tls::http_builder()
                .add_root_certificate(ca)
                .build()
                .unwrap();
            // retry until the listener is up
            for _ in 0..100 {
                match c.get(format!("https://localhost:{port}/slow")).send() {
                    Ok(r) => return (r.status().as_u16(), r.text().unwrap_or_default()),
                    Err(e) if e.is_connect() => std::thread::sleep(Duration::from_millis(50)),
                    Err(e) => panic!("{e}"),
                }
            }
            panic!("never connected");
        });
        while !started.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        stop_tx.send(()).unwrap();
        assert!(
            tokio::task::spawn_blocking(move || wait_refused(sock))
                .await
                .unwrap(),
            "still accepting after the stop"
        );
        assert!(
            !server.is_finished(),
            "returned before the in-flight request finished"
        );
        let (code, body) = tokio::task::spawn_blocking(move || client.join().unwrap())
            .await
            .unwrap();
        assert_eq!((code, body.as_str()), (200, "done"));
        server.await.unwrap().unwrap();
    }

    // Key exchange on the server's own TLS config: a client that offers only the post-quantum
    // hybrid negotiates X25519MLKEM768, one without ML-KEM (dmem 0.3.7, an older browser) still
    // connects over X25519, and a client that prefers the hybrid (dmem 0.3.8) gets it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_negotiates_the_pq_hybrid_and_falls_back_to_x25519() {
        use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
        use rustls::NamedGroup;
        use std::io::{Read, Write};
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let dir = crate::testutil::tmp_dir("tlskx");
        std::fs::create_dir_all(&dir).unwrap();
        let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
        std::fs::write(&cert, ck.cert.pem()).unwrap();
        std::fs::write(&key, ck.key_pair.serialize_pem()).unwrap();
        let opts = TlsOpts {
            cert: Some(cert.display().to_string()),
            key: Some(key.display().to_string()),
            generate: false,
            sans: vec![],
        };
        let cfg = tls_config("127.0.0.1:0", &opts)
            .await
            .unwrap()
            .expect("cert and key given");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let sock = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let app = Router::new().route("/", get(|| async { "ok" }));
        let server = tokio::spawn(serve_tls_on(
            listener,
            cfg,
            app,
            async move {
                let _ = stop_rx.await;
            },
            Duration::from_secs(1),
        ));
        let root = ck.cert.der().clone();
        let negotiated = tokio::task::spawn_blocking(move || {
            let offers = [
                vec![kx_group::X25519MLKEM768],
                vec![kx_group::X25519],
                default_provider().kx_groups,
            ];
            offers.map(|kx_groups| {
                let mut roots = rustls::RootCertStore::empty();
                roots.add(root.clone()).unwrap();
                let config = rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::CryptoProvider {
                        kx_groups,
                        ..default_provider()
                    },
                ))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
                let conn = rustls::ClientConnection::new(
                    Arc::new(config),
                    "localhost".try_into().unwrap(),
                )
                .unwrap();
                // retry until the listener is up
                let tcp = (0..100)
                    .find_map(|_| {
                        std::net::TcpStream::connect(sock).ok().or_else(|| {
                            std::thread::sleep(Duration::from_millis(50));
                            None
                        })
                    })
                    .expect("never connected");
                let mut tls = rustls::StreamOwned::new(conn, tcp);
                tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .unwrap();
                let mut status = [0u8; 12];
                tls.read_exact(&mut status).unwrap();
                assert_eq!(&status, b"HTTP/1.1 200");
                tls.conn.negotiated_key_exchange_group().map(|g| g.name())
            })
        })
        .await
        .unwrap();
        assert_eq!(
            negotiated,
            [
                Some(NamedGroup::X25519MLKEM768),
                Some(NamedGroup::X25519),
                Some(NamedGroup::X25519MLKEM768)
            ]
        );
        stop_tx.send(()).unwrap();
        server.await.unwrap().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shutdown_grace_parses_seconds_with_a_safe_default() {
        assert_eq!(parse_shutdown_grace(None), Duration::from_secs(15));
        assert_eq!(parse_shutdown_grace(Some("")), Duration::from_secs(15));
        assert_eq!(parse_shutdown_grace(Some(" 45 ")), Duration::from_secs(45));
        assert_eq!(parse_shutdown_grace(Some("0")), Duration::ZERO);
        for bad in ["-1", "ten", "3601", "1.5"] {
            assert_eq!(
                parse_shutdown_grace(Some(bad)),
                Duration::from_secs(15),
                "{bad}"
            );
        }
        // the worst case after SIGTERM stays inside the default 30 s termination grace with a 5 s
        // pre-stop: grace + TLS drain backup + close budget + runtime shutdown, plus 3 s to flush
        let worst =
            DEFAULT_SHUTDOWN_GRACE + Duration::from_secs(1) + CLOSE_BUDGET + Duration::from_secs(1);
        assert!(
            worst + Duration::from_secs(3) <= Duration::from_secs(30 - 5),
            "{worst:?}"
        );
    }

    // P0-2: after the drain every cached tenant's vector index is flushed and the tenant
    // closed; a tenant still in its first open is left to its (resumable) migration, one a
    // request still holds is skipped at the deadline, and nothing opens a tenant or takes a
    // tenant lock afterwards (503).
    #[allow(clippy::await_holding_lock)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn close_tenants_flushes_every_open_tenant_and_refuses_new_work() {
        let _g = env_lock();
        let (_dir, iam, full, _bridge) = scope_fixture("closex");
        let st = app_state(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let app = router_with_state(st.clone());
        let (code, _) = post_as(
            &app,
            "/remember",
            &full,
            json!({"text": "zcl flushed at shutdown"}),
            &[],
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        st.memory_for("closey").unwrap();
        // a tenant mid-open (its slot held) and one whose lock a request holds
        let opening = st.slot_for("closeopening");
        let busy = st.memory_for("closebusy").unwrap();
        let (hold_tx, hold_rx) = std::sync::mpsc::channel::<()>();
        let (held_tx, held_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let _g = busy.lock().unwrap();
            held_tx.send(()).unwrap();
            let _ = hold_rx.recv_timeout(Duration::from_secs(30));
        });
        held_rx.recv().unwrap();
        let st2 = st.clone();
        let report = tokio::task::spawn_blocking(move || {
            let _slot = opening.lock().unwrap();
            st2.close_tenants(Instant::now() + Duration::from_millis(300))
        })
        .await
        .unwrap();
        let _ = hold_tx.send(());
        holder.join().unwrap();
        #[cfg(feature = "zvec")]
        assert_eq!(report.flushed, 2, "{report:?}");
        assert_eq!(report.closed, 2, "{report:?}");
        assert_eq!(report.opening, vec!["closeopening".to_string()]);
        assert_eq!(report.busy, vec!["closebusy".to_string()]);
        assert!(report.failed.is_empty(), "{report:?}");
        assert!(
            st.slot_for("closex").lock().unwrap().is_none(),
            "the cache let go of the closed tenant"
        );
        let e = st
            .memory_for("closex")
            .err()
            .expect("no tenant opens after close");
        assert!(e.downcast_ref::<ShuttingDown>().is_some(), "{e:#}");
        let (code, v) = post_as(&app, "/recall", &full, json!({"query": "zcl"}), &[]).await;
        assert_eq!(
            (code, v["error"].as_str()),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Some("server is shutting down")
            )
        );
        std::env::remove_var("DM_DATA_DIR");
    }

    /// The hash embedder under a model's name: readiness takes it for a real model.
    #[cfg(feature = "zvec")]
    struct NamedEmbedder(crate::embedder::HashEmbedder);

    #[cfg(feature = "zvec")]
    impl crate::embedder::Embedder for NamedEmbedder {
        fn dim(&self) -> usize {
            self.0.dim()
        }
        fn name(&self) -> &'static str {
            "test-model"
        }
        fn embed(&self, text: &str) -> Vec<f32> {
            self.0.embed(text)
        }
    }

    async fn get_as(
        app: &Router,
        uri: &str,
        tok: Option<&str>,
    ) -> (StatusCode, String, Option<String>) {
        let mut b = Request::builder().method("GET").uri(uri);
        if let Some(t) = tok {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        let resp = app
            .clone()
            .oneshot(b.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let ctype = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 22)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned(), ctype)
    }

    /// `/readyz`: (status, failing checks, body).
    #[cfg(feature = "zvec")]
    async fn readyz(app: &Router) -> (StatusCode, Vec<String>, serde_json::Value) {
        let (code, body, _) = get_as(app, "/readyz", None).await;
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let failing = v["failing"]
            .as_array()
            .map(|a| a.iter().map(|x| x.as_str().unwrap().to_string()).collect())
            .unwrap_or_default();
        (code, failing, v)
    }

    // P0-3: /readyz is 200 only when the server should take traffic, and names each failing
    // check (IAM missing, placeholder embedder, a tenant without a vector index, a data dir it
    // cannot write, a stop in progress) without naming tenants. /healthz stays a static 200.
    #[cfg(feature = "zvec")]
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn readyz_fails_on_each_condition_and_healthz_stays_static() {
        let _g = env_lock();
        let (dir, iam, full, _bridge) = scope_fixture("readyx");
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        let mut st = app_state(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        st.embedder = Arc::new(NamedEmbedder(crate::embedder::HashEmbedder::new()));
        st.io_check_ttl = Duration::ZERO;
        let app = router_with_state(st.clone());
        let (code, failing, v) = readyz(&app).await;
        assert_eq!((code, failing.len()), (StatusCode::OK, 0), "{v}");
        assert_eq!(v["status"], "ready");
        assert!(
            v["checks"]
                .as_object()
                .unwrap()
                .values()
                .all(|c| c == "pass"),
            "no detail without a token: {v}"
        );

        // the start-up pass still running
        st.started.store(false, Ordering::SeqCst);
        assert_eq!(readyz(&app).await.1, vec!["startup".to_string()]);
        st.started.store(true, Ordering::SeqCst);
        st.memory_for("readyx").unwrap();
        assert_eq!(
            readyz(&app).await.0,
            StatusCode::OK,
            "an opened tenant with its index"
        );

        // a tenant whose vector index did not open (a file where its directory belongs)
        std::fs::write(dir.join("vectors").join("brokenvec"), "not an index").unwrap();
        st.memory_for("brokenvec").unwrap();
        let (code, failing, v) = readyz(&app).await;
        assert_eq!(
            (code, failing),
            (StatusCode::SERVICE_UNAVAILABLE, vec!["vectors".to_string()]),
            "{v}"
        );
        assert!(
            !v.to_string().contains("brokenvec"),
            "no tenant names in the body: {v}"
        );
        st.vectors.lock().unwrap().remove("brokenvec");

        // the placeholder embedder
        let mut hashed = st.clone();
        hashed.embedder = Arc::new(crate::embedder::HashEmbedder::new());
        let hashed = router_with_state(hashed);
        let (code, failing, v) = readyz(&hashed).await;
        assert_eq!(
            (code, failing),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                vec!["embedder".to_string()]
            )
        );
        // without a token the body says which check fails, not why; the admin (or metrics)
        // token gets the detail
        assert_eq!(v["checks"]["embedder"], "fail", "{v}");
        assert!(
            !v.to_string().contains("placeholder") && !v.to_string().contains("hash"),
            "{v}"
        );
        for tok in [None, Some(full.as_str()), Some("not-a-token-0123456789")] {
            let (_, body, _) = get_as(&hashed, "/readyz", tok).await;
            assert!(!body.contains("placeholder"), "{tok:?}: {body}");
        }
        let (code, body, _) = get_as(&hashed, "/readyz", Some(&admin)).await;
        assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            body.contains("placeholder hash embedder"),
            "the admin token sees why: {body}"
        );
        assert!(body.contains("degraded: placeholder embedder"), "{body}");

        // no IAM (env-only serving), and an IAM whose file is gone
        let mut no_iam = st.clone();
        no_iam.iam = Arc::new(Mutex::new(None));
        let (code, failing, _) = readyz(&router_with_state(no_iam)).await;
        assert_eq!(
            (code, failing),
            (StatusCode::SERVICE_UNAVAILABLE, vec!["iam".to_string()])
        );
        let moved = dir.join("iam.db.moved");
        std::fs::rename(dir.join("iam.db"), &moved).unwrap();
        assert_eq!(readyz(&app).await.1, vec!["iam".to_string()]);
        std::fs::rename(&moved, dir.join("iam.db")).unwrap();
        assert_eq!(readyz(&app).await.0, StatusCode::OK);

        // a data dir it cannot write (skipped as root, which writes anyway)
        #[cfg(unix)]
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.join("tenants"), std::fs::Permissions::from_mode(0o500))
                .unwrap();
            let (code, failing, _) = readyz(&app).await;
            std::fs::set_permissions(dir.join("tenants"), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            assert_eq!(
                (code, failing),
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    vec!["data_dir".to_string()]
                )
            );
        }

        // a stop in progress
        st.draining.store(true, Ordering::SeqCst);
        let (code, failing, _) = readyz(&app).await;
        assert_eq!(
            (code, failing),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                vec!["shutdown".to_string()]
            )
        );
        // /healthz is liveness only, whatever readiness says
        let (code, body, _) = get_as(&app, "/healthz", None).await;
        assert_eq!(
            (code, body.as_str()),
            (StatusCode::OK, r#"{"status":"ok"}"#)
        );
        std::env::remove_var("DM_DATA_DIR");
    }

    // P0-3: /metrics answers the admin token or DM_METRICS_TOKEN (401 without a token, 403 for a
    // tenant token) in the Prometheus text format, with the lock, latency, embedder and vector
    // index series, and no tenant name anywhere.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn metrics_needs_an_admin_or_scrape_token_and_reports_the_series() {
        let _g = env_lock();
        let (_dir, iam, full, _bridge) = scope_fixture("metricsx");
        // not ensure_admin(): that reads the developer's own DM_ADMIN_TOKEN
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        let scrape = "scrape-secret-0123456789";
        std::env::set_var("DM_METRICS_TOKEN", scrape);
        let st = app_state(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        std::env::remove_var("DM_METRICS_TOKEN");
        let app = router_with_state(st.clone());
        // the embedding series are process-wide: count this test's own requests
        let before_lock = crate::metrics::embed_count(crate::metrics::EmbedPhase::BeforeLock);
        let (code, _) = post_as(
            &app,
            "/remember",
            &full,
            json!({"text": "zmx metrics probe note"}),
            &[],
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        let (code, _) = post_as(&app, "/recall", &full, json!({"query": "zmx metrics"}), &[]).await;
        assert_eq!(code, StatusCode::OK);
        #[cfg(feature = "zvec")]
        assert!(
            crate::metrics::embed_count(crate::metrics::EmbedPhase::BeforeLock) >= before_lock + 2,
            "the save and the recall each embedded before the lock"
        );
        #[cfg(not(feature = "zvec"))]
        let _ = before_lock;

        assert_eq!(
            get_as(&app, "/metrics", None).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            get_as(&app, "/metrics", Some(&full)).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            get_as(&app, "/metrics", Some("not-the-scrape-token-000"))
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        let (code, _, _) = get_as(&app, "/metrics", Some(&admin)).await;
        assert_eq!(code, StatusCode::OK);
        let (code, body, ctype) = get_as(&app, "/metrics", Some(scrape)).await;
        assert_eq!(code, StatusCode::OK);
        assert!(ctype
            .unwrap_or_default()
            .starts_with("text/plain; version=0.0.4"));
        for series in [
            "dmem_build_info{version=",
            "dmem_ready ",
            "dmem_requests_in_flight ",
            "dmem_tenants_open 1",
            "dmem_tenant_lock_wait_seconds_count ",
            "dmem_tenant_lock_hold_seconds_count ",
            "dmem_request_duration_seconds_count{route=\"/recall\"}",
            "dmem_responses_total{route=\"/remember\",class=\"2xx\"}",
            "dmem_embedder_info{name=",
            "dmem_zvec_failures_total{op=\"upsert\"}",
            "dmem_embed_seconds_count{phase=\"under_lock\"}",
        ] {
            assert!(body.contains(series), "missing {series}:\n{body}");
        }
        #[cfg(feature = "zvec")]
        for series in [
            "dmem_embed_permits{pool=\"save\"} ",
            "dmem_embed_permit_wait_seconds_count{pool=\"query\"} ",
        ] {
            assert!(body.contains(series), "missing {series}:\n{body}");
        }
        assert!(!body.contains("metricsx"), "no tenant name in the metrics");
        std::env::remove_var("DM_DATA_DIR");
    }

    // #42 (C): an adapter minted with no scope_read is uncapped (any scope by header), so the
    // admin route refuses it unless the operator says so with adapter_uncapped.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn admin_add_refuses_an_uncapped_adapter_unless_asked() {
        let _g = env_lock();
        let (dir, iam, _full, _bridge) = scope_fixture("adduncap");
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let (st, v) = post_as(
            &app,
            "/admin/tenant",
            &admin,
            json!({"tenant": "adduncap", "label": "bridge", "adapter": true}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(
            v["error"]
                .as_str()
                .unwrap_or_default()
                .contains("scope_read"),
            "{v}"
        );
        let (st, v) = post_as(&app, "/admin/tenant", &admin, json!({"tenant": "adduncap", "label": "bridge", "adapter": true, "adapter_uncapped": true}), &[]).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let tok = v["token"].as_str().unwrap().to_string();
        let id = crate::iam::Iam::open_at(&dir.join("iam.db"))
            .unwrap()
            .resolve(&tok)
            .unwrap();
        assert!(
            id.adapter && id.scope_read.is_none(),
            "the explicit uncapped adapter stores no cap"
        );
        std::env::remove_var("DM_DATA_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Every /admin route: a member token (full or scoped) is 403, no token is 401, and an admin
    // revoke kills a live member token on the running server.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn admin_routes_refuse_members_and_anonymous() {
        let _g = env_lock();
        let (_dir, iam, full, _adapter) = scope_fixture("admgate");
        let scoped = iam
            .mint_scoped_token(
                "admgate",
                "ro",
                None,
                &["room:x".to_string()],
                None,
                false,
                false,
                false,
            )
            .unwrap();
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let body = json!({"tenant": "other", "label": "x", "target": "nobody"});
        for route in [
            "/admin/tenant",
            "/admin/revoke",
            "/admin/rm",
            "/admin/tenants",
        ] {
            for (tok, want) in [
                (Some(&full), StatusCode::FORBIDDEN),
                (Some(&scoped), StatusCode::FORBIDDEN),
                (None, StatusCode::UNAUTHORIZED),
            ] {
                let method = if route == "/admin/tenants" {
                    "GET"
                } else {
                    "POST"
                };
                let mut b = Request::builder()
                    .method(method)
                    .uri(route)
                    .header("content-type", "application/json");
                if let Some(t) = tok {
                    b = b.header("authorization", format!("Bearer {t}"));
                }
                let resp = app
                    .clone()
                    .oneshot(b.body(Body::from(body.to_string())).unwrap())
                    .await
                    .unwrap();
                assert_eq!(resp.status(), want, "{method} {route}");
            }
        }
        let q = json!({"query": "zq", "limit": 1});
        let (st, _) = post_as(&app, "/recall", &full, q.clone(), &[]).await;
        assert_eq!(st, StatusCode::OK);
        let (st, v) = post_as(&app, "/admin/revoke", &admin, json!({"target": full}), &[]).await;
        assert_eq!(
            (st, v["revoked"].as_u64()),
            (StatusCode::OK, Some(1)),
            "{v}"
        );
        let (st, _) = post_as(&app, "/recall", &full, q, &[]).await;
        assert_eq!(
            st,
            StatusCode::UNAUTHORIZED,
            "a revoked token stops working"
        );
        std::env::remove_var("DM_DATA_DIR");
    }

    #[test]
    fn a_short_env_tenant_token_is_refused() {
        let _g = env_lock();
        std::env::set_var("DM_TOKEN_SHORTT", "short");
        assert!(BearerAuth::from_env().is_err());
        std::env::remove_var("DM_TOKEN_SHORTT");
    }

    #[test]
    fn a_short_metrics_token_is_refused() {
        let _g = env_lock();
        std::env::set_var("DM_METRICS_TOKEN", "short");
        assert!(metrics_token_from_env().is_err());
        std::env::set_var("DM_METRICS_TOKEN", "");
        assert!(metrics_token_from_env().unwrap().is_none());
        std::env::set_var("DM_METRICS_TOKEN", "long-enough-0123456789");
        assert!(metrics_token_from_env().unwrap().is_some());
        std::env::remove_var("DM_METRICS_TOKEN");
    }

    /// A state for the readiness tests: a model-named embedder (so only what a test breaks
    /// fails), disk checks never reused, and vector retries due at once.
    #[cfg(feature = "zvec")]
    fn ready_state(iam: crate::iam::Iam) -> AppState {
        let mut st = app_state(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        st.embedder = Arc::new(NamedEmbedder(crate::embedder::HashEmbedder::new()));
        st.io_check_ttl = Duration::ZERO;
        st.vector_retry_base = Duration::from_millis(1);
        st
    }

    /// Put a file where `tenant`'s vector index directory belongs: its index cannot open.
    #[cfg(feature = "zvec")]
    fn block_vector_index(dir: &std::path::Path, tenant: &str) -> std::path::PathBuf {
        std::fs::create_dir_all(dir.join("vectors")).unwrap();
        let p = dir.join("vectors").join(tenant);
        std::fs::write(&p, "in the way").unwrap();
        p
    }

    // A tenant whose vector index did not open is retried on a schedule, so readiness comes
    // back once the cause is gone, with no restart and no request to that tenant (a server
    // that is not ready gets none). A retry that still fails waits twice as long next time.
    #[cfg(feature = "zvec")]
    #[allow(clippy::await_holding_lock)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_tenant_without_its_vector_index_heals_once_the_cause_clears() {
        let _g = env_lock();
        let (dir, iam, full, _bridge) = scope_fixture("healx");
        let st = ready_state(iam);
        let app = router_with_state(st.clone());
        let blocker = block_vector_index(&dir, "healx");
        let (code, v) = post_as(
            &app,
            "/remember",
            &full,
            json!({"text": "zhl saved while keyword only"}),
            &[],
        )
        .await;
        assert_eq!(code, StatusCode::OK, "keyword-only, as before: {v}");
        let early = v["uri"].as_str().unwrap().to_string();
        assert_eq!(readyz(&app).await.1, vec!["vectors".to_string()]);

        // a retry while the cause persists changes nothing, and backs off
        tokio::time::sleep(Duration::from_millis(5)).await;
        let first = st.vector_retry.lock().unwrap()["healx"].delay;
        assert_eq!(
            tokio::task::spawn_blocking({
                let st = st.clone();
                move || st.retry_vector_indexes()
            })
            .await
            .unwrap(),
            0
        );
        assert_eq!(
            st.vector_retry.lock().unwrap()["healx"].delay,
            first * 2,
            "the wait doubles"
        );
        assert_eq!(readyz(&app).await.1, vec!["vectors".to_string()]);

        // the cause goes away: the next retry opens the index and readiness returns
        std::fs::remove_file(&blocker).unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(
            tokio::task::spawn_blocking({
                let st = st.clone();
                move || st.retry_vector_indexes()
            })
            .await
            .unwrap(),
            1
        );
        let (code, failing, v) = readyz(&app).await;
        assert_eq!((code, failing.len()), (StatusCode::OK, 0), "{v}");
        // a full backfill (fresh index beside records) runs on its own thread: wait for it
        for _ in 0..200 {
            if backfills().lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(st.vector_retry.lock().unwrap().is_empty());
        let handle = st.memory_for("healx").unwrap();
        let index = local_ref(&handle.lock().unwrap())
            .vector_index()
            .expect("the cache holds the new handle");
        // hybrid recall gates on cosine: the save made while keyword-only was re-embedded after
        // the heal (it has its vector), and new saves are hybrid again
        let has_vector = |uri: &str, body: &str| {
            index
                .search(&st.embedder.embed(body), 10)
                .unwrap()
                .iter()
                .any(|h| h.uri == uri && h.score > 0.99)
        };
        assert!(
            has_vector(&early, "zhl saved while keyword only"),
            "re-embedded after the heal"
        );
        let (code, v) = post_as(
            &app,
            "/remember",
            &full,
            json!({"text": "zhl saved after the heal"}),
            &[],
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{v}");
        assert!(has_vector(
            v["uri"].as_str().unwrap(),
            "zhl saved after the heal"
        ));
        std::env::remove_var("DM_DATA_DIR");
    }

    // Under DM_REQUIRE_VECTORS a tenant whose index cannot open does not open at all; the retry
    // schedule opens it once the cause is gone, again without a request to it.
    #[cfg(feature = "zvec")]
    #[allow(clippy::await_holding_lock)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_tenant_opens_on_retry_under_require_vectors() {
        let _g = env_lock();
        let (dir, iam, full, _bridge) = scope_fixture("reqhealx");
        let st = ready_state(iam);
        let app = router_with_state(st.clone());
        let blocker = block_vector_index(&dir, "reqhealx");
        std::env::set_var("DM_REQUIRE_VECTORS", "1");
        let (code, _) = post_as(&app, "/recall", &full, json!({"query": "zrh"}), &[]).await;
        assert_eq!(
            code,
            StatusCode::INTERNAL_SERVER_ERROR,
            "refused, not degraded"
        );
        assert_eq!(readyz(&app).await.1, vec!["vectors".to_string()]);
        assert!(st.slot_for("reqhealx").lock().unwrap().is_none());
        std::fs::remove_file(&blocker).unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        let healed = tokio::task::spawn_blocking({
            let st = st.clone();
            move || st.retry_vector_indexes()
        })
        .await
        .unwrap();
        std::env::remove_var("DM_REQUIRE_VECTORS");
        assert_eq!(healed, 1);
        assert_eq!(readyz(&app).await.0, StatusCode::OK);
        assert!(
            st.slot_for("reqhealx").lock().unwrap().is_some(),
            "opened by the retry"
        );
        let (code, v) = post_as(
            &app,
            "/remember",
            &full,
            json!({"text": "zrh stored after the retry"}),
            &[],
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{v}");
        std::env::remove_var("DM_DATA_DIR");
    }

    #[test]
    fn vector_retries_back_off_from_5_s_to_5_min() {
        assert_eq!(
            next_retry_delay(VECTOR_RETRY_BASE, VECTOR_RETRY_BASE),
            Duration::from_secs(10)
        );
        assert_eq!(
            next_retry_delay(Duration::ZERO, VECTOR_RETRY_BASE),
            VECTOR_RETRY_BASE
        );
        assert_eq!(
            next_retry_delay(Duration::from_secs(200), VECTOR_RETRY_BASE),
            VECTOR_RETRY_MAX
        );
        assert_eq!(
            next_retry_delay(VECTOR_RETRY_MAX, VECTOR_RETRY_BASE),
            VECTOR_RETRY_MAX
        );
    }

    // The start-up pass opens every known tenant that has a database (IAM's active tenants and
    // the env tokens' tenants) before the server reports ready, so a tenant whose vector index
    // cannot open is caught before traffic, not at its first request. A registered tenant never
    // written to is not opened (nothing to judge, no files created).
    #[cfg(feature = "zvec")]
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn start_up_opens_known_tenants_before_the_server_is_ready() {
        let _g = env_lock();
        let (dir, iam, _full, _bridge) = scope_fixture("bootx");
        iam.create_tenant("idlex", "", "", None).unwrap();
        std::fs::create_dir_all(dir.join("tenants")).unwrap();
        for t in ["bootx", "bootenvx"] {
            crate::sqlite::SqliteStore::open(&dir.join("tenants").join(format!("{t}.db"))).unwrap();
        }
        block_vector_index(&dir, "bootenvx");
        std::env::set_var("DM_TOKEN_BOOTENVX", "bootenv-secret-0123456789");
        let st = ready_state(iam);
        std::env::remove_var("DM_TOKEN_BOOTENVX");
        let app = router_with_state(st.clone());
        st.started.store(false, Ordering::SeqCst);
        assert_eq!(readyz(&app).await.1, vec!["startup".to_string()]);
        let opened = tokio::task::spawn_blocking({
            let st = st.clone();
            move || st.open_known_tenants()
        })
        .await
        .unwrap();
        st.started.store(true, Ordering::SeqCst);
        assert_eq!(opened, 2, "bootx (IAM) and bootenvx (env token)");
        assert_eq!(
            readyz(&app).await.1,
            vec!["vectors".to_string()],
            "judged before any request"
        );
        assert!(
            !dir.join("tenants").join("idlex.db").exists(),
            "a tenant never written to is not opened"
        );
        std::env::remove_var("DM_DATA_DIR");
    }

    // The disk checks behind /readyz (a probe file written and synced, an IAM query) are reused
    // for a moment, so a probe loop cannot become an fsync loop; the probe leaves no file.
    #[cfg(all(unix, feature = "zvec"))]
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn readiness_reuses_its_disk_checks_briefly() {
        let _g = env_lock();
        use std::os::unix::fs::PermissionsExt;
        let (dir, iam, _full, _bridge) = scope_fixture("cachex");
        let mut st = ready_state(iam);
        st.io_check_ttl = Duration::from_secs(3600);
        let app = router_with_state(st.clone());
        assert_eq!(readyz(&app).await.0, StatusCode::OK);
        if unsafe { libc::geteuid() } != 0 {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            let cached = readyz(&app).await.0;
            let mut fresh = st.clone();
            fresh.io_check_ttl = Duration::ZERO;
            let (code, failing, _) = readyz(&router_with_state(fresh)).await;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(
                cached,
                StatusCode::OK,
                "reused within the TTL: no new probe"
            );
            assert_eq!(
                (code, failing),
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    vec!["data_dir".to_string()]
                )
            );
        }
        let left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains("readyz-probe"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
        std::env::remove_var("DM_DATA_DIR");
    }

    // The probe never writes through a path it did not create: a symlink (or any file) under
    // the name it picks is left alone and the next name is used.
    #[cfg(unix)]
    #[test]
    fn the_readiness_probe_never_follows_a_planted_symlink() {
        let dir = crate::testutil::tmp_dir("probe");
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("precious");
        std::fs::write(&target, "keep me").unwrap();
        let next = PROBE_SEQ.load(Ordering::SeqCst);
        for n in next..next + 2 {
            std::os::unix::fs::symlink(
                &target,
                dir.join(format!(".readyz-probe-{}-{n}", std::process::id())),
            )
            .unwrap();
        }
        probe_dir(&dir).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep me");
        let links = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(".readyz-probe"))
            .count();
        assert_eq!(
            links, 2,
            "the planted links are not ours to remove, and our own probe is gone"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // A request that passed the `closing` check and then waited for the tenant lock while the
    // stop began gets 503 once it has the lock: it never writes after the shutdown flush.
    #[cfg(feature = "zvec")]
    #[allow(clippy::await_holding_lock)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_request_that_waited_for_the_lock_through_the_close_answers_503() {
        let _g = env_lock();
        let (dir, iam, full, _bridge) = scope_fixture("waitx");
        let st = ready_state(iam);
        let app = router_with_state(st.clone());
        let (code, _) = post_as(
            &app,
            "/remember",
            &full,
            json!({"text": "zwt before the stop"}),
            &[],
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        let handle = st.memory_for("waitx").unwrap();
        let (hold_tx, hold_rx) = std::sync::mpsc::channel::<()>();
        let (held_tx, held_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let _g = handle.lock().unwrap();
            held_tx.send(()).unwrap();
            let _ = hold_rx.recv_timeout(Duration::from_secs(30));
        });
        held_rx.recv().unwrap();
        let (app2, full2) = (app.clone(), full.clone());
        let req = tokio::spawn(async move {
            post_as(
                &app2,
                "/remember",
                &full2,
                json!({"text": "zwt after the flush"}),
                &[],
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(400)).await; // it is waiting for the lock now
        assert!(!req.is_finished());
        st.closing.store(true, Ordering::SeqCst);
        let _ = hold_tx.send(());
        holder.join().unwrap();
        let (code, v) = req.await.unwrap();
        assert_eq!(
            (code, v["error"].as_str()),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Some("server is shutting down")
            )
        );
        assert!(
            live_rows_with_body(&dir, "waitx", "zwt after the flush").is_empty(),
            "nothing written"
        );
        std::env::remove_var("DM_DATA_DIR");
    }

    #[test]
    fn permits_bound_how_many_run_at_once() {
        let permits = Arc::new(Permits::new(2));
        let (active, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let threads: Vec<_> = (0..6)
            .map(|_| {
                let (permits, active, peak) = (permits.clone(), active.clone(), peak.clone());
                std::thread::spawn(move || {
                    let (_p, _) = permits.acquire();
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(30));
                    active.fetch_sub(1, Ordering::SeqCst);
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(peak.load(Ordering::SeqCst), 2);
        assert_eq!(*permits.free.lock().unwrap(), 2, "every permit came back");
        assert_eq!(Permits::new(0).total, 1, "at least one");
    }

    // Embedding outside the tenant lock is bounded: with one save permit, two long saves embed
    // one after the other (not at once, as they would without a bound), and a recall, which
    // has permits of its own, is answered while they run.
    #[cfg(feature = "zvec")]
    #[allow(clippy::await_holding_lock)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn embedding_is_bounded_and_a_recall_does_not_queue_behind_saves() {
        let _g = env_lock();
        let (_dir, iam, full, _bridge) = scope_fixture("gatex");
        let slow = Arc::new(SlowEmbedder::new(Duration::from_millis(1500)));
        let mut st = app_state(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        st.embedder = slow.clone();
        st.embed_gate = Arc::new(EmbedGate {
            saves: Permits::new(1),
            queries: Permits::new(1),
        });
        let app = router_with_state(st.clone());
        let (code, _) = post_as(
            &app,
            "/remember",
            &full,
            json!({"text": "zgt the storage pool is healthy"}),
            &[],
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        let waits = crate::metrics::embed_permit_waits(crate::metrics::EmbedPool::Save);
        let saves: Vec<_> = (0..2)
            .map(|i| {
                let (app, full) = (app.clone(), full.clone());
                tokio::spawn(async move {
                    post_as(
                        &app,
                        "/remember",
                        &full,
                        json!({"text": format!("zgt long save {i} {SLOW_MARK}")}),
                        &[],
                    )
                    .await
                })
            })
            .collect();
        let t0 = Instant::now();
        while !slow.started.load(Ordering::SeqCst) {
            assert!(
                t0.elapsed() < Duration::from_secs(30),
                "the slow embed never started"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let t = Instant::now();
        let (code, v) = post_as(
            &app,
            "/recall",
            &full,
            json!({"query": "storage pool", "limit": 5}),
            &[],
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{v}");
        assert!(
            t.elapsed() < Duration::from_millis(1200),
            "the recall waited {:?} behind the saves",
            t.elapsed()
        );
        for s in saves {
            let (code, v) = s.await.unwrap();
            assert_eq!(code, StatusCode::OK, "{v}");
        }
        assert_eq!(
            slow.peak.load(Ordering::SeqCst),
            1,
            "the two long saves never embedded at once"
        );
        assert!(
            crate::metrics::embed_permit_waits(crate::metrics::EmbedPool::Save) >= waits + 2,
            "each save's permit wait is recorded"
        );
        std::env::remove_var("DM_DATA_DIR");
    }

    /// Every file under `dir` whose bytes contain `needle`.
    fn files_holding(dir: &std::path::Path, needle: &str) -> Vec<String> {
        let mut hits = Vec::new();
        let Ok(rd) = std::fs::read_dir(dir) else {
            return hits;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                hits.extend(files_holding(&p, needle));
            } else if std::fs::read(&p)
                .is_ok_and(|b| b.windows(needle.len()).any(|w| w == needle.as_bytes()))
            {
                hits.push(p.display().to_string());
            }
        }
        hits
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn purge_over_http_erases_whole_segments_for_a_full_tenant_token_only() {
        let _g = env_lock();
        let (dir, iam, full, adapter) = scope_fixture("purgex");
        let (_, agent) = iam.create_tenant("purgex", "", "", Some("helper")).unwrap();
        let scoped = iam
            .mint_scoped_token(
                "purgex",
                "room",
                None,
                &["room:a".into()],
                Some("room:a"),
                false,
                false,
                false,
            )
            .unwrap();
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let save = |ns: &str, title: &str| json!({"kind": "memory", "namespace": ns, "title": title, "body": format!("zq9 {title} body")});
        let mut uris = Vec::new();
        for (ns, title) in [
            ("kmeta/o/p/area", "one"),
            ("kmeta/o/p/area", "two"),
            ("kmeta/o/p/area2", "sibling"),
        ] {
            let (st, v) = post_as(&app, "/import", &full, save(ns, title), &[]).await;
            assert_eq!(st, StatusCode::OK, "{v}");
            uris.push(v["uri"].as_str().unwrap().to_string());
        }
        let caps = |tok: String| {
            let app = app.clone();
            async move {
                let req = Request::builder()
                    .method("GET")
                    .uri("/capabilities")
                    .header("authorization", format!("Bearer {tok}"))
                    .body(Body::empty())
                    .unwrap();
                let resp = app.oneshot(req).await.unwrap();
                let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
                    .await
                    .unwrap();
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
            }
        };
        let c = caps(full.clone()).await;
        assert_eq!(
            (
                c["purge"].as_bool(),
                c["purge_allowed"].as_bool(),
                c["agent"].is_null()
            ),
            (Some(true), Some(true), true),
            "{c}"
        );
        let c = caps(agent.clone()).await;
        assert_eq!(
            (c["purge_allowed"].as_bool(), c["agent"].as_str()),
            (Some(false), Some("helper")),
            "{c}"
        );
        assert_eq!(
            caps(scoped.clone()).await["purge_allowed"].as_bool(),
            Some(false)
        );
        let body = json!({"namespaces": ["kmeta/o/p/area"]});
        for (who, tok, hdrs) in [
            ("adapter", &adapter, &[("x-dm-write-scope", "room:a")][..]),
            ("scoped", &scoped, &[][..]),
            ("agent", &agent, &[][..]),
        ] {
            let (st, v) = post_as(&app, "/purge", tok, body.clone(), hdrs).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "{who}: {v}");
        }
        for bad in [
            json!({"namespaces": []}),
            json!({"namespaces": [""]}),
            json!({"namespaces": ["/kmeta"]}),
            json!({"namespaces": ["a/../b"]}),
        ] {
            let (st, v) = post_as(&app, "/purge", &full, bad.clone(), &[]).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}: {v}");
        }
        #[cfg(feature = "zvec")]
        assert!(
            !files_holding(&dir.join("vectors"), &uris[0]).is_empty(),
            "control: the record's uri is in its vector index"
        );
        let (st, v) = post_as(&app, "/purge", &full, body.clone(), &[]).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["records"], 2, "{v}");
        assert!(v["purged"].as_u64().unwrap() >= 2, "{v}");
        for u in &uris[..2] {
            let (_, h) = post_as(&app, "/history", &full, json!({"uri": u}), &[]).await;
            assert_eq!(
                h.as_array().map(|a| a.len()),
                Some(0),
                "no version of {u} is left: {h}"
            );
            #[cfg(feature = "zvec")]
            assert_eq!(
                files_holding(&dir.join("vectors"), u),
                Vec::<String>::new(),
                "{u} is in no vector index file"
            );
            assert_eq!(
                files_holding(&dir.join("tenants"), u),
                Vec::<String>::new(),
                "{u} is in no database file"
            );
        }
        let (_, h) = post_as(&app, "/history", &full, json!({"uri": uris[2]}), &[]).await;
        assert_eq!(
            h.as_array().map(|a| a.len()),
            Some(1),
            "area2 is another segment: {h}"
        );
        let (st, v) = post_as(&app, "/purge", &full, body, &[]).await;
        assert_eq!(
            (st, v["purged"].as_u64(), v["records"].as_u64()),
            (StatusCode::OK, Some(0), Some(0)),
            "safe to send twice: {v}"
        );
        let (st, v) = post_as(
            &app,
            "/recall",
            &full,
            json!({"query": "zq9 sibling body", "limit": 5}),
            &[],
        )
        .await;
        assert!(
            st == StatusCode::OK
                && v.as_array()
                    .is_some_and(|a| a.iter().any(|h| h["uri"] == uris[2])),
            "the kept record is still recalled: {v}"
        );
        std::env::remove_var("DM_DATA_DIR");
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn purge_tenant_erases_a_suspended_tenant_and_nothing_beside_it() {
        let _g = env_lock();
        let (dir, iam, full, _adapter) = scope_fixture("ptx");
        let (_, neighbour) = iam.create_tenant("ptx2", "", "", None).unwrap();
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let rec = json!({"kind": "memory", "namespace": "notes", "title": "zq10 private", "body": "zq10 body"});
        for tok in [&full, &neighbour] {
            let (st, v) = post_as(&app, "/import", tok, rec.clone(), &[]).await;
            assert_eq!(st, StatusCode::OK, "{v}");
        }
        // A copy an earlier torn open set aside: it is the tenant's data too.
        #[cfg(feature = "zvec")]
        std::fs::create_dir_all(dir.join("vectors").join("ptx.corrupt-20261027T000000Z")).unwrap();
        let target = |t: &str| json!({"target": t});
        let (st, _) = post_as(&app, "/admin/purge_tenant", &full, target("ptx"), &[]).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "a member token is refused");
        let (st, _) = post_as(&app, "/admin/purge_tenant", &admin, target("nosuch"), &[]).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        let (st, v) = post_as(&app, "/admin/purge_tenant", &admin, target("ptx"), &[]).await;
        assert_eq!(
            st,
            StatusCode::CONFLICT,
            "active: /admin/rm comes first: {v}"
        );

        let (st, _) = post_as(&app, "/admin/rm", &admin, target("ptx"), &[]).await;
        assert_eq!(st, StatusCode::OK);
        let (st, v) = post_as(&app, "/admin/purge_tenant", &admin, target("ptx"), &[]).await;
        assert_eq!(
            (st, v["purged"].as_bool()),
            (StatusCode::OK, Some(true)),
            "{v}"
        );
        let left = |sub: &str, t: &str| -> Vec<String> {
            std::fs::read_dir(dir.join(sub))
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n == t || n.starts_with(&format!("{t}.")))
                .collect()
        };
        assert_eq!(
            left("tenants", "ptx"),
            Vec::<String>::new(),
            "no database file of the tenant is left"
        );
        #[cfg(feature = "zvec")]
        assert_eq!(
            left("vectors", "ptx"),
            Vec::<String>::new(),
            "no vector index, marker or set-aside copy is left"
        );
        assert!(
            !left("tenants", "ptx2").is_empty(),
            "the neighbour ptx2 is untouched"
        );
        #[cfg(feature = "zvec")]
        assert!(
            !left("vectors", "ptx2").is_empty(),
            "the neighbour ptx2's vector index is untouched"
        );
        let (st, v) = post_as(
            &app,
            "/recall",
            &neighbour,
            json!({"query": "zq10 body", "limit": 5}),
            &[],
        )
        .await;
        assert!(
            st == StatusCode::OK && v.as_array().is_some_and(|a| !a.is_empty()),
            "the neighbour still serves: {v}"
        );

        let (st, v) = post_as(&app, "/admin/purge_tenant", &admin, target("ptx"), &[]).await;
        assert_eq!(
            (st, v["purged"].as_bool()),
            (StatusCode::OK, Some(false)),
            "safe to send twice: {v}"
        );
        let iam = crate::iam::Iam::open_at(&dir.join("iam.db")).unwrap();
        assert_eq!(iam.tenant_status("ptx").unwrap().as_deref(), Some("purged"));
        let c = rusqlite::Connection::open(dir.join("iam.db")).unwrap();
        let toks: i64 = c
            .query_row("SELECT COUNT(*) FROM tokens WHERE tenant='ptx'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(toks, 0, "the tenant's tokens are deleted, not just revoked");
        let (st, _) = post_as(
            &app,
            "/recall",
            &full,
            json!({"query": "zq10", "limit": 5}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "its old token is gone");
        std::env::remove_var("DM_DATA_DIR");
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn env_token_of_a_suspended_tenant_is_refused() {
        let _g = env_lock();
        let (dir, iam, _full, _adapter) = scope_fixture("esus");
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        std::env::set_var("DM_TOKEN_ESUS", "envtok-0123456789abcd");
        let env_tok = "envtok-0123456789abcd".to_string();
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let (st, v) = post_as(
            &app,
            "/recall",
            &env_tok,
            json!({"query": "zq", "limit": 1}),
            &[],
        )
        .await;
        assert_eq!(
            st,
            StatusCode::OK,
            "the env token serves an active tenant: {v}"
        );
        let (st, _) = post_as(&app, "/admin/rm", &admin, json!({"target": "esus"}), &[]).await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = post_as(
            &app,
            "/recall",
            &env_tok,
            json!({"query": "zq", "limit": 1}),
            &[],
        )
        .await;
        assert_eq!(
            st,
            StatusCode::UNAUTHORIZED,
            "suspended: the env token no longer serves"
        );
        std::env::remove_var("DM_TOKEN_ESUS");
        std::env::remove_var("DM_DATA_DIR");
    }

    #[cfg(feature = "zvec")]
    #[test]
    fn a_purged_tenant_is_not_reopened() {
        let _g = env_lock();
        let (dir, iam, _full, _adapter) = scope_fixture("pgate");
        let st = ready_state(iam);
        drop(st.memory_for("pgate").unwrap());
        crate::iam::Iam::open_at(&dir.join("iam.db"))
            .unwrap()
            .remove_tenant("pgate")
            .unwrap();
        assert!(matches!(
            st.purge_tenant("pgate").unwrap(),
            PurgeTenant::Purged
        ));
        let e = st
            .memory_for("pgate")
            .err()
            .expect("a purged tenant does not reopen");
        assert!(e.to_string().contains("purged"), "{e:#}");
        assert!(!tenant_db_exists("pgate"), "no database was recreated");
        std::env::remove_var("DM_DATA_DIR");
    }

    // ---- #55: POST /admin/purge, erase namespace prefixes inside one named tenant (tests first) ----

    fn admin_lines() -> Vec<String> {
        ADMIN_LINES.with(|r| std::mem::take(&mut *r.borrow_mut()))
    }

    /// Tenant `ppx` holds, in the global scope unless noted: person p1 (a document, plus a room
    /// record written by an adapter in `channel:s/c1`), person p10 (a shared leading part), person
    /// p2, and a record outside `knowledge/`. Tenant `ppy` holds its own p1 record. Returns the
    /// data dir, the router, the admin token, the full tokens of ppx and ppy, the adapter token.
    async fn pp_fixture() -> (std::path::PathBuf, Router, String, String, String, String) {
        let (dir, iam, full, adapter) = scope_fixture("ppx");
        let (_t, other) = iam.create_tenant("ppy", "", "", None).unwrap();
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let rec = |ns: &str, title: &str, body: &str| json!({"kind": "memory", "namespace": ns, "title": title, "body": body});
        let room = [
            ("x-dm-scopes", "channel:s/c1"),
            ("x-dm-write-scope", "channel:s/c1"),
        ];
        for (tok, hdrs, r) in [
            (
                &full,
                &[][..],
                rec(
                    "knowledge/org1/p1/doc",
                    "pp55 p1 doc",
                    "pp55 alpha p1 secret",
                ),
            ),
            (
                &adapter,
                &room[..],
                rec(
                    "knowledge/org1/p1/room",
                    "pp55 p1 room",
                    "pp55 beta p1 room secret",
                ),
            ),
            (
                &full,
                &[][..],
                rec(
                    "knowledge/org1/p10/doc",
                    "pp55 p10 doc",
                    "pp55 keeps p10 text",
                ),
            ),
            (
                &full,
                &[][..],
                rec("knowledge/org1/p2/doc", "pp55 p2 doc", "pp55 keeps p2 text"),
            ),
            (
                &full,
                &[][..],
                rec("notes/misc", "pp55 notes", "pp55 keeps notes text"),
            ),
            (
                &other,
                &[][..],
                rec(
                    "knowledge/org1/p1/doc",
                    "pp55 other tenant",
                    "pp55 other tenant keeps p1 text",
                ),
            ),
        ] {
            let (st, v) = post_as(&app, "/import", tok, r, hdrs).await;
            assert_eq!(st, StatusCode::OK, "{v}");
        }
        (dir, app, admin, full, other, adapter)
    }

    async fn pp_recall(app: &Router, tok: &str, q: &str, hdrs: &[(&str, &str)]) -> Vec<String> {
        let (st, v) = post_as(app, "/recall", tok, json!({"query": q, "limit": 20}), hdrs).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        v.as_array()
            .unwrap()
            .iter()
            .filter_map(|h| h["body"].as_str().map(str::to_string))
            .collect()
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn admin_purge_prefix_erases_one_persons_prefix_and_nothing_else() {
        let _g = env_lock();
        let (dir, app, admin, full, other, _adapter) = pp_fixture().await;
        let req = |ns: &[&str]| json!({"tenant": "ppx", "namespaces": ns});
        // D3: purging p1 never touches p10 (a shared leading part) nor p2, nor the other root.
        let (st, v) = post_as(
            &app,
            "/admin/purge",
            &admin,
            req(&["knowledge/org1/p1"]),
            &[],
        )
        .await;
        assert_eq!(
            (st, v["records"].as_u64()),
            (StatusCode::OK, Some(2)),
            "the document and the room record of p1, in every scope: {v}"
        );
        assert!(v["purged"].as_u64().unwrap() >= 2, "{v}");
        // D4: the text is in no database or vector file; the others keep their counts.
        assert_eq!(
            files_holding(&dir.join("tenants"), "pp55 alpha p1 secret"),
            Vec::<String>::new()
        );
        assert_eq!(
            files_holding(&dir.join("tenants"), "pp55 beta p1 room secret"),
            Vec::<String>::new()
        );
        let kept = pp_recall(&app, &full, "pp55 keeps text", &[]).await;
        for want in [
            "pp55 keeps p10 text",
            "pp55 keeps p2 text",
            "pp55 keeps notes text",
        ] {
            assert!(kept.iter().any(|b| b == want), "{want} survives: {kept:?}");
        }
        assert!(
            !kept
                .iter()
                .any(|b| b.contains("p1 secret") || b.contains("p1 room secret")),
            "{kept:?}"
        );
        // One tenant per call: the same prefix in the other tenant is untouched.
        let theirs = pp_recall(&app, &other, "pp55 other tenant keeps", &[]).await;
        assert!(
            theirs
                .iter()
                .any(|b| b == "pp55 other tenant keeps p1 text"),
            "{theirs:?}"
        );
        // D5: idempotent, a repeat is 200 with nothing.
        let (st, v) = post_as(
            &app,
            "/admin/purge",
            &admin,
            req(&["knowledge/org1/p1"]),
            &[],
        )
        .await;
        assert_eq!(
            (st, v["purged"].as_u64(), v["records"].as_u64()),
            (StatusCode::OK, Some(0), Some(0)),
            "{v}"
        );
        // Several prefixes in one call, and a trailing slash is the same prefix.
        let (st, v) = post_as(
            &app,
            "/admin/purge",
            &admin,
            req(&["knowledge/org1/p10/", "knowledge/org1/p2"]),
            &[],
        )
        .await;
        assert_eq!(
            (st, v["records"].as_u64()),
            (StatusCode::OK, Some(2)),
            "{v}"
        );
        std::env::remove_var("DM_DATA_DIR");
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn admin_purge_prefix_refuses_what_it_must_and_erases_nothing_then() {
        let _g = env_lock();
        let (_dir, app, admin, full, _other, adapter) = pp_fixture().await;
        let ok_body = json!({"tenant": "ppx", "namespaces": ["knowledge/org1/p1"]});
        // D1: admin token only.
        for tok in [&full, &adapter] {
            let (st, _) = post_as(&app, "/admin/purge", tok, ok_body.clone(), &[]).await;
            assert_eq!(
                st,
                StatusCode::FORBIDDEN,
                "a tenant or adapter token never erases here"
            );
        }
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/purge")
                    .header("content-type", "application/json")
                    .body(Body::from(ok_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        // D1: unknown tenant is 404.
        let (st, v) = post_as(
            &app,
            "/admin/purge",
            &admin,
            json!({"tenant": "nosuch", "namespaces": ["knowledge/org1/p1"]}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        assert_eq!(v["error"].as_str(), Some("no such tenant"), "{v}");
        // A malformed body from a non-admin is 403, not 422: the admin check runs before the body.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/purge")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {full}"))
                    .body(Body::from("{not json"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        // A bad prefix is 400 even for an unknown tenant: validation runs before the lookup.
        let (st, _) = post_as(
            &app,
            "/admin/purge",
            &admin,
            json!({"tenant": "nosuch", "namespaces": [""]}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        // D2: one test per refusal, each answers 400 and names the reason.
        let long = "a".repeat(1025);
        let many: Vec<String> = (0..65).map(|i| format!("knowledge/org1/p{i}")).collect();
        let cases: Vec<(&str, serde_json::Value)> = vec![
            ("empty list", json!({"tenant": "ppx", "namespaces": []})),
            ("empty prefix", json!({"tenant": "ppx", "namespaces": [""]})),
            ("slash only", json!({"tenant": "ppx", "namespaces": ["/"]})),
            (
                "leading slash",
                json!({"tenant": "ppx", "namespaces": ["/knowledge"]}),
            ),
            (
                "empty segment",
                json!({"tenant": "ppx", "namespaces": ["knowledge//p1"]}),
            ),
            (
                "dot segment",
                json!({"tenant": "ppx", "namespaces": ["knowledge/./p1"]}),
            ),
            (
                "dot-dot segment",
                json!({"tenant": "ppx", "namespaces": ["knowledge/../p1"]}),
            ),
            (
                "one bad among good",
                json!({"tenant": "ppx", "namespaces": ["knowledge/org1/p1", ""]}),
            ),
            (
                "too many prefixes",
                json!({"tenant": "ppx", "namespaces": many}),
            ),
            (
                "prefix too long",
                json!({"tenant": "ppx", "namespaces": [long]}),
            ),
            (
                "empty tenant",
                json!({"tenant": "", "namespaces": ["knowledge/org1/p1"]}),
            ),
        ];
        for (name, body) in cases {
            let (st, v) = post_as(&app, "/admin/purge", &admin, body, &[]).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{name}: {v}");
        }
        // Unknown fields and a missing tenant are refused before anything runs.
        for body in [
            json!({"tenant": "ppx", "namespaces": ["knowledge/org1/p1"], "scope": "x"}),
            json!({"namespaces": ["knowledge/org1/p1"]}),
            json!({"tenant": "ppx", "tenants": ["ppy"], "namespaces": ["knowledge/org1/p1"]}),
        ] {
            let (st, _) = post_as(&app, "/admin/purge", &admin, body, &[]).await;
            assert!(st.is_client_error() && st != StatusCode::NOT_FOUND, "{st}");
        }
        // After every refusal nothing was erased.
        let all = pp_recall(&app, &full, "pp55 alpha p1 secret", &[]).await;
        assert!(all.iter().any(|b| b == "pp55 alpha p1 secret"), "{all:?}");
        std::env::remove_var("DM_DATA_DIR");
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn admin_purge_prefix_refuses_control_characters_in_a_prefix() {
        let _g = env_lock();
        let (_dir, app, admin, _full, _other, _adapter) = pp_fixture().await;
        for bad in [
            "knowledge/org1/p1\u{0}",
            "knowledge/org1/p1\n",
            "knowledge/org1/\tp1",
            "knowledge\u{7f}/p1",
        ] {
            let (st, v) = post_as(
                &app,
                "/admin/purge",
                &admin,
                json!({"tenant": "ppx", "namespaces": [bad]}),
                &[],
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{bad:?}: {v}");
        }
        std::env::remove_var("DM_DATA_DIR");
    }

    #[test]
    fn prefixes_hash_is_none_without_a_key_and_keyed_with_one() {
        let list = vec!["knowledge/org1/p1".to_string()];
        // No random key (the system source failed): the log must not carry a plain sha of a
        // person-id prefix, so it says `none`.
        assert_eq!(prefixes_hash_with(None, &list), "none");
        let a = prefixes_hash_with(Some([1u8; 16]), &list);
        let b = prefixes_hash_with(Some([2u8; 16]), &list);
        assert_eq!(a.len(), 8);
        assert_ne!(a, b, "two keys give two hashes");
        assert_ne!(a, "none");
        assert_eq!(a, prefixes_hash_with(Some([1u8; 16]), &list));
    }

    /// Reads every file under `dir` (databases, -wal, -shm, vector files) and says whether any
    /// holds `needle`.
    fn tree_holds(dir: &std::path::Path, needle: &str) -> Vec<String> {
        let mut hits = Vec::new();
        let mut todo = vec![dir.to_path_buf()];
        while let Some(d) = todo.pop() {
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    todo.push(p);
                } else if let Ok(b) = std::fs::read(&p) {
                    if b.windows(needle.len()).any(|w| w == needle.as_bytes()) {
                        hits.push(p.display().to_string());
                    }
                }
            }
        }
        hits
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn admin_purge_prefix_leaves_the_erased_text_in_no_file_of_the_data_dir() {
        let _g = env_lock();
        let (dir, app, admin, _full, _other, _adapter) = pp_fixture().await;
        let (st, v) = post_as(
            &app,
            "/admin/purge",
            &admin,
            json!({"tenant": "ppx", "namespaces": ["knowledge/org1/p1"]}),
            &[],
        )
        .await;
        assert_eq!(
            (st, v["records"].as_u64()),
            (StatusCode::OK, Some(2)),
            "{v}"
        );
        for gone in ["pp55 alpha p1 secret", "pp55 beta p1 room secret"] {
            assert_eq!(tree_holds(&dir, gone), Vec::<String>::new(), "{gone}");
        }
        // The control: text that was not erased is still on disk, so the scan can see text.
        let kept = tree_holds(&dir, "pp55 keeps p2 text");
        assert!(!kept.is_empty(), "the scan finds kept text");
        std::env::remove_var("DM_DATA_DIR");
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn admin_purge_prefix_counts_and_hashes_the_canonical_prefix_list() {
        let _g = env_lock();
        let (_dir, app, admin, _full, _other, _adapter) = pp_fixture().await;
        admin_lines();
        // The same prefix three ways (trailing slash, repeated) is one prefix.
        let (st, v) = post_as(
            &app,
            "/admin/purge",
            &admin,
            json!({"tenant": "ppx", "namespaces": ["knowledge/org1/p1", "knowledge/org1/p1/", "knowledge/org1/p1"]}),
            &[],
        )
        .await;
        assert_eq!(
            (st, v["records"].as_u64()),
            (StatusCode::OK, Some(2)),
            "{v}"
        );
        let (st, _) = post_as(
            &app,
            "/admin/purge",
            &admin,
            json!({"tenant": "ppx", "namespaces": ["knowledge/org1/p1/"]}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        // A different list is a different hash.
        let (st, _) = post_as(
            &app,
            "/admin/purge",
            &admin,
            json!({"tenant": "ppx", "namespaces": ["knowledge/org1/p2"]}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let lines = admin_lines();
        assert_eq!(lines.len(), 3, "{lines:?}");
        let field = |l: &str, k: &str| {
            l.split(' ')
                .find_map(|f| f.strip_prefix(k))
                .map(str::to_string)
        };
        assert_eq!(
            field(&lines[0], "prefixes="),
            Some("1".to_string()),
            "{}",
            lines[0]
        );
        assert_eq!(
            field(&lines[0], "hash="),
            field(&lines[1], "hash="),
            "the same canonical list hashes the same: {lines:?}"
        );
        assert_ne!(
            field(&lines[0], "hash="),
            field(&lines[2], "hash="),
            "{lines:?}"
        );
        std::env::remove_var("DM_DATA_DIR");
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn admin_purge_prefix_covers_an_empty_tenant_and_a_suspended_one() {
        let _g = env_lock();
        let (dir, app, admin, _full, other, _adapter) = pp_fixture().await;
        // A tenant that exists but has no records and no database file yet: 200, nothing erased.
        let iam = crate::iam::Iam::open_at(&dir.join("iam.db")).unwrap();
        iam.create_tenant("ppz", "", "", None).unwrap();
        let (st, v) = post_as(
            &app,
            "/admin/purge",
            &admin,
            json!({"tenant": "ppz", "namespaces": ["knowledge/org1/p1"]}),
            &[],
        )
        .await;
        assert_eq!(
            (st, v["records"].as_u64()),
            (StatusCode::OK, Some(0)),
            "{v}"
        );
        // A suspended tenant can still be erased, as with /admin/purge_scope.
        iam.remove_tenant("ppy").unwrap();
        let _ = other;
        let (st, v) = post_as(
            &app,
            "/admin/purge",
            &admin,
            json!({"tenant": "ppy", "namespaces": ["knowledge/org1/p1"]}),
            &[],
        )
        .await;
        assert_eq!(
            (st, v["records"].as_u64()),
            (StatusCode::OK, Some(1)),
            "{v}"
        );
        std::env::remove_var("DM_DATA_DIR");
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn capabilities_report_the_admin_prefix_purge() {
        let _g = env_lock();
        let (_dir, iam, full, _bridge) = scope_fixture("ppcap");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/capabilities")
                    .header("authorization", format!("Bearer {full}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(v["purge_admin_prefix"], json!(true), "{v}");
        std::env::remove_var("DM_DATA_DIR");
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn admin_purge_prefix_logs_one_line_with_counts_and_a_hash_never_the_prefix() {
        let _g = env_lock();
        let (_dir, app, admin, _full, _other, _adapter) = pp_fixture().await;
        admin_lines();
        let (st, _) = post_as(
            &app,
            "/admin/purge",
            &admin,
            json!({"tenant": "ppx", "namespaces": ["knowledge/org1/p1"]}),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let lines = admin_lines();
        assert_eq!(lines.len(), 1, "one line a call: {lines:?}");
        let l = &lines[0];
        assert!(
            l.contains("purge_prefix")
                && l.contains("tenant=ppx")
                && l.contains("prefixes=1")
                && l.contains("records=2"),
            "{l}"
        );
        assert!(l.contains("hash="), "{l}");
        assert!(
            !l.contains("knowledge") && !l.contains("org1") && !l.contains("p1/"),
            "the prefix text is never logged: {l}"
        );
        std::env::remove_var("DM_DATA_DIR");
    }

    #[cfg(feature = "zvec")]
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn admin_purge_prefix_answers_503_while_the_tenant_backfills() {
        let _g = env_lock();
        let (_dir, app, admin, full, _other, _adapter) = pp_fixture().await;
        backfills().lock().unwrap().insert("ppx".to_string());
        let (st, _) = post_as(
            &app,
            "/admin/purge",
            &admin,
            json!({"tenant": "ppx", "namespaces": ["knowledge/org1/p1"]}),
            &[],
        )
        .await;
        backfills().lock().unwrap().remove("ppx");
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        let all = pp_recall(&app, &full, "pp55 alpha p1 secret", &[]).await;
        assert!(
            all.iter().any(|b| b == "pp55 alpha p1 secret"),
            "nothing erased: {all:?}"
        );
        std::env::remove_var("DM_DATA_DIR");
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn purge_scope_is_admin_only_and_leaves_other_scopes() {
        let _g = env_lock();
        let (dir, iam, full, adapter) = scope_fixture("pscx");
        let admin = iam
            .ensure_admin_from(None)
            .unwrap()
            .expect("bootstrap admin");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let rec = |title: &str, body: &str| json!({"kind": "memory", "namespace": "notes", "title": title, "body": body});
        let as_room = |r: &'static str| [("x-dm-scopes", r), ("x-dm-write-scope", r)];
        let (st, v) = post_as(
            &app,
            "/import",
            &adapter,
            rec("zq12 standup", "zq12 only in channel one"),
            &as_room("channel:s/c1"),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        #[cfg(feature = "zvec")]
        let gone = v["uri"].as_str().unwrap().to_string();
        let (st, _) = post_as(
            &app,
            "/import",
            &adapter,
            rec("zq12 other", "zq12 channel two keeps this"),
            &as_room("channel:s/c2"),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = post_as(
            &app,
            "/import",
            &full,
            rec("zq12 global", "zq12 everyone keeps this"),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let req = |t: &str, sc: &str| json!({"tenant": t, "scope": sc});
        for tok in [&full, &adapter] {
            let (st, _) = post_as(
                &app,
                "/admin/purge_scope",
                tok,
                req("pscx", "channel:s/c1"),
                &as_room("channel:s/c1"),
            )
            .await;
            assert_eq!(
                st,
                StatusCode::FORBIDDEN,
                "erasing is the admin's, not a tenant or adapter token's"
            );
        }
        let (st, _) = post_as(&app, "/admin/purge_scope", &admin, req("pscx", ""), &[]).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "the global scope is refused");
        let (st, _) = post_as(
            &app,
            "/admin/purge_scope",
            &admin,
            req("nosuch", "channel:s/c1"),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        #[cfg(feature = "zvec")]
        assert!(
            !files_holding(&dir.join("vectors"), &gone).is_empty(),
            "control: the record is in the vector index"
        );
        let (st, v) = post_as(
            &app,
            "/admin/purge_scope",
            &admin,
            req("pscx", "channel:s/c1"),
            &[],
        )
        .await;
        assert_eq!(
            (st, v["records"].as_u64()),
            (StatusCode::OK, Some(1)),
            "{v}"
        );
        #[cfg(feature = "zvec")]
        assert_eq!(
            files_holding(&dir.join("vectors"), &gone),
            Vec::<String>::new(),
            "no vector file holds the erased record"
        );
        assert_eq!(
            files_holding(&dir.join("tenants"), "zq12 only in channel one"),
            Vec::<String>::new()
        );
        let (st, v) = post_as(
            &app,
            "/admin/purge_scope",
            &admin,
            req("pscx", "channel:s/c1"),
            &[],
        )
        .await;
        assert_eq!(
            (st, v["purged"].as_u64(), v["records"].as_u64()),
            (StatusCode::OK, Some(0), Some(0)),
            "{v}"
        );
        let (_, v) = post_as(
            &app,
            "/recall",
            &adapter,
            json!({"query": "zq12 keeps this", "limit": 10}),
            &[("x-dm-scopes", "channel:s/c2")],
        )
        .await;
        let found: Vec<&str> = v
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|h| h["body"].as_str())
            .collect();
        assert!(
            found.contains(&"zq12 channel two keeps this")
                && found.contains(&"zq12 everyone keeps this"),
            "{v}"
        );

        let req = Request::builder()
            .method("GET")
            .uri("/capabilities")
            .header("authorization", format!("Bearer {adapter}"))
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let c: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            (
                c["purge_scope"].as_bool(),
                c["tenant"].as_str(),
                c["purge_allowed"].as_bool()
            ),
            (Some(true), Some("pscx"), Some(false)),
            "{c}"
        );
        std::env::remove_var("DM_DATA_DIR");
    }

    /// Serve `app` on a loopback port from a thread of its own (it ends with the test process):
    /// the address, for a raw socket.
    fn serve_raw(app: Router) -> std::net::SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        std::thread::spawn(move || {
            tokio::runtime::Runtime::new()
                .unwrap()
                .block_on(async move {
                    let l = tokio::net::TcpListener::from_std(listener).unwrap();
                    axum::serve(l, app).await.unwrap();
                })
        });
        addr
    }

    /// Send `head` (a request's head and whatever body bytes it sends), then return the status
    /// line of the reply, or why there was none within `wait`.
    fn raw_status(
        addr: std::net::SocketAddr,
        head: &str,
        wait: Duration,
    ) -> Result<String, String> {
        use std::io::{Read, Write};
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(wait)).unwrap();
        // a reply may close the socket before a long body is sent (a 413): read the reply anyway
        let _ = s.write_all(head.as_bytes());
        let mut buf = [0u8; 512];
        match s.read(&mut buf) {
            Ok(n) if n > 0 => Ok(String::from_utf8_lossy(&buf[..n])
                .lines()
                .next()
                .unwrap_or_default()
                .to_string()),
            Ok(_) => Err("connection closed without a reply".into()),
            Err(e) => Err(format!("no reply within {wait:?}: {e}")),
        }
    }

    /// A body that never finishes is dropped at the request timeout (2 s here), with a 408,
    /// not held for as long as the client stalls.
    #[test]
    fn a_stalled_body_is_dropped_at_the_request_timeout() {
        let _g = env_lock();
        let (_dir, iam, full, _bridge) = scope_fixture("stallbody");
        std::env::set_var("DM_REQUEST_TIMEOUT_SECS", "2");
        let addr = serve_raw(router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam)));
        std::env::remove_var("DM_REQUEST_TIMEOUT_SECS");
        // authenticated, declares 100 body bytes, sends 8
        let head = format!(
            "POST /recall HTTP/1.1\r\nHost: t\r\ncontent-type: application/json\r\n\
             authorization: Bearer {full}\r\ncontent-length: 100\r\n\r\n{{\"query\":"
        );
        let status = raw_status(addr, &head, Duration::from_secs(10))
            .expect("a stalled body must get an answer within the timeout");
        assert!(status.contains(" 408 "), "{status}");
        std::env::remove_var("DM_DATA_DIR");
    }

    /// A request with a body over the limit, from a client with no valid token, is refused 401
    /// before the server reads the body: no body is sent, and the reply still comes at once.
    #[test]
    fn an_unauthenticated_large_body_is_refused_before_it_is_read() {
        let _g = env_lock();
        let (_dir, iam, _full, _bridge) = scope_fixture("authfirst");
        let addr = serve_raw(router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam)));
        let body = "content-type: application/json\r\ncontent-length: 1048576\r\n\r\n";
        for auth in ["", "authorization: Bearer not-a-real-token\r\n"] {
            let head = format!("POST /remember HTTP/1.1\r\nHost: t\r\n{auth}{body}");
            let status = raw_status(addr, &head, Duration::from_secs(10))
                .expect("an unauthenticated request must be answered without its body");
            assert!(status.contains(" 401 "), "{auth:?}: {status}");
        }
        std::env::remove_var("DM_DATA_DIR");
    }

    /// The unauthenticated probe still answers, and an authenticated request with its whole body
    /// is served unchanged, both under the request timeout.
    #[test]
    fn healthz_and_a_complete_authenticated_request_are_unchanged() {
        let _g = env_lock();
        let (_dir, iam, full, _bridge) = scope_fixture("okpath");
        std::env::set_var("DM_REQUEST_TIMEOUT_SECS", "2");
        let addr = serve_raw(router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam)));
        std::env::remove_var("DM_REQUEST_TIMEOUT_SECS");
        let wait = Duration::from_secs(10);
        let health = raw_status(addr, "GET /healthz HTTP/1.1\r\nHost: t\r\n\r\n", wait).unwrap();
        assert!(health.contains(" 200 "), "{health}");
        let body = r#"{"query":"zz"}"#;
        let head = format!(
            "POST /recall HTTP/1.1\r\nHost: t\r\ncontent-type: application/json\r\n\
             authorization: Bearer {full}\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        let status = raw_status(addr, &head, wait).unwrap();
        assert!(status.contains(" 200 "), "{status}");
        std::env::remove_var("DM_DATA_DIR");
    }

    /// A bulk route is not cut at the normal limit (2 s here, against a 3 s handler), and a
    /// normal route is.
    #[test]
    fn a_bulk_route_outlives_the_request_timeout_and_a_normal_route_does_not() {
        let _g = env_lock();
        let mut st = app_state(Arc::new(BearerAuth::from_env().unwrap()), None);
        st.request_timeout = Some(Duration::from_secs(2));
        async fn slow() -> &'static str {
            tokio::time::sleep(Duration::from_secs(3)).await;
            "done"
        }
        let app = Router::new()
            .route("/import", post(slow))
            .route("/recall", post(slow))
            .layer(axum::middleware::from_fn_with_state(
                st.clone(),
                enforce_request_timeout,
            ))
            .with_state(st);
        let addr = serve_raw(app);
        let wait = Duration::from_secs(10);
        let bulk = "POST /import HTTP/1.1\r\nHost: t\r\ncontent-length: 0\r\n\r\n";
        let status = raw_status(addr, bulk, wait).unwrap();
        assert!(status.contains(" 200 "), "{status}");
        let normal = "POST /recall HTTP/1.1\r\nHost: t\r\ncontent-length: 0\r\n\r\n";
        let status = raw_status(addr, normal, wait).unwrap();
        assert!(status.contains(" 408 "), "{status}");
    }

    /// A tenant token on `/admin/*` is refused 403 before the body is read: no body is sent, and
    /// the reply comes at once.
    #[test]
    fn a_tenant_token_on_an_admin_route_is_refused_before_the_body_is_read() {
        let _g = env_lock();
        let (_dir, iam, full, _bridge) = scope_fixture("adminfirst");
        let addr = serve_raw(router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam)));
        let head = format!(
            "POST /admin/revoke HTTP/1.1\r\nHost: t\r\ncontent-type: application/json\r\n\
             authorization: Bearer {full}\r\ncontent-length: 1048576\r\n\r\n"
        );
        let status = raw_status(addr, &head, Duration::from_secs(10))
            .expect("a refused admin request must be answered without its body");
        assert!(status.contains(" 403 "), "{status}");
        std::env::remove_var("DM_DATA_DIR");
    }

    /// The body of a bulk route is read under the short limit: a stalled `/import` body (valid
    /// token) is dropped at 2 s, not held for the long one.
    #[test]
    fn a_stalled_body_on_a_bulk_route_is_dropped_at_the_short_timeout() {
        let _g = env_lock();
        let (_dir, iam, full, _bridge) = scope_fixture("stallimport");
        std::env::set_var("DM_REQUEST_TIMEOUT_SECS", "2");
        let addr = serve_raw(router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam)));
        std::env::remove_var("DM_REQUEST_TIMEOUT_SECS");
        let head = format!(
            "POST /import HTTP/1.1\r\nHost: t\r\ncontent-type: application/json\r\n\
             authorization: Bearer {full}\r\ncontent-length: 100\r\n\r\n{{\"kind\":"
        );
        let status = raw_status(addr, &head, Duration::from_secs(10))
            .expect("a stalled bulk-route body must get an answer at the short timeout");
        assert!(status.contains(" 408 "), "{status}");
        std::env::remove_var("DM_DATA_DIR");
    }

    /// An open probe (or any GET) is not buffered: a declared body that never arrives does not
    /// hold the answer, which comes at once.
    #[test]
    fn a_get_probe_with_a_trickled_body_is_answered_without_buffering_it() {
        let _g = env_lock();
        let (_dir, iam, _full, _bridge) = scope_fixture("getnobuf");
        std::env::set_var("DM_REQUEST_TIMEOUT_SECS", "2");
        let addr = serve_raw(router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam)));
        std::env::remove_var("DM_REQUEST_TIMEOUT_SECS");
        let head = "GET /healthz HTTP/1.1\r\nHost: t\r\ncontent-length: 100\r\n\r\n";
        let status = raw_status(addr, head, Duration::from_secs(10))
            .expect("a GET probe must be answered without its body");
        assert!(status.contains(" 200 "), "{status}");
        std::env::remove_var("DM_DATA_DIR");
    }

    /// One request through `app` from an optional socket peer; (status, headers, body or Null).
    async fn send_from(
        app: &Router,
        method: &str,
        uri: &str,
        tok: Option<&str>,
        peer: Option<std::net::SocketAddr>,
        body: serde_json::Value,
    ) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json");
        if let Some(t) = tok {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        let mut req = b.body(Body::from(body.to_string())).unwrap();
        if let Some(p) = peer {
            req.extensions_mut().insert(axum::extract::ConnectInfo(p));
        }
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        (
            status,
            headers,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    fn peer(last: u8) -> std::net::SocketAddr {
        std::net::SocketAddr::from(([198, 51, 100, last], 4000))
    }

    /// The refusal lines this test thread printed since the last call (taken).
    fn refusal_lines() -> Vec<String> {
        REFUSALS.with(|r| std::mem::take(&mut *r.borrow_mut()))
    }

    #[test]
    fn a_bucket_admits_its_burst_then_refuses_until_it_refills() {
        let mut l = Ledger::new();
        let t0 = Instant::now();
        for _ in 0..3 {
            assert!(l.admit(Side::Token, "tok", 3, t0).is_ok());
        }
        let retry = l
            .admit(Side::Token, "tok", 3, t0)
            .expect_err("the 4th request in the window is refused");
        assert!(
            retry >= 1,
            "Retry-After is whole seconds, at least 1: {retry}"
        );
        assert!(
            l.admit(Side::Token, "tok", 3, t0 + Duration::from_secs(21))
                .is_ok(),
            "one token refills in 20 s at 3 per minute"
        );
    }

    #[test]
    fn different_keys_have_separate_buckets() {
        let mut l = Ledger::new();
        let t0 = Instant::now();
        for _ in 0..3 {
            l.admit(Side::Token, "a", 3, t0).unwrap();
        }
        assert!(l.admit(Side::Token, "a", 3, t0).is_err());
        assert!(
            l.admit(Side::Token, "b", 3, t0).is_ok(),
            "another key has its own bucket"
        );
    }

    /// D3: two children of one parent charge the parent's bucket, so they share one budget.
    #[test]
    fn two_children_of_one_parent_share_one_budget() {
        let parent = sha256_hex("parent-secret-xxxxxxxx");
        let a = sha256_hex("child-a-secret-xxxxxxxx");
        let b = sha256_hex("child-b-secret-xxxxxxxx");
        assert_eq!(
            bucket_key(&a, None),
            a,
            "a token with no parent is its own bucket"
        );
        let (ka, kb) = (bucket_key(&a, Some(&parent)), bucket_key(&b, Some(&parent)));
        assert_eq!(ka, kb, "siblings map to the parent's bucket");
        let mut l = Ledger::new();
        let t0 = Instant::now();
        for _ in 0..3 {
            l.admit(Side::Token, &ka, 3, t0).unwrap();
        }
        assert!(
            l.admit(Side::Token, &kb, 3, t0).is_err(),
            "child b has no budget left after child a spent it"
        );
    }

    /// D4: at the cap the oldest idle entry goes, and no request is refused for the cap.
    #[test]
    fn at_the_cap_the_oldest_idle_entry_is_evicted_and_no_request_is_refused() {
        let mut l = Ledger::with_cap(3);
        let t0 = Instant::now();
        for (i, k) in ["a", "b", "c", "d"].iter().enumerate() {
            let now = t0 + Duration::from_secs(i as u64);
            assert!(
                l.admit(Side::Token, k, 600, now).is_ok(),
                "{k} is admitted at the cap"
            );
        }
        assert_eq!(l.tokens.len(), 3, "the map stays at its cap");
        assert!(
            !l.tokens.contains_key("a"),
            "the oldest idle entry is the one evicted"
        );
        assert!(l.tokens.contains_key("d"));
    }

    #[test]
    fn an_entry_idle_for_ten_minutes_is_dropped() {
        let mut l = Ledger::new();
        let t0 = Instant::now();
        l.admit(Side::Token, "old", 600, t0).unwrap();
        l.admit(
            Side::Token,
            "new",
            600,
            t0 + LEDGER_IDLE + Duration::from_secs(1),
        )
        .unwrap();
        assert!(!l.tokens.contains_key("old"));
        assert_eq!(l.tokens.len(), 1);
    }

    /// The refusal gate prints once a minute per key, and the count says what it held back.
    #[test]
    fn a_refusal_gate_prints_once_a_minute_and_counts_what_it_held_back() {
        let mut l = Ledger::new();
        let t0 = Instant::now();
        assert_eq!(l.log_due("401:ip", t0), Some(1));
        assert_eq!(l.log_due("401:ip", t0 + Duration::from_secs(10)), None);
        assert_eq!(l.log_due("401:ip", t0 + Duration::from_secs(20)), None);
        assert_eq!(
            l.log_due("401:ip", t0 + Duration::from_secs(61)),
            Some(3),
            "the two held back and this one"
        );
    }

    /// An IPv6 peer is bucketed by its /64: one host cannot open a fresh bucket per address.
    #[test]
    fn an_ipv6_peer_is_keyed_by_its_slash_64() {
        use std::net::IpAddr;
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::9".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(
            peer_key(Some(a)),
            peer_key(Some(b)),
            "one /64 is one bucket"
        );
        assert_ne!(
            peer_key(Some(a)),
            peer_key(Some(c)),
            "another /64 is another bucket"
        );
        assert_eq!(
            peer_key(Some("198.51.100.7".parse().unwrap())),
            "ip:198.51.100.7"
        );
        assert_eq!(peer_key(None), "ip:none");
    }

    /// A dual-stack listener reports an IPv4 client as ::ffff:a.b.c.d: it keys as its IPv4 address,
    /// never into one shared /64 with every other IPv4 client.
    #[test]
    fn an_ipv4_mapped_peer_is_keyed_as_its_ipv4_address() {
        use std::net::IpAddr;
        let m1: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
        let m2: IpAddr = "::ffff:203.0.113.9".parse().unwrap();
        assert_eq!(peer_key(Some(m1)), "ip:198.51.100.7");
        assert_ne!(peer_key(Some(m1)), peer_key(Some(m2)));
    }

    /// An IP flood must never evict a token's bucket (that would reset its burst): token and IP
    /// buckets live in separate maps with separate caps.
    #[test]
    fn an_ip_flood_never_evicts_a_token_bucket() {
        let mut l = Ledger::with_cap(3);
        let t0 = Instant::now();
        l.admit(Side::Token, "tok", 3, t0).unwrap();
        l.admit(Side::Token, "tok", 3, t0).unwrap();
        for i in 0..10u8 {
            let ip = format!("ip:198.51.100.{i}");
            let _ = l.admit(Side::Peer, &ip, 60, t0 + Duration::from_secs(i as u64));
        }
        let tok = l
            .tokens
            .get("tok")
            .expect("the token bucket survives the IP flood");
        assert!(
            (tok.tokens - 1.0).abs() < 1e-9,
            "its remaining budget is unchanged: {}",
            tok.tokens
        );
    }

    #[test]
    fn the_last_used_stamp_is_due_once_a_minute() {
        let mut l = Ledger::new();
        let t0 = Instant::now();
        assert!(l.write_due("tok", t0));
        assert!(
            !l.write_due("tok", t0 + Duration::from_secs(30)),
            "a second request in the minute writes nothing"
        );
        assert!(
            l.write_due("tok", t0 + Duration::from_secs(61)),
            "the first request after the minute writes"
        );
    }

    // ---- #51: follow-ups to the rate limit (tests first) ----

    /// S3: at the cap, eviction must not scan the whole map. 20,000 evictions over a 20,000-entry
    /// map take about 4e8 comparisons with a scan, and milliseconds with an ordered structure.
    #[test]
    fn eviction_at_the_cap_does_not_scan_the_map() {
        let mut l = Ledger::with_cap(20_000);
        let t0 = Instant::now();
        let started = std::time::Instant::now();
        for i in 0..40_000u32 {
            let _ = l.admit(
                Side::Token,
                &format!("tok{i:06}"),
                600,
                t0 + Duration::from_millis(i as u64),
            );
        }
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "40,000 admits over a 20,000 cap took {:?}",
            started.elapsed()
        );
        assert_eq!(l.tokens.len(), 20_000);
    }

    /// Automated review: at the peer cap a new anonymous key must not evict an exhausted bucket, or
    /// a caller with many source networks resets its own budget. The new key is charged to a shared
    /// overflow budget instead.
    #[test]
    fn a_new_anonymous_key_at_the_cap_does_not_evict_an_exhausted_bucket() {
        let mut l = Ledger::with_cap(3);
        let t0 = Instant::now();
        for _ in 0..60 {
            let _ = l.admit(Side::Peer, "ip:a", 60, t0);
        }
        assert!(
            l.admit(Side::Peer, "ip:a", 60, t0).is_err(),
            "a is exhausted"
        );
        let _ = l.admit(Side::Peer, "ip:b", 60, t0 + Duration::from_millis(10));
        let _ = l.admit(Side::Peer, "ip:c", 60, t0 + Duration::from_millis(20));
        let _ = l.admit(Side::Peer, "ip:d", 60, t0 + Duration::from_millis(30));
        assert!(
            l.admit(Side::Peer, "ip:a", 60, t0 + Duration::from_millis(40))
                .is_err(),
            "a new key at the cap must not reset a's budget"
        );
    }

    /// Automated review: all anonymous requests together have a budget, so many source addresses
    /// cannot each take a fresh per-address burst.
    #[test]
    fn anonymous_requests_share_one_global_budget() {
        let mut l = Ledger::new();
        let t0 = Instant::now();
        let mut admitted = 0;
        for i in 0..1_000u32 {
            if l.admit(
                Side::Peer,
                &format!("ip:198.51.{}.{}", i / 250, i % 250),
                60,
                t0,
            )
            .is_ok()
            {
                admitted += 1;
            }
        }
        assert!(
            admitted <= 130,
            "1,000 addresses in one instant got {admitted} through"
        );
    }

    /// N5: a stamp that creates the entry (the bucket was evicted between the check and the stamp)
    /// must not leave the token with an empty bucket.
    #[test]
    fn a_stamp_that_creates_the_entry_starts_it_with_a_full_burst() {
        let mut l = Ledger::new();
        let t0 = Instant::now();
        assert!(l.write_due("fresh", t0));
        assert!(
            l.admit(Side::Token, "fresh", 600, t0).is_ok(),
            "the first request after a stamp-created entry is admitted"
        );
    }

    /// 10,000 users are 10,000 tokens in one tenant. The token map must hold more than
    /// that, or each request evicts a live bucket.
    #[test]
    fn the_token_map_holds_more_than_ten_thousand_tokens() {
        let mut l = Ledger::new();
        let t0 = Instant::now();
        for i in 0..10_500u32 {
            let _ = l.admit(Side::Token, &format!("tok{i:06}"), 600, t0);
        }
        assert_eq!(l.tokens.len(), 10_500, "no token bucket was evicted");
    }

    /// LOW-2: a flood of peer gates must not evict a token's gate (that would let its next line
    /// print early).
    #[test]
    fn a_flood_of_peer_gates_does_not_evict_a_token_gate() {
        let mut l = Ledger::with_cap(3);
        let t0 = Instant::now();
        assert!(l.log_due("429 deadbeef", t0).is_some());
        for i in 0..8u32 {
            let k = format!("401 ip:198.51.100.{i}");
            let _ = l.log_due(&k, t0 + Duration::from_millis(1 + i as u64));
        }
        assert_eq!(
            l.log_due("429 deadbeef", t0 + Duration::from_secs(5)),
            None,
            "the token's gate survived the peer flood"
        );
    }

    /// LOW-1: 403 lines are gated per token, so a refused admin route cannot print without bound.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn repeated_403s_from_one_token_are_logged_once_a_minute() {
        let _g = env_lock();
        let (_dir, iam, full, _bridge) = scope_fixture("f51403");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        refusal_lines();
        for _ in 0..5 {
            let (s, _, _) = send_from(
                &app,
                "GET",
                "/admin/tenants",
                Some(&full),
                Some(peer(31)),
                serde_json::Value::Null,
            )
            .await;
            assert_eq!(s, StatusCode::FORBIDDEN);
        }
        let lines = refusal_lines();
        assert_eq!(lines.len(), 1, "one 403 line a minute: {lines:?}");
        assert!(lines[0].contains("kind=403"), "{}", lines[0]);
        assert!(lines[0].contains("count=1"), "{}", lines[0]);
    }

    /// N6: a refusal sent before the body is read ends the connection on purpose.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn an_early_refusal_says_connection_close() {
        let _g = env_lock();
        let (_dir, iam, full, _bridge) = scope_fixture("f51close");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let (s, h, _) = send_from(
            &app,
            "POST",
            "/recall",
            Some("dmem_not_a_token_0123456789abcdef"),
            Some(peer(32)),
            json!({"query": "x"}),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        assert_eq!(
            h.get("connection").map(|v| v.to_str().unwrap()),
            Some("close")
        );
        let (s, h, _) = send_from(
            &app,
            "GET",
            "/admin/tenants",
            Some(&full),
            Some(peer(32)),
            serde_json::Value::Null,
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert_eq!(
            h.get("connection").map(|v| v.to_str().unwrap()),
            Some("close")
        );
        let (s, h, _) = send_from(
            &app,
            "GET",
            "/healthz",
            None,
            Some(peer(32)),
            serde_json::Value::Null,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(
            h.get("connection").is_none(),
            "a normal answer keeps the connection"
        );
    }

    /// N1: the 429 path must not resolve the identity a second time to name the tenant.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_429_does_not_resolve_the_token_again() {
        let _g = env_lock();
        let (_dir, iam, full, _bridge) = scope_fixture("f51n1");
        std::env::set_var("DM_RATE_PER_MIN", "3");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        std::env::remove_var("DM_RATE_PER_MIN");
        refusal_lines();
        RESOLVES.with(|c| c.set(0));
        let mut refused = 0;
        for _ in 0..12 {
            let (s, _, _) = send_from(
                &app,
                "POST",
                "/recall",
                Some(&full),
                Some(peer(33)),
                json!({"query": "x"}),
            )
            .await;
            if s == StatusCode::TOO_MANY_REQUESTS {
                refused += 1;
            }
        }
        assert!(refused >= 8, "the burst of 3 ran out: {refused} refused");
        let resolves = RESOLVES.with(|c| c.get());
        // One resolve per request in the middleware, one more in the handler of each ADMITTED
        // request; a refused one must not resolve again for its log line.
        let admitted = 12 - refused;
        assert!(
            resolves <= 12 + admitted,
            "{resolves} resolves for 12 requests, {admitted} admitted"
        );
        let lines = refusal_lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains("tenant=f51n1"),
            "the tenant still named: {}",
            lines[0]
        );
    }

    /// Review: a request the global anonymous budget refuses must not spend its address's budget.
    #[test]
    fn a_global_refusal_spends_nothing_of_the_address_budget() {
        let mut l = Ledger::new();
        let t0 = Instant::now();
        for i in 0..200u32 {
            let _ = l.admit(Side::Peer, &format!("ip:203.0.113.{i}"), 60, t0);
        }
        assert!(
            l.admit(Side::Peer, "ip:z", 60, t0).is_err(),
            "global is empty"
        );
        assert!(
            !l.peers.contains_key("ip:z"),
            "a refused request creates no bucket"
        );
    }

    /// Review: the time index and the map stay the same size through touches, eviction and expiry.
    #[test]
    fn the_book_index_matches_the_map() {
        let mut b: Book<u8> = Book::new(4);
        let t0 = Instant::now();
        for i in 0..40u64 {
            let k = format!("k{}", i % 7);
            b.touch(&k, t0 + Duration::from_secs(i), || 0);
            assert_eq!(b.map.len(), b.order.len(), "after touch {i}");
            assert!(b.map.len() <= 4);
        }
        b.drop_idle(t0 + Duration::from_secs(39) + LEDGER_IDLE, LEDGER_IDLE);
        assert_eq!(b.map.len(), b.order.len());
        assert!(b.map.len() <= 1, "all but the newest expired");
    }

    /// Review: token gates have their own cap, at the token cap, so 10,001 refused tokens keep their gates.
    #[test]
    fn token_gates_hold_as_many_as_tokens() {
        let mut l = Ledger::new();
        let t0 = Instant::now();
        for i in 0..10_500u32 {
            let _ = l.log_due(&format!("429 {i:08x}"), t0);
        }
        assert_eq!(l.log_due("429 00000000", t0 + Duration::from_secs(1)), None);
    }

    #[test]
    fn rate_and_timeout_values_are_validated_not_silently_defaulted() {
        assert!(
            parse_rate_per_min("abc").is_err(),
            "a non-numeric rate is an error"
        );
        assert_eq!(parse_rate_per_min("0").unwrap(), 0, "0 turns limiting off");
        assert_eq!(parse_rate_per_min("600").unwrap(), 600);
        assert!(parse_request_timeout("abc").is_err());
        assert!(
            parse_request_timeout("99999").is_err(),
            "above 3600 s is an error"
        );
        assert_eq!(
            parse_request_timeout("0").unwrap(),
            None,
            "0 turns the request timeout off"
        );
        assert_eq!(
            parse_request_timeout("61").unwrap(),
            Some(Duration::from_secs(61))
        );
        assert_eq!(DEFAULT_REQUEST_TIMEOUT, Duration::from_secs(60));
    }

    #[test]
    fn refusal_line_has_the_fixed_fields_and_only_a_fingerprint() {
        let hash = sha256_hex("dmem_LINEMARKER_SECRET_0123456789");
        assert_eq!(
            refusal_line(403, "/admin/tenants", Some(&hash), Some("alice"), None),
            format!(
                "dmem serve: refused kind=403 route=/admin/tenants fp={} tenant=alice",
                &hash[..8]
            )
        );
        assert_eq!(
            refusal_line(401, "/recall", None, None, Some(3)),
            "dmem serve: refused kind=401 route=/recall fp=none tenant=none count=3"
        );
        assert!(!refusal_line(403, "/x", Some(&hash), None, None).contains("LINEMARKER"));
    }

    /// D1 (HTTP): a flood of tokens that resolve to nothing creates no token-bucket entry.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_flood_of_unresolved_tokens_makes_no_token_entries() {
        let _g = env_lock();
        let (_dir, iam, _full, _bridge) = scope_fixture("d1flood");
        let st = app_state(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let ledger = st.ledger.clone();
        let app = router_with_state(st);
        for i in 0..30 {
            let junk = format!("dmem_not_a_real_token_{i:04}_xxxxxxxxxxxx");
            let (s, _, _) = send_from(
                &app,
                "POST",
                "/recall",
                Some(&junk),
                Some(peer(7)),
                json!({"query": "x"}),
            )
            .await;
            assert_eq!(s, StatusCode::UNAUTHORIZED);
        }
        let l = ledger.lock().unwrap();
        assert!(
            l.tokens.is_empty(),
            "a token that never resolved gets no token bucket: {:?}",
            l.tokens.keys().collect::<Vec<_>>()
        );
        assert!(
            !l.peers.is_empty(),
            "the unresolved requests are charged to their peer"
        );
    }

    /// D2: a valid token is never charged to, or blocked by, the unauthenticated IP bucket.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_valid_token_is_not_charged_to_the_ip_bucket() {
        let _g = env_lock();
        let (_dir, iam, full, _bridge) = scope_fixture("d2ipfree");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let p = peer(8);
        for i in 0..(ANON_RATE_PER_MIN + 5) {
            let junk = format!("dmem_bad_{i:04}_yyyyyyyyyyyyyyyyy");
            send_from(
                &app,
                "POST",
                "/recall",
                Some(&junk),
                Some(p),
                json!({"query": "x"}),
            )
            .await;
        }
        let (s, _, _) = send_from(
            &app,
            "POST",
            "/recall",
            Some("dmem_one_more_bad_token_zzzzzzzz"),
            Some(p),
            json!({"query": "x"}),
        )
        .await;
        assert_eq!(
            s,
            StatusCode::TOO_MANY_REQUESTS,
            "the IP bucket is empty before the valid request"
        );
        let (s, _, v) = send_from(
            &app,
            "POST",
            "/recall",
            Some(&full),
            Some(p),
            json!({"query": "x", "limit": 3}),
        )
        .await;
        assert_eq!(
            s,
            StatusCode::OK,
            "a valid token passes while the IP bucket is empty: {v}"
        );
    }

    /// Unauthenticated requests get 60 a minute per socket IP; the refusal carries Retry-After in
    /// whole seconds; another IP has its own budget.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn unauthenticated_requests_are_limited_per_socket_ip_with_retry_after() {
        let _g = env_lock();
        let (_dir, iam, _full, _bridge) = scope_fixture("anonlimit");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let p = peer(9);
        for _ in 0..ANON_RATE_PER_MIN {
            let (s, _, _) = send_from(
                &app,
                "POST",
                "/recall",
                None,
                Some(p),
                json!({"query": "x"}),
            )
            .await;
            assert_eq!(s, StatusCode::UNAUTHORIZED);
        }
        let (s, h, _) = send_from(
            &app,
            "POST",
            "/recall",
            None,
            Some(p),
            json!({"query": "x"}),
        )
        .await;
        assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
        let retry = h
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        assert!(
            retry.is_some_and(|n| n >= 1),
            "Retry-After in whole seconds: {h:?}"
        );
        let (s, _, _) = send_from(
            &app,
            "POST",
            "/recall",
            None,
            Some(peer(10)),
            json!({"query": "x"}),
        )
        .await;
        assert_eq!(
            s,
            StatusCode::UNAUTHORIZED,
            "another socket IP has its own budget"
        );
    }

    /// A token over its budget gets 429 with Retry-After; another token of the same server does not.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_token_over_its_budget_gets_429_and_another_token_does_not() {
        let _g = env_lock();
        let (_dir, iam, full, _bridge) = scope_fixture("ratetok");
        let (_t2, other) = iam.create_tenant("ratetokother", "", "", None).unwrap();
        std::env::set_var("DM_RATE_PER_MIN", "3");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        std::env::remove_var("DM_RATE_PER_MIN");
        for _ in 0..3 {
            let (s, _, v) = send_from(
                &app,
                "POST",
                "/recall",
                Some(&full),
                None,
                json!({"query": "x"}),
            )
            .await;
            assert_eq!(s, StatusCode::OK, "{v}");
        }
        let (s, h, _) = send_from(
            &app,
            "POST",
            "/recall",
            Some(&full),
            None,
            json!({"query": "x"}),
        )
        .await;
        assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
        assert!(h
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .is_some_and(|n| n >= 1));
        let (s, _, _) = send_from(
            &app,
            "POST",
            "/recall",
            Some(&other),
            None,
            json!({"query": "x"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "a different token has its own bucket");
    }

    /// D6: the line names the route template, a fingerprint and the tenant; never the token, the
    /// query string or the body.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_refusal_line_carries_no_token_no_body_and_no_query() {
        let _g = env_lock();
        let (_dir, iam, _full, _bridge) = scope_fixture("d6line");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        refusal_lines();
        let secret = "dmem_MARKERTOKENSECRET0123456789";
        let (s, _, _) = send_from(
            &app,
            "POST",
            "/recall?MARKERQUERY=1",
            Some(secret),
            Some(peer(11)),
            json!({"query": "BODYMARKER"}),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let lines = refusal_lines();
        assert_eq!(lines.len(), 1, "one line for the refusal: {lines:?}");
        let line = &lines[0];
        assert!(
            line.starts_with("dmem serve: refused kind=401 route=/recall "),
            "{line}"
        );
        assert!(line.contains(" tenant=none count=1"), "{line}");
        assert!(
            line.contains(&format!(" fp={}", &sha256_hex(secret)[..8])),
            "{line}"
        );
        for marker in [
            "MARKERTOKENSECRET",
            "dmem_MARKER",
            "MARKERQUERY",
            "BODYMARKER",
        ] {
            assert!(!line.contains(marker), "{line}");
        }
    }

    /// D7: repeated 401s from one IP print one line a minute, not one each.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn repeated_401s_from_one_ip_are_logged_once_a_minute() {
        let _g = env_lock();
        let (_dir, iam, _full, _bridge) = scope_fixture("d7log");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        refusal_lines();
        for i in 0..5 {
            let junk = format!("dmem_guess_{i:04}_zzzzzzzzzzzzzzzz");
            send_from(
                &app,
                "POST",
                "/recall",
                Some(&junk),
                Some(peer(12)),
                json!({"query": "x"}),
            )
            .await;
        }
        let lines = refusal_lines();
        assert_eq!(
            lines.len(),
            1,
            "a guessing flood prints one line a minute: {lines:?}"
        );
    }

    /// The per-token last-used stamp lands once a minute, and never for a token that is refused.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn last_used_is_written_once_a_minute_and_never_for_a_refused_token() {
        let _g = env_lock();
        let (dir, iam, full, _bridge) = scope_fixture("lastused");
        let (_t2, gone) = iam.create_tenant("lastusedgone", "", "", None).unwrap();
        iam.revoke(&gone).unwrap();
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        let reader = crate::iam::Iam::open_at(&dir.join("iam.db")).unwrap();
        send_from(
            &app,
            "POST",
            "/recall",
            Some(&full),
            None,
            json!({"query": "x"}),
        )
        .await;
        let mut first = None;
        for _ in 0..100 {
            first = reader.last_used_ms(&full);
            if first.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let first = first.expect("a served request stamps last_used_ms");
        tokio::time::sleep(Duration::from_millis(30)).await;
        send_from(
            &app,
            "POST",
            "/recall",
            Some(&full),
            None,
            json!({"query": "x"}),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            reader.last_used_ms(&full),
            Some(first),
            "the second request in the minute writes nothing"
        );
        send_from(
            &app,
            "POST",
            "/recall",
            Some(&gone),
            None,
            json!({"query": "x"}),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            reader.last_used_ms(&gone),
            None,
            "a revoked token is refused and never stamped"
        );
    }

    /// The handler past the request timeout is cut (408, as a stalled body is), and the next
    /// request on the same tenant is served.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_handler_past_the_request_timeout_is_cut_and_the_next_request_is_served() {
        let _g = env_lock();
        let (_dir, iam, full, _bridge) = scope_fixture("d8slow");
        std::env::set_var("DM_REQUEST_TIMEOUT_SECS", "3");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        std::env::remove_var("DM_REQUEST_TIMEOUT_SECS");
        let (s, _, _) = send_from(&app, "POST", "/test/slow", Some(&full), None, json!({})).await;
        assert_eq!(s, StatusCode::REQUEST_TIMEOUT);
        let (s, _, v) = send_from(
            &app,
            "POST",
            "/recall",
            Some(&full),
            None,
            json!({"query": "x"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }

    /// D9: a write that ran before the timeout is fully there for the next request; the timeout
    /// does not leave it half-applied or hold the tenant.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_timed_out_write_is_all_or_nothing_and_the_tenant_keeps_serving() {
        let _g = env_lock();
        let (_dir, iam, full, _bridge) = scope_fixture("d9write");
        std::env::set_var("DM_REQUEST_TIMEOUT_SECS", "3");
        let app = router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam));
        std::env::remove_var("DM_REQUEST_TIMEOUT_SECS");
        let (s, _, _) = send_from(
            &app,
            "POST",
            "/test/slow_write",
            Some(&full),
            None,
            json!({}),
        )
        .await;
        assert_eq!(
            s,
            StatusCode::REQUEST_TIMEOUT,
            "the outcome is unknown to the client"
        );
        let (s, _, v) = send_from(
            &app,
            "POST",
            "/recent",
            Some(&full),
            None,
            json!({"limit": 20}),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert!(
            v.to_string().to_lowercase().contains("d9"),
            "the write is fully there: {v}"
        );
    }

    /// A body over the 512 KiB limit, from a valid token, is refused 413 once it is read past the
    /// limit (not held, and not served).
    #[test]
    fn an_over_limit_body_on_an_authenticated_route_is_413() {
        let _g = env_lock();
        let (_dir, iam, full, _bridge) = scope_fixture("overlimit");
        let addr = serve_raw(router(Arc::new(BearerAuth::from_env().unwrap()), Some(iam)));
        let body = "x".repeat(600 * 1024);
        let head = format!(
            "POST /recall HTTP/1.1\r\nHost: t\r\ncontent-type: application/json\r\n\
             authorization: Bearer {full}\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        let status = raw_status(addr, &head, Duration::from_secs(10)).unwrap();
        assert!(status.contains(" 413 "), "{status}");
        std::env::remove_var("DM_DATA_DIR");
    }

    /// Send `head` one byte at a time, `gap` apart, over plain TCP. Returns the status line if the
    /// server answered (the whole head arrived), and how long the exchange took.
    fn trickle_plain(
        addr: std::net::SocketAddr,
        head: &[u8],
        gap: Duration,
    ) -> (Option<String>, Duration) {
        use std::io::{Read, Write};
        let t = std::time::Instant::now();
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        for b in head {
            if s.write_all(std::slice::from_ref(b)).is_err() {
                break;
            }
            std::thread::sleep(gap);
        }
        let mut buf = [0u8; 256];
        let reply = match s.read(&mut buf) {
            Ok(n) if n > 0 => Some(
                String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_string(),
            ),
            _ => None,
        };
        (reply, t.elapsed())
    }

    /// As `trickle_plain`, over TLS (`root` is the server certificate).
    fn trickle_tls(
        addr: std::net::SocketAddr,
        root: rustls::pki_types::CertificateDer<'static>,
        head: &[u8],
        gap: Duration,
    ) -> (Option<String>, Duration) {
        use std::io::{Read, Write};
        let t = std::time::Instant::now();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root).unwrap();
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let mut conn =
            rustls::ClientConnection::new(Arc::new(config), "localhost".try_into().unwrap())
                .unwrap();
        let mut tcp = std::net::TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
        for b in head {
            if tls.write_all(std::slice::from_ref(b)).is_err() {
                break;
            }
            std::thread::sleep(gap);
        }
        let mut buf = [0u8; 256];
        let reply = match tls.read(&mut buf) {
            Ok(n) if n > 0 => Some(
                String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_string(),
            ),
            _ => None,
        };
        (reply, t.elapsed())
    }

    const TRICKLED_HEAD: &[u8] =
        b"GET /healthz HTTP/1.1\r\nHost: t\r\nx-pad: 0000000000000000000000\r\n\r\n";

    /// A head sent a byte every 100 ms takes about 6 s, so the 1 s header timeout must cut it
    /// before it ends: no reply, and within 4 s.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn a_slow_header_is_cut_at_the_header_timeout_over_plain_tcp() {
        let _g = env_lock();
        std::env::set_var("DM_HEADER_TIMEOUT_SECS", "1");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let app = Router::new().route("/healthz", get(|| async { "ok" }));
        tokio::spawn(serve_plain(
            tokio::net::TcpListener::from_std(listener).unwrap(),
            app,
            std::future::pending::<()>(),
            Duration::from_secs(1),
        ));
        let (reply, took) = tokio::task::spawn_blocking(move || {
            trickle_plain(addr, TRICKLED_HEAD, Duration::from_millis(100))
        })
        .await
        .unwrap();
        std::env::remove_var("DM_HEADER_TIMEOUT_SECS");
        assert!(reply.is_none(), "a slow header was answered: {reply:?}");
        assert!(took < Duration::from_secs(4), "cut only after {took:?}");
    }

    /// The same over TLS: the header timeout also applies on the TLS listener.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn a_slow_header_is_cut_at_the_header_timeout_over_tls() {
        let _g = env_lock();
        std::env::set_var("DM_HEADER_TIMEOUT_SECS", "1");
        let (cfg, root) = tls_test_config("tlsslow").await;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route("/healthz", get(|| async { "ok" }));
        tokio::spawn(serve_tls_on(
            listener,
            cfg,
            app,
            std::future::pending::<()>(),
            Duration::from_secs(1),
        ));
        let (reply, took) = tokio::task::spawn_blocking(move || {
            trickle_tls(addr, root, TRICKLED_HEAD, Duration::from_millis(100))
        })
        .await
        .unwrap();
        std::env::remove_var("DM_HEADER_TIMEOUT_SECS");
        assert!(reply.is_none(), "a slow TLS header was answered: {reply:?}");
        assert!(took < Duration::from_secs(4), "cut only after {took:?}");
    }

    /// A head sent promptly is answered over plain TCP and over TLS, under the header timeout.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn a_prompt_request_is_answered_under_the_header_timeout() {
        let _g = env_lock();
        std::env::set_var("DM_HEADER_TIMEOUT_SECS", "1");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let plain = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let app = Router::new().route("/healthz", get(|| async { "ok" }));
        tokio::spawn(serve_plain(
            tokio::net::TcpListener::from_std(listener).unwrap(),
            app.clone(),
            std::future::pending::<()>(),
            Duration::from_secs(1),
        ));
        let (cfg, root) = tls_test_config("tlsprompt").await;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tls = listener.local_addr().unwrap();
        tokio::spawn(serve_tls_on(
            listener,
            cfg,
            app,
            std::future::pending::<()>(),
            Duration::from_secs(1),
        ));
        let (p, t) = tokio::task::spawn_blocking(move || {
            (
                trickle_plain(plain, TRICKLED_HEAD, Duration::ZERO).0,
                trickle_tls(tls, root, TRICKLED_HEAD, Duration::ZERO).0,
            )
        })
        .await
        .unwrap();
        std::env::remove_var("DM_HEADER_TIMEOUT_SECS");
        assert!(
            p.as_deref().is_some_and(|l| l.contains(" 200 ")),
            "plain: {p:?}"
        );
        assert!(
            t.as_deref().is_some_and(|l| l.contains(" 200 ")),
            "tls: {t:?}"
        );
    }
}

/// A TLS config for a fresh self-signed `localhost` certificate, and that certificate (for the
/// test client to trust).
#[cfg(test)]
async fn tls_test_config(
    tag: &str,
) -> (
    axum_server::tls_rustls::RustlsConfig,
    rustls::pki_types::CertificateDer<'static>,
) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let dir = crate::testutil::tmp_dir(tag);
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert, ck.cert.pem()).unwrap();
    std::fs::write(&key, ck.key_pair.serialize_pem()).unwrap();
    let opts = TlsOpts {
        cert: Some(cert.display().to_string()),
        key: Some(key.display().to_string()),
        generate: false,
        sans: vec![],
    };
    let cfg = tls_config("127.0.0.1:0", &opts)
        .await
        .unwrap()
        .expect("cert and key given");
    (cfg, ck.cert.der().clone())
}
