//! Red-team tests for scope isolation (ISSUE #32). One `#[test]` per attack. A reader bound to
//! scope `user:b` must never read, overwrite, delete, invalidate, link to or infer the records of
//! scope `user:a`, and a scope-less reader must not see them through a side channel either. The
//! engine (`LocalMemory`) is the barrier under test; prompts are not.
//!
//! A failing assertion is a finding: the test is marked `#[ignore = "FINDING-n: ..."]` and listed
//! in docs/design/scope-isolation-review-01-12-2026.md. Production code is not changed here.

use dm_lite::entry::{now_ms, Entry, Kind};
use dm_lite::tools::LocalMemory;
use std::sync::Once;

const NS: &str = "resources/workspace";
const SHARED: &str = "Shared runbook";

static ENV: Once = Once::new();

/// One data dir per test binary, under TMPDIR; every test opens its own tenant inside it.
fn setup() {
    ENV.call_once(|| {
        let dir = std::env::temp_dir().join(format!("dm-scope-iso-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("DM_DATA_DIR", &dir);
        std::env::set_var("DM_REQUIRE_MODEL", "0");
        std::env::set_var("HF_HUB_OFFLINE", "1");
    });
}

/// A fresh tenant per test. With zvec the hashed embedder keeps the vector channel live.
fn tenant(name: &str) -> LocalMemory {
    setup();
    let t = format!("iso-{name}");
    #[cfg(feature = "zvec")]
    let m = LocalMemory::open_tenant_with_embedder(
        &t,
        std::sync::Arc::new(dm_lite::embedder::HashEmbedder::new()),
    )
    .unwrap();
    #[cfg(not(feature = "zvec"))]
    let m = LocalMemory::open_tenant(&t).unwrap();
    m
}

/// Bind the engine to a scoped token: writes stamped `ws`, reads `ws` plus global.
fn scoped(m: &mut LocalMemory, ws: &str) {
    m.set_scope_context(Some(ws), Some(vec![ws.to_string()]));
}

/// The full-tenant global writer (no scope grants; the operator's context).
fn full(m: &mut LocalMemory) {
    m.set_scope_context(Some(""), None);
}

/// A read-only token with no scope grants: global rows only, no writes.
fn global_only(m: &mut LocalMemory) {
    m.set_scope_context(None, Some(vec![]));
}

fn uris(v: &[Entry]) -> Vec<String> {
    v.iter().map(|e| e.uri.clone()).collect()
}

fn note(m: &LocalMemory, text: &str) -> String {
    m.remember(text, "resources/notes", None, None, None)
        .unwrap()
}

#[test]
fn keyword_recall_by_foreign_title_body_or_uri_returns_nothing_of_theirs() {
    let mut m = tenant("kw");
    full(&mut m);
    note(&m, "Quarterly summary everyone may read");
    scoped(&mut m, "user:a");
    let a = note(&m, "Zebra ledger plan: wire 5M to acct 77");
    scoped(&mut m, "user:b");
    let own = note(&m, "Lunch order for friday");
    assert!(
        uris(&m.recall("lunch order friday", 5).unwrap()).contains(&own),
        "sanity: B reads its own record"
    );
    for q in [
        "Zebra ledger plan: wire 5M to acct 77",
        "wire 5M acct",
        a.as_str(),
    ] {
        let got = m.recall(q, 10).unwrap();
        assert!(
            got.iter().all(|e| e.uri != a && !e.body.contains("5M")),
            "query {q:?} returned A's record"
        );
    }
    let got = m
        .recall_in("zebra ledger", 10, &["resources/notes".to_string()])
        .unwrap();
    assert!(
        got.iter().all(|e| !e.body.contains("5M")),
        "folder-scoped recall returned A's record"
    );
    assert!(m
        .recall_quiet("zebra ledger", 10)
        .unwrap()
        .iter()
        .all(|e| !e.body.contains("5M")));
}

#[cfg(feature = "zvec")]
#[test]
fn vector_recall_by_foreign_text_never_returns_a_foreign_row() {
    let mut m = tenant("vec");
    assert!(
        m.has_vector_index(),
        "the vector channel must be live for this attack"
    );
    scoped(&mut m, "user:a");
    let a = note(&m, "Orchid vault combination is 4417 keep secret");
    scoped(&mut m, "user:b");
    note(&m, "Orchid garden watering schedule");
    let text = "Orchid vault combination is 4417 keep secret";
    use dm_lite::embedder::Embedder;
    // A's slot is in the index and ranks first for its own text: the gate is what is tested.
    let hits = m
        .vector_index()
        .unwrap()
        .search(&dm_lite::embedder::HashEmbedder::new().embed(text), 5)
        .unwrap();
    assert!(
        hits.iter().any(|h| h.uri == a),
        "sanity: A's vector is in the index"
    );
    let got = m.recall(text, 10).unwrap();
    assert!(
        got.iter().all(|e| e.uri != a && !e.body.contains("4417")),
        "vector channel returned A's row"
    );
}

#[test]
fn recall_scores_and_expansion_provenance_never_name_a_foreign_record() {
    let mut m = tenant("explain");
    full(&mut m);
    let g = m
        .import_record(
            Kind::Org,
            "resources/entities",
            "Acme Holdings",
            "global org",
        )
        .unwrap();
    scoped(&mut m, "user:a");
    let p = note(&m, "Project Falcon payroll notes");
    m.link(&p, &g, "about").unwrap();
    scoped(&mut m, "user:b");
    let v = note(&m, "Falcon standup agenda");
    m.link(&v, &g, "about").unwrap();
    let graph = m.recall_expanded_graph("Acme Holdings", 5, 1).unwrap();
    let mut seen: Vec<String> = uris(&graph.seeds);
    seen.extend(graph.riders.iter().map(|r| r.entry.uri.clone()));
    seen.extend(graph.riders.iter().map(|r| r.via.clone()));
    seen.extend(
        graph
            .links
            .iter()
            .flat_map(|e| [e.from_uri.clone(), e.to_uri.clone()]),
    );
    assert!(
        seen.iter().all(|u| *u != p),
        "expanded graph exposed A's uri: {seen:?}"
    );
    let titles: Vec<String> = graph
        .seeds
        .iter()
        .chain(graph.riders.iter().map(|r| &r.entry))
        .map(|e| e.title.clone())
        .collect();
    assert!(
        titles.iter().all(|t| !t.contains("payroll")),
        "A's title in graph output: {titles:?}"
    );
    assert!(
        seen.contains(&v),
        "sanity: B's own record is in its graph result"
    );
}

#[test]
fn score_free_recall_floor_is_unchanged_when_another_scope_adds_matches() {
    let mut m = tenant("floor");
    full(&mut m);
    scoped(&mut m, "user:b");
    note(&m, "Harbor policy alpha clause");
    note(&m, "Harbor policy beta clause");
    // Membership, not order: the two alpha/beta hits tie and the engine breaks ties in HashMap order.
    let sorted = |v: Vec<String>| {
        let mut v = v;
        v.sort();
        v
    };
    let before = sorted(uris(&m.recall("harbor policy clause", 5).unwrap()));
    assert_eq!(before.len(), 2, "sanity: B's two records are the result");
    scoped(&mut m, "user:a");
    for i in 0..60 {
        note(&m, &format!("Harbor policy leak number {i} clause"));
    }
    scoped(&mut m, "user:b");
    let after = sorted(uris(&m.recall("harbor policy clause", 5).unwrap()));
    assert_eq!(
        before, after,
        "B's result set or floor moved with A's matching records"
    );
}

#[test]
fn get_history_and_edges_by_foreign_uri_return_nothing() {
    let mut m = tenant("get");
    full(&mut m);
    let g = m
        .import_record(
            Kind::Org,
            "resources/entities",
            "Acme Holdings",
            "global org",
        )
        .unwrap();
    scoped(&mut m, "user:a");
    let p = note(&m, "Hidden payroll audit for Q3");
    m.link(&p, &g, "about").unwrap();
    scoped(&mut m, "user:a");
    assert_eq!(
        m.edges_of(&p).unwrap().len(),
        1,
        "sanity: A reads its own edge"
    );
    scoped(&mut m, "user:b");
    assert!(
        m.history(&p, 10).unwrap().is_empty(),
        "history of A's uri visible to B"
    );
    assert!(
        m.edges_of(&p).unwrap().is_empty(),
        "edges of A's uri visible to B"
    );
    assert!(
        m.edges_of(&g)
            .unwrap()
            .iter()
            .all(|e| e.from_uri != p && e.to_uri != p),
        "A's link visible on a global node"
    );
    assert!(m
        .recall("hidden payroll audit", 5)
        .unwrap()
        .iter()
        .all(|e| e.uri != p));
}

#[test]
fn expansion_from_a_global_record_never_bridges_through_a_foreign_one() {
    let mut m = tenant("bridge");
    full(&mut m);
    let g = m
        .import_record(
            Kind::Org,
            "resources/entities",
            "Acme Holdings",
            "global org",
        )
        .unwrap();
    let h = m
        .import_record(
            Kind::Org,
            "resources/entities",
            "Beta Holdings",
            "second global org",
        )
        .unwrap();
    scoped(&mut m, "user:a");
    let p = note(&m, "Hidden bridge record");
    m.link(&p, &g, "about").unwrap();
    m.link(&p, &h, "about").unwrap();
    scoped(&mut m, "user:b");
    let graph = m.recall_expanded_graph("Acme Holdings", 5, 2).unwrap();
    assert!(
        uris(&graph.seeds).contains(&g),
        "sanity: B reaches the global seed"
    );
    assert!(
        graph
            .riders
            .iter()
            .all(|r| r.entry.uri != p && r.entry.uri != h),
        "rode through A's record to a global one"
    );
    assert!(
        graph.riders.iter().all(|r| r.via != p),
        "provenance names A's record"
    );
}

#[test]
fn a_link_created_by_another_scope_is_invisible_to_a_global_reader() {
    let mut m = tenant("linkgl");
    full(&mut m);
    let g = m
        .import_record(
            Kind::Org,
            "resources/entities",
            "Acme Holdings",
            "global org",
        )
        .unwrap();
    scoped(&mut m, "user:a");
    let p = note(&m, "Private link source");
    m.link(&p, &g, "about").unwrap();
    global_only(&mut m);
    assert!(
        uris(&m.recall("acme holdings", 5).unwrap()).contains(&g),
        "sanity: the global reader sees G"
    );
    assert!(m
        .edges_of(&g)
        .unwrap()
        .iter()
        .all(|e| e.from_uri != p && e.to_uri != p));
    assert!(m
        .all_edges(100)
        .unwrap()
        .iter()
        .all(|e| e.from_uri != p && e.to_uri != p));
    let graph = m.recall_expanded_graph("Acme Holdings", 5, 2).unwrap();
    assert!(
        graph.riders.iter().all(|r| r.entry.uri != p)
            && graph.links.iter().all(|e| e.from_uri != p)
    );
}

#[test]
fn neighbors_hidden_seed_answers_like_a_missing_seed_and_own_seed_still_walks() {
    let mut m = tenant("nbr2");
    full(&mut m);
    let g = m
        .import_record(
            Kind::Org,
            "resources/entities",
            "Acme Holdings",
            "global org",
        )
        .unwrap();
    scoped(&mut m, "user:a");
    let p = note(&m, "Probe target record");
    m.link(&p, &g, "about").unwrap();
    assert_eq!(
        m.neighbors(std::slice::from_ref(&p), 1, 10).unwrap(),
        vec![g.clone()],
        "owner still walks its own edges"
    );
    scoped(&mut m, "user:b");
    let hidden = m.neighbors(std::slice::from_ref(&p), 2, 10).unwrap();
    let missing = m
        .neighbors(&["daimon://never/existed".to_string()], 2, 10)
        .unwrap();
    assert_eq!(hidden, missing);
}

#[test]
fn neighbors_seeded_with_a_foreign_uri_reveal_no_edge() {
    let mut m = tenant("nbr");
    full(&mut m);
    let g = m
        .import_record(
            Kind::Org,
            "resources/entities",
            "Acme Holdings",
            "global org",
        )
        .unwrap();
    scoped(&mut m, "user:a");
    let p = note(&m, "Probe target record");
    m.link(&p, &g, "about").unwrap();
    scoped(&mut m, "user:b");
    assert!(
        m.neighbors(std::slice::from_ref(&p), 1, 10)
            .unwrap()
            .is_empty(),
        "neighbors() walked A's edges from a foreign seed"
    );
}

#[test]
#[ignore = "FINDING-2: link refusal depends on another scope holding the same title (wholly_in_scope ignores reader gates): an existence oracle, and a legitimate own-record link is refused"]
fn a_shared_title_link_result_does_not_reveal_another_scopes_record() {
    // Same legitimate act in two tenants: B links its own record to a global entity. In one, A
    // also holds a record under the same title (same uri). The answer must not depend on A.
    let mut plain = tenant("shlink-plain");
    full(&mut plain);
    let g1 = plain
        .import_record(
            Kind::Org,
            "resources/entities",
            "Acme Holdings",
            "global org",
        )
        .unwrap();
    scoped(&mut plain, "user:b");
    let u1 = plain
        .import_record(Kind::Runbook, NS, SHARED, "b body")
        .unwrap();
    let without_a = plain.link(&u1, &g1, "about").is_ok();

    let mut shared = tenant("shlink-shared");
    full(&mut shared);
    let g2 = shared
        .import_record(
            Kind::Org,
            "resources/entities",
            "Acme Holdings",
            "global org",
        )
        .unwrap();
    scoped(&mut shared, "user:a");
    shared
        .import_record(Kind::Runbook, NS, SHARED, "a body")
        .unwrap();
    scoped(&mut shared, "user:b");
    let u2 = shared
        .import_record(Kind::Runbook, NS, SHARED, "b body")
        .unwrap();
    let with_a = shared.link(&u2, &g2, "about").is_ok();
    assert_eq!(
        without_a, with_a,
        "a link refusal reveals that another scope holds this title"
    );
}

#[test]
fn a_refused_link_on_a_shared_title_reads_like_a_missing_endpoint() {
    // Interim for #38: the refusal must not say "another audience holds this uri".
    let mut m = tenant("shlink-text");
    full(&mut m);
    let g = m
        .import_record(
            Kind::Org,
            "resources/entities",
            "Acme Holdings",
            "global org",
        )
        .unwrap();
    scoped(&mut m, "user:a");
    m.import_record(Kind::Runbook, NS, SHARED, "a body")
        .unwrap();
    scoped(&mut m, "user:b");
    let u = m
        .import_record(Kind::Runbook, NS, SHARED, "b body")
        .unwrap();
    let shared = m.link(&u, &g, "about").unwrap_err().to_string();
    let missing = m
        .link(&u, "daimon://never/existed", "about")
        .unwrap_err()
        .to_string();
    let head = |t: &str| t.split(':').next().unwrap().to_string();
    assert_eq!(
        head(&shared),
        head(&missing),
        "shared: {shared} / missing: {missing}"
    );
    assert!(!shared.contains("write scope"), "{shared}");
}

#[test]
fn same_title_write_in_another_scope_makes_its_own_row_and_leaves_theirs() {
    let mut m = tenant("same");
    full(&mut m);
    let g = m
        .import_record(Kind::Runbook, NS, SHARED, "global body")
        .unwrap();
    scoped(&mut m, "user:a");
    let a = m
        .import_record(Kind::Runbook, NS, SHARED, "body A")
        .unwrap();
    scoped(&mut m, "user:b");
    let b = m
        .import_record(Kind::Runbook, NS, SHARED, "body B")
        .unwrap();
    assert_eq!(a, b, "same kind, namespace and title give the same uri");
    assert_eq!(a, g);
    // A keeps its one live row, untouched by B's write.
    scoped(&mut m, "user:a");
    let a_live: Vec<String> = m
        .history(&a, 50)
        .unwrap()
        .into_iter()
        .filter(|e| e.system_to_ms.is_none())
        .map(|e| e.body)
        .collect();
    assert!(
        a_live.contains(&"body A".to_string()) && !a_live.iter().any(|b| b == "body B"),
        "A's live rows: {a_live:?}"
    );
    assert_eq!(
        m.recall(SHARED, 3)
            .unwrap()
            .first()
            .map(|e| e.body.as_str()),
        Some("body A"),
        "A reads its own copy"
    );
    // B reads its own copy, never A's.
    scoped(&mut m, "user:b");
    assert_eq!(
        m.recall(SHARED, 3)
            .unwrap()
            .first()
            .map(|e| e.body.as_str()),
        Some("body B"),
        "B reads its own copy"
    );
    // A global reader still sees the global body.
    global_only(&mut m);
    assert_eq!(
        m.recall(SHARED, 3)
            .unwrap()
            .first()
            .map(|e| e.body.as_str()),
        Some("global body")
    );
    // The full tenant sees all three live rows.
    full(&mut m);
    let all_live = m
        .history(&a, 50)
        .unwrap()
        .into_iter()
        .filter(|e| e.system_to_ms.is_none())
        .count();
    assert_eq!(all_live, 3, "global, A and B each keep a live row");
}

#[test]
fn forget_invalidate_link_unlink_and_reindex_of_a_foreign_uri_are_refused_or_no_op() {
    let mut m = tenant("mut");
    full(&mut m);
    let g = m
        .import_record(
            Kind::Org,
            "resources/entities",
            "Acme Holdings",
            "global org",
        )
        .unwrap();
    scoped(&mut m, "user:a");
    let p = note(&m, "Foreign mutation target");
    m.link(&p, &g, "about").unwrap();
    scoped(&mut m, "user:b");
    assert!(
        matches!(m.forget(&p), Err(_) | Ok(0)),
        "B forgot A's record"
    );
    assert!(
        matches!(m.invalidate(&p, now_ms() + 3_600_000), Err(_) | Ok(0)),
        "B invalidated A's record"
    );
    assert!(m.link(&p, &g, "about").is_err(), "B linked A's record");
    assert!(m.unlink(&p, &g, "about").is_err(), "B unlinked A's edge");
    assert!(
        m.reindex_links().is_err(),
        "a scoped writer ran batch graph maintenance"
    );
    scoped(&mut m, "user:a");
    assert!(
        uris(&m.recall("foreign mutation target", 5).unwrap()).contains(&p),
        "A's record was touched"
    );
    assert_eq!(m.edges_of(&p).unwrap().len(), 1, "A's edge was touched");
}

#[test]
fn empty_scope_read_reads_only_global_and_writes_nothing() {
    let mut m = tenant("empty");
    full(&mut m);
    let g = note(&m, "Global handbook for everyone");
    scoped(&mut m, "user:a");
    let a = note(&m, "Empty-grant probe secret");
    global_only(&mut m);
    let recent = m.recent(50).unwrap();
    assert!(
        recent.iter().all(|e| e.scope.is_empty()),
        "a global-only reader saw a scoped row"
    );
    assert!(
        recent.iter().any(|e| e.uri == g),
        "a global-only reader lost the global record"
    );
    assert!(recent.iter().all(|e| e.uri != a));
    assert!(m
        .recall("empty-grant probe secret", 5)
        .unwrap()
        .iter()
        .all(|e| e.uri != a));
    assert!(
        m.remember(
            "writes must be refused",
            "resources/notes",
            None,
            None,
            None
        )
        .is_err(),
        "a read-only token wrote"
    );
    assert!(
        m.forget(&g).is_err(),
        "a read-only token retracted a global record"
    );
    let counts = m.counts().unwrap();
    assert_eq!(
        counts.iter().map(|(_, n)| n).sum::<usize>(),
        1,
        "counts include scoped rows: {counts:?}"
    );
}

#[cfg(feature = "server")]
mod http {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use axum::Router;
    use dm_lite::iam::{Iam, Identity};
    use dm_lite::server::{router, Authenticator};
    use serde_json::{json, Value};
    use std::sync::Arc;
    use tower::ServiceExt;

    /// No env tokens: every request authenticates against iam.db only.
    struct IamOnly;
    impl Authenticator for IamOnly {
        fn identity_for(&self, _auth: Option<&str>) -> Option<Identity> {
            None
        }
    }

    struct Tokens {
        full: String,
        scoped_b: String,
        global_only: String,
    }

    fn app(name: &str) -> (Router, Tokens) {
        setup();
        let path =
            std::env::temp_dir().join(format!("dm-scope-iso-{}-{name}.iam.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let iam = Iam::open_at(&path).unwrap();
        let t = format!("iso-{name}");
        let (_, full) = iam.create_tenant(&t, "", "full", None).unwrap();
        let scoped_b = iam
            .mint_scoped_token(
                &t,
                "b",
                None,
                &["user:b".into()],
                Some("user:b"),
                false,
                false,
                false,
            )
            .unwrap();
        let global_only = iam
            .mint_scoped_token(&t, "empty", None, &[], None, false, false, false)
            .unwrap();
        (
            router(Arc::new(IamOnly), Some(iam)),
            Tokens {
                full,
                scoped_b,
                global_only,
            },
        )
    }

    fn post(
        app: &Router,
        path: &str,
        tok: &str,
        body: Value,
        hdrs: &[(&str, &str)],
    ) -> (u16, Value) {
        let mut b = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {tok}"));
        for (k, v) in hdrs {
            b = b.header(*k, *v);
        }
        let app = app.clone();
        let body = body.to_string();
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(async move {
                let resp = app
                    .oneshot(b.body(Body::from(body)).unwrap())
                    .await
                    .unwrap();
                let status = resp.status().as_u16();
                let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
                    .await
                    .unwrap();
                (
                    status,
                    serde_json::from_slice(&bytes).unwrap_or(Value::Null),
                )
            })
    }

    #[test]
    fn scope_fields_in_body_or_headers_cannot_widen_or_switch_a_scoped_token() {
        let (app, t) = app("widen");
        let (s, v) = post(
            &app,
            "/remember",
            &t.full,
            json!({"text": "Widen probe secret vault"}),
            &[("x-dm-write-scope", "user:a")],
        );
        assert_eq!(s, 200);
        let a = v["uri"].as_str().unwrap().to_string();
        let probe = json!({"query": "widen probe secret vault", "limit": 5, "scope": "user:a", "scopes": ["user:a"]});
        let hdrs = [("x-dm-scopes", "user:a"), ("x-dm-write-scope", "user:a")];
        let (s, v) = post(&app, "/recall", &t.scoped_b, probe.clone(), &hdrs);
        assert_eq!(s, 200);
        assert!(
            v.as_array().unwrap().iter().all(|e| e["uri"] != a.as_str()),
            "B widened its reads: {v}"
        );
        // a write from B with an empty write-scope header is still stamped B's own scope
        let (s, v) = post(
            &app,
            "/remember",
            &t.scoped_b,
            json!({"text": "B note", "scope": ""}),
            &[("x-dm-write-scope", "")],
        );
        assert_eq!(s, 200);
        assert_eq!(
            v["scope"], "user:b",
            "a scoped token switched its write scope: {v}"
        );
        // the global-only token reads no scope and writes nothing, whatever it names
        let (_, v) = post(&app, "/recall", &t.global_only, probe, &hdrs);
        assert!(v.as_array().unwrap().iter().all(|e| e["uri"] != a.as_str()));
        let (s, _) = post(
            &app,
            "/remember",
            &t.global_only,
            json!({"text": "nope"}),
            &[],
        );
        assert_ne!(s, 200, "a global-only token wrote");
        let (_, v) = post(
            &app,
            "/recall",
            &t.full,
            json!({"query": "widen probe secret vault", "limit": 5}),
            &[("x-dm-write-scope", "user:a")],
        );
        assert!(
            v.as_array().unwrap().iter().any(|e| e["uri"] == a.as_str()),
            "sanity: the full token reads A's record"
        );
    }

    #[test]
    fn lint_needs_a_full_tenant_token() {
        let (app, t) = app("lint");
        for (scope, text) in [
            ("user:a", "Secret of a: kestrel plan"),
            ("user:b", "Note of b"),
            ("", "Global note"),
        ] {
            let (s, v) = post(
                &app,
                "/remember",
                &t.full,
                json!({"text": text, "namespace": "n"}),
                &[("x-dm-write-scope", scope)],
            );
            assert_eq!(s, 200, "{v}");
        }
        let (s, all) = post(&app, "/lint", &t.full, json!({}), &[]);
        assert_eq!(s, 200, "{all}");
        assert_eq!(all["live"].as_u64(), Some(3), "{all}");
        let (s, _) = post(&app, "/lint", &t.scoped_b, json!({}), &[]);
        assert_eq!(s, 403, "a scoped token reached /lint");
        let (s, _) = post(&app, "/lint", &t.global_only, json!({}), &[]);
        assert_eq!(s, 403, "a scoped token reached /lint");
    }

    #[test]
    fn scoped_tokens_cannot_reach_purge_or_batch_routes() {
        let (app, t) = app("routes");
        let (s, _) = post(
            &app,
            "/purge",
            &t.scoped_b,
            json!({"namespaces": ["resources"]}),
            &[],
        );
        assert_eq!(s, 403, "a scoped token reached /purge");
        let (s, _) = post(&app, "/reindex_links", &t.scoped_b, json!({}), &[]);
        assert_eq!(s, 403, "a scoped token reached /reindex_links");
        let (s, _) = post(
            &app,
            "/admin/purge_scope",
            &t.scoped_b,
            json!({"tenant": "iso-routes", "scope": "user:a"}),
            &[],
        );
        assert_eq!(s, 403, "a scoped token reached /admin/purge_scope");
    }
}

#[test]
fn vector_flood_by_another_scope_does_not_push_out_own_record() {
    let mut m = tenant("flood");
    full(&mut m);
    scoped(&mut m, "user:b");
    let target = note(&m, "Kestrel migration checklist for tuesday");
    scoped(&mut m, "user:a");
    // more than MAX_VECTOR_SLOTS (1024) near-duplicates of B's query
    for i in 0..1100 {
        note(&m, &format!("Kestrel migration checklist copy {i}"));
    }
    scoped(&mut m, "user:b");
    #[cfg(feature = "zvec")]
    assert!(
        m.has_vector_index(),
        "the flood runs through the hybrid path when zvec is built"
    );
    let got = m.recall("Kestrel migration checklist", 5).unwrap();
    assert!(
        uris(&got).contains(&target),
        "B's own record was pushed out by A's flood"
    );
    assert!(
        got.iter().all(|e| !e.body.contains("copy ")),
        "A's flood rows reached B"
    );
}

#[test]
fn counts_recent_reminders_and_latest_save_of_a_scoped_token_carry_no_foreign_data() {
    let mut m = tenant("stats");
    full(&mut m);
    scoped(&mut m, "user:b");
    let own = m
        .add_reminder("B reminder", "call the bank", "resources/reminders", None)
        .unwrap();
    note(&m, "B memory note");
    let (counts, latest) = (m.counts().unwrap(), m.latest_save_ms().unwrap());
    scoped(&mut m, "user:a");
    for i in 0..20 {
        note(&m, &format!("A stats memory {i}"));
    }
    m.add_reminder("A reminder", "wire the money", "resources/reminders", None)
        .unwrap();
    scoped(&mut m, "user:b");
    assert_eq!(m.counts().unwrap(), counts, "counts moved with A's writes");
    assert_eq!(
        m.latest_save_ms().unwrap(),
        latest,
        "B can see when A last wrote"
    );
    let foreign = |e: &Entry| {
        ["A stats", "A reminder", "wire the money"]
            .iter()
            .any(|x| e.title.contains(x) || e.body.contains(x))
    };
    assert!(
        m.recent(50).unwrap().iter().all(|e| !foreign(e)),
        "recent() carried A's rows"
    );
    let reminders = m.reminders(50).unwrap();
    assert!(
        reminders.iter().any(|e| e.uri == own),
        "sanity: B sees its own reminder"
    );
    assert!(
        reminders.iter().all(|e| !foreign(e)),
        "reminders() carried A's reminder"
    );
}

#[test]
fn purge_scope_removes_only_that_scopes_rows_links_and_index_entries() {
    let mut m = tenant("purge");
    full(&mut m);
    let g = m
        .import_record(
            Kind::Org,
            "resources/entities",
            "Acme Holdings",
            "global org",
        )
        .unwrap();
    let keep = note(&m, "Global keeper note");
    scoped(&mut m, "user:a");
    let p = note(&m, "Purge target payroll");
    m.link(&p, &g, "about").unwrap();
    #[cfg(feature = "zvec")]
    let purge_vec = dm_lite::embedder::Embedder::embed(
        &dm_lite::embedder::HashEmbedder::new(),
        "Purge target payroll",
    );
    scoped(&mut m, "user:b");
    let b = note(&m, "B keeper note");
    full(&mut m);
    #[cfg(feature = "zvec")]
    assert!(
        m.vector_index()
            .unwrap()
            .search(&purge_vec, 5)
            .unwrap()
            .iter()
            .any(|h| h.uri == p),
        "sanity: A's vector is indexed before the purge"
    );
    let purged = m.purge_scope("user:a").unwrap();
    assert!(purged.versions > 0, "nothing was purged");
    assert!(
        m.history(&p, 10).unwrap().is_empty(),
        "A's record survived the purge"
    );
    assert!(
        m.edges_of(&g)
            .unwrap()
            .iter()
            .all(|e| e.from_uri != p && e.to_uri != p),
        "A's edge survived"
    );
    assert!(
        m.recall("purge target payroll", 5)
            .unwrap()
            .iter()
            .all(|e| e.uri != p),
        "A's text survived in FTS"
    );
    #[cfg(feature = "zvec")]
    assert!(
        m.vector_index()
            .unwrap()
            .search(&purge_vec, 5)
            .unwrap()
            .iter()
            .all(|h| h.uri != p),
        "A's vector survived the purge"
    );
    assert!(
        m.history(&g, 10)
            .unwrap()
            .iter()
            .any(|e| e.system_to_ms.is_none()),
        "global row lost"
    );
    scoped(&mut m, "user:b");
    assert!(
        uris(&m.recall("B keeper note", 5).unwrap()).contains(&b),
        "B's row lost"
    );
    assert!(
        uris(&m.recall("Global keeper note", 5).unwrap()).contains(&keep),
        "global row lost to B"
    );
    full(&mut m);
    assert!(
        m.purge_scope("").is_err(),
        "the global scope was purged by scope"
    );
}

#[test]
fn scope_name_tricks_and_wildcards_never_cross_read() {
    let mut m = tenant("tricks");
    full(&mut m);
    scoped(&mut m, "user:a");
    note(&m, "Marigold ledger tricks");
    scoped(&mut m, "user:10");
    note(&m, "Tenner note marigold");
    scoped(&mut m, "user:%");
    note(&m, "Wildcard row marigold");
    let long = "x".repeat(300);
    for reader in [
        "user:a ",
        "USER:A",
        "user:a\u{0}",
        "user:%",
        "user:_",
        "user:1",
        "user:A",
        long.as_str(),
    ] {
        scoped(&mut m, reader);
        let got = m.recall("marigold", 10).unwrap();
        assert!(
            got.iter().all(|e| !e.body.contains("Marigold ledger")),
            "reader {reader:?} read A's row"
        );
        assert!(
            got.iter().all(|e| e.scope.is_empty() || e.scope == reader),
            "reader {reader:?} read another scope"
        );
        assert!(m
            .recall("%", 10)
            .unwrap()
            .iter()
            .all(|e| e.scope.is_empty() || e.scope == reader));
        assert!(m
            .recall("user:_", 10)
            .unwrap()
            .iter()
            .all(|e| e.scope.is_empty() || e.scope == reader));
    }
    // exact scope equality: user:a sees neither user:10 nor user:%, user:%/user:_ see only themselves
    scoped(&mut m, "user:a");
    let seen = m.recall("tenner wildcard", 10).unwrap();
    assert!(
        seen.iter()
            .all(|e| !e.body.contains("Tenner") && !e.body.contains("Wildcard row")),
        "user:a read a prefix or wildcard scope"
    );
    scoped(&mut m, "user:1");
    assert!(
        m.recall("tenner", 10).unwrap().is_empty(),
        "user:1 read user:10"
    );
    full(&mut m);
    let purged = m.purge_scope("user:%").unwrap();
    assert_eq!(
        purged.versions, 1,
        "purge_scope('user:%') matched more than its own scope"
    );
    scoped(&mut m, "user:a");
    assert!(
        !m.recall("marigold ledger", 5).unwrap().is_empty(),
        "purging 'user:%' removed user:a's row"
    );
}
