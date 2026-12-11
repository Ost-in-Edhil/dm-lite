//! Issue #33 measurement, not a regression test: how scope partitioning holds as the user count
//! grows (one tenant, one scope per user). Ignored by default; minutes at 50k users. Run:
//!   cargo test --release --features dist --test scope_capacity -- --ignored --nocapture
//! SCOPE_CAPACITY_STEPS=100,1000 overrides the cumulative user counts. Data goes under
//! /dev/shm/dmbench-i33 (DM_DATA_DIR is set here, so no real data dir is ever opened).
#![cfg(feature = "zvec")]

use dm_lite::embedder::{Embedder, HashEmbedder};
use dm_lite::entry::Entry;
use dm_lite::tools::LocalMemory;
use dm_lite::zvec_index::slot_of;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

const BENCH: &str = "/dev/shm/dmbench-i33";
const TENANT: &str = "scope-capacity-i33";
const RECORDS_PER_USER: usize = 5;
const SAMPLE: usize = 200;
const LIMIT: usize = 6;
const STEP_CAP: Duration = Duration::from_secs(600);
/// The hybrid channel's widest search for a gated reader (MAX_VECTOR_SLOTS in src/tools.rs).
const VECTOR_CAP: usize = 1024;
// Small shared vocabularies: 4 x 4 = 16 target shapes that every user's target shares, so many
// targets are near-duplicates of each other in the vector index (the hard case).
const TOPICS: [&str; 4] = ["espresso", "matcha", "sourdough", "trailrunning"];
const PURPOSES: [&str; 4] = ["mornings", "deadlines", "recovery", "travel"];
const FILLER: [&str; 16] = [
    "meeting", "invoice", "ticket", "standup", "laptop", "budget", "review", "draft", "server",
    "backup", "holiday", "payroll", "router", "contract", "printer", "vendor",
];

fn scope(i: usize) -> String {
    format!("user:{i}")
}
fn topic(i: usize) -> &'static str {
    TOPICS[i % TOPICS.len()]
}
fn purpose(i: usize) -> &'static str {
    PURPOSES[(i / TOPICS.len()) % PURPOSES.len()]
}
/// User i's own record: unique by its id, the same shape as everyone else's.
fn target(i: usize) -> String {
    format!("user{i} prefers {} for {}", topic(i), purpose(i))
}
/// A paraphrase of the target: same topic and purpose, not the id nor the wording.
fn paraphrase(i: usize) -> String {
    format!("favourite choice of {} for {}", topic(i), purpose(i))
}
/// Generic filler drawn from the shared vocabulary: near-duplicates across users.
fn filler(i: usize, j: usize) -> String {
    let h = (i as u64)
        .wrapping_mul(2_654_435_761)
        .wrapping_add(j as u64 * 40_503);
    let w = |k: u32| FILLER[((h >> k) % FILLER.len() as u64) as usize];
    format!("weekly note {j}: {} {} {}", w(3), w(11), w(19))
}

fn write_user(mem: &mut LocalMemory, i: usize) {
    let sc = scope(i);
    mem.set_scope_context(Some(&sc), Some(vec![sc.clone()]));
    mem.remember(&target(i), "notes", None, None, None)
        .expect("save target");
    for j in 1..RECORDS_PER_USER {
        mem.remember(&filler(i, j), "notes", None, None, None)
            .expect("save filler");
    }
}

fn is_target(e: &Entry, i: usize) -> bool {
    e.body.starts_with(&format!("user{i} prefers "))
}

/// The first record a reader scoped to `reader` must not see: any scope but '' and its own.
fn foreign(got: &[Entry], reader: &str) -> Option<String> {
    got.iter()
        .find(|e| !(e.scope.is_empty() || e.scope == reader))
        .map(|e| format!("{} (scope '{}')", e.uri, e.scope))
}

fn dir_bytes(p: &Path) -> u64 {
    std::fs::read_dir(p).map_or(0, |rd| {
        rd.flatten()
            .map(|d| match d.metadata() {
                Ok(m) if m.is_dir() => dir_bytes(&d.path()),
                Ok(m) => m.len(),
                Err(_) => 0,
            })
            .sum()
    })
}

fn rss_mb() -> f64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let kb: f64 = status
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
        .unwrap_or(0.0);
    kb / 1024.0
}

fn pct(sorted: &[f64], p: f64) -> f64 {
    sorted[((p * sorted.len() as f64).ceil() as usize).saturating_sub(1)]
}

#[test]
#[ignore = "measurement: minutes at 50k users; run with --ignored --nocapture"]
fn scope_capacity() {
    let data = Path::new(BENCH).join("data");
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(&data).expect("bench data dir");
    std::env::set_var("DM_DATA_DIR", &data);
    // Offline placeholder run: the real model did not load here, so accept the HashEmbedder
    // (dmem prints a degraded-mode warning for it). Recall numbers are keyword-overlap numbers.
    std::env::set_var("DM_REQUIRE_MODEL", "0");
    let steps: Vec<usize> = std::env::var("SCOPE_CAPACITY_STEPS")
        .unwrap_or_else(|_| "100,1000,10000,20000,50000".into())
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    // The placeholder embedder: the real model needs a download, and this run is offline.
    let embedder: Arc<dyn Embedder> = Arc::new(HashEmbedder::new());
    let mut mem =
        LocalMemory::open_tenant_with_embedder(TENANT, embedder.clone()).expect("open tenant");
    let mut written = 0usize;
    let mut violations = 0usize;
    let mut rows: Vec<String> = Vec::new();
    for target_n in steps {
        let t = Instant::now();
        let start = written;
        let mut truncated = false;
        while written < target_n {
            if t.elapsed() > STEP_CAP {
                truncated = true;
                break;
            }
            write_user(&mut mem, written);
            written += 1;
        }
        let insert_s = t.elapsed().as_secs_f64();
        let n = written;
        let records = n * RECORDS_PER_USER;
        let rate = ((n - start) * RECORDS_PER_USER) as f64 / insert_s;

        // Close and reopen: the open time is what a restart pays.
        mem.flush_vectors().expect("flush");
        drop(mem);
        let t = Instant::now();
        mem = LocalMemory::open_tenant_with_embedder(TENANT, embedder.clone())
            .expect("reopen tenant");
        let open_s = t.elapsed().as_secs_f64();
        let dir_mb = dir_bytes(Path::new(BENCH)) as f64 / 1e6;

        // Sampled users: own-scope recall (latency, hit rate, isolation), then a cross-check
        // where the reader asks for another user's exact target text.
        let s = SAMPLE.min(n);
        let vindex = mem.vector_index().expect("vector index open");
        let (mut lat, mut hit_vec, mut hit_kw, mut reach, mut bad) =
            (Vec::new(), 0usize, 0usize, 0usize, 0usize);
        for k in 0..s {
            let i = k * n / s;
            let sc = scope(i);
            mem.set_scope_context(Some(&sc), Some(vec![sc.clone()]));
            let t = Instant::now();
            let got = mem.recall(&paraphrase(i), LIMIT).expect("recall");
            lat.push(t.elapsed().as_secs_f64() * 1e3);
            hit_vec += got.iter().any(|e| is_target(e, i)) as usize;
            let kw = mem
                .recall_quiet(&paraphrase(i), LIMIT)
                .expect("keyword recall");
            hit_kw += kw.iter().any(|e| is_target(e, i)) as usize;
            // Vector channel alone: is the target's slot among the VECTOR_CAP nearest slots of
            // the whole tenant? That is the widest the hybrid channel ever searches for a gated
            // reader, so a target outside it cannot be found by the vector channel at all.
            if let Some(t) = kw.iter().find(|e| is_target(e, i)) {
                let qv = embedder.embed(&paraphrase(i));
                let slot = slot_of(&t.uri, &t.scope);
                let near = vindex.search(&qv, VECTOR_CAP).expect("vector search");
                reach += near.iter().any(|h| h.slot == slot) as usize;
            }
            for (label, r) in [("hybrid", &got), ("keyword", &kw)] {
                if let Some(f) = foreign(r, &sc) {
                    bad += 1;
                    eprintln!("ISOLATION VIOLATION N={n} reader {sc} ({label}, own query): {f}");
                }
            }
            let b = (i + 1) % n;
            if b != i {
                let other = scope(b);
                let leaked = mem.recall(&target(b), LIMIT).expect("cross recall");
                if let Some(f) = foreign(&leaked, &sc) {
                    bad += 1;
                    eprintln!("ISOLATION VIOLATION N={n} reader {sc} asked for {other}'s target text: {f}");
                }
            }
        }
        violations += bad;
        lat.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let (p50, p95, p99) = (pct(&lat, 0.50), pct(&lat, 0.95), pct(&lat, 0.99));
        let note = if truncated {
            format!(
                " (step cut at {n} of {target_n} users: over {}s)",
                STEP_CAP.as_secs()
            )
        } else {
            String::new()
        };
        rows.push(format!(
            "| {n}{note} | {records} | {rate:.0} | {dir_mb:.1} | {:.0} | {open_s:.3} | {p50:.2} | {p95:.2} | {p99:.2} | {hit_vec}/{s} ({:.1}%) | {hit_kw}/{s} ({:.1}%) | {reach}/{s} ({:.1}%) | {bad} |",
            rss_mb(),
            100.0 * hit_vec as f64 / s as f64,
            100.0 * hit_kw as f64 / s as f64,
            100.0 * reach as f64 / s as f64,
        ));
        // Rewritten after every step, so a run stopped early still leaves the steps it finished.
        let header = "| users (N) | records | insert/s | dir MB | RSS MB | open s | p50 ms | p95 ms | p99 ms | hit hybrid (top 6) | hit keyword-only | vector reach (top 1024 slots) | isolation violations |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|";
        let table = format!("{header}\n{}\n", rows.join("\n"));
        std::fs::write(Path::new(BENCH).join("results.md"), &table).expect("write results.md");
        println!("\n{table}");
        if truncated {
            break;
        }
    }
    assert_eq!(
        violations, 0,
        "isolation violations: {violations} (see ISOLATION VIOLATION lines above)"
    );
}
