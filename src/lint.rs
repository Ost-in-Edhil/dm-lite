//! `dmem lint`: a read-only check of what the store should keep by itself (#62). It reports; it
//! never writes, and it never bumps an access signal. It is a test of the self-maintaining parts
//! (links derived on save, one record per fact, a lean session-start block), not routine upkeep:
//! a healthy store reports nothing under `links.missing_edge`.
//!
//! The report is a pure function of what the caller may read, so a scoped token sees only its own
//! scopes. Findings are counts and titles, never bodies.

use crate::entry::{Edge, Entry};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

/// One `[[name]]` reference of a live record and the record it resolved to (None: nothing).
#[derive(Debug, Clone)]
pub struct RefRow {
    pub from_uri: String,
    pub scope: String,
    pub name: String,
    pub to_uri: Option<String>,
}

#[derive(Debug, Clone)]
pub struct LintOpts {
    /// A record not recalled for this many days, and created before that, counts as unused.
    pub stale_days: i64,
    /// Word-overlap (Jaccard over title and body) from which two records of one kind and scope
    /// are reported as one the newer may replace.
    pub similar: f64,
    pub now_ms: i64,
}

impl Default for LintOpts {
    fn default() -> Self {
        Self {
            stale_days: 180,
            similar: 0.8,
            now_ms: crate::entry::now_ms(),
        }
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct LintReport {
    pub live: usize,
    /// The store has more live records than were looked at.
    pub truncated: bool,
    pub by_kind: BTreeMap<String, usize>,
    pub empty_body: Titles,
    pub links: LinkHealth,
    pub supersede_candidates: Supersede,
    pub unused: Unused,
    pub session_start: Sizes,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct Titles {
    pub count: usize,
    pub examples: Vec<String>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct LinkHealth {
    pub refs: usize,
    pub linked: usize,
    /// A resolved reference with no edge: the derivation failed to keep it. Always 0 when healthy.
    pub missing_edge: usize,
    pub unresolved: Titles,
    /// Names that more than one record in reach could answer to (the best one wins).
    pub ambiguous: Titles,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct Pair {
    pub older: String,
    pub newer: String,
    pub score: f64,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct Supersede {
    pub count: usize,
    pub skipped_groups: usize,
    pub pairs: Vec<Pair>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct Unused {
    pub days: i64,
    pub count: usize,
    pub never_recalled: usize,
    pub oldest: Vec<String>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct Sizes {
    pub records: usize,
    pub chars: usize,
    pub approx_tokens: usize,
}

fn words(e: &Entry) -> HashSet<String> {
    format!("{} {}", e.title, e.body)
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.chars().count() > 3)
        .map(str::to_string)
        .collect()
}

const EXAMPLES: usize = 10;
const MAX_PAIRS: usize = 50;
/// A group of one kind and scope bigger than this is not compared (the check is quadratic).
const MAX_GROUP: usize = 3000;

/// Build the report. `signals` is keyed like the store's signals table (`signal_key`).
pub fn report(
    records: &[Entry],
    refs: &[RefRow],
    edges: &[Edge],
    signals: &HashMap<String, (i64, i64)>,
    opts: &LintOpts,
) -> LintReport {
    let mut r = LintReport {
        live: records.len(),
        ..Default::default()
    };
    let title_of: HashMap<&str, &str> = records
        .iter()
        .map(|e| (e.uri.as_str(), e.title.as_str()))
        .collect();
    for e in records {
        *r.by_kind.entry(e.kind.as_str().to_string()).or_insert(0) += 1;
        if e.body.trim().is_empty() {
            r.empty_body.count += 1;
            if r.empty_body.examples.len() < EXAMPLES {
                r.empty_body.examples.push(e.title.clone());
            }
        }
        if matches!(
            e.kind,
            crate::entry::Kind::Persona | crate::entry::Kind::Protocol
        ) {
            r.session_start.records += 1;
            r.session_start.chars += e.body.chars().count();
        }
    }
    r.session_start.approx_tokens = r.session_start.chars / 4;

    // links
    let have: HashSet<(&str, &str)> = edges
        .iter()
        .filter(|e| e.rel == "links")
        .map(|e| (e.from_uri.as_str(), e.to_uri.as_str()))
        .collect();
    let mut by_slug: HashMap<&str, Vec<&Entry>> = HashMap::new();
    for e in records {
        by_slug
            .entry(e.uri.rsplit('/').next().unwrap_or(""))
            .or_default()
            .push(e);
    }
    let mut seen_amb: HashSet<(&str, &str)> = HashSet::new();
    r.links.refs = refs.len();
    for rf in refs {
        match &rf.to_uri {
            Some(to) => {
                r.links.linked += 1;
                if !have.contains(&(rf.from_uri.as_str(), to.as_str())) {
                    r.links.missing_edge += 1;
                }
                if !rf.name.starts_with("daimon://") {
                    let n = by_slug
                        .get(rf.name.as_str())
                        .map(|c| {
                            c.iter()
                                .filter(|t| t.scope == rf.scope || t.scope.is_empty())
                                .count()
                        })
                        .unwrap_or(0);
                    if n > 1 && seen_amb.insert((rf.from_uri.as_str(), rf.name.as_str())) {
                        r.links.ambiguous.count += 1;
                        if r.links.ambiguous.examples.len() < EXAMPLES {
                            let from = title_of.get(rf.from_uri.as_str()).copied().unwrap_or("?");
                            r.links
                                .ambiguous
                                .examples
                                .push(format!("{from} -> {}", rf.name));
                        }
                    }
                }
            }
            None => {
                r.links.unresolved.count += 1;
                if r.links.unresolved.examples.len() < EXAMPLES {
                    let from = title_of.get(rf.from_uri.as_str()).copied().unwrap_or("?");
                    r.links
                        .unresolved
                        .examples
                        .push(format!("{from} -> {}", rf.name));
                }
            }
        }
    }

    // supersede candidates: one kind and scope at a time, by word overlap
    let decided: HashSet<(&str, &str)> = edges
        .iter()
        .filter(|e| e.rel == "supersedes")
        .flat_map(|e| {
            [
                (e.from_uri.as_str(), e.to_uri.as_str()),
                (e.to_uri.as_str(), e.from_uri.as_str()),
            ]
        })
        .collect();
    let mut groups: BTreeMap<(&str, &str), Vec<&Entry>> = BTreeMap::new();
    for e in records {
        groups
            .entry((e.kind.as_str(), e.scope.as_str()))
            .or_default()
            .push(e);
    }
    for g in groups.values() {
        if g.len() > MAX_GROUP {
            r.supersede_candidates.skipped_groups += 1;
            continue;
        }
        let ws: Vec<HashSet<String>> = g.iter().map(|e| words(e)).collect();
        let mut inv: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, w) in ws.iter().enumerate() {
            for t in w {
                inv.entry(t.as_str()).or_default().push(i);
            }
        }
        for i in 0..g.len() {
            let mut shared: HashMap<usize, usize> = HashMap::new();
            for t in &ws[i] {
                if let Some(v) = inv.get(t.as_str()) {
                    if v.len() <= 200 {
                        for &j in v.iter().filter(|&&j| j > i) {
                            *shared.entry(j).or_insert(0) += 1;
                        }
                    }
                }
            }
            for (j, c) in shared {
                let union = ws[i].len() + ws[j].len() - c;
                let score = if union == 0 {
                    0.0
                } else {
                    c as f64 / union as f64
                };
                if score < opts.similar
                    || g[i].dedup_key == g[j].dedup_key
                    || decided.contains(&(g[i].uri.as_str(), g[j].uri.as_str()))
                {
                    continue;
                }
                let (older, newer) = if (g[i].created_ms, &g[i].uri) <= (g[j].created_ms, &g[j].uri)
                {
                    (g[i], g[j])
                } else {
                    (g[j], g[i])
                };
                r.supersede_candidates.count += 1;
                // keep every pair, cut to the best MAX_PAIRS after sorting: the groups come out
                // in map order, which must not decide which pairs are listed
                r.supersede_candidates.pairs.push(Pair {
                    older: older.uri.clone(),
                    newer: newer.uri.clone(),
                    score: (score * 100.0).round() / 100.0,
                });
            }
        }
    }
    r.supersede_candidates
        .pairs
        .sort_by(|a, b| b.score.total_cmp(&a.score).then(a.older.cmp(&b.older)));
    r.supersede_candidates.pairs.truncate(MAX_PAIRS);

    // unused: old records not recalled within the window
    r.unused.days = opts.stale_days;
    let cut = opts.now_ms - opts.stale_days * 86_400_000;
    let mut idle: Vec<(i64, &str)> = Vec::new();
    for e in records {
        if e.created_ms >= cut {
            continue;
        }
        match signals.get(&crate::sqlite::signal_key(&e.uri, &e.scope)) {
            Some(&(_, last)) if last >= cut => {}
            Some(&(_, last)) => idle.push((last.min(e.created_ms), e.title.as_str())),
            None => {
                r.unused.never_recalled += 1;
                idle.push((e.created_ms, e.title.as_str()));
            }
        }
    }
    r.unused.count = idle.len();
    idle.sort();
    r.unused.oldest = idle
        .iter()
        .take(EXAMPLES)
        .map(|(_, t)| t.to_string())
        .collect();
    r
}

/// The report as text for a terminal.
pub fn render(r: &LintReport) -> String {
    use std::fmt::Write;
    let mut o = String::new();
    let kinds: Vec<String> = r.by_kind.iter().map(|(k, n)| format!("{k} {n}")).collect();
    let _ = writeln!(o, "records: {} live ({})", r.live, kinds.join(", "));
    let l = &r.links;
    let _ = writeln!(
        o,
        "links: {} references, {} resolved, {} without an edge, {} unresolved, {} ambiguous",
        l.refs, l.linked, l.missing_edge, l.unresolved.count, l.ambiguous.count
    );
    if l.missing_edge > 0 {
        let _ = writeln!(
            o,
            "  PROBLEM: a resolved reference has no edge; run `dmem reindex_links` and report it"
        );
    }
    for e in &l.unresolved.examples {
        let _ = writeln!(o, "  unresolved: {e}");
    }
    let s = &r.supersede_candidates;
    let _ = writeln!(
        o,
        "records a newer one may replace: {} pair(s){}",
        s.count,
        if s.skipped_groups > 0 {
            format!(" ({} large group(s) not compared)", s.skipped_groups)
        } else {
            String::new()
        }
    );
    for p in s.pairs.iter().take(10) {
        let _ = writeln!(o, "  {:.2}  {}  ->  {}", p.score, p.older, p.newer);
    }
    let u = &r.unused;
    let _ = writeln!(
        o,
        "unused for {} days: {} record(s), {} never recalled",
        u.days, u.count, u.never_recalled
    );
    for t in &u.oldest {
        let _ = writeln!(o, "  {t}");
    }
    let _ = writeln!(o, "empty body: {}", r.empty_body.count);
    let z = &r.session_start;
    let _ = writeln!(
        o,
        "persona and protocols: {} record(s), {} chars (about {} tokens)",
        z.records, z.chars, z.approx_tokens
    );
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::{make_uri, Kind};

    const DAY: i64 = 86_400_000;

    fn rec(
        kind: Kind,
        ns: &str,
        title: &str,
        body: &str,
        scope: &str,
        age_days: i64,
        now: i64,
    ) -> Entry {
        let uri = make_uri(ns, kind, title);
        let mut e = Entry::new_now(
            uri.clone(),
            kind,
            ns.into(),
            title.into(),
            body.into(),
            vec![],
            50,
            uri,
        );
        e.scope = scope.into();
        e.created_ms = now - age_days * DAY;
        e
    }

    fn opts(now: i64) -> LintOpts {
        LintOpts {
            stale_days: 180,
            similar: 0.8,
            now_ms: now,
        }
    }

    #[test]
    fn counts_live_records_by_kind_and_finds_empty_bodies() {
        let now = 1_800_000_000_000;
        let rs = vec![
            rec(Kind::Memory, "n", "A note", "text", "", 1, now),
            rec(Kind::Memory, "n", "Only a title", "", "", 1, now),
            rec(Kind::Decision, "n", "A decision", "why", "", 1, now),
        ];
        let r = report(&rs, &[], &[], &HashMap::new(), &opts(now));
        assert_eq!(r.live, 3);
        assert_eq!(r.by_kind.get("memory"), Some(&2));
        assert_eq!(r.by_kind.get("decision"), Some(&1));
        assert_eq!(r.empty_body.count, 1);
        assert_eq!(r.empty_body.examples, vec!["Only a title".to_string()]);
    }

    #[test]
    fn link_health_counts_resolved_unresolved_and_a_missing_edge() {
        let now = 1_800_000_000_000;
        let a = rec(
            Kind::Memory,
            "n",
            "Alpha",
            "[[Beta]] [[Nowhere]] [[Gamma]]",
            "",
            1,
            now,
        );
        let b = rec(Kind::Memory, "n", "Beta", "b", "", 1, now);
        let g = rec(Kind::Memory, "n", "Gamma", "g", "", 1, now);
        let refs = vec![
            RefRow {
                from_uri: a.uri.clone(),
                scope: "".into(),
                name: "beta".into(),
                to_uri: Some(b.uri.clone()),
            },
            RefRow {
                from_uri: a.uri.clone(),
                scope: "".into(),
                name: "nowhere".into(),
                to_uri: None,
            },
            RefRow {
                from_uri: a.uri.clone(),
                scope: "".into(),
                name: "gamma".into(),
                to_uri: Some(g.uri.clone()),
            },
        ];
        // the edge to Beta exists, the edge to Gamma is missing
        let edges = vec![Edge {
            from_uri: a.uri.clone(),
            to_uri: b.uri.clone(),
            rel: "links".into(),
        }];
        let r = report(
            &[a.clone(), b, g],
            &refs,
            &edges,
            &HashMap::new(),
            &opts(now),
        );
        assert_eq!(r.links.refs, 3);
        assert_eq!(r.links.linked, 2);
        assert_eq!(r.links.missing_edge, 1);
        assert_eq!(r.links.unresolved.count, 1);
        assert_eq!(
            r.links.unresolved.examples,
            vec!["Alpha -> nowhere".to_string()]
        );
    }

    #[test]
    fn a_name_two_records_could_answer_to_is_ambiguous() {
        let now = 1_800_000_000_000;
        let a = rec(Kind::Memory, "n", "Alpha", "[[Shared name]]", "", 1, now);
        let s1 = rec(Kind::Memory, "n1", "Shared name", "x", "", 1, now);
        let s2 = rec(Kind::Memory, "n2", "Shared name", "y", "", 1, now);
        let refs = vec![RefRow {
            from_uri: a.uri.clone(),
            scope: "".into(),
            name: "shared-name".into(),
            to_uri: Some(s1.uri.clone()),
        }];
        let r = report(&[a, s1, s2], &refs, &[], &HashMap::new(), &opts(now));
        assert_eq!(r.links.ambiguous.count, 1);
    }

    #[test]
    fn a_newer_record_that_restates_an_older_one_is_a_supersede_candidate() {
        let now = 1_800_000_000_000;
        let old = rec(
            Kind::Decision,
            "n",
            "Dual repo push discipline v1",
            "Nightly is the default build target and Stable is gated and lags behind",
            "",
            40,
            now,
        );
        let new = rec(
            Kind::Decision,
            "n",
            "Dual repo push discipline v2",
            "Nightly is the default build target and Stable is gated and lags behind, public flip",
            "",
            5,
            now,
        );
        let other = rec(
            Kind::Decision,
            "n",
            "Embedder choice",
            "candle with multilingual e5 small was chosen after the bake off",
            "",
            5,
            now,
        );
        let r = report(
            &[old.clone(), new.clone(), other],
            &[],
            &[],
            &HashMap::new(),
            &opts(now),
        );
        assert_eq!(r.supersede_candidates.count, 1);
        let p = &r.supersede_candidates.pairs[0];
        assert_eq!(
            (p.older.as_str(), p.newer.as_str()),
            (old.uri.as_str(), new.uri.as_str())
        );
        assert!(p.score >= 0.8);
    }

    #[test]
    fn different_events_with_similar_titles_and_different_facts_are_not_flagged() {
        let now = 1_800_000_000_000;
        let a = rec(Kind::Decision, "n", "billing #41 merged to release main after QA final", "rate limit per token, last_used once a minute, gated refusal log, 60 s request timeout", "", 8, now);
        let b = rec(Kind::Decision, "n", "billing #51 merged to release main after QA final", "rate follow-ups: ledger eviction, bucket cap, shared anonymous budget, connection close on early refusals", "", 6, now);
        let r = report(&[a, b], &[], &[], &HashMap::new(), &opts(now));
        assert_eq!(r.supersede_candidates.count, 0);
    }

    #[test]
    fn records_of_different_scopes_or_kinds_are_never_paired() {
        let now = 1_800_000_000_000;
        let a = rec(
            Kind::Memory,
            "n",
            "Same words here",
            "the same body text about one fact",
            "x",
            10,
            now,
        );
        let b = rec(
            Kind::Memory,
            "n2",
            "Same words here",
            "the same body text about one fact",
            "y",
            2,
            now,
        );
        let c = rec(
            Kind::Decision,
            "n3",
            "Same words here",
            "the same body text about one fact",
            "x",
            2,
            now,
        );
        let r = report(&[a, b, c], &[], &[], &HashMap::new(), &opts(now));
        assert_eq!(r.supersede_candidates.count, 0);
    }

    #[test]
    fn unused_counts_old_records_not_recalled_within_the_window() {
        let now = 1_800_000_000_000;
        let fresh = rec(Kind::Memory, "n", "Fresh", "t", "", 10, now);
        let old_used = rec(Kind::Memory, "n", "Old but used", "t", "", 400, now);
        let old_never = rec(Kind::Memory, "n", "Old never recalled", "t", "", 300, now);
        let old_stale_use = rec(
            Kind::Memory,
            "n",
            "Old, last recalled long ago",
            "t",
            "",
            500,
            now,
        );
        let mut sig = HashMap::new();
        sig.insert(
            crate::sqlite::signal_key(&old_used.uri, ""),
            (5, now - 3 * DAY),
        );
        sig.insert(
            crate::sqlite::signal_key(&old_stale_use.uri, ""),
            (2, now - 250 * DAY),
        );
        let r = report(
            &[fresh, old_used, old_never.clone(), old_stale_use],
            &[],
            &[],
            &sig,
            &opts(now),
        );
        assert_eq!(r.unused.days, 180);
        assert_eq!(
            r.unused.count, 2,
            "never recalled and last recalled 250 days ago"
        );
        assert_eq!(r.unused.never_recalled, 1);
        assert_eq!(
            r.unused.oldest.first().map(String::as_str),
            Some("Old, last recalled long ago")
        );
    }

    #[test]
    fn session_start_sizes_cover_persona_and_protocol_records() {
        let now = 1_800_000_000_000;
        let rs = vec![
            rec(
                Kind::Protocol,
                "agent/protocol",
                "SOP index",
                &"x".repeat(400),
                "",
                1,
                now,
            ),
            rec(
                Kind::Persona,
                "agent/persona",
                "Operator persona",
                &"y".repeat(800),
                "",
                1,
                now,
            ),
            rec(
                Kind::Memory,
                "n",
                "Not counted",
                &"z".repeat(5000),
                "",
                1,
                now,
            ),
        ];
        let r = report(&rs, &[], &[], &HashMap::new(), &opts(now));
        assert_eq!(r.session_start.records, 2);
        assert_eq!(r.session_start.chars, 1200);
        assert_eq!(r.session_start.approx_tokens, 300);
    }

    #[test]
    fn a_pair_already_marked_superseded_is_not_listed_again() {
        let now = 1_800_000_000_000;
        let old = rec(
            Kind::Decision,
            "n",
            "Dual repo push discipline v1",
            "Nightly is the default build target and Stable is gated and lags behind",
            "",
            40,
            now,
        );
        let new = rec(
            Kind::Decision,
            "n",
            "Dual repo push discipline v2",
            "Nightly is the default build target and Stable is gated and lags behind, public flip",
            "",
            5,
            now,
        );
        let edges = vec![Edge {
            from_uri: new.uri.clone(),
            to_uri: old.uri.clone(),
            rel: "supersedes".into(),
        }];
        let r = report(&[old, new], &[], &edges, &HashMap::new(), &opts(now));
        assert_eq!(
            r.supersede_candidates.count, 0,
            "someone already decided this pair"
        );
    }
}
