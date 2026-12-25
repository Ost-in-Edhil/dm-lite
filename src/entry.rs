//! The typed memory model (engine-agnostic). This is the v1 model carried into v2
//! unchanged: typed kinds, the daimon:// URI, a namespace, source text as canonical.

use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

/// Memory record kinds. The exact set from daimon-memory v1 (so migration is 1:1). serde
/// emits the snake_case names, matching `as_str` and the v1 convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Decision,
    Runbook,
    IncidentSummary,
    ServiceTopology,
    KnownFailureMode,
    RemediationPattern,
    ProjectConvention,
    AgentLesson,
    ResourceSummary,
    Persona,
    Protocol,
    Reminder,
    Memory,
    Skill,
    /// A slice of a document (knowledge-plane client): namespace = file path,
    /// title = section, body = text. Never authored by an agent; a sync worker writes it.
    Chunk,
    // Domain-entity kinds (the knowledge-graph layer): the "things" the records are about.
    Org,
    Engagement,
    Product,
    SolutionStack,
    Person,
    Framework,
    Site,
}

impl Kind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Kind::Decision => "decision",
            Kind::Runbook => "runbook",
            Kind::IncidentSummary => "incident_summary",
            Kind::ServiceTopology => "service_topology",
            Kind::KnownFailureMode => "known_failure_mode",
            Kind::RemediationPattern => "remediation_pattern",
            Kind::ProjectConvention => "project_convention",
            Kind::AgentLesson => "agent_lesson",
            Kind::ResourceSummary => "resource_summary",
            Kind::Persona => "persona",
            Kind::Protocol => "protocol",
            Kind::Reminder => "reminder",
            Kind::Memory => "memory",
            Kind::Skill => "skill",
            Kind::Chunk => "chunk",
            Kind::Org => "org",
            Kind::Engagement => "engagement",
            Kind::Product => "product",
            Kind::SolutionStack => "solution_stack",
            Kind::Person => "person",
            Kind::Framework => "framework",
            Kind::Site => "site",
        }
    }

    /// Parse a kind. Accepts v1's canonical names (what dm-lite emits) plus the short aliases
    /// dm-lite briefly used, so older records still resolve.
    pub fn from_str(s: &str) -> Option<Kind> {
        Some(match s {
            "decision" => Kind::Decision,
            "runbook" => Kind::Runbook,
            "incident_summary" | "incident" => Kind::IncidentSummary,
            "service_topology" => Kind::ServiceTopology,
            "known_failure_mode" => Kind::KnownFailureMode,
            "remediation_pattern" => Kind::RemediationPattern,
            "project_convention" | "convention" => Kind::ProjectConvention,
            "agent_lesson" | "lesson" => Kind::AgentLesson,
            "resource_summary" => Kind::ResourceSummary,
            "persona" => Kind::Persona,
            "protocol" => Kind::Protocol,
            "reminder" => Kind::Reminder,
            "memory" => Kind::Memory,
            "skill" => Kind::Skill,
            "chunk" => Kind::Chunk,
            "org" => Kind::Org,
            "engagement" => Kind::Engagement,
            "product" => Kind::Product,
            "solution_stack" => Kind::SolutionStack,
            "person" => Kind::Person,
            "framework" => Kind::Framework,
            "site" => Kind::Site,
            _ => return None,
        })
    }

    /// Whether this is a domain-entity kind (a knowledge-graph node) rather than a memory-record
    /// kind. The `entity` surfaces accept only these, so a caller cannot mint, say, a `persona`
    /// record (importance 95, read into the governance boot layer) through the entity path.
    pub fn is_entity(&self) -> bool {
        matches!(
            self,
            Kind::Org
                | Kind::Engagement
                | Kind::Product
                | Kind::SolutionStack
                | Kind::Person
                | Kind::Framework
                | Kind::Site
        )
    }
}

/// One memory record version. `body` is the canonical source text (vectors are a
/// rebuildable index derived from it). Bitemporal: two independent time axes.
/// - VALID time (`valid_from_ms`..`valid_to_ms`): when the fact is true *in the world*.
///   `valid_to_ms == None` means "still true".
/// - SYSTEM/transaction time (`system_from_ms`..`system_to_ms`): when this row version was
///   *recorded*. `system_to_ms == None` means "this is the currently-recorded version".
/// The store is append-only: superseding a record closes the prior version's system time
/// and inserts a new one; no version is ever destroyed. The "current slice" (default reads)
/// is `system_to_ms IS None AND (valid_to_ms IS None OR valid_to_ms > now)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub uri: String,
    pub kind: Kind,
    pub namespace: String,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub importance: i64,
    pub dedup_key: String,
    pub created_ms: i64,
    pub valid_from_ms: i64,
    pub valid_to_ms: Option<i64>,
    pub system_from_ms: i64,
    pub system_to_ms: Option<i64>,
    /// Audience partition label (the scope primitive).
    /// Opaque to the engine - adapters choose the vocabulary. `""` = tenant-global (readable by
    /// every reader of the tenant; the default, and the only value our own deployment uses).
    /// Exactly ONE scope per record: sharing across audiences is an explicit copy, not a list.
    /// Part of the record version (bitemporal-consistent); NOT part of the uri. `serde(default)`
    /// so pre-scope wire payloads and stored JSON decode as global.
    #[serde(default)]
    pub scope: String,
}

impl Entry {
    /// A new live record recorded now and valid from now (both axes open-ended).
    /// The store assigns the authoritative `system_from_ms` on insert.
    pub fn new_now(
        uri: String,
        kind: Kind,
        namespace: String,
        title: String,
        body: String,
        tags: Vec<String>,
        importance: i64,
        dedup_key: String,
    ) -> Self {
        let now = now_ms();
        Entry {
            uri,
            kind,
            namespace,
            title,
            body,
            tags,
            importance,
            dedup_key,
            created_ms: now,
            valid_from_ms: now,
            valid_to_ms: None,
            system_from_ms: now,
            system_to_ms: None,
            scope: String::new(),
        }
    }
}

/// A directed, typed relation between two records: the graph layer over the memory. `from_uri`
/// and `to_uri` are record uris; `rel` is the relation type ("links", "supersedes", "informed",
/// "part-of", "about", and the entity relations such as "for", "uses", "made-by", "alias-of").
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Edge {
    pub from_uri: String,
    pub to_uri: String,
    pub rel: String,
}

/// If `namespace` lies under the agents tree, the owner segment: `agents/assistant/persona` ->
/// Some("assistant"). The `agents/` prefix matches CASE-INSENSITIVELY so a lookalike spelling
/// (`Agents/analyst`) is treated as the same protected tree, not as shared pool. None for
/// everything outside the tree.
pub fn split_agents_tree(namespace: &str) -> Option<&str> {
    let prefix = namespace.get(..7)?;
    if !prefix.eq_ignore_ascii_case("agents/") {
        return None;
    }
    let rest = &namespace[7..];
    Some(rest.split('/').next().unwrap_or(rest))
}

/// Can `scope` name a write scope (the `X-DM-Write-Scope` header, `--scope`)? Printable ASCII
/// (space through `~`) and no comma, after trimming; '' (global) qualifies. The header carries
/// one scope, but reader scope sets travel comma-separated (`X-DM-Scopes`), so a comma in a
/// write scope would stamp rows no adapter reader could ever name. Anything else is refused
/// on both sides - never dropped, since a dropped scope means the token's default one.
pub fn valid_write_scope(scope: &str) -> bool {
    scope
        .bytes()
        .all(|b| (0x20..0x7f).contains(&b) && b != b',')
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// kebab-case slug from a title, capped, for the daimon:// URI.
pub fn slug(s: &str) -> String {
    let lower = s.to_lowercase();
    let ascii = ascii_slug(&lower);
    // No ASCII letters or digits (CJK, Arabic, emoji): hash the title so distinct titles keep
    // distinct URIs. Truncated long titles are left as they were, to keep their old URIs.
    if ascii.is_empty() && !s.trim().is_empty() {
        return title_hash(s, 16);
    }
    // Mixed ('notes' + '日本語'): the ASCII part alone would collide with the ASCII-only title,
    // so a hash of the whole title is appended. Non-letter symbols (dashes, quotes, emoji) do
    // not count, so 'Plan — draft' keeps its old slug.
    if !ascii.is_empty() && lower.chars().any(|c| !c.is_ascii() && c.is_alphanumeric()) {
        let head: String = ascii.chars().take(51).collect();
        return format!("{}-{}", head.trim_end_matches('-'), title_hash(s, 8));
    }
    ascii.chars().take(60).collect()
}

/// The slug the pre-fix code produced: the ASCII part of the title, with no hash suffix for
/// mixed titles. Used only to find a record saved before the slug change (see `uri_for_save`).
pub fn legacy_slug(s: &str) -> String {
    let ascii = ascii_slug(&s.to_lowercase());
    if ascii.is_empty() && !s.trim().is_empty() {
        return title_hash(s, 16);
    }
    ascii.chars().take(60).collect()
}

/// The ASCII letters and digits of an already-lowercased title, kebab-joined, outer dashes out.
fn ascii_slug(lower: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for c in lower.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_matches('-').to_string()
}

/// The first `n` hex digits of sha256 over the trimmed, lowercased title.
fn title_hash(s: &str, n: usize) -> String {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(s.trim().to_lowercase().as_bytes());
    h.iter().map(|b| format!("{b:02x}")).collect::<String>()[..n].to_string()
}

/// daimon://<namespace>/<kind>/<slug>
pub fn make_uri(namespace: &str, kind: Kind, title: &str) -> String {
    uri_with_slug(namespace, kind, &slug(title))
}

/// The uri for a slug already computed (`slug` or `legacy_slug`).
pub fn uri_with_slug(namespace: &str, kind: Kind, slug: &str) -> String {
    format!(
        "daimon://{}/{}/{}",
        namespace.trim_matches('/'),
        kind.as_str(),
        slug
    )
}

/// Parse a template markdown file with a YAML-ish frontmatter header into
/// (kind, namespace, title, body). Only `kind`, `namespace`, `title` keys are read.
pub fn parse_frontmatter(text: &str) -> Result<(Kind, String, String, String), String> {
    let t = text.trim_start();
    let rest = t
        .strip_prefix("---")
        .ok_or("missing frontmatter (expected a leading ---)")?;
    let end = rest
        .find("\n---")
        .ok_or("unterminated frontmatter (expected a closing ---)")?;
    let header = &rest[..end];
    let body = rest[end + 4..].trim_start_matches(['\n', '\r']).to_string();

    let mut kind: Option<Kind> = None;
    let mut namespace = String::new();
    let mut title = String::new();
    for line in header.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
            match k.trim() {
                "kind" => kind = Kind::from_str(&val),
                "namespace" => namespace = val,
                "title" => title = val,
                _ => {}
            }
        }
    }
    let kind = kind.ok_or("frontmatter `kind` is missing or not a known kind")?;
    if title.trim().is_empty() {
        return Err("frontmatter `title` is required".into());
    }
    if namespace.trim().is_empty() {
        namespace = "resources/notes".into();
    }
    Ok((kind, namespace, title, body))
}

/// Default importance for an imported record by kind (persona/protocol rank highest).
pub fn default_importance(kind: Kind) -> i64 {
    match kind {
        Kind::Persona | Kind::Protocol => 95,
        Kind::ProjectConvention => 70,
        Kind::Skill => 75,
        Kind::Chunk => 40,
        _ => 60,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_write_scope_is_printable_ascii_without_commas() {
        for ok in [
            "",
            "room:abc123",
            "user:bob",
            "user:Jane Doe",
            "room:a-b_c.d@e",
            "~!",
        ] {
            assert!(valid_write_scope(ok), "{ok:?}");
        }
        for bad in [
            "room:caf\u{e9}",
            "room:a,room:b",
            "room\tx",
            "room\nx",
            "a\u{7f}",
            "\u{0}",
        ] {
            assert!(!valid_write_scope(bad), "{bad:?}");
        }
    }

    #[test]
    fn slug_kebabs_and_caps() {
        assert_eq!(slug("Ride along on ma8e!"), "ride-along-on-ma8e");
        assert_eq!(slug("  weird __ spacing  "), "weird-spacing");
    }

    #[test]
    fn slug_of_non_ascii_titles_is_distinct_and_stable() {
        let (a, b, c) = (
            slug("\u{4eca}\u{65e5}\u{306e}\u{30e1}\u{30e2}"),
            slug("\u{645}\u{644}\u{627}\u{62d}\u{638}\u{629}"),
            slug("\u{1f600}"),
        );
        assert!(a.len() == 16 && a != b && b != c && a != c, "{a} {b} {c}");
        assert_eq!(a, slug("\u{4eca}\u{65e5}\u{306e}\u{30e1}\u{30e2}"));
        // Same rule as the ASCII path: case and outer spaces do not make a new record.
        assert_eq!(
            slug("\u{41f}\u{440}\u{438}\u{432}\u{435}\u{442}"),
            slug("  \u{43f}\u{440}\u{438}\u{432}\u{435}\u{442} ")
        );
    }

    #[test]
    fn slug_golden_stable_titles_keep_their_uris() {
        // Values from the pre-fix code. Every title here has no non-ASCII letter or digit, or
        // no ASCII one, so its uri must not move. Pure non-ASCII titles keep the 16-hex hash.
        let cases = [
            ("Ride along on ma8e!", "ride-along-on-ma8e"),
            ("  weird __ spacing  ", "weird-spacing"),
            ("Plan \u{2014} draft", "plan-draft"),
            ("Hello, world", "hello-world"),
            ("Lock LanceDB", "lock-lancedb"),
            ("Launch \u{1f680} now", "launch-now"),
            ("Notes: \u{201c}smart\u{201d} \u{2013} dash & more", "notes-smart-dash-more"),
            ("copyright \u{a9} 2026 team", "copyright-2026-team"),
            ("done\u{3002}", "done"),
            ("v1.2.3 release notes", "v1-2-3-release-notes"),
            ("a-b_c.d", "a-b-c-d"),
            ("   ", ""),
            ("!!!", "e84c538e7fe25073"),
            (
                "The quick brown fox jumps over the lazy dog and keeps running far past sixty characters",
                "the-quick-brown-fox-jumps-over-the-lazy-dog-and-keeps-runnin",
            ),
            ("ORDER  book", "order-book"),
            ("\u{65e5}\u{672c}\u{8a9e}", "77710aedc74ecfa3"),
            ("\u{30e9}\u{30a4}\u{30d6}", "eccfefff38f59e4e"),
            ("\u{41f}\u{440}\u{438}\u{432}\u{435}\u{442} \u{43c}\u{438}\u{440}", "527c01ee137e87ea"),
            ("  \u{645}\u{631}\u{627}\u{62c}\u{639}\u{629}  ", "c18e0d550ebebb1a"),
        ];
        for (title, want) in cases {
            assert_eq!(slug(title), want, "{title:?}");
        }
        // 59 letters, then a space: the 60th char of the slug is the dash, and it is kept.
        let long = format!("{} bbb", "a".repeat(59));
        assert_eq!(slug(&long), format!("{}-", "a".repeat(59)));
    }

    #[test]
    fn slug_golden_mixed_titles_get_an_ascii_prefix_and_a_hash() {
        // ASCII slug (capped at 51, trailing dash trimmed), then '-' and the first 8 hex of
        // sha256 of the trimmed lowercase title.
        let cases = [
            ("\u{65e5}\u{672c}\u{8a9e} notes", "notes-2f8ca0d3"),
            ("\u{30e9}\u{30a4}\u{30d6} notes", "notes-eb034cc5"),
            ("caf\u{e9}", "caf-850f7dc4"),
            ("R\u{e9}sum\u{e9}", "r-sum-e9f7b5b6"),
            ("na\u{ef}ve plan", "na-ve-plan-1a4a314e"),
            ("Plan \u{8a08}\u{753b}", "plan-b7a465f9"),
            ("M\u{fc}ller report", "m-ller-report-c6261761"),
            ("\u{c4}rger", "rger-55fb019d"),
            ("notes \u{f1}", "notes-da253623"),
            ("\u{dc}n\u{ef}c\u{f6}d\u{e9} 2026", "n-c-d-2026-889275af"),
        ];
        for (title, want) in cases {
            assert_eq!(slug(title), want, "{title:?}");
        }
    }

    #[test]
    fn mixed_script_titles_get_distinct_uris() {
        let titles = [
            "\u{65e5}\u{672c}\u{8a9e} notes",
            "notes",
            "\u{30e9}\u{30a4}\u{30d6} notes",
            "caf\u{e9}",
            "cafe",
            "caf",
        ];
        let uris: std::collections::HashSet<String> = titles
            .iter()
            .map(|t| make_uri("resources/notes", Kind::Memory, t))
            .collect();
        assert_eq!(uris.len(), titles.len(), "{uris:?}");
    }

    #[test]
    fn kind_roundtrips() {
        // EVERY kind must round-trip through as_str -> from_str, the governance kinds
        // (Persona/Protocol) and Memory included: persona() and the MCP instructions field
        // depend on those resolving.
        for k in [
            Kind::Decision,
            Kind::Runbook,
            Kind::IncidentSummary,
            Kind::ServiceTopology,
            Kind::KnownFailureMode,
            Kind::RemediationPattern,
            Kind::ProjectConvention,
            Kind::AgentLesson,
            Kind::ResourceSummary,
            Kind::Persona,
            Kind::Protocol,
            Kind::Reminder,
            Kind::Memory,
            Kind::Skill,
            Kind::Org,
            Kind::Engagement,
            Kind::Product,
            Kind::SolutionStack,
            Kind::Person,
            Kind::Framework,
            Kind::Site,
        ] {
            assert_eq!(
                Kind::from_str(k.as_str()),
                Some(k),
                "kind {:?} must round-trip",
                k
            );
        }
        // the short aliases dm-lite briefly emitted still resolve
        assert_eq!(Kind::from_str("incident"), Some(Kind::IncidentSummary));
        assert_eq!(Kind::from_str("convention"), Some(Kind::ProjectConvention));
        assert_eq!(Kind::from_str("lesson"), Some(Kind::AgentLesson));
        assert_eq!(Kind::from_str("nope"), None);
    }

    #[test]
    fn is_entity_only_for_entity_kinds() {
        for k in [
            Kind::Org,
            Kind::Engagement,
            Kind::Product,
            Kind::SolutionStack,
            Kind::Person,
            Kind::Framework,
            Kind::Site,
        ] {
            assert!(k.is_entity(), "{:?} should be an entity", k);
        }
        for k in [
            Kind::Persona,
            Kind::Protocol,
            Kind::Decision,
            Kind::Memory,
            Kind::Reminder,
            Kind::AgentLesson,
            Kind::Skill,
        ] {
            assert!(
                !k.is_entity(),
                "{:?} must not be an entity (would pollute non-entity layers)",
                k
            );
        }
    }

    #[test]
    fn uri_shape() {
        let u = make_uri("resources/daimon-memory", Kind::Decision, "Lock LanceDB");
        assert_eq!(u, "daimon://resources/daimon-memory/decision/lock-lancedb");
    }

    #[test]
    fn new_now_is_open_ended_on_both_axes() {
        let e = Entry::new_now(
            "daimon://x".into(),
            Kind::Memory,
            "x".into(),
            "t".into(),
            "b".into(),
            vec![],
            50,
            "daimon://x".into(),
        );
        assert!(e.valid_to_ms.is_none() && e.system_to_ms.is_none());
        assert_eq!(e.valid_from_ms, e.system_from_ms);
        assert_eq!(e.created_ms, e.system_from_ms);
        // round-trips through serde with the new fields
        let j = serde_json::to_string(&e).unwrap();
        let back: Entry = serde_json::from_str(&j).unwrap();
        assert_eq!(back.system_from_ms, e.system_from_ms);
        assert!(back.system_to_ms.is_none());
    }
}
