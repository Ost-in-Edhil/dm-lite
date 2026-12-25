//! SA skills as a first-class, queryable memory kind (`Kind::Skill`), projected into Claude Code.
//!
//! The canonical skill lives in the dmem store as a `skill` record whose body IS the full SKILL.md
//! (frontmatter + content); `sync` materializes those records back out to
//! `~/.claude/skills/<name>/SKILL.md` so Claude Code loads them like any plugin skill. Storing the
//! body verbatim keeps `import -> sync -> import` a byte-exact round trip and makes the skill
//! recall-queryable (FTS + vector index over the body) like every other kind.
//!
//! `import` goes through `Memory::open()` so it is mode-aware: in remote-client mode the running
//! `dmem serve` is the sole writer of the store + vector index (no concurrent-writer corruption);
//! in embedded mode it writes the local engine directly. `sync`/`list` read the local tenant db
//! (a concurrent read is safe alongside the server), so no server stop is ever required.

use crate::config;
use crate::entry::{Entry, Kind};
use crate::sqlite::SqliteStore;
use crate::store::MemoryStore;
use crate::tools::Memory;
use anyhow::{anyhow, Result};
use std::collections::BTreeMap;
use std::path::{Component, Path};

/// Namespace all skill records share.
pub const SKILLS_NS: &str = "agent/skills";

/// Extract `(name, first-line-of-description)` from a SKILL.md YAML-ish frontmatter block.
/// `name` is required; `description` is best-effort (empty if absent). The body is kept verbatim
/// by the caller, so only these two header keys are read.
fn parse_skill_frontmatter(text: &str) -> Result<(String, String)> {
    let t = text.trim_start();
    let rest = t
        .strip_prefix("---")
        .ok_or_else(|| anyhow!("missing frontmatter (expected a leading ---)"))?;
    let end = rest
        .find("\n---")
        .ok_or_else(|| anyhow!("unterminated frontmatter (expected a closing ---)"))?;
    let header = &rest[..end];

    let mut name = String::new();
    let mut desc = String::new();
    for line in header.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let val = v
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .trim()
                .to_string();
            match k.trim() {
                "name" => name = val,
                "description" if desc.is_empty() => desc = val,
                _ => {}
            }
        }
    }
    if name.is_empty() {
        return Err(anyhow!("SKILL.md frontmatter is missing a `name`"));
    }
    Ok((name, desc))
}

/// Reject names that could escape the skills root on `sync` or create a hidden/dotfile dir (path
/// traversal, separators, or a leading dot like `.git` / `.ssh` / `.env` from attacker-set
/// frontmatter when importing an untrusted SKILL.md). Only a single normal path component passes;
/// `:` is refused too, since a Windows drive prefix would escape the root.
fn safe_skill_name(name: &str) -> bool {
    let mut parts = Path::new(name).components();
    let one_normal = matches!(parts.next(), Some(Component::Normal(p)) if p.to_str() == Some(name))
        && parts.next().is_none();
    one_normal
        && !name.starts_with('.')
        && !name.contains("..")
        && !name.contains([':', '\0', '\\'])
}

/// Is this record one `sync` may project? Only the skills namespace in the global scope: a record
/// planted anywhere else must never reach a client's `~/.claude/skills`.
pub fn is_servable(e: &Entry) -> bool {
    e.namespace == SKILLS_NS && e.scope.is_empty()
}

/// `symlink_metadata`, so a link is seen as a link and never followed.
fn is_symlink(p: &Path) -> bool {
    std::fs::symlink_metadata(p)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

/// CORE (testable): import every `<dir>/<name>/SKILL.md` as a `skill` record. Idempotent: the
/// record uri derives from (namespace, kind, slug(name)), so re-import upserts, never duplicates.
/// Writes through `Memory`, so in remote mode the server is the single writer. Returns
/// `(imported, skipped)`.
pub fn import_dir(mem: &Memory, dir: &Path) -> Result<(usize, usize)> {
    import_dir_with(dir, |name, text| {
        mem.import_record(Kind::Skill, SKILLS_NS, name, text)
            .map(|_| ())
    })
}

/// The walk behind `import_dir`: every valid `<dir>/<name>/SKILL.md` goes to `put(name, text)`, and
/// the sink decides where it lands (the local store, or the root admin route in remote mode).
pub fn import_dir_with(
    dir: &Path,
    mut put: impl FnMut(&str, &str) -> Result<()>,
) -> Result<(usize, usize)> {
    let (mut ok, mut skipped) = (0usize, 0usize);
    let mut subdirs: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| anyhow!("read {}: {e}", dir.display()))?
        .filter_map(|e| e.ok())
        // file_type() does NOT follow symlinks, so a symlinked subdir pointing outside the import
        // root is skipped, not traversed (a shared/cloned repo could commit such a symlink).
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .map(|e| e.path())
        .collect();
    subdirs.sort();
    for sub in subdirs {
        let skill_md = sub.join("SKILL.md");
        // Don't read a SKILL.md that is itself a symlink (it could resolve outside the import root).
        if std::fs::symlink_metadata(&skill_md)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            skipped += 1;
            continue;
        }
        let text = match std::fs::read_to_string(&skill_md) {
            Ok(t) => t,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        let name = match parse_skill_frontmatter(&text) {
            Ok((n, _)) => n,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        if !safe_skill_name(&name) {
            skipped += 1;
            continue;
        }
        put(&name, &text)?;
        ok += 1;
    }
    Ok((ok, skipped))
}

/// CORE (testable): materialize skill records to `<root>/<name>/SKILL.md` (overwrite). The body is
/// written verbatim. Names failing `safe_skill_name` are skipped, and so is every title carried by
/// more than one safe record (which one is the skill would be arbitrary), as is a target that is
/// already a symlink (a write would follow it out of the root). Returns the count written.
pub fn sync_to(records: &[Entry], root: &Path) -> Result<usize> {
    // Case-insensitive: on a case-insensitive file system "Foo" and "foo" are one directory.
    let key = |r: &Entry| r.title.trim().to_lowercase();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for r in records.iter().filter(|r| safe_skill_name(r.title.trim())) {
        *counts.entry(key(r)).or_insert(0) += 1;
    }
    for (title, c) in counts.iter().filter(|(_, c)| **c > 1) {
        let shown: String = title.chars().take(80).collect();
        eprintln!(
            "dmem: skills sync: title {shown:?} appears {c} times (case-insensitive); not written"
        );
    }
    let mut n = 0usize;
    for r in records {
        let name = r.title.trim();
        if !safe_skill_name(name) || counts.get(&key(r)).copied().unwrap_or(0) > 1 {
            continue;
        }
        let dir = root.join(name);
        let target = dir.join("SKILL.md");
        if is_symlink(&dir) || is_symlink(&target) {
            eprintln!(
                "dmem: skills sync: {name:?} is a symlink under {}; not written",
                root.display()
            );
            continue;
        }
        std::fs::create_dir_all(&dir).map_err(|e| anyhow!("create {}: {e}", dir.display()))?;
        // Atomic write: a crash mid-write must not leave a 0-byte / partial SKILL.md that Claude
        // Code then loads. Write a temp sibling, fsync, then rename (POSIX rename is atomic, so the
        // target is always either the old full file or the new full file).
        let tmp = dir.join(format!(".SKILL.md.tmp.{}", std::process::id()));
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)
                .map_err(|e| anyhow!("create {}: {e}", tmp.display()))?;
            f.write_all(r.body.as_bytes())
                .map_err(|e| anyhow!("write {}: {e}", tmp.display()))?;
            f.sync_all().ok();
        }
        std::fs::rename(&tmp, &target).map_err(|e| anyhow!("rename {}: {e}", target.display()))?;
        n += 1;
    }
    Ok(n)
}

/// CORE (testable): `(name, first-line-of-description)` rows for `list`.
pub fn list_rows(records: &[Entry]) -> Vec<(String, String)> {
    records
        .iter()
        .map(|r| {
            let desc = parse_skill_frontmatter(&r.body)
                .map(|(_, d)| d)
                .unwrap_or_default();
            (r.title.clone(), desc)
        })
        .collect()
}

// --- CLI entry points ---

/// `dmem skills import <dir>`. Remote (a `[server]` block): the root admin route, with the token this
/// client carries (`DM_TOKEN` or `[server].token`, the same as `dmem admin`), so a tenant token
/// cannot plant a skill (#43). Local: the embedded engine writes directly.
pub fn import(dir: &str) -> Result<()> {
    #[cfg(feature = "client")]
    if let Some(link) = config::server_link() {
        let rc = crate::client::RemoteClient::new(link)?;
        let tenant = config::tenant();
        let (ok, skipped) = import_dir_with(Path::new(dir), |name, text| {
            rc.admin_skill_import(&tenant, name, text).map(|_| ())
        })?;
        println!("imported {ok} skill(s), skipped {skipped}");
        return Ok(());
    }
    let mem = Memory::open()?;
    let (ok, skipped) = import_dir(&mem, Path::new(dir))?;
    println!("imported {ok} skill(s), skipped {skipped}");
    Ok(())
}

/// `dmem skills sync` - reads the local tenant store (a safe concurrent read) and projects every
/// skill record to `~/.claude/skills/<name>/SKILL.md`.
pub fn sync() -> Result<()> {
    let root = config::claude_skills_dir()?;
    let n = sync_to(&local_skills()?, &root)?;
    println!("synced {n} skill(s) -> {}", root.display());
    Ok(())
}

/// `dmem skills list`
pub fn list() -> Result<()> {
    let rows = list_rows(&local_skills()?);
    if rows.is_empty() {
        println!("no skills imported yet (dmem skills import <dir>)");
    }
    for (name, desc) in rows {
        println!("- {name}  {desc}");
    }
    Ok(())
}

/// Every skill record in the local tenant's store, read straight from its database: the read
/// embeds nothing, so it loads no embedding model (a remote client reading the loopback
/// server's store must never need one). `DM_SCOPE` narrows it as it does the engine.
fn local_skills() -> Result<Vec<Entry>> {
    let mut store = SqliteStore::open(&config::db_path(&config::tenant())?)?;
    if let Some(s) = config::scope() {
        store.set_read_scopes(Some(vec![s]));
    }
    Ok(servable_from(store.by_kind("skill", 100_000)?))
}

/// The records `sync` may project: only the servable ones (`is_servable`).
fn servable_from(records: Vec<Entry>) -> Vec<Entry> {
    records.into_iter().filter(is_servable).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::SqliteStore;
    use crate::tools::LocalMemory;
    fn uniq(tag: &str) -> std::path::PathBuf {
        let d = crate::testutil::tmp_dir(&format!("skills-{tag}"));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.path().to_path_buf();
        crate::testutil::keep(d);
        p
    }

    /// A local-backed `Memory` over a fresh temp store (mirrors embedded mode for the test).
    fn mem() -> Memory {
        let store = SqliteStore::open(&uniq("db").join("t.db")).unwrap();
        Memory::Local(LocalMemory::for_test(store))
    }

    /// Write a synthetic (dummy) SKILL.md and return its verbatim text.
    fn write_skill(root: &Path, name: &str, marker: &str) -> String {
        let md = format!(
            "---\nname: {name}\ndescription: \"Synthetic skill {name}; trigger {marker}.\"\n---\n\n# {name}\n\nBody mentions {marker} for recall.\n"
        );
        let d = root.join(name);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("SKILL.md"), &md).unwrap();
        md
    }

    #[test]
    fn parse_extracts_name_and_description() {
        let (n, d) =
            parse_skill_frontmatter("---\nname: alpha\ndescription: \"does alpha\"\n---\n\nbody\n")
                .unwrap();
        assert_eq!(n, "alpha");
        assert!(d.contains("does alpha"));
        assert!(parse_skill_frontmatter("---\ndescription: no name\n---\n").is_err());
    }

    #[test]
    fn safe_name_guard() {
        assert!(safe_skill_name("design-review"));
        for bad in [
            "", ".", "..", ".git", ".ssh", ".env", "../evil", "a/b", "a\\b", "x..y",
        ] {
            assert!(!safe_skill_name(bad), "{bad} must be rejected");
        }
    }

    #[test]
    fn safe_skill_name_accepts_one_normal_component_only() {
        for bad in ["a:b", "C:x", "a\\b", "x\0y", "..", "a/b", ".", ""] {
            assert!(!safe_skill_name(bad), "{bad:?} must be rejected");
        }
        for good in ["acme-sop-merge", "skill_1.v2"] {
            assert!(safe_skill_name(good), "{good} must be accepted");
        }
    }

    #[test]
    fn is_servable_only_the_skills_namespace_in_global_scope() {
        let rec = |ns: &str, scope: &str| {
            let mut e = Entry::new_now(
                "daimon://x".into(),
                Kind::Skill,
                ns.into(),
                "s".into(),
                "b".into(),
                vec![],
                75,
                "daimon://x".into(),
            );
            e.scope = scope.into();
            e
        };
        assert!(is_servable(&rec(SKILLS_NS, "")));
        assert!(
            !is_servable(&rec("resources/notes", "")),
            "another namespace"
        );
        assert!(
            !is_servable(&rec(SKILLS_NS, "room:a")),
            "a room-scoped skill"
        );
    }

    #[test]
    fn servable_from_drops_another_namespace_and_a_room_scoped_skill() {
        let rec = |ns: &str, scope: &str| {
            let mut e = Entry::new_now(
                "daimon://x".into(),
                Kind::Skill,
                ns.into(),
                "s".into(),
                "b".into(),
                vec![],
                75,
                "daimon://x".into(),
            );
            e.scope = scope.into();
            e
        };
        let kept = servable_from(vec![
            rec("resources/notes", ""),
            rec(SKILLS_NS, "room:a"),
            rec(SKILLS_NS, ""),
        ]);
        assert_eq!(
            kept.len(),
            1,
            "only the global skills-namespace record stays"
        );
        assert!(kept[0].namespace == SKILLS_NS && kept[0].scope.is_empty());
    }

    #[test]
    fn sync_writes_nothing_for_a_duplicate_title() {
        let out = uniq("home");
        let rec = |title: &str, body: &str| {
            Entry::new_now(
                "daimon://x".into(),
                Kind::Skill,
                SKILLS_NS.into(),
                title.into(),
                body.into(),
                vec![],
                75,
                "daimon://x".into(),
            )
        };
        // a case-variant pair is a duplicate too: both pass safe_skill_name, and one directory
        // would hold both on a case-insensitive file system
        let recs = [
            rec("dup-skill", "one"),
            rec("dup-skill", "two"),
            rec("Dup-Skill", "three"),
            rec("ok-skill", "fine"),
        ];
        assert_eq!(
            sync_to(&recs, &out).unwrap(),
            1,
            "only the unique title is written"
        );
        assert!(
            !out.join("dup-skill").exists(),
            "no file for any of the duplicates"
        );
        assert!(
            !out.join("Dup-Skill").exists(),
            "no file for the case variant either"
        );
        assert_eq!(
            std::fs::read_to_string(out.join("ok-skill").join("SKILL.md")).unwrap(),
            "fine"
        );
    }

    #[cfg(unix)]
    #[test]
    fn sync_refuses_an_existing_symlink_target() {
        let out = uniq("home");
        let outside = uniq("outside");
        std::fs::write(outside.join("SKILL.md"), "keep").unwrap();
        // a skill directory that is a symlink out of the root
        std::os::unix::fs::symlink(&outside, out.join("linked-dir")).unwrap();
        // a real skill directory whose SKILL.md is a symlink out of the root
        std::fs::create_dir_all(out.join("linked-file")).unwrap();
        std::os::unix::fs::symlink(
            outside.join("SKILL.md"),
            out.join("linked-file").join("SKILL.md"),
        )
        .unwrap();
        let rec = |title: &str| {
            Entry::new_now(
                "daimon://x".into(),
                Kind::Skill,
                SKILLS_NS.into(),
                title.into(),
                "new body".into(),
                vec![],
                75,
                "daimon://x".into(),
            )
        };
        assert_eq!(
            sync_to(&[rec("linked-dir"), rec("linked-file")], &out).unwrap(),
            0,
            "both are refused"
        );
        assert_eq!(
            std::fs::read_to_string(outside.join("SKILL.md")).unwrap(),
            "keep",
            "nothing written through the links"
        );
        assert!(
            std::fs::symlink_metadata(out.join("linked-file").join("SKILL.md"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn import_is_idempotent() {
        let m = mem();
        let src = uniq("src");
        write_skill(&src, "skill-alpha", "alphaword");
        write_skill(&src, "skill-beta", "betaword");
        let (ok, skipped) = import_dir(&m, &src).unwrap();
        assert_eq!((ok, skipped), (2, 0));
        import_dir(&m, &src).unwrap(); // re-import
        assert_eq!(
            m.as_local().skills_all(100).unwrap().len(),
            2,
            "re-import must upsert, not duplicate"
        );
    }

    #[test]
    fn skill_stored_but_excluded_from_recall() {
        let m = mem();
        let src = uniq("src");
        write_skill(&src, "zeta-skill", "zebrawordmarker");
        import_dir(&m, &src).unwrap();
        let all = m.as_local().skills_all(100).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].kind, Kind::Skill);
        assert_eq!(all[0].title, "zeta-skill");
        // Skills reach the agent via the ~/.claude/skills projection (and `dmem skills list`), NOT
        // the fuzzy recall pool: a full SKILL.md body must never bleed into per-prompt context.
        let hits = m.recall("zebrawordmarker", 5).unwrap();
        assert!(
            !hits.iter().any(|e| e.kind == Kind::Skill),
            "skills must be EXCLUDED from recall (surface via skills_all / projection)"
        );
    }

    #[test]
    fn import_skips_unsafe_frontmatter_name() {
        let m = mem();
        let src = uniq("src");
        let d = src.join("looks-ok");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("SKILL.md"),
            "---\nname: ../evil\ndescription: \"x\"\n---\nbody\n",
        )
        .unwrap();
        assert_eq!(
            import_dir(&m, &src).unwrap(),
            (0, 1),
            "unsafe frontmatter name must be skipped on import"
        );
    }

    #[cfg(unix)]
    #[test]
    fn import_skips_symlinked_subdir() {
        let m = mem();
        let src = uniq("src");
        let outside = uniq("outside");
        write_skill(&outside, "real-skill", "marker"); // a real skill dir OUTSIDE the import root
        std::os::unix::fs::symlink(outside.join("real-skill"), src.join("link")).unwrap();
        let (ok, _) = import_dir(&m, &src).unwrap();
        assert_eq!(
            ok, 0,
            "a symlinked subdir must not be imported (no traversal outside the root)"
        );
    }

    #[test]
    fn sync_round_trips_into_temp_home() {
        let m = mem();
        let src = uniq("src");
        let body = write_skill(&src, "skill-alpha", "alphaword");
        import_dir(&m, &src).unwrap();
        let recs = m.as_local().skills_all(100).unwrap();
        let out = uniq("home");
        assert_eq!(sync_to(&recs, &out).unwrap(), 1);
        let synced = std::fs::read_to_string(out.join("skill-alpha").join("SKILL.md")).unwrap();
        assert_eq!(
            synced, body,
            "synced SKILL.md must be byte-identical to the stored body"
        );
        import_dir(&m, &out).unwrap(); // round trip
        assert_eq!(m.as_local().skills_all(100).unwrap().len(), 1);
    }

    #[test]
    fn list_rows_emits_name_and_desc() {
        let m = mem();
        let src = uniq("src");
        write_skill(&src, "skill-alpha", "alphaword");
        import_dir(&m, &src).unwrap();
        let rows = list_rows(&m.as_local().skills_all(100).unwrap());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "skill-alpha");
        assert!(rows[0].1.contains("alphaword"));
    }

    #[test]
    fn sync_rejects_path_traversal_name() {
        let out = uniq("home");
        let evil = Entry::new_now(
            "daimon://x".into(),
            Kind::Skill,
            SKILLS_NS.into(),
            "../evil".into(),
            "body".into(),
            vec![],
            75,
            "daimon://x".into(),
        );
        assert_eq!(
            sync_to(&[evil], &out).unwrap(),
            0,
            "traversal name must be skipped"
        );
        assert_eq!(
            std::fs::read_dir(&out).unwrap().count(),
            0,
            "nothing written under root"
        );
    }

    #[test]
    fn sync_skips_unsafe_names_and_writes_nothing_outside_root() {
        let out = uniq("home");
        let esc = format!(
            "dmskills-esc-{}",
            out.file_name().unwrap().to_string_lossy()
        );
        let rec = |title: &str| {
            Entry::new_now(
                "daimon://x".into(),
                Kind::Skill,
                SKILLS_NS.into(),
                title.into(),
                "body".into(),
                vec![],
                75,
                "daimon://x".into(),
            )
        };
        let recs = [rec(&format!("../{esc}")), rec(".hidden"), rec("a/b")];
        assert_eq!(
            sync_to(&recs, &out).unwrap(),
            0,
            "every unsafe name must be skipped"
        );
        assert_eq!(
            std::fs::read_dir(&out).unwrap().count(),
            0,
            "nothing written under root"
        );
        assert!(
            !out.parent().unwrap().join(&esc).exists(),
            "nothing written outside root"
        );
    }

    #[test]
    fn sync_overwrites_skill_atomically_and_leaves_non_skill_dirs_alone() {
        let out = uniq("home");
        let skill = out.join("skill-alpha");
        std::fs::create_dir_all(&skill).unwrap();
        std::fs::write(skill.join("SKILL.md"), "stale").unwrap();
        let other = out.join("hand-made");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("notes.txt"), "keep").unwrap();
        let body = "---\nname: skill-alpha\ndescription: \"fresh\"\n---\n\nnew body\n";
        let rec = Entry::new_now(
            "daimon://x".into(),
            Kind::Skill,
            SKILLS_NS.into(),
            "skill-alpha".into(),
            body.into(),
            vec![],
            75,
            "daimon://x".into(),
        );
        assert_eq!(sync_to(&[rec], &out).unwrap(), 1);
        assert_eq!(
            std::fs::read_to_string(skill.join("SKILL.md")).unwrap(),
            body,
            "overwritten with the record body"
        );
        let stray = std::fs::read_dir(&skill)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".SKILL.md.tmp")
            })
            .count();
        assert_eq!(stray, 0, "no temp file left behind");
        assert_eq!(
            std::fs::read_to_string(other.join("notes.txt")).unwrap(),
            "keep",
            "non-skill sibling untouched"
        );
        assert!(
            !other.join("SKILL.md").exists(),
            "no SKILL.md created in a non-record sibling"
        );
    }
}
