//! Test-only scratch directories (issue 24). A `TmpDir` removes its directory when dropped, and
//! the first `tmp_dir` call in a test process reaps what crashed or killed runs left behind.

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Once;
use std::time::Duration;

static SEQ: AtomicU64 = AtomicU64::new(0);
static REAP: Once = Once::new();

thread_local! {
    static KEPT: RefCell<Kept> = const { RefCell::new(Kept(Vec::new())) };
    /// Set by the panic hook on this thread: a failing test keeps what it kept, to inspect.
    static PANICKED: Cell<bool> = const { Cell::new(false) };
}

/// A scratch directory under `temp_dir()`, removed (recursively, errors ignored) on drop. A drop
/// during a panic keeps it, so a failed test's files can be inspected; the janitor removes it later.
pub(crate) struct TmpDir {
    path: PathBuf,
    siblings: bool,
}

impl TmpDir {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Also remove, on drop, every sibling named `<this name>.<anything>` in the same parent (the
    /// zvec index's `.scope-slots`, `.corrupt-*`, `.rebuild.lock`, ... beside its vector dir).
    pub(crate) fn with_siblings(mut self) -> Self {
        self.siblings = true;
        self
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        if std::thread::panicking() {
            return;
        }
        remove_entry(&self.path);
        if self.siblings {
            let Some(name) = self.path.file_name().and_then(|n| n.to_str()) else {
                return;
            };
            let prefix = format!("{name}.");
            let Ok(entries) = std::fs::read_dir(self.path.parent().unwrap_or(Path::new(".")))
            else {
                return;
            };
            for e in entries.flatten() {
                if e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with(&prefix))
                {
                    remove_entry(&e.path());
                }
            }
        }
    }
}

impl std::ops::Deref for TmpDir {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for TmpDir {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

/// Removes a directory, or a file or link if it is not one (errors ignored).
fn remove_entry(p: &Path) {
    if std::fs::remove_dir_all(p).is_err() {
        let _ = std::fs::remove_file(p);
    }
}

/// Guards handed to `keep`, dropped when the test's thread ends.
struct Kept(Vec<TmpDir>);

impl Drop for Kept {
    fn drop(&mut self) {
        if PANICKED.get() {
            for d in self.0.drain(..) {
                std::mem::forget(d);
            }
        }
    }
}

/// For a fixture whose value moves out of the helper (a store over the dir): the dir is removed
/// when the test's thread ends, which is when its test fn has returned.
pub(crate) fn keep(dir: TmpDir) {
    KEPT.with(|k| k.borrow_mut().0.push(dir));
}

/// As `tmp_dir`, but as a plain path kept alive for the test's thread (see `keep`).
/// Only the feature-gated and bin tests call it.
#[allow(dead_code)]
pub(crate) fn tmp_path(tag: &str) -> PathBuf {
    let d = tmp_dir(tag);
    let p = d.path().to_path_buf();
    keep(d);
    p
}

/// A fresh, unused path `<temp_dir>/dm<tag>-<pid>-<ms>-<n>`. The directory is not created.
pub(crate) fn tmp_dir(tag: &str) -> TmpDir {
    REAP.call_once(|| {
        reap_stale();
        note_panics();
    });
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    TmpDir {
        path: std::env::temp_dir().join(format!("dm{tag}-{}-{ms}-{n}", std::process::id())),
        siblings: false,
    }
}

/// Records on this thread that a panic happened, then runs the previous hook.
fn note_panics() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        PANICKED.set(true);
        prev(info);
    }));
}

#[cfg(unix)]
fn reap_stale() {
    reap_in(&std::env::temp_dir(), Duration::from_secs(60 * 60));
}

#[cfg(not(unix))]
fn reap_stale() {}

/// Removes entries directly under `dir` that are owned by us, shaped like a test dir, older than
/// `min_age` by mtime, and whose pid is no longer a live process. Symlinks are removed as links.
#[cfg(unix)]
fn reap_in(dir: &Path, min_age: Duration) {
    use std::os::unix::fs::MetadataExt;
    let Ok(me) = std::fs::metadata("/proc/self") else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name();
        // a sibling (`<name>.scope-slots`, `<name>.corrupt-*`) is judged by its base name
        let Some(pid) = name
            .to_str()
            .and_then(|n| stale_pid(n.split('.').next().unwrap_or(n)))
        else {
            continue;
        };
        let path = e.path();
        let Ok(md) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if md.uid() != me.uid() {
            continue;
        }
        let old = md
            .modified()
            .ok()
            .and_then(|m| m.elapsed().ok())
            .is_some_and(|age| age > min_age);
        if !old || Path::new("/proc").join(pid).exists() {
            continue;
        }
        let _ = if md.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
    }
}

/// The pid field of a name ending `-<pid>-<13-digit ms>-<n>`, with a non-empty tag after `dm`
/// in its first segment; else None.
fn stale_pid(name: &str) -> Option<&str> {
    let parts: Vec<&str> = name.split('-').collect();
    let k = parts.len();
    if k < 4 {
        return None;
    }
    let (pid, ms, n) = (parts[k - 3], parts[k - 2], parts[k - 1]);
    let is_num = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    if !is_num(pid) || ms.len() != 13 || !is_num(ms) || !is_num(n) {
        return None;
    }
    let tag = parts[0].strip_prefix("dm")?;
    let tag_ok = !tag.is_empty()
        && tag
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    tag_ok.then_some(pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matcher_accepts_only_test_dir_names() {
        assert_eq!(
            stale_pid("dmtools-vec-12345-1796025243132-13"),
            Some("12345")
        );
        assert_eq!(
            stale_pid("dmfence-0-12345-1796025243132-4"),
            Some("12345"),
            "a numeric tag segment is not the pid"
        );
        assert_eq!(stale_pid("dmtools2-123-1796025243132-9"), Some("123"));
        for name in [
            "dmem-build.X",
            "dm",
            "expert-catalog",
            ".dmem",
            "DMtools-1-1796025243132-4",
            "dmtools-vec-12345",
            "dm-notes-2024-1700000000000",
            "dm-123-1796025243132-4",
            "dmtools-12345-179602524313-4",
        ] {
            assert_eq!(stale_pid(name), None, "{name} must not match");
        }
        // zvec siblings are judged by the name before the first dot
        let base = "dmtools-vec-12345-1796025243132-13";
        for suffix in [
            ".scope-slots",
            ".corrupt-20261201-022529Z",
            ".rebuild.lock",
            ".aside",
        ] {
            let name = format!("{base}{suffix}");
            assert_eq!(
                stale_pid(name.split('.').next().unwrap()),
                Some("12345"),
                "{name}"
            );
        }
        assert_eq!(
            stale_pid("dm-notes-2024-1700000000000".split('.').next().unwrap()),
            None
        );
        assert_eq!(
            stale_pid("dm-notes-2024-1700000000000.txt".split('.').next().unwrap()),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn reap_takes_a_dead_pid_sibling_with_its_base_and_keeps_a_young_one() {
        let b = tmp_dir("reapsib");
        std::fs::create_dir_all(&*b).unwrap();
        let base = "dmtools-vec-999999999-1796025243132-1";
        let file = b.join(format!("{base}.rebuild.lock"));
        let dir = b.join(format!("{base}.scope-slots"));
        let young = b.join(format!("{base}.aside"));
        std::fs::write(&file, b"x").unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&young, b"x").unwrap();
        for p in [&file, &dir] {
            std::fs::File::open(p)
                .unwrap()
                .set_modified(std::time::SystemTime::now() - 2 * Duration::from_secs(3600))
                .unwrap();
        }
        reap_in(&b, Duration::from_secs(3600));
        assert!(
            !file.exists() && !dir.exists(),
            "old dead-pid siblings are removed"
        );
        assert!(young.exists(), "a young sibling is kept");
    }

    #[test]
    fn guard_removes_its_dir_on_drop() {
        let d = tmp_dir("guardtest");
        std::fs::create_dir_all(d.join("sub")).unwrap();
        let p = d.path().to_path_buf();
        assert!(p.starts_with(std::env::temp_dir()));
        drop(d);
        assert!(!p.exists());
    }

    #[test]
    fn with_siblings_removes_dotted_siblings_and_no_other_name() {
        let d = tmp_dir("sibs").with_siblings();
        std::fs::create_dir_all(&*d).unwrap();
        let name = d.path().file_name().unwrap().to_str().unwrap().to_owned();
        let sib = d.path().with_file_name(format!("{name}.scope-slots"));
        let other = d.path().with_file_name(format!("{name}x"));
        std::fs::create_dir_all(&sib).unwrap();
        std::fs::write(&other, b"x").unwrap();
        let p = d.path().to_path_buf();
        drop(d);
        assert!(
            !p.exists() && !sib.exists(),
            "the dir and its dotted sibling go"
        );
        assert!(other.exists(), "a name that only starts the same stays");
        std::fs::remove_file(&other).unwrap();
    }

    #[test]
    fn guard_keeps_its_dir_when_dropped_during_a_panic() {
        let d = tmp_dir("panickeep");
        std::fs::create_dir_all(&d).unwrap();
        let p = d.path().to_path_buf();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _held = d;
            panic!("expected: the guard drops while unwinding");
        }));
        assert!(r.is_err());
        assert!(p.exists(), "a failed test keeps its dir");
        std::fs::remove_dir_all(&p).unwrap();
    }

    #[test]
    fn kept_dirs_of_a_panicked_thread_are_kept() {
        let d = tmp_dir("keptpanic");
        std::fs::create_dir_all(&d).unwrap();
        let p = d.path().to_path_buf();
        PANICKED.set(true);
        drop(Kept(vec![d]));
        PANICKED.set(false);
        assert!(p.exists());
        std::fs::remove_dir_all(&p).unwrap();
    }

    #[cfg(unix)]
    mod reap {
        use super::super::*;
        use std::time::SystemTime;

        const DEAD: &str = "999999999"; // no such pid
        const HOUR: Duration = Duration::from_secs(3600);

        fn base() -> TmpDir {
            let b = tmp_dir("reap");
            std::fs::create_dir_all(&b).unwrap();
            b
        }

        fn mk_dir(base: &Path, name: &str, old: bool) -> PathBuf {
            let p = base.join(name);
            std::fs::create_dir_all(&p).unwrap();
            if old {
                std::fs::File::open(&p)
                    .unwrap()
                    .set_modified(SystemTime::now() - 2 * HOUR)
                    .unwrap();
            }
            p
        }

        #[test]
        fn an_old_dead_pid_test_dir_is_removed() {
            let b = base();
            let p = mk_dir(&b, &format!("dmtools-vec-{DEAD}-1796025243132-1"), true);
            reap_in(&b, HOUR);
            assert!(!p.exists());
        }

        #[test]
        fn a_dir_of_a_live_pid_is_kept() {
            let b = base();
            let p = mk_dir(
                &b,
                &format!("dmtools-vec-{}-1796025243132-1", std::process::id()),
                true,
            );
            reap_in(&b, HOUR);
            assert!(p.exists());
        }

        #[test]
        fn a_young_dir_is_kept() {
            let b = base();
            let p = mk_dir(&b, &format!("dmtools-vec-{DEAD}-1796025243132-1"), false);
            reap_in(&b, HOUR);
            assert!(p.exists());
        }

        #[test]
        fn names_that_do_not_match_are_kept() {
            let b = base();
            let names = [
                "dm-notes-2024-1700000000000",
                "expert-catalog",
                "dmem-build.X",
                "dm-123-1796025243132-4",
            ];
            let paths: Vec<PathBuf> = names.iter().map(|n| mk_dir(&b, n, true)).collect();
            reap_in(&b, HOUR);
            for p in paths {
                assert!(p.exists(), "{} must be kept", p.display());
            }
        }

        #[test]
        fn a_test_named_symlink_is_unlinked_and_its_target_kept() {
            let b = base();
            let target = mk_dir(&b, "target-dir", false);
            std::fs::write(target.join("keep.txt"), b"x").unwrap();
            let link = b.join(format!("dmtools-vec-{DEAD}-1796025243132-2"));
            std::os::unix::fs::symlink(&target, &link).unwrap();
            // Age the link itself (touch -h does not follow it).
            let ok = std::process::Command::new("touch")
                .args(["-h", "-d", "2 hours ago"])
                .arg(&link)
                .status()
                .unwrap();
            assert!(ok.success());
            reap_in(&b, HOUR);
            assert!(
                std::fs::symlink_metadata(&link).is_err(),
                "the link is removed"
            );
            assert!(target.join("keep.txt").exists(), "its target is untouched");
        }
    }
}
