//! `cant check --hardlinks DIR`: the hard links a cant that may write DIR could reach.
//!
//! Landlock and Seatbelt check the path a file is opened by, not the file: a cant that may write
//! DIR can change a file there that also has a name somewhere else (a package store, another
//! checkout). On Linux, `cant` mounts the package-manager trees in DIR read-only for such cants
//! ([`cant_launch::readonly`]); every other hard link is reachable.

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

/// How many example paths of uncovered hard links the report shows.
pub const EXAMPLES: usize = 10;

/// What a walk of DIR found: files with more than one name, by where they are.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Found {
    /// Inside a tree mounted read-only (the tree, and how many such files).
    pub covered: BTreeMap<PathBuf, usize>,
    /// Elsewhere, by the entry of DIR they're under (DIR itself for files at its top).
    pub uncovered: BTreeMap<PathBuf, usize>,
    /// The first uncovered files, in walk order.
    pub examples: Vec<PathBuf>,
    /// Directories that couldn't be read.
    pub unreadable: usize,
}

/// Walks `dir`: never through a symlink, never onto another filesystem. `trees` are the
/// trees mounted read-only for a cant that may write `dir`.
pub fn scan(dir: &Path, trees: &[PathBuf]) -> std::io::Result<Found> {
    let device = std::fs::symlink_metadata(dir)?.dev();
    let mut found = Found::default();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&current) else {
            found.unreadable += 1;
            continue;
        };
        let mut entries: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        entries.sort();
        // Popped last first: push in reverse so the walk goes in name order.
        let mut dirs = Vec::new();
        // An entry gone since read_dir is skipped.
        let entries = entries
            .into_iter()
            .filter_map(|p| std::fs::symlink_metadata(&p).ok().map(|m| (p, m)));
        for (path, meta) in entries {
            if meta.is_dir() && same_filesystem(device, meta.dev()) {
                dirs.push(path);
            } else if meta.is_file() && meta.nlink() > 1 {
                found.add(dir, trees, path);
            }
        }
        stack.extend(dirs.into_iter().rev());
    }
    Ok(found)
}

/// Whether the walk goes on into a directory on `device` (`dir`'s is `root`).
pub fn same_filesystem(root: u64, device: u64) -> bool {
    root == device
}

impl Found {
    fn add(&mut self, dir: &Path, trees: &[PathBuf], path: PathBuf) {
        if let Some(tree) = trees.iter().find(|t| path.starts_with(t)) {
            *self.covered.entry(tree.clone()).or_default() += 1;
            return;
        }
        let group = match path.strip_prefix(dir).ok().and_then(|r| {
            let mut c = r.components();
            let first = c.next()?;
            c.next().map(|_| dir.join(first))
        }) {
            Some(entry) => entry,
            None => dir.to_path_buf(),
        };
        *self.uncovered.entry(group).or_default() += 1;
        if self.examples.len() < EXAMPLES {
            self.examples.push(path);
        }
    }
}

fn files(n: usize) -> String {
    format!("{n} file{}", if n == 1 { "" } else { "s" })
}

/// The report, and whether DIR is clean: nothing uncovered, and the covered trees really are
/// mounted read-only here (`mounts`: `Err(why)` where they can't be). `note` is said before the
/// verdict.
pub fn report(
    out: &mut String,
    dir: &Path,
    found: &Found,
    mounts: &Result<(), String>,
    note: Option<&str>,
) -> bool {
    use std::fmt::Write as _;
    let d = dir.display();
    let covered: usize = found.covered.values().sum();
    let uncovered: usize = found.uncovered.values().sum();
    let _ = writeln!(out, "hardlinks: {d}");
    if covered + uncovered == 0 {
        let _ = writeln!(out, "  no file there has another name (no hard links)");
    } else {
        let _ = writeln!(
            out,
            "  {} with more than one name (hard links)",
            files(covered + uncovered)
        );
    }
    let mut clean = uncovered == 0;
    if covered > 0 {
        match mounts {
            Ok(()) => {
                let _ = writeln!(
                    out,
                    "  mounted read-only for cants that may write {d} (package trees):"
                );
            }
            Err(why) => {
                clean = false;
                let _ = writeln!(
                    out,
                    "  in package trees, which can't be mounted read-only here ({why}), so a \
                     cant that may write {d} can change their other names too:"
                );
            }
        }
        for (tree, n) in &found.covered {
            let _ = writeln!(out, "    {}  {}", tree.display(), files(*n));
        }
    }
    if uncovered > 0 {
        let _ = writeln!(
            out,
            "  not covered: a cant that may write {d} can change their other names too:"
        );
        for (group, n) in &found.uncovered {
            let top = if group == dir { " (top level)" } else { "" };
            let _ = writeln!(out, "    {}{top}  {}", group.display(), files(*n));
        }
        let _ = writeln!(out, "  for example:");
        for path in &found.examples {
            let _ = writeln!(out, "    {}", path.display());
        }
    }
    if found.unreadable > 0 {
        let _ = writeln!(
            out,
            "  {} director{} couldn't be read",
            found.unreadable,
            if found.unreadable == 1 { "y" } else { "ies" }
        );
    }
    if let Some(note) = note {
        let _ = writeln!(out, "  {note}");
    }
    let _ = writeln!(
        out,
        "{}",
        if clean {
            "ok: no hard link there reaches outside it for a cant that writes it"
        } else {
            "check: hard links there reach outside it for a cant that writes it (see above)"
        }
    );
    clean
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let t = tempfile::tempdir().expect("tempdir");
        let store = t.path().join("store");
        let project = t.path().join("project");
        std::fs::create_dir_all(&store).expect("mkdir");
        std::fs::create_dir_all(project.join("node_modules/pkg")).expect("mkdir");
        std::fs::create_dir_all(project.join("src")).expect("mkdir");
        for name in ["a", "b", "c", "d"] {
            std::fs::write(store.join(name), name).expect("write");
        }
        std::fs::hard_link(store.join("a"), project.join("node_modules/pkg/a")).expect("link");
        std::fs::hard_link(store.join("b"), project.join("src/b")).expect("link");
        std::fs::hard_link(store.join("c"), project.join("top")).expect("link");
        std::fs::write(project.join("src/plain"), "x").expect("write");
        // A symlink to the store is never followed.
        std::os::unix::fs::symlink(&store, project.join("src/to-store")).expect("symlink");
        (t, project, store)
    }

    #[test]
    fn hard_links_are_grouped_by_whether_cants_cover_them() {
        let (_t, project, _store) = tree();
        let trees = cant_launch::readonly::trees_under(&project);
        assert_eq!(trees, [project.join("node_modules")]);
        let found = scan(&project, &trees).expect("scan");
        assert_eq!(
            found.covered,
            BTreeMap::from([(project.join("node_modules"), 1)])
        );
        assert_eq!(
            found.uncovered,
            BTreeMap::from([(project.clone(), 1), (project.join("src"), 1)])
        );
        // Files of a directory come before its subdirectories.
        assert_eq!(found.examples, [project.join("top"), project.join("src/b")]);
        assert_eq!(found.unreadable, 0);

        let mut out = String::new();
        assert!(!report(&mut out, &project, &found, &Ok(()), None));
        let p = project.display();
        assert!(out.contains("3 files with more than one name"), "{out}");
        assert!(
            out.contains(&format!("    {p}/node_modules  1 file\n")),
            "{out}"
        );
        assert!(
            out.contains(&format!("    {p} (top level)  1 file\n")),
            "{out}"
        );
        assert!(out.contains(&format!("    {p}/src  1 file\n")), "{out}");
        assert!(out.ends_with("(see above)\n"), "{out}");
    }

    #[test]
    fn covered_trees_count_only_where_they_are_mounted() {
        let (_t, project, _store) = tree();
        std::fs::remove_file(project.join("src/b")).expect("rm");
        std::fs::remove_file(project.join("top")).expect("rm");
        let trees = cant_launch::readonly::trees_under(&project);
        let found = scan(&project, &trees).expect("scan");
        let mut out = String::new();
        assert!(report(&mut out, &project, &found, &Ok(()), None));
        assert!(out.contains("mounted read-only"), "{out}");
        assert!(
            out.ends_with("ok: no hard link there reaches outside it for a cant that writes it\n")
        );
        let mut out = String::new();
        assert!(!report(
            &mut out,
            &project,
            &found,
            &Err("no user namespaces".into()),
            Some("N")
        ));
        assert!(
            out.contains("can't be mounted read-only here (no user namespaces)"),
            "{out}"
        );
        assert!(out.contains("\n  N\ncheck: "), "{out}");
        // Nothing at all.
        let empty = tempfile::tempdir().expect("tempdir");
        let found = scan(empty.path(), &[]).expect("scan");
        let mut out = String::new();
        assert!(report(&mut out, empty.path(), &found, &Ok(()), None));
        assert!(out.contains("no file there has another name"), "{out}");
    }

    #[test]
    fn examples_are_capped_and_other_filesystems_left_alone() {
        let (_t, project, store) = tree();
        for i in 0..15 {
            let name = format!("x{i:02}");
            std::fs::write(store.join(&name), "x").expect("write");
            std::fs::hard_link(store.join(&name), project.join("src").join(&name)).expect("link");
        }
        let found = scan(&project, &[]).expect("scan");
        assert_eq!(found.examples.len(), EXAMPLES);
        assert_eq!(found.uncovered[&project.join("src")], 16);
        assert_eq!(found.uncovered[&project.join("node_modules")], 1);
        assert!(same_filesystem(7, 7));
        assert!(!same_filesystem(7, 8));
        assert!(scan(&project.join("missing"), &[]).is_err());
    }

    #[test]
    fn unreadable_directories_are_counted() {
        let (_t, project, _store) = tree();
        let locked = project.join("locked");
        std::fs::create_dir(&locked).expect("mkdir");
        std::fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o000))
            .expect("chmod");
        // root reads anything: nothing to see then.
        let root = std::fs::read_dir(&locked).is_ok();
        let found = scan(&project, &[]).expect("scan");
        std::fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("chmod");
        let mut out = String::new();
        report(&mut out, &project, &found, &Ok(()), None);
        assert_eq!(out.contains("1 directory couldn't be read"), !root, "{out}");
    }
}
