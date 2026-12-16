//! Files and directories the launcher creates before the sandbox is applied: writable
//! command-line files that don't exist yet (so they have an inode to grant) and
//! `fs.ensure_dirs`. Shared by the Linux and macOS launchers.

use std::io;
use std::path::PathBuf;

use crate::LaunchError;

/// Creates a writable command-line file that does not exist yet. `create_new` uses
/// `O_EXCL`, which also refuses to follow a symlink planted at that name.
pub(crate) fn create_file(path: &PathBuf) -> Result<(), LaunchError> {
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            // Created in the meantime. Accept a regular file, nothing else.
            match std::fs::symlink_metadata(path) {
                Ok(m) if m.file_type().is_file() => Ok(()),
                _ => Err(LaunchError::Create {
                    path: path.clone(),
                    source: e,
                }),
            }
        }
        Err(source) => Err(LaunchError::Create {
            path: path.clone(),
            source,
        }),
    }
}

/// Creates a directory named by `fs.ensure_dirs`, and its missing parents (for
/// `~/.local/share/NAME` on a fresh account; a `$CWD/NAME`'s parent exists). `mkdir` does not
/// follow a symlink at that name; an existing real directory is accepted. The parents are only
/// created, never granted.
pub(crate) fn create_dir(path: &PathBuf) -> Result<(), LaunchError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| LaunchError::Create {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    match std::fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => match std::fs::symlink_metadata(path)
        {
            Ok(m) if m.file_type().is_dir() => Ok(()),
            _ => Err(LaunchError::Create {
                path: path.clone(),
                source: e,
            }),
        },
        Err(source) => Err(LaunchError::Create {
            path: path.clone(),
            source,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn refused(r: Result<(), LaunchError>, path: &Path) {
        match r {
            Err(LaunchError::Create { path: p, .. }) => assert_eq!(p, path),
            other => panic!("expected a refusal to create {}: {other:?}", path.display()),
        }
    }

    #[test]
    fn a_pending_file_is_created_or_accepted_only_as_a_regular_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let new = dir.path().join("new.txt");
        create_file(&new).expect("created");
        assert!(new.is_file());
        // Created in the meantime (or by an earlier run): a regular file is accepted as is.
        std::fs::write(&new, "kept").expect("write");
        create_file(&new).expect("an existing regular file");
        assert_eq!(std::fs::read_to_string(&new).expect("read"), "kept");

        // Anything else at that name is refused: a symlink planted there (never followed, so
        // its target isn't created), or a directory.
        let target = dir.path().join("elsewhere");
        let link = dir.path().join("link.txt");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        refused(create_file(&link), &link);
        assert!(!target.exists(), "the symlink's target was created");
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).expect("mkdir");
        refused(create_file(&sub), &sub);

        // A missing parent isn't created for a file.
        let orphan = dir.path().join("missing/new.txt");
        refused(create_file(&orphan), &orphan);
    }

    #[test]
    fn a_pending_directory_is_created_with_its_parents_or_accepted_only_as_a_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("share/tool");
        create_dir(&data).expect("created with its parent");
        assert!(data.is_dir());
        create_dir(&data).expect("an existing directory");

        // A file, or a symlink (even to a directory), at that name is refused.
        let file = dir.path().join("file");
        std::fs::write(&file, "x").expect("write");
        refused(create_dir(&file), &file);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&data, &link).expect("symlink");
        refused(create_dir(&link), &link);

        // A parent that can't be created is named in the refusal.
        let under_file = file.join("sub/dir");
        refused(create_dir(&under_file), &file.join("sub"));
        // So is a directory that can't be made in an existing parent.
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).expect("mkdir");
        std::fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o555))
            .expect("chmod");
        let inside = locked.join("new");
        let r = create_dir(&inside);
        std::fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("chmod back");
        if std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&file).expect("stat")) == 0 {
            return; // root may write anywhere
        }
        refused(r, &inside);
    }

    #[test]
    fn a_directory_without_a_parent_is_only_accepted() {
        create_dir(&PathBuf::from("/")).expect("/ exists and is a directory");
    }
}
