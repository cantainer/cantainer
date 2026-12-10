//! Linux implementation of planning and launching.

pub mod elf;
pub mod landlock;
pub(crate) mod readonly;
pub mod seccomp;

use std::ffi::OsString;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use cant_manifest::Manifest;
use cant_policy::{
    Access, Built, Grant, Origin, Policy, display_path, intersect, not_permitted_by,
};

use crate::{
    CanStart, DYNAMIC_LOADERS, LaunchError, NETWORK_READ, POLICY_ENV, Plan, RUNTIME_READ,
    RUNTIME_READ_WRITE,
};

fn add_existing(policy: &mut Policy, path: &Path, access: Access, origin: Origin) {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        policy.add(Grant {
            path: canonical,
            access,
            origin,
            create: false,
            dir: false,
        });
    }
}

pub fn plan(
    manifest: &Manifest,
    built: Built,
    user_args: &[OsString],
    parent: Option<&Policy>,
    home: &Path,
    can: Option<&CanStart>,
) -> Result<Plan, LaunchError> {
    let mut policy = built.policy;
    let mut missing_libs = Vec::new();

    for path in RUNTIME_READ {
        add_existing(&mut policy, Path::new(path), Access::R, Origin::Runtime);
    }
    for path in RUNTIME_READ_WRITE {
        add_existing(&mut policy, Path::new(path), Access::RW, Origin::Runtime);
    }
    for path in crate::cpu_facts(Path::new(crate::CPU_DIR)) {
        add_existing(&mut policy, &path, Access::R, Origin::Runtime);
    }
    if policy.network {
        for path in NETWORK_READ {
            add_existing(&mut policy, Path::new(path), Access::R, Origin::Runtime);
        }
    }
    let executes_a_directory = policy
        .grants
        .iter()
        .any(|g| g.access.contains(Access::RX) && g.path.is_dir());
    // A can brings its own loader; the host's are none of its business.
    if executes_a_directory && can.is_none() {
        for path in DYNAMIC_LOADERS {
            add_existing(&mut policy, Path::new(path), Access::RX, Origin::Runtime);
        }
    }

    // Inside another cant, its rights bound ours: say so plainly if it can't run the program.
    if let Some(parent) = parent
        && !parent
            .access_at(&built.program_canonical)
            .contains(Access::RX)
    {
        return Err(LaunchError::ParentCannotRun {
            cant: manifest.name.clone(),
            shown: display_path(&built.program_canonical, home),
        });
    }

    // The entrypoint must be a usable ELF executable; exec targets are best effort. A can's
    // libraries are its own files, granted with its root, so nothing is resolved on the host.
    let mut resolved = Vec::new();
    if can.is_none() {
        resolved.push(elf::resolve(&built.program_canonical)?);
        for target in &built.exec_targets {
            if let Ok(r) = elf::resolve(target) {
                resolved.push(r);
            }
        }
    }
    for r in resolved {
        if let Some(interp) = &r.interpreter {
            add_existing(&mut policy, interp, Access::RX, Origin::Library);
        }
        for lib in &r.libs {
            add_existing(&mut policy, lib, Access::R, Origin::Library);
        }
        for name in r.missing {
            if !missing_libs.contains(&name) {
                missing_libs.push(name);
            }
        }
    }

    let effective = match parent {
        Some(parent) => {
            // Refuse early, with a clear message, when the enclosing cant does not allow a
            // file the user named. Everything else is left to the kernel (and --explain).
            if let Some(g) = not_permitted_by(parent, &policy)
                .into_iter()
                .find(|g| matches!(g.origin, Origin::Argument { .. }))
            {
                return Err(LaunchError::ParentDenies {
                    cant: manifest.name.clone(),
                    verb: g.access.verb(),
                    shown: display_path(&g.path, home),
                });
            }
            intersect(parent, &policy)
        }
        None => policy.clone(),
    };

    let mut env: Vec<(OsString, OsString)> = std::env::vars_os()
        .filter(|(k, _)| {
            k != POLICY_ENV
                && k.to_str().is_some_and(|k| {
                    policy.passes_env(k) && !k.starts_with(crate::WITHHELD_ENV_PREFIX)
                })
        })
        .collect();
    for (name, value) in &built.env_set {
        env.retain(|(k, _)| k != name.as_str());
        env.push((name.into(), value.clone()));
    }
    if let Ok(text) = effective.to_toml() {
        env.push((POLICY_ENV.into(), text.into()));
    }
    // Coverage builds only: a `cant` this program runs (a nested cant) writes its profile too.
    #[cfg(coverage)]
    if let Some(v) = std::env::var_os("LLVM_PROFILE_FILE")
        && !env.iter().any(|(k, _)| k == "LLVM_PROFILE_FILE")
    {
        env.push(("LLVM_PROFILE_FILE".into(), v));
    }

    let argv0 = built
        .program
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| built.program.clone().into_os_string());
    let mut args: Vec<OsString> = built.entry_args;
    args.extend(user_args.iter().cloned());

    // A dynamically linked can runs as `<loader> --library-path … --argv0 NAME PROGRAM ARGS`.
    let entrypoint = built.program_canonical;
    let mut program = entrypoint.clone();
    if let Some(CanStart {
        loader: Some(loader),
        library_path,
    }) = can
    {
        let joined = std::env::join_paths(library_path)
            .map_err(|e| LaunchError::CanLibraryPath(e.to_string()))?;
        let mut prefixed: Vec<OsString> = vec![
            "--inhibit-cache".into(),
            "--library-path".into(),
            joined,
            "--argv0".into(),
            argv0.clone(),
            program.clone().into_os_string(),
        ];
        prefixed.append(&mut args);
        args = prefixed;
        program = loader.clone();
    }

    // A nested cant stays in its enclosing cant's mounts (and can't make new ones).
    let readonly = if parent.is_some() {
        Vec::new()
    } else {
        crate::readonly::shared_trees(&policy)
    };
    Ok(Plan {
        cant: manifest.name.clone(),
        program,
        entrypoint,
        argv0,
        args,
        env,
        policy,
        effective,
        nested: parent.is_some(),
        readonly,
        missing_libs,
        netns_proxy: None,
        readonly_lock: false,
    })
}

/// Creates a writable command-line file that does not exist yet. `create_new` uses
/// `O_EXCL`, which also refuses to follow a symlink planted at that name.
fn create_pending(path: &PathBuf) -> Result<(), LaunchError> {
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
fn create_pending_dir(path: &PathBuf) -> Result<(), LaunchError> {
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

pub fn exec(plan: Plan, warn: &mut dyn FnMut(&str)) -> LaunchError {
    match enforce(&plan, warn) {
        Ok(()) => {}
        Err(e) => return e,
    }
    crate::flush_coverage();
    let source = Command::new(&plan.program)
        .arg0(&plan.argv0)
        .args(&plan.args)
        .env_clear()
        .envs(plan.env.iter().map(|(k, v)| (k, v)))
        .exec();
    LaunchError::Exec {
        program: plan.program,
        source,
    }
}

fn enforce(plan: &Plan, warn: &mut dyn FnMut(&str)) -> Result<(), LaunchError> {
    for g in plan.policy.grants.iter().filter(|g| g.create) {
        if g.dir {
            create_pending_dir(&g.path)?;
        } else {
            create_pending(&g.path)?;
        }
    }
    if !plan.readonly.is_empty() {
        if plan.readonly_lock {
            readonly::lock(&plan.readonly, plan.netns_proxy.is_some())
                .map_err(|f| LaunchError::ReadOnly(f.to_string()))?;
        } else {
            warn(&crate::readonly::not_locked(&plan.readonly));
        }
    }
    let enforced = landlock::restrict(&plan.policy, plan.netns_proxy)?;
    if !plan.policy.network && enforced.abi < 4 {
        warn(&format!(
            "note: kernel Landlock ABI is {} (< 4), so there are no Landlock network rules; \
             network access is blocked by seccomp only",
            enforced.abi
        ));
    }
    if plan.policy.network && plan.policy.net_allow.is_some() && enforced.abi < 4 {
        warn(&format!(
            "note: kernel Landlock ABI is {} (< 4), so the allow list's ports aren't enforced: \
             this cant may reach any host on any port",
            enforced.abi
        ));
    }
    seccomp::install(&plan.policy)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        create_pending(&new).expect("created");
        assert!(new.is_file());
        // Created in the meantime (or by an earlier run): a regular file is accepted as is.
        std::fs::write(&new, "kept").expect("write");
        create_pending(&new).expect("an existing regular file");
        assert_eq!(std::fs::read_to_string(&new).expect("read"), "kept");

        // Anything else at that name is refused: a symlink planted there (never followed, so
        // its target isn't created), or a directory.
        let target = dir.path().join("elsewhere");
        let link = dir.path().join("link.txt");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        refused(create_pending(&link), &link);
        assert!(!target.exists(), "the symlink's target was created");
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).expect("mkdir");
        refused(create_pending(&sub), &sub);

        // A missing parent isn't created for a file.
        let orphan = dir.path().join("missing/new.txt");
        refused(create_pending(&orphan), &orphan);
    }

    #[test]
    fn a_pending_directory_is_created_with_its_parents_or_accepted_only_as_a_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("share/tool");
        create_pending_dir(&data).expect("created with its parent");
        assert!(data.is_dir());
        create_pending_dir(&data).expect("an existing directory");

        // A file, or a symlink (even to a directory), at that name is refused.
        let file = dir.path().join("file");
        std::fs::write(&file, "x").expect("write");
        refused(create_pending_dir(&file), &file);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&data, &link).expect("symlink");
        refused(create_pending_dir(&link), &link);

        // A parent that can't be created is named in the refusal.
        let under_file = file.join("sub/dir");
        refused(create_pending_dir(&under_file), &file.join("sub"));
        // So is a directory that can't be made in an existing parent.
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).expect("mkdir");
        std::fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o555))
            .expect("chmod");
        let inside = locked.join("new");
        let r = create_pending_dir(&inside);
        std::fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("chmod back");
        if rustix::process::geteuid().is_root() {
            return; // root may write anywhere
        }
        refused(r, &inside);
    }
}
