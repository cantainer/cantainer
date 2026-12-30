//! Linux implementation of planning and launching.

pub use crate::elf;
mod hosts;
pub mod landlock;
pub(crate) mod readonly;
pub mod seccomp;

use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use cant_manifest::Manifest;
use cant_policy::{Access, Built, Grant, Origin, Policy};

use crate::{
    CanStart, DYNAMIC_LOADERS, LaunchError, NETWORK_READ, Plan, RUNTIME_READ, RUNTIME_READ_WRITE,
    Start,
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

/// Whether this system has the file a can's loader is bound over: its program's interpreter.
fn can_bind_over(interp: Option<&str>) -> Result<(), String> {
    match interp {
        Some(i) if !Path::new(i).exists() => Err(format!("this system has no {i}")),
        _ => Ok(()),
    }
}

/// Lets the cant read `path` (canonical), unless a grant already does.
fn add_uncovered(policy: &mut Policy, path: PathBuf, origin: Origin) {
    let covered = policy
        .grants
        .iter()
        .any(|g| g.access.contains(Access::R) && path.starts_with(&g.path));
    if !covered {
        add_existing(policy, &path, Access::R, origin);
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
    // Links out of the directories above (NixOS): the file they lead to. Where a grant covers it
    // already, nothing is added.
    let term = std::env::var("TERM")
        .ok()
        .filter(|_| policy.passes_env("TERM"));
    let linked = crate::CA_BUNDLES
        .iter()
        .filter_map(|p| std::fs::canonicalize(p).ok())
        .chain(term.and_then(|t| crate::terminfo_entry(Path::new(crate::TERMINFO), &t)));
    for path in linked.collect::<Vec<_>>() {
        add_uncovered(&mut policy, path, Origin::Runtime);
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
    // A can's `exec` targets outside it are programs of this machine (a plain cant's all are).
    let can_root = can.map(|c| std::fs::canonicalize(&c.root).unwrap_or_else(|_| c.root.clone()));
    let host_exec: Vec<PathBuf> = match &can_root {
        Some(root) => policy
            .grants
            .iter()
            .filter(|g| g.origin == Origin::ManifestExec && !g.path.starts_with(root))
            .map(|g| g.path.clone())
            .collect(),
        None => Vec::new(),
    };
    let executes_a_directory = policy.grants.iter().any(|g| {
        g.access.contains(Access::RX)
            && g.path.is_dir()
            && can_root
                .as_ref()
                .is_none_or(|root| !g.path.starts_with(root))
    });
    // A can brings its own loader: this machine's are only for the programs of this machine
    // it runs.
    if executes_a_directory {
        for path in DYNAMIC_LOADERS {
            add_existing(&mut policy, Path::new(path), Access::RX, Origin::Runtime);
        }
    }

    // Inside another cant, its rights bound ours: say so plainly if it can't run the program.
    crate::parent_may_run(manifest, parent, &built.program_canonical, home)?;

    // The entrypoint must be a usable ELF executable; exec targets are best effort. A can's
    // libraries are its own files, granted with its root, so for a can only the programs of
    // this machine it runs are resolved here.
    let mut resolved = Vec::new();
    if can.is_none() {
        resolved.push(elf::resolve(&built.program_canonical)?);
    }
    for target in &built.exec_targets {
        if can.is_some() && !host_exec.contains(target) {
            continue;
        }
        if let Ok(r) = elf::resolve(target) {
            resolved.push(r);
        }
    }
    for r in resolved {
        if let Some(interp) = &r.interpreter {
            add_existing(&mut policy, interp, Access::RX, Origin::Library);
        }
        for lib in &r.libs {
            add_existing(&mut policy, lib, Access::R, Origin::Library);
            if let Some(dir) = crate::terminfo_beside(Path::new(cant_policy::NIX_STORE), lib) {
                add_uncovered(&mut policy, dir, Origin::Library);
            }
        }
        for name in r.missing {
            if !missing_libs.contains(&name) {
                missing_libs.push(name);
            }
        }
    }

    let effective = crate::attenuate(manifest, parent, &built.program_canonical, &policy, home)?;
    let env = crate::environment(&policy, &built.env_set, &effective);
    // A can's program gets its path inside the can as `argv[0]`, the path `/proc/self/exe`
    // names where it starts itself: interpreters find themselves from it (CPython's
    // `sys.executable` looks a bare name up on PATH, where a can's program isn't). A host
    // cant's program keeps the name it was found by, as from a shell.
    let argv0 = if can.is_some() {
        built.program_canonical.clone().into_os_string()
    } else {
        crate::argv0(&built.program)
    };
    let mut args: Vec<OsString> = built.entry_args;
    args.extend(user_args.iter().cloned());

    // A dynamically linked can runs as `<loader> --library-path … --argv0 PATH PROGRAM ARGS`.
    let entrypoint = built.program_canonical;
    let mut program = entrypoint.clone();
    let mut start = Start::Planned;
    if let Some(CanStart {
        loader: Some(loader),
        library_path,
        userns,
        ..
    }) = can
    {
        let joined = std::env::join_paths(library_path)
            .map_err(|e| LaunchError::CanLibraryPath(e.to_string()))?;
        // Where a user namespace can be made, the program starts itself, its interpreter the
        // can's loader (design/CANS.md, Decision C v2); the loader launch below is the
        // fallback. A cant inside another stays in its mounts and can't make namespaces.
        // One that runs programs of this machine starts through its loader, so they keep theirs.
        let direct = match (parent, userns) {
            (Some(_), _) => Err("it runs inside another cant".to_string()),
            _ if !host_exec.is_empty() => Err(crate::host_exec_reason(&host_exec)),
            (None, Err(why)) => Err(why.clone()),
            (None, Ok(())) => Ok(()),
        };
        let interp = elf::read_dyn_info(&entrypoint)?.interp;
        // The can's loader is bound over this machine's: without one (NixOS with its stub loader
        // off, Alpine) there is nothing to bind over.
        let direct = direct.and_then(|()| can_bind_over(interp.as_deref()));
        match (direct, interp) {
            (Ok(()), Some(interp)) => {
                start = Start::Direct {
                    loader: loader.clone(),
                    interp: PathBuf::from(interp),
                    program: entrypoint.clone(),
                    args: args.clone(),
                    library_path: joined.clone(),
                    own_exe: manifest.entrypoint.own_exe,
                };
            }
            (Err(why), _) if manifest.entrypoint.own_exe => {
                return Err(LaunchError::OwnExe {
                    cant: manifest.name.clone(),
                    why,
                });
            }
            _ => {}
        }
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
        start,
        proxy_port: None,
        nest_ports: Vec::new(),
        endpoint_ports: Vec::new(),
        hosts_file: None,
        host_exec,
        readonly_lock: false,
        cwd: None,
        profile_cache: None,
        lint_tag: None,
        member: None,
    })
}

pub fn exec(plan: Plan, warn: &mut dyn FnMut(&str)) -> LaunchError {
    let direct = match enforce(&plan, warn) {
        Ok(direct) => direct,
        Err(e) => return e,
    };
    let mut env = plan.env.clone();
    let (program, args) = match (&plan.start, direct) {
        (
            Start::Direct {
                program,
                args,
                library_path,
                ..
            },
            true,
        ) => {
            // The kernel starts the can's loader for the program; it finds the libraries
            // here (and passes this on to helpers the program runs from the can).
            env.retain(|(k, _)| k != "LD_LIBRARY_PATH");
            env.push(("LD_LIBRARY_PATH".into(), library_path.clone()));
            (program, args)
        }
        _ => (&plan.program, &plan.args),
    };
    crate::flush_coverage();
    let source = Command::new(program)
        .arg0(&plan.argv0)
        .args(args)
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k, v)))
        .exec();
    LaunchError::Exec {
        program: program.clone(),
        source,
    }
}

/// For [`Start::Direct`]: enters (or reuses) a private mount namespace and binds the can's
/// loader over the program's interpreter path, and an empty file over `/etc/ld.so.cache` (as
/// the loader launch's `--inhibit-cache`). `Ok(Ok(path))`: the interpreter path, canonical,
/// which Landlock must let the kernel execute. `Ok(Err(why))`: nothing was bound (`unshare`
/// refused, or mounts refused, as Docker's AppArmor profile does), so the loader launch is
/// still sound and the caller falls back. `Err`: the process is left where it can't start the
/// program either way (a user namespace it can't use, or the loader bound but not the cache).
fn enter_direct(
    loader: &Path,
    interp: &Path,
    mounted: bool,
    in_userns: bool,
) -> Result<Result<PathBuf, String>, String> {
    use rustix::mount::{MountPropagationFlags, mount_bind, mount_change};
    if !mounted {
        if in_userns {
            // The allow-list child: already privileged in its own user namespace.
            #[allow(deprecated)] // single-threaded here, see netns::enter
            let entered = rustix::thread::unshare(rustix::thread::UnshareFlags::NEWNS);
            if let Err(e) = entered {
                return Ok(Err(format!("unshare(CLONE_NEWNS): {e}")));
            }
        } else {
            match crate::netns::enter_for_mounts() {
                Ok(()) => {}
                Err(f) if f.step == crate::netns::Step::Unshare => return Ok(Err(f.to_string())),
                Err(f) => return Err(f.to_string()),
            }
        }
        if let Err(e) = mount_change(
            "/",
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        ) {
            return Ok(Err(format!("making / private: {e}")));
        }
    }
    let target = match std::fs::canonicalize(interp) {
        Ok(t) => t,
        Err(e) => {
            return Ok(Err(format!(
                "{} (the program's interpreter): {e}",
                interp.display()
            )));
        }
    };
    if let Err(e) = mount_bind(loader, &target) {
        return Ok(Err(format!(
            "binding the can's loader over {}: {e}",
            target.display()
        )));
    }
    let cache = Path::new("/etc/ld.so.cache");
    if cache.is_file() {
        mount_bind("/dev/null", cache).map_err(|e| format!("hiding {}: {e}", cache.display()))?;
    }
    Ok(Ok(target))
}

/// Applies everything before `exec`; true when the program starts itself ([`Start::Direct`]
/// in its namespace), false for [`Plan::program`].
fn enforce(plan: &Plan, warn: &mut dyn FnMut(&str)) -> Result<bool, LaunchError> {
    for g in plan.policy.grants.iter().filter(|g| g.create) {
        if g.dir {
            crate::pending::create_dir(&g.path)?;
        } else {
            crate::pending::create_file(&g.path)?;
        }
    }
    if !plan.readonly.is_empty() {
        if plan.readonly_lock {
            readonly::lock(&plan.readonly, plan.proxy_port.is_some())
                .map_err(|f| LaunchError::ReadOnly(f.to_string()))?;
        } else {
            warn(&crate::readonly::not_locked(&plan.readonly));
        }
    }
    let mut mounted = !plan.readonly.is_empty() && plan.readonly_lock;
    if let Some(text) = &plan.hosts_file {
        // TCP endpoints, behind the proxy in the allow-list child's user namespace. Where
        // mounts are refused (Docker's AppArmor profile) the proxy still works for programs
        // that use it, so that's said; a host only a direct client reaches (a database URL)
        // would be unreachable, so then the launch stops.
        match hosts::bind(text, mounted) {
            Ok(()) => mounted = true,
            Err(why) if plan.effective.net_user.iter().any(|g| g.direct) => {
                return Err(LaunchError::Endpoints {
                    cant: plan.cant.clone(),
                    why,
                });
            }
            Err(why) => warn(&format!(
                "no TCP endpoints here ({why}): only programs that use the proxy reach the \
                 allowed hosts"
            )),
        }
    }
    let mut policy = std::borrow::Cow::Borrowed(&plan.policy);
    let mut direct = false;
    if let Start::Direct {
        loader,
        interp,
        own_exe,
        ..
    } = &plan.start
    {
        match enter_direct(loader, interp, mounted, plan.proxy_port.is_some()) {
            Ok(Ok(target)) => {
                // Landlock follows the path the kernel opens: the bind mount's.
                policy.to_mut().add(Grant {
                    path: target,
                    access: Access::RX,
                    origin: Origin::Can,
                    create: false,
                    dir: false,
                });
                direct = true;
            }
            Ok(Err(_)) if !own_exe => {}
            Ok(Err(why)) => {
                return Err(LaunchError::OwnExe {
                    cant: plan.cant.clone(),
                    why,
                });
            }
            Err(why) => {
                return Err(LaunchError::DirectStart {
                    cant: plan.cant.clone(),
                    why,
                });
            }
        }
    }
    let loopback_ports = [plan.nest_ports.as_slice(), &plan.endpoint_ports].concat();
    let enforced = landlock::restrict(&policy, plan.proxy_port, &loopback_ports)?;
    if let Some(note) = abi_note(&plan.policy, enforced.abi) {
        warn(&note);
    }
    seccomp::install(&plan.policy)?;
    Ok(direct)
}

/// What an older Landlock (no TCP rules before ABI 4) leaves to seccomp, or unenforced.
fn abi_note(policy: &Policy, abi: i32) -> Option<String> {
    if abi >= 4 {
        None
    } else if !policy.network {
        Some(format!(
            "note: kernel Landlock ABI is {abi} (< 4), so there are no Landlock network rules; \
             network access is blocked by seccomp only"
        ))
    } else if policy.net_allow.is_some() {
        Some(format!(
            "note: kernel Landlock ABI is {abi} (< 4), so the allow list's ports aren't enforced: \
             this cant may reach any host on any port"
        ))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_can_starts_itself_only_where_its_interpreter_exists() {
        let dir = tempfile::tempdir().expect("tempdir");
        let here = dir.path().join("ld.so");
        std::fs::write(&here, "").expect("write");
        assert_eq!(can_bind_over(here.to_str()), Ok(()));
        assert_eq!(can_bind_over(None), Ok(()));
        let e = can_bind_over(Some("/no/such/ld.so")).expect_err("missing");
        assert_eq!(e, "this system has no /no/such/ld.so");
    }

    #[test]
    fn a_linked_file_is_granted_only_where_nothing_covers_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dir = std::fs::canonicalize(dir.path()).expect("canonical");
        std::fs::create_dir(dir.join("certs")).expect("certs");
        std::fs::write(dir.join("certs/a"), "").expect("a");
        std::fs::write(dir.join("b"), "").expect("b");
        let mut policy = Policy::default();
        add_existing(&mut policy, &dir.join("certs"), Access::R, Origin::Runtime);
        add_uncovered(&mut policy, dir.join("certs/a"), Origin::Runtime);
        add_uncovered(&mut policy, dir.join("b"), Origin::Runtime);
        add_uncovered(&mut policy, dir.join("b"), Origin::Runtime);
        let paths: Vec<_> = policy.grants.iter().map(|g| (&g.path, g.access)).collect();
        assert_eq!(
            paths,
            [(&dir.join("certs"), Access::R), (&dir.join("b"), Access::R)]
        );
    }

    /// Inside a namespace already made (`mounted`), the interpreter path is resolved and bound;
    /// each failure names the file, and leaves the loader launch to fall back on. Outside one
    /// (this test process), the bind is refused.
    #[test]
    fn a_direct_start_names_what_it_could_not_bind() {
        if rustix::process::geteuid().is_root() {
            return; // root could bind over the host's files
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let loader = dir.path().join("ld.so");
        std::fs::write(&loader, "loader").expect("write");
        let missing = dir.path().join("missing/ld-linux.so.2");
        let e = enter_direct(&loader, &missing, true, false)
            .expect("nothing bound")
            .expect_err("missing interpreter");
        assert!(e.contains("(the program's interpreter)"), "{e}");
        let interp = dir.path().join("ld-linux.so.2");
        std::fs::write(&interp, "host loader").expect("write");
        let e = enter_direct(&loader, &interp, true, false)
            .expect("nothing bound")
            .expect_err("no mount namespace");
        assert!(e.contains("binding the can's loader over"), "{e}");
        assert_eq!(
            std::fs::read_to_string(&interp).expect("read"),
            "host loader"
        );
    }

    #[test]
    fn older_landlock_says_what_seccomp_covers_and_what_goes_unenforced() {
        let off = Policy::default();
        let any = Policy {
            network: true,
            ..Policy::default()
        };
        let listed = Policy {
            network: true,
            net_allow: Some(vec![
                cant_manifest::net::HostPort::parse("a.com:443").expect("entry"),
            ]),
            ..Policy::default()
        };
        assert!(
            abi_note(&off, 3)
                .expect("off")
                .contains("blocked by seccomp only")
        );
        assert!(
            abi_note(&listed, 3)
                .expect("list")
                .contains("aren't enforced")
        );
        assert_eq!(abi_note(&any, 3), None);
        assert_eq!(abi_note(&off, 4), None);
        assert_eq!(abi_note(&listed, 6), None);
    }
}
