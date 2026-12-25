//! macOS implementation of planning and launching (Apple silicon, macOS 14 and later): a
//! Seatbelt profile generated from the policy ([`profile`]) and applied to this process
//! through libsystem_sandbox ([`sys`]), then `execve`, as on Linux. design/research/MACOS.md.
//!
//! What differs from Linux:
//! - No ELF loader or shared libraries to grant: a program's dependencies are macOS's own
//!   (the dyld shared cache under `/System`), granted read-only to every cant.
//! - Seatbelt doesn't stack: a cant run by a cant keeps its enclosing cant's sandbox, which
//!   can't be narrowed (the attenuated policy still bounds what's planned and passes on).
//! - Inherited standard descriptors are checked by path, so files and terminals on 0-2 are
//!   granted as they were opened.
//! - No namespaces: host allow lists (12.5) and cans (12.6, 12.7) are refused for now.

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub mod cache;
pub mod profile;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub mod sys;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) use imp::{cached, exec, plan, probe};

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod imp {
    use std::ffi::OsString;
    use std::os::fd::AsFd;
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use cant_manifest::Manifest;
    use cant_policy::{Access, Built, Grant, Origin, Policy};

    use super::profile::{Extras, Inherited, Profile, profile, readable_cwd};
    use super::{cache, sys};
    use crate::{CanStart, LaunchError, Plan, Start};

    /// What every program may read: macOS's libraries and frameworks (the dyld shared cache
    /// and its cryptexes), time zones, locales, terminfo and a few devices.
    pub const RUNTIME_READ: &[&str] = &[
        "/usr/lib",
        "/System/Library",
        "/System/Volumes/Preboot/Cryptexes/OS",
        "/System/Cryptexes",
        "/private/var/db/timezone",
        "/etc/localtime",
        "/usr/share/zoneinfo",
        "/usr/share/locale",
        "/usr/share/terminfo",
        "/dev/urandom",
        "/dev/random",
        "/dev/zero",
        "/dev/autofs_nowait",
    ];

    /// Devices every program may read and write.
    pub const RUNTIME_READ_WRITE: &[&str] = &["/dev/null", "/dev/tty", "/dev/dtracehelper"];

    /// What a cant with `network = true` (or an allow list) reads: name resolution, and the
    /// public trust store with TLS's configuration.
    pub const NETWORK_READ: &[&str] = &[
        "/etc/hosts",
        "/etc/resolv.conf",
        // The trust store and LibreSSL's configuration (macOS's curl reads openssl.cnf).
        "/etc/ssl",
        "/Library/Keychains/System.keychain",
        "/private/var/db/mds/system",
        "/Library/Preferences/com.apple.networkd.plist",
    ];

    /// macOS's `sh`, and the link naming the shell it runs (`/bin/bash` by default).
    const SH: &str = "/bin/sh";
    const SH_CHOICE: &str = "/private/var/select/sh";

    /// The oldest macOS cants run on (MACOS.md, 12.2).
    const MIN_MACOS: u32 = 14;

    /// Grants `path` and, when it's a symlink, the link itself too: Seatbelt checks the link
    /// (`readlink`) and then its target, both by their real paths (`/etc/localtime` is the link
    /// `/private/etc/localtime` to a file under `/private/var/db/timezone`).
    fn add_existing(policy: &mut Policy, path: &Path, access: Access) {
        add_existing_as(policy, path, access, Origin::Runtime);
    }

    /// [`add_existing`] with another origin (a program's libraries are `Library`).
    fn add_existing_as(policy: &mut Policy, path: &Path, access: Access, origin: Origin) {
        let Ok(target) = std::fs::canonicalize(path) else {
            return;
        };
        if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
            && let Ok(parent) = std::fs::canonicalize(parent)
            && parent.join(name) != target
        {
            policy.add(Grant {
                path: parent.join(name),
                access: Access::R,
                origin: origin.clone(),
                create: false,
                dir: false,
            });
        }
        policy.add(Grant {
            path: target,
            access,
            origin,
            create: false,
            dir: false,
        });
    }

    /// The libraries a program outside macOS loads (Homebrew's `git` links
    /// `/opt/homebrew/opt/pcre2/lib/…`), granted read-only as `library` at their real paths,
    /// with every symlink on the way (Seatbelt checks each); the names not found. The
    /// program must be readable as Mach-O; `exec` targets are best effort, as on Linux. A can's
    /// libraries are its own files, granted with its root, so for a can (`program` `None`)
    /// only the programs of this Mac it runs are resolved.
    fn grant_libraries(
        policy: &mut Policy,
        program: Option<&Path>,
        exec_targets: &[PathBuf],
    ) -> Result<Vec<String>, LaunchError> {
        let mut resolved = Vec::new();
        if let Some(program) = program {
            resolved.push(crate::macho::resolve(program).map_err(LaunchError::Macho)?);
        }
        resolved.extend(
            exec_targets
                .iter()
                .filter_map(|t| crate::macho::resolve(t).ok()),
        );
        let mut missing = Vec::new();
        for r in resolved {
            // Each link alone (its own path is never a directory, so the grant covers the link
            // and nothing behind it): the library's real path is granted below.
            for found in &r.found {
                for link in cant_policy::links_on(found) {
                    policy.add(Grant {
                        path: link,
                        access: Access::R,
                        origin: Origin::Library,
                        create: false,
                        dir: false,
                    });
                }
            }
            for lib in &r.libs {
                add_existing_as(policy, lib, Access::R, Origin::Library);
            }
            for name in r.missing {
                if !missing.contains(&name) {
                    missing.push(name);
                }
            }
        }
        Ok(missing)
    }

    /// The macOS major version, from `SystemVersion.plist` (no subprocess, no sysctl FFI).
    pub fn macos_version() -> Option<String> {
        let plist =
            std::fs::read_to_string("/System/Library/CoreServices/SystemVersion.plist").ok()?;
        let after = plist.split("<key>ProductVersion</key>").nth(1)?;
        let start = after.find("<string>")? + "<string>".len();
        let end = after[start..].find("</string>")? + start;
        Some(after[start..end].trim().to_string())
    }

    fn major(version: &str) -> Option<u32> {
        version.split('.').next()?.parse().ok()
    }

    /// Whether cants can run on this macOS: `version` as read, `sandboxed` from
    /// [`sys::already_sandboxed`].
    fn verdict(version: Option<&str>, sandboxed: bool) -> Result<(), String> {
        match version.and_then(major) {
            Some(m) if m < MIN_MACOS => Err(format!("cants need macOS {MIN_MACOS} or later")),
            Some(_) if sandboxed => {
                Err("this process is already inside a macOS sandbox".to_string())
            }
            Some(_) => Ok(()),
            None => Err("can't read the macOS version".to_string()),
        }
    }

    /// For `cant check`: the macOS version, and why cants can't run here if they can't.
    pub fn probe() -> (Option<String>, Result<(), String>) {
        let version = macos_version();
        let ok = verdict(version.as_deref(), sys::already_sandboxed());
        (version, ok)
    }

    pub fn plan(
        manifest: &Manifest,
        built: Built,
        user_args: &[OsString],
        parent: Option<&Policy>,
        home: &Path,
        can: Option<&CanStart>,
    ) -> Result<Plan, LaunchError> {
        // A darwin can's program starts itself (macOS's libraries are the system's); a can
        // with a loader is a Linux can, which no Mac runs.
        if can.is_some_and(|c| c.loader.is_some()) {
            return Err(LaunchError::LinuxCan {
                cant: manifest.name.clone(),
            });
        }
        if let Some(m) = macos_version().as_deref().and_then(major)
            && m < MIN_MACOS
        {
            return Err(LaunchError::MacosTooOld {
                version: m,
                min: MIN_MACOS,
            });
        }
        let mut policy = built.policy;
        let missing_libs = match can {
            Some(c) => {
                let root = std::fs::canonicalize(&c.root).unwrap_or_else(|_| c.root.clone());
                let host: Vec<PathBuf> = built
                    .exec_targets
                    .iter()
                    .filter(|t| !t.starts_with(&root))
                    .cloned()
                    .collect();
                grant_libraries(&mut policy, None, &host)?
            }
            None => grant_libraries(
                &mut policy,
                Some(&built.program_canonical),
                &built.exec_targets,
            )?,
        };
        for path in RUNTIME_READ {
            add_existing(&mut policy, Path::new(path), Access::R);
        }
        for path in RUNTIME_READ_WRITE {
            add_existing(&mut policy, Path::new(path), Access::RW);
        }
        // macOS's /bin/sh is a shim that reads which shell the system chose (a link under
        // /private/var/select) and runs it: a cant that may run sh may run that one too.
        if policy
            .grants
            .iter()
            .any(|g| g.access.exec && g.path == Path::new(SH))
        {
            add_existing(&mut policy, Path::new(SH_CHOICE), Access::RX);
        }
        if policy.network {
            for path in NETWORK_READ {
                add_existing(&mut policy, Path::new(path), Access::R);
            }
        }
        let effective =
            crate::attenuate(manifest, parent, &built.program_canonical, &policy, home)?;
        let mut env = crate::environment(&policy, &built.env_set, &effective);
        if parent.is_some() && policy.network && policy.net_allow.is_some() {
            // Inside a cant, whose sandbox this one keeps: its proxy, if it has one, is the
            // way out (an allow list of its own can't be added on macOS).
            keep_enclosing_proxy(&mut env, std::env::vars_os());
        }
        let argv0 = crate::argv0(&built.program);
        let mut args: Vec<OsString> = built.entry_args;
        args.extend(user_args.iter().cloned());
        Ok(Plan {
            cant: manifest.name.clone(),
            program: built.program_canonical.clone(),
            entrypoint: built.program_canonical,
            argv0,
            args,
            env,
            policy,
            effective,
            nested: parent.is_some(),
            missing_libs,
            proxy_port: None,
            nest_ports: Vec::new(),
            endpoint_ports: Vec::new(),
            hosts_file: None,
            host_exec: Vec::new(),
            readonly: Vec::new(),
            readonly_lock: false,
            start: Start::Planned,
            cwd: readable_cwd(
                std::env::current_dir().and_then(std::fs::canonicalize).ok(),
                &cant_policy::Protected::new(&cant_policy::Xdg::from_env(home)),
            ),
            profile_cache: None,
            lint_tag: None,
            member: None,
        })
    }

    /// Adds the enclosing cant's proxy variables from `outer` to `env`, replacing what's there.
    fn keep_enclosing_proxy(
        env: &mut Vec<(OsString, OsString)>,
        outer: impl Iterator<Item = (OsString, OsString)>,
    ) {
        for (k, v) in outer.filter(|(k, _)| crate::PROXY_VARS.iter().any(|p| k == *p)) {
            env.retain(|(e, _)| *e != k);
            env.push((k, v));
        }
    }

    /// The standard descriptors that are files or terminals, as they were opened.
    pub fn inherited() -> Vec<Inherited> {
        let (stdin, stdout, stderr) = (std::io::stdin(), std::io::stdout(), std::io::stderr());
        let fds = [stdin.as_fd(), stdout.as_fd(), stderr.as_fd()];
        let mut out: Vec<Inherited> = Vec::new();
        for fd in fds {
            let Ok(stat) = rustix::fs::fstat(fd) else {
                continue;
            };
            let kind = rustix::fs::FileType::from_raw_mode(stat.st_mode);
            if !matches!(
                kind,
                rustix::fs::FileType::RegularFile | rustix::fs::FileType::CharacterDevice
            ) {
                continue; // pipes and sockets aren't checked by path
            }
            let (Ok(path), Ok(flags)) = (rustix::fs::getpath(fd), rustix::fs::fcntl_getfl(fd))
            else {
                continue;
            };
            let mode = flags & rustix::fs::OFlags::RWMODE;
            let access = Access {
                read: mode != rustix::fs::OFlags::WRONLY,
                write: mode != rustix::fs::OFlags::RDONLY,
                exec: false,
            };
            let path = PathBuf::from(<OsString as std::os::unix::ffi::OsStringExt>::from_vec(
                path.into_bytes(),
            ));
            let tty = rustix::termios::isatty(fd);
            match out.iter_mut().find(|i| i.path == path) {
                Some(i) => i.access = i.access | access,
                None => out.push(Inherited { path, access, tty }),
            }
        }
        out
    }

    /// The profile a run of `plan` from this process applies: its policy (plus, in coverage
    /// builds, the profile directory), the standard descriptors as they are now, the proxy
    /// and the working directory.
    fn enforced(plan: &Plan) -> Profile {
        #[allow(unused_mut)]
        let mut policy = plan.policy.clone();
        #[cfg(coverage)]
        if let Some(dir) = crate::coverage_dir()
            && let Ok(dir) = std::fs::canonicalize(dir)
        {
            policy.add(Grant {
                path: dir,
                access: Access::RW,
                origin: Origin::Runtime,
                create: false,
                dir: false,
            });
        }
        let extras = Extras {
            inherited: inherited(),
            proxy_port: plan.proxy_port,
            cwd: plan.cwd.clone(),
            lint_tag: plan.lint_tag.clone(),
            member: plan.member.clone(),
        };
        profile(&policy, &extras)
    }

    /// Applies `profile` to this process: from the cache in `cache` when it holds it,
    /// otherwise compiled and kept there first (applying closes the protected directory to
    /// this process). Whatever goes wrong with the cache, the profile is compiled and applied
    /// as without one (`sys::apply`), so the cache can cost the speed-up, never the sandbox.
    fn enforce(
        profile: &Profile,
        cache: Option<&Path>,
        warn: &mut dyn FnMut(&str),
    ) -> Result<(), String> {
        let Some(dir) = cache else {
            return sys::apply(profile);
        };
        let Some(key) = cache::Key::here(profile) else {
            return sys::apply(profile);
        };
        if let Some(bytecode) = cache::read(dir, &key) {
            cache::touch(dir, &key);
            if sys::apply_compiled(&bytecode).is_ok() {
                return Ok(());
            }
        }
        let Ok(bytecode) = sys::compile(profile) else {
            return sys::apply(profile);
        };
        if let Err(e) = cache::write(dir, &key, &bytecode) {
            warn(&format!(
                "can't keep the compiled profile in {} ({e}); set CANT_PROFILE_CACHE=0 to stop \
                 trying",
                dir.display()
            ));
        }
        sys::apply_compiled(&bytecode).or_else(|_| sys::apply(profile))
    }

    /// `--explain`: whether a run of `plan` from here would find its profile cached (`None`:
    /// the cache is off).
    pub fn cached(plan: &Plan) -> Option<bool> {
        let dir = plan.profile_cache.as_deref()?;
        let profile = enforced(plan);
        Some(cache::Key::here(&profile).is_some_and(|k| cache::has(dir, &k)))
    }

    pub fn exec(plan: Plan, warn: &mut dyn FnMut(&str)) -> LaunchError {
        let sandboxed = sys::already_sandboxed();
        // An allow list is enforced by the profile allowing only the proxy's port: without
        // one, refuse (inside a cant's sandbox, that sandbox applies instead).
        if !sandboxed
            && plan.policy.network
            && plan.policy.net_allow.is_some()
            && plan.proxy_port.is_none()
        {
            return LaunchError::NoProxy {
                cant: plan.cant.clone(),
            };
        }
        for g in plan.policy.grants.iter().filter(|g| g.create) {
            let made = if g.dir {
                crate::pending::create_dir(&g.path)
            } else {
                crate::pending::create_file(&g.path)
            };
            if let Err(e) = made {
                return e;
            }
        }
        if sandboxed {
            if !plan.nested {
                return LaunchError::ForeignSandbox {
                    cant: plan.cant.clone(),
                };
            }
            // Seatbelt doesn't stack: the enclosing cant's sandbox stays, and bounds this one.
            warn(&format!(
                "on macOS a cant run by a cant keeps the enclosing cant's sandbox: {} gets what \
                 that cant may do, not narrowed to its own label",
                plan.cant
            ));
        } else if let Err(why) = enforce(&enforced(&plan), plan.profile_cache.as_deref(), warn) {
            return LaunchError::Sandbox {
                cant: plan.cant.clone(),
                why,
            };
        }
        crate::flush_coverage();
        let source = Command::new(&plan.program)
            .arg0(&plan.argv0)
            .args(&plan.args)
            .env_clear()
            .envs(plan.env.iter().map(|(k, v)| (k, v)))
            .exec();
        LaunchError::Exec {
            program: plan.program.clone(),
            source,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_macos_version_is_read_and_supported() {
            let v = macos_version().expect("version");
            assert!(major(&v).expect("major") >= MIN_MACOS, "{v}");
            assert_eq!(major("14.7.1"), Some(14));
            assert_eq!(major("x"), None);
            assert_eq!(probe(), (Some(v), Ok(())));
            assert_eq!(verdict(Some("14.0"), false), Ok(()));
            assert!(
                verdict(Some("13.6.1"), false)
                    .expect_err("old")
                    .contains("macOS 14")
            );
            assert!(
                verdict(Some("15.1"), true)
                    .expect_err("inside")
                    .contains("already")
            );
            assert!(
                verdict(None, false)
                    .expect_err("unknown")
                    .contains("version")
            );
        }

        #[test]
        fn an_allow_list_without_its_proxy_never_runs() {
            let mut policy = Policy {
                network: true,
                net_allow: Some(Vec::new()),
                ..Policy::default()
            };
            policy.grants.push(Grant {
                path: PathBuf::from("/usr/bin/true"),
                access: Access::RX,
                origin: Origin::Runtime,
                create: false,
                dir: false,
            });
            let plan = Plan {
                cant: "web".into(),
                program: PathBuf::from("/usr/bin/true"),
                entrypoint: PathBuf::from("/usr/bin/true"),
                argv0: "true".into(),
                args: Vec::new(),
                env: Vec::new(),
                effective: policy.clone(),
                policy,
                nested: false,
                missing_libs: Vec::new(),
                proxy_port: None,
                nest_ports: Vec::new(),
                endpoint_ports: Vec::new(),
                hosts_file: None,
                host_exec: Vec::new(),
                readonly: Vec::new(),
                readonly_lock: false,
                start: crate::Start::Planned,
                cwd: None,
                profile_cache: None,
                lint_tag: None,
                member: None,
            };
            // Refused before anything is applied (the test process stays unsandboxed).
            let e = exec(plan, &mut |_| {});
            assert!(
                matches!(&e, LaunchError::NoProxy { cant } if cant == "web"),
                "{e:?}"
            );
            assert!(e.to_string().contains("run it with cant run"), "{e}");
            assert!(!sys::already_sandboxed());
        }

        #[test]
        fn a_nested_cant_keeps_the_enclosing_proxy() {
            let mut env: Vec<(OsString, OsString)> = vec![
                ("HTTPS_PROXY".into(), "http://mine".into()),
                ("TERM".into(), "xterm".into()),
            ];
            let outer = vec![
                ("HTTPS_PROXY".into(), "http://127.0.0.1:41001".into()),
                ("NO_PROXY".into(), "localhost".into()),
                ("SECRET".into(), "x".into()),
            ];
            keep_enclosing_proxy(&mut env, outer.into_iter());
            let get = |k: &str| {
                env.iter()
                    .filter(|(e, _)| e == k)
                    .map(|(_, v)| v.to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
            };
            assert_eq!(get("HTTPS_PROXY"), ["http://127.0.0.1:41001"]);
            assert_eq!(get("NO_PROXY"), ["localhost"]);
            assert_eq!(get("TERM"), ["xterm"]);
            assert!(get("SECRET").is_empty(), "only proxy variables");
        }

        #[test]
        fn a_symlink_is_granted_with_its_target() {
            let mut p = Policy::default();
            add_existing(&mut p, Path::new("/etc/localtime"), Access::R);
            let paths: Vec<&Path> = p.grants.iter().map(|g| g.path.as_path()).collect();
            assert!(
                paths.contains(&Path::new("/private/etc/localtime")),
                "{paths:?}"
            );
            assert!(
                paths
                    .iter()
                    .any(|p| p.starts_with("/private/var/db/timezone")),
                "{paths:?}"
            );
            let before = p.grants.len();
            add_existing(&mut p, Path::new("/no/such/file"), Access::R);
            add_existing(&mut p, Path::new("/usr/lib"), Access::R);
            assert_eq!(
                p.grants.len(),
                before + 1,
                "a missing path adds nothing, a real one itself"
            );
        }
    }
}
