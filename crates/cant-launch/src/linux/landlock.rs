//! Landlock: deny-by-default filesystem (and TCP) access, then allow the policy's grants.

use std::os::unix::fs::FileTypeExt;

use cant_policy::{Access, Policy};
use landlock::{
    ABI, Access as _, AccessFs, AccessNet, BitFlags, LandlockStatus, NetPort, PathBeneath, Ruleset,
    RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope,
};

use crate::LaunchError;

/// Opens `path` with `O_PATH`, for use as the parent of a Landlock rule.
///
/// We don't use `landlock::PathFd`: it opens through `std::fs::OpenOptions`, and on musl
/// targets std strips `O_PATH` from custom flags (musl's `O_ACCMODE` includes `O_SEARCH`,
/// which equals `O_PATH`). The path is then opened for real: `/dev/tty` without a controlling
/// terminal fails with `ENXIO`, a FIFO blocks, an execute-only file fails. rustix issues the
/// `open` system call directly, so `O_PATH` is kept on every libc.
fn path_fd(path: &std::path::Path) -> std::io::Result<rustix::fd::OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    rustix::fs::open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).map_err(Into::into)
}

/// The newest Landlock ABI this build knows. Rights from newer ABIs than the running kernel
/// supports are dropped (best effort); [`MIN_ABI`] is enforced separately.
const TARGET_ABI: ABI = ABI::V9;

/// Below ABI 3, `truncate(2)` is not controlled, so a read-only grant would not stop a cant
/// from emptying a file. We refuse to run rather than pretend.
pub const MIN_ABI: i32 = 3;

/// What the kernel actually enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Enforced {
    /// The Landlock ABI used (the kernel's, capped at what this build knows).
    pub abi: i32,
    /// Whether every requested right was enforced.
    pub fully: bool,
}

fn abi_number(status: LandlockStatus) -> Option<i32> {
    match status {
        LandlockStatus::Available { effective_abi, .. } => Some(effective_abi as i32),
        LandlockStatus::NotEnabled | LandlockStatus::NotImplemented => None,
    }
}

fn err(context: &str, e: impl std::fmt::Display) -> LaunchError {
    LaunchError::Landlock(format!("{context}: {e}"))
}

/// Maps coarse rights onto Landlock rights for one path.
fn landlock_access(access: Access, is_dir: bool, is_char_device: bool) -> BitFlags<AccessFs> {
    let mut a = BitFlags::<AccessFs>::EMPTY;
    if access.read {
        a |= AccessFs::ReadFile;
        if is_dir {
            a |= AccessFs::ReadDir;
        }
    }
    if access.write {
        a |= AccessFs::WriteFile | AccessFs::Truncate;
        if is_dir {
            a |= AccessFs::RemoveFile
                | AccessFs::RemoveDir
                | AccessFs::MakeReg
                | AccessFs::MakeDir
                | AccessFs::MakeSym
                | AccessFs::MakeFifo
                | AccessFs::MakeSock
                | AccessFs::Refer;
        }
    }
    if access.exec {
        a |= AccessFs::Execute;
    }
    if is_char_device && (access.read || access.write) {
        a |= AccessFs::IoctlDev;
    }
    a
}

/// The TCP ports a cant may connect to, or `None` for any: the proxy's, in its own network
/// namespace (nothing else is reachable there anyway), and `nest`, those reserved for the
/// proxies of cants nested inside it; the allow list's where hosts can't be enforced
/// (Phase 6.2); any for `network = true`.
fn connect_ports(policy: &Policy, proxy: Option<u16>, nest: &[u16]) -> Option<Vec<u16>> {
    if !policy.network {
        return None;
    }
    match proxy {
        // Behind the proxy: its port, the loopback ports forwarded inside the namespace, and
        // the nested cants' proxies.
        Some(port) if policy.net_allow.is_some() => {
            let mut ports = vec![port];
            ports.extend(policy.loopback_ports());
            ports.extend(nest);
            ports.sort_unstable();
            ports.dedup();
            Some(ports)
        }
        _ => policy.allowed_ports(),
    }
}

/// Restricts the calling process to `policy`. Irreversible; inherited across `exec`.
pub fn restrict(
    policy: &Policy,
    proxy: Option<u16>,
    nest: &[u16],
) -> Result<Enforced, LaunchError> {
    let mut ruleset = Ruleset::default()
        .handle_access(AccessFs::from_all(TARGET_ABI))
        .map_err(|e| err("filesystem rights", e))?;
    // An allow list: TCP connects only to its ports, until hosts are enforced (Phase 6.4).
    // Binding stays free (a program may listen, e.g. for an OAuth callback). Below ABI 4
    // the kernel has no network rules and this is dropped (best effort), which `--explain`
    // and the launcher report.
    let ports = connect_ports(policy, proxy, nest);
    if !policy.network {
        ruleset = ruleset
            .handle_access(AccessNet::from_all(TARGET_ABI))
            .map_err(|e| err("network rights", e))?;
    } else if ports.is_some() {
        ruleset = ruleset
            .handle_access(AccessNet::ConnectTcp)
            .map_err(|e| err("network rights", e))?;
    }
    let mut scopes: BitFlags<Scope> = Scope::Signal.into();
    if !policy.unix_sockets {
        scopes |= Scope::AbstractUnixSocket;
    }
    let mut created = ruleset
        .scope(scopes)
        .map_err(|e| err("scopes", e))?
        .create()
        .map_err(|e| err("create ruleset", e))?;

    for grant in &policy.grants {
        let meta = std::fs::metadata(&grant.path)
            .map_err(|e| err(&format!("grant {}", grant.path.display()), e))?;
        let access = landlock_access(
            grant.access,
            meta.is_dir(),
            meta.file_type().is_char_device(),
        );
        if access.is_empty() {
            continue;
        }
        let fd =
            path_fd(&grant.path).map_err(|e| err(&format!("open {}", grant.path.display()), e))?;
        created = created
            .add_rule(PathBeneath::new(fd, access))
            .map_err(|e| err(&format!("rule for {}", grant.path.display()), e))?;
    }
    for port in ports.iter().flatten() {
        created = created
            .add_rule(NetPort::new(*port, AccessNet::ConnectTcp))
            .map_err(|e| err(&format!("rule for TCP port {port}"), e))?;
    }
    // Coverage builds only: the profile directory stays writable, for `flush_coverage`.
    #[cfg(coverage)]
    if let Some(dir) = crate::coverage_dir()
        && let Ok(fd) = path_fd(&dir)
    {
        created = created
            .add_rule(PathBeneath::new(fd, AccessFs::from_all(TARGET_ABI)))
            .map_err(|e| err("coverage profile directory", e))?;
    }
    if policy.unix_sockets {
        // ABI 9+: connecting to pathname Unix sockets is a filesystem right.
        let fd = path_fd(std::path::Path::new("/")).map_err(|e| err("open /", e))?;
        created = created
            .add_rule(PathBeneath::new(fd, AccessFs::ResolveUnix))
            .map_err(|e| err("unix socket rule", e))?;
    }

    let status = created
        .restrict_self()
        .map_err(|e| err("restrict_self", e))?;
    let fully = status.ruleset == RulesetStatus::FullyEnforced;
    let abi = enforced_abi(&status.ruleset, abi_number(status.landlock))?;
    Ok(Enforced { abi, fully })
}

/// The ABI a ruleset was enforced with, or why that isn't enough to run a cant.
fn enforced_abi(ruleset: &RulesetStatus, abi: Option<i32>) -> Result<i32, LaunchError> {
    match (ruleset, abi) {
        (RulesetStatus::NotEnforced, _) | (_, None) => Err(LaunchError::LandlockUnavailable),
        (_, Some(abi)) if abi < MIN_ABI => Err(LaunchError::LandlockTooOld { abi }),
        (_, Some(abi)) => Ok(abi),
    }
}

/// Reports the kernel's Landlock ABI by applying a no-op ruleset to the calling process
/// (it handles only `Execute` and then allows it everywhere). The `landlock` crate has no
/// other public way to ask. Call this only from a short-lived process, and after anything that
/// must still mount (a Landlock-restricted process and its children can't).
/// Whether the kernel has Landlock's TCP rules (ABI 4 or later), found by creating a ruleset
/// that requires them, which restricts nothing ([`probe_abi`] restricts the caller, adding a
/// Landlock layer: a nested cant that must stay unrestricted until it starts the program asks
/// this instead).
pub fn has_tcp_rules() -> bool {
    use landlock::{CompatLevel, Compatible as _};
    Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessNet::ConnectTcp)
        .and_then(|r| r.create())
        .is_ok()
}

pub fn probe_abi() -> Option<i32> {
    let ruleset = Ruleset::default()
        .handle_access(AccessFs::Execute)
        .ok()?
        .create()
        .ok()?;
    let fd = path_fd(std::path::Path::new("/")).ok()?;
    let status = ruleset
        .add_rule(PathBeneath::new(fd, AccessFs::Execute))
        .ok()?
        .restrict_self()
        .ok()?;
    abi_number(status.landlock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_rules_are_found_without_restricting() {
        // Agrees with the ABI probe, and this process can still read what it could.
        let tcp = has_tcp_rules();
        assert!(std::fs::read("/proc/self/status").is_ok());
        assert_eq!(tcp, probe_abi().is_some_and(|a| a >= 4));
    }

    #[test]
    fn a_kernel_without_landlock_has_no_abi() {
        assert_eq!(abi_number(LandlockStatus::NotEnabled), None);
        assert_eq!(abi_number(LandlockStatus::NotImplemented), None);
    }

    #[test]
    fn which_tcp_ports_a_cant_may_connect_to() {
        let entry = |e: &str| cant_manifest::net::HostPort::parse(e).expect("entry");
        let list = Policy {
            network: true,
            net_allow: Some(vec![entry("a.com"), entry("b.com:8443")]),
            ..Policy::default()
        };
        assert_eq!(
            connect_ports(&list, Some(41000), &[]),
            Some(vec![41000]),
            "the proxy only"
        );
        assert_eq!(
            connect_ports(&list, None, &[]),
            Some(vec![443, 8443]),
            "the list's ports"
        );
        // Loopback hosts the user added are forwarded (or refused, without --allow-loopback)
        // inside the namespace: their ports too.
        let user = |h: &str| cant_policy::UserHostGrant {
            host: cant_manifest::net::UserHost::parse(h).expect("host"),
            from: "--allow-host".into(),
            direct: false,
        };
        let mut lo = Policy {
            net_user: vec![
                user("localhost:3000"),
                user("[::1]:3000"),
                user("10.0.0.5:6443"),
            ],
            ..list.clone()
        };
        assert_eq!(
            connect_ports(&lo, Some(41000), &[]),
            Some(vec![3000, 41000])
        );
        // And the ports reserved for nested cants' proxies, sorted in.
        assert_eq!(
            connect_ports(&lo, Some(41000), &[41002, 41001]),
            Some(vec![3000, 41000, 41001, 41002])
        );
        assert_eq!(
            connect_ports(&lo, None, &[41001]),
            Some(vec![443, 3000, 6443, 8443]),
            "no proxy: the list's ports, none reserved"
        );
        lo.net_user.clear();
        assert_eq!(connect_ports(&lo, Some(41000), &[]), Some(vec![41000]));
        let any = Policy {
            network: true,
            ..Policy::default()
        };
        assert_eq!(
            connect_ports(&any, Some(41000), &[]),
            None,
            "no list: any port"
        );
        assert_eq!(
            connect_ports(&Policy::default(), Some(41000), &[]),
            None,
            "no network"
        );
    }

    #[test]
    fn path_fd_does_not_open_the_file() {
        // With O_PATH, opening /dev/tty succeeds even without a controlling terminal, and a
        // FIFO does not block.
        assert!(path_fd(std::path::Path::new("/dev/tty")).is_ok());
        let dir = tempfile::tempdir().expect("tempdir");
        let fifo = dir.path().join("fifo");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .expect("mkfifo");
        assert!(path_fd(&fifo).is_ok());
    }

    #[test]
    fn access_mapping() {
        let f = landlock_access(Access::R, false, false);
        assert_eq!(f, AccessFs::ReadFile);
        let d = landlock_access(Access::RW, true, false);
        assert!(d.contains(AccessFs::ReadDir | AccessFs::MakeReg | AccessFs::Refer));
        assert!(!d.contains(AccessFs::MakeChar), "never device creation");
        assert!(!d.contains(AccessFs::Execute));
        let x = landlock_access(Access::RX, false, false);
        assert_eq!(x, AccessFs::ReadFile | AccessFs::Execute);
        let tty = landlock_access(Access::RW, false, true);
        assert!(tty.contains(AccessFs::IoctlDev));
        assert!(!landlock_access(Access::RW, false, false).contains(AccessFs::IoctlDev));
    }

    #[test]
    fn a_grant_that_is_gone_fails_before_anything_is_restricted() {
        use cant_policy::{Grant, Origin};
        let grant = |path: &str, access| Grant {
            path: path.into(),
            access,
            origin: Origin::Runtime,
            create: false,
            dir: false,
        };
        let policy = Policy {
            grants: vec![
                grant("/", Access::NONE), // no rights: no rule
                grant("/nonexistent/cant-test", Access::R),
            ],
            ..Policy::default()
        };
        match restrict(&policy, None, &[]) {
            Err(LaunchError::Landlock(why)) => {
                assert!(why.starts_with("grant /nonexistent/cant-test: "), "{why}");
            }
            other => panic!("expected the missing grant: {other:?}"),
        }
    }

    #[test]
    fn a_ruleset_needs_landlock_enforcing_it_at_abi_3_or_later() {
        let partly = RulesetStatus::PartiallyEnforced;
        assert!(matches!(
            enforced_abi(&RulesetStatus::NotEnforced, Some(6)),
            Err(LaunchError::LandlockUnavailable)
        ));
        assert!(matches!(
            enforced_abi(&partly, None),
            Err(LaunchError::LandlockUnavailable)
        ));
        assert!(matches!(
            enforced_abi(&partly, Some(2)),
            Err(LaunchError::LandlockTooOld { abi: 2 })
        ));
        assert!(matches!(enforced_abi(&partly, Some(3)), Ok(3)));
        assert!(matches!(
            enforced_abi(&RulesetStatus::FullyEnforced, Some(6)),
            Ok(6)
        ));
    }
}
