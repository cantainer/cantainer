//! Sandbox setup and exec for Cantainer.
//!
//! [`plan`] completes a policy with what the executable needs to start (its ELF interpreter,
//! shared libraries and a small runtime base), filters the environment and builds argv.
//! [`exec`] then makes the kernel enforce the plan and replaces the current process with the
//! program:
//!
//! 1. create writable command-line files that do not exist yet (so they have an inode),
//! 2. Landlock: deny by default, allow each grant (also sets `no_new_privs`),
//! 3. seccomp: baseline deny list plus the socket families the policy does not allow,
//! 4. `execve`.
//!
//! There is no supervisor process: exit status, signals and the terminal belong to the
//! program, exactly as if it had been run directly. Restrictions are inherited by everything
//! it starts and cannot be lifted.
//!
//! Linux, and macOS on Apple silicon (14 and later), where a Seatbelt profile takes the place of
//! Landlock and seccomp ([`darwin`]). On other systems every entry point returns
//! [`LaunchError::Unsupported`], so the workspace still builds there.

// No unsafe code, except (1) in coverage builds (`cargo llvm-cov` sets `cfg(coverage)`), where
// `flush_coverage` calls the profiler runtime, and (2) on macOS, where `darwin::sys` calls
// libsystem_sandbox (CLAUDE.md, "Hard constraints"). Everywhere else unsafe code is forbidden.
#![cfg_attr(not(any(coverage, target_os = "macos")), forbid(unsafe_code))]
#![cfg_attr(any(coverage, target_os = "macos"), deny(unsafe_code))]

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use cant_policy::Policy;

#[cfg(target_os = "linux")]
mod linux;

pub mod darwin;
pub mod elf;
pub mod macho;
pub mod netns;
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
mod pending;
pub mod readonly;

pub use elf::{
    ElfError, Resolved, in_merged_usr, resolve as resolve_libraries,
    resolve_in as resolve_libraries_in,
};
#[cfg(target_os = "linux")]
pub use linux::landlock::MIN_ABI;

/// Name of the environment variable carrying the effective policy into a cant, so that a
/// nested `cant` can explain and pre-check attenuation. It is informational: the kernel
/// enforces the real restrictions, and a forged value cannot widen them.
pub const POLICY_ENV: &str = "CANT_POLICY";

/// Linux: how a cant behind a filtering proxy tells the cants nested inside it where to chain:
/// `PROXY N1 N2 ...`, its own proxy's port, then the loopback ports reserved for deeper
/// levels ([`Plan::nest_ports`]). Informational like [`POLICY_ENV`]: a forged value can only
/// name a port the enclosing cant's Landlock rules don't allow, which then reaches nothing.
pub const NEST_PORTS_ENV: &str = "CANT_NEST_PORTS";

/// Parses [`NEST_PORTS_ENV`]: the enclosing proxy's port and the reserved ones, or `None`
/// for anything else.
pub fn parse_nest_ports(value: &str) -> Option<(u16, Vec<u16>)> {
    let mut ports = value
        .split(' ')
        .map(|p| p.parse::<u16>().ok().filter(|&p| p != 0));
    let proxy = ports.next()??;
    let rest = ports.collect::<Option<Vec<u16>>>()?;
    Some((proxy, rest))
}

/// Variables no cant receives, whatever its manifest passes: the registry credentials `cant`
/// pulls with (`CANT_REGISTRY_USER`, `CANT_REGISTRY_TOKEN`).
pub const WITHHELD_ENV_PREFIX: &str = "CANT_REGISTRY_";

/// macOS: the supervised run's member path, from its supervisor to the `cant` it starts again
/// ([`Plan::member`]). Never passed on to the program.
pub const MEMBER_ENV: &str = "CANT_MEMBER";

/// Files every program may need to read: the loader cache, locale, time zone, terminfo, the CA
/// trust store and a few devices.
pub const RUNTIME_READ: &[&str] = &[
    "/etc/ld.so.cache",
    "/etc/ld.so.preload",
    "/etc/localtime",
    "/usr/share/zoneinfo",
    "/usr/lib/locale",
    "/usr/share/locale",
    "/etc/locale.alias",
    "/usr/share/terminfo",
    "/usr/lib/terminfo",
    "/lib/terminfo",
    "/etc/terminfo",
    // NixOS, whose glibc reads its locales here.
    "/etc/zoneinfo",
    "/run/current-system/sw/lib/locale/locale-archive",
    // The host's public CA trust store, for TLS (Debian/Ubuntu, Fedora/RHEL, Alpine, openSUSE).
    // Only these: never `/etc/ssl` or `/etc/pki` as a whole, which hold `private/` key
    // directories. Symlinked entries resolve into the directories listed after them.
    "/etc/ssl/certs",
    "/etc/ssl/cert.pem",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/certs",
    "/etc/pki/ca-trust/extracted",
    "/usr/share/ca-certificates",
    "/var/lib/ca-certificates",
    // Certificate revocation data, which OpenSSL checks on Ubuntu 26.04 (upki, from rustls):
    // its configuration and the public revocation filters it downloads. Without them every
    // certificate fails to verify.
    "/etc/upki",
    "/var/cache/upki",
    "/dev/zero",
    "/dev/urandom",
    "/dev/random",
];

/// The CA bundle by its own name, for NixOS, where it's a link out of the directories in
/// [`RUNTIME_READ`] (to a package in `/nix/store`). Elsewhere they already cover it.
#[cfg(target_os = "linux")]
pub const CA_BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/ssl/certs/ca-bundle.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
];

/// The terminal descriptions of this system.
#[cfg(target_os = "linux")]
pub const TERMINFO: &str = "/etc/terminfo";

/// The description of the terminal `term` in `dir`: `x/xterm`. On NixOS it's a link to a file
/// in another package. `None` for a name that isn't a plain file name.
#[cfg(target_os = "linux")]
pub fn terminfo_entry(dir: &Path, term: &str) -> Option<PathBuf> {
    let first = term.chars().next()?;
    if !first.is_ascii_alphanumeric() || term.contains('/') {
        return None;
    }
    let entry = std::fs::canonicalize(dir.join(first.to_string()).join(term)).ok()?;
    entry.is_file().then_some(entry)
}

/// The terminal descriptions beside a library `lib` (canonical) that is in Nix's `store`: Nix's
/// ncurses reads the ones in its own package.
#[cfg(target_os = "linux")]
pub fn terminfo_beside(store: &Path, lib: &Path) -> Option<PathBuf> {
    let package = lib.strip_prefix(store).ok()?.components().next()?;
    let package = store.join(package);
    let dir = std::fs::canonicalize(package.join("share/terminfo")).ok()?;
    dir.starts_with(&package).then_some(dir)
}

/// Where the kernel lists the CPUs.
pub const CPU_DIR: &str = "/sys/devices/system/cpu";
/// The files in [`CPU_DIR`] every cant may read (see [`cpu_facts`]).
pub const CPU_FILES: &[&str] = &["online", "possible", "present"];

/// The CPU facts every cant may read: the CPU count (`online`, `possible`, `present`) and each
/// CPU's `topology` directory, found in `dir` ([`CPU_DIR`]) at launch, so a program picks as
/// many threads inside a cant as outside. Only these: the rest of the directory (caches,
/// frequencies, vulnerabilities), `/proc/stat` (a keystroke-timing side channel) and
/// `/proc/cpuinfo` stay closed. glibc counts CPUs from `online` and `possible`, without
/// listing the directory. CPUs hot-plugged later aren't in the list.
pub fn cpu_facts(dir: &Path) -> Vec<PathBuf> {
    let mut cpus: Vec<(u32, PathBuf)> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let n = name.to_str()?.strip_prefix("cpu")?;
            if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some((n.parse().ok()?, e.path().join("topology")))
        })
        .collect();
    cpus.sort();
    CPU_FILES
        .iter()
        .map(|f| dir.join(f))
        .chain(cpus.into_iter().map(|(_, p)| p))
        .collect()
}

/// What name resolution reads, granted (read-only) to every cant with `network = true`:
/// without them a program may reach the network but can't look up a host name. They hold no
/// secrets. A symlinked `/etc/resolv.conf` (systemd-resolved) resolves to its target.
pub const NETWORK_READ: &[&str] = &[
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/host.conf",
    "/etc/gai.conf",
];

/// Devices every program may read and write.
pub const RUNTIME_READ_WRITE: &[&str] = &["/dev/null", "/dev/full", "/dev/tty"];

/// The system's dynamic loaders. A cant that may execute files in a directory (cargo's build
/// scripts in `$CWD`) gets these, because the kernel needs execute access to a program's
/// loader to start it, and `cant` can't know in advance which files will run. Programs whose
/// libraries `cant` resolves get their own loader anyway.
pub const DYNAMIC_LOADERS: &[&str] = &[
    "/lib64/ld-linux-x86-64.so.2",
    "/lib/ld-linux-aarch64.so.1",
    "/lib/ld-linux-riscv64-lp64d.so.1",
    "/lib/ld-musl-x86_64.so.1",
    "/lib/ld-musl-aarch64.so.1",
    "/lib/ld-musl-riscv64.so.1",
];

/// How to start a can's program: through the can's own ELF loader, with the can's own
/// libraries, and nothing resolved from the host.
#[derive(Debug, Clone)]
pub struct CanStart {
    /// The can's root directory: `exec` targets outside it are programs of this machine
    /// ([`Plan::host_exec`]).
    pub root: PathBuf,
    /// The bundled loader (`<root>/lib64/ld-linux-x86-64.so.2`); `None` for a static program.
    pub loader: Option<PathBuf>,
    /// Directories searched for shared libraries, in order.
    pub library_path: Vec<PathBuf>,
    /// Whether a user namespace can be made here, as predicted from `/proc`
    /// ([`netns::predict_userns`]), with what would fix it: a dynamic can's program then
    /// starts itself, with the can's loader as its interpreter ([`Start::Direct`]).
    pub userns: Result<(), String>,
}

/// Why a can that runs programs of this machine ([`Plan::host_exec`]) starts through its
/// loader: the mount that starts it directly would give them the can's loader.
pub fn host_exec_reason(host_exec: &[PathBuf]) -> String {
    let mut names: Vec<String> = Vec::new();
    for path in host_exec {
        let name = path.file_name().map_or_else(
            || path.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        if !names.contains(&name) {
            names.push(name);
        }
    }
    format!(
        "it runs programs of this machine ({}), which start with this machine's loader",
        names.join(", ")
    )
}

/// How a dynamic can's program starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Start {
    /// `Plan::program` with `Plan::args`: the program itself, or a can's loader with the
    /// program as its argument (`/proc/self/exe` is then the loader).
    Planned,
    /// The can's program itself, so `/proc/self/exe` is the program: in a private mount
    /// namespace, the can's `loader` is bound over the program's interpreter path `interp`
    /// (and an empty file over `/etc/ld.so.cache`), libraries come from `library_path`. If no
    /// user namespace can be made at all, the launch falls back to `Plan::program`/`args`
    /// (the loader launch), unless the can needs its own `/proc/self/exe`.
    Direct {
        loader: PathBuf,
        interp: PathBuf,
        program: PathBuf,
        args: Vec<OsString>,
        library_path: OsString,
        own_exe: bool,
    },
}

/// Everything needed to start a cant.
#[derive(Debug, Clone)]
pub struct Plan {
    /// Cant name, for messages.
    pub cant: String,
    /// Canonical path of the executable.
    pub program: PathBuf,
    /// The program the cant is about: `program` itself, except for a can, where `program` is
    /// the can's bundled loader and this is the program it starts.
    pub entrypoint: PathBuf,
    /// `argv[0]` (the program's name as found, e.g. `vim` for `/usr/bin/vim.basic`).
    pub argv0: OsString,
    /// Arguments after `argv[0]`: the manifest's fixed arguments, then the user's.
    pub args: Vec<OsString>,
    /// The complete environment of the program.
    pub env: Vec<(OsString, OsString)>,
    /// The policy to enforce (this cant's own layer).
    pub policy: Policy,
    /// The policy in effect after attenuation by an enclosing cant (equal to `policy` when
    /// `cant` is not itself running inside a cant).
    pub effective: Policy,
    /// Whether an enclosing cant's policy was found.
    pub nested: bool,
    /// Shared libraries that could not be found (the loader will report them if needed).
    pub missing_libs: Vec<String>,
    /// The loopback port of the filtering proxy, for a cant with an allow list (see
    /// [`Plan::use_proxy`]): inside its own network namespace on Linux, on this machine's
    /// loopback on macOS, where the Seatbelt profile allows only that port.
    pub proxy_port: Option<u16>,
    /// Linux: the loopback ports reserved for cants nested inside this one, each of which
    /// runs its own filtering proxy on the first and chains through this one's
    /// ([`Plan::use_proxy_chain`], [`NEST_PORTS_ENV`]). The program may connect to them too:
    /// whatever listens there is narrower than its own proxy. Empty otherwise.
    pub nest_ports: Vec<u16>,
    /// Linux: the ports of the cant's TCP endpoints ([`Plan::use_endpoints`]), which Landlock
    /// lets it connect to on its loopback. Empty otherwise.
    pub endpoint_ports: Vec<u16>,
    /// Linux: the cant's own hosts file, bound over `/etc/hosts`, naming its TCP endpoints.
    pub hosts_file: Option<String>,
    /// Linux: a can's `exec` targets outside the can, programs of this machine, which start with
    /// this machine's loader and libraries (granted). Such a can starts through its loader,
    /// never [`Start::Direct`], whose mount would put the can's loader under them. Empty for
    /// a plain cant, whose every target is this machine's.
    pub host_exec: Vec<PathBuf>,
    /// Package-manager trees to mount read-only ([`readonly::shared_trees`]); empty for a
    /// nested cant, which stays in its enclosing cant's mounts.
    pub readonly: Vec<PathBuf>,
    /// Whether to mount them: set by the caller once it knows a user + mount namespace works
    /// here (or the cant is already in its own user namespace). Otherwise the launch warns
    /// that they stay writable.
    pub readonly_lock: bool,
    /// How the program starts (a dynamic can's: [`Start::Direct`] where it can).
    pub start: Start,
    /// macOS: the working directory (its real path), which the cant may read itself, so that
    /// `getcwd` works (Node calls it at start): it may list the names there, never read a file
    /// or anything below. `None` on Linux, where `getcwd` needs nothing, and when the working
    /// directory is a protected path or inside one (`darwin::profile::readable_cwd`).
    pub cwd: Option<PathBuf>,
    /// macOS: the compiled-profile cache's directory (`<data>/cantainer/profiles`), set by
    /// the caller unless the cache is off (`CANT_PROFILE_CACHE=0`); `None` compiles every
    /// time. Always `None` on Linux. darwin::cache.
    pub profile_cache: Option<PathBuf>,
    /// macOS: `cant lint`'s tag for this run. The profile then has Seatbelt report every
    /// refusal and every use of a grant, each carrying the tag (`darwin::profile`). `None`
    /// for every other run, and always on Linux, where lint traces instead.
    pub lint_tag: Option<String>,
    /// macOS: a supervised run's member path (`darwin::profile::MEMBER_PARAM`), by which its
    /// supervisor finds the processes it left running ([`seatbelt_member`]). `None` otherwise,
    /// and always on Linux, where the supervisor is a child subreaper.
    pub member: Option<PathBuf>,
}

/// The environment a program behind the namespace's proxy gets, whatever `[env] pass` says
/// (design/NETWORK-ALLOWLIST.md §10.3: Go and Python read the upper- or lowercase variables;
/// Node's `fetch` needs `NODE_USE_ENV_PROXY`).
///
/// `NO_PROXY` keeps the namespace's own loopback direct, except with `loopback` (the user added
/// `localhost` or a loopback address): then those must reach the proxy, which allows this
/// machine's loopback with `--allow-loopback` and otherwise refuses with a hint, so `NO_PROXY`
/// is empty.
/// The variables [`proxy_environment`] sets.
pub const PROXY_VARS: &[&str] = &[
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "NO_PROXY",
    "no_proxy",
    "NODE_USE_ENV_PROXY",
];

/// The variables that send plain `http://` to a proxy, which [`Plan::use_endpoints`] removes.
pub const PLAIN_HTTP_PROXY_VARS: &[&str] = &["HTTP_PROXY", "http_proxy"];

pub fn proxy_environment(port: u16, loopback: bool) -> Vec<(OsString, OsString)> {
    let url = format!("http://127.0.0.1:{port}");
    let local = if loopback {
        ""
    } else {
        "localhost,127.0.0.1,::1"
    };
    [
        ("HTTPS_PROXY", url.as_str()),
        ("https_proxy", url.as_str()),
        ("HTTP_PROXY", url.as_str()),
        ("http_proxy", url.as_str()),
        ("NO_PROXY", local),
        ("no_proxy", local),
        ("NODE_USE_ENV_PROXY", "1"),
    ]
    .into_iter()
    .map(|(k, v)| (k.into(), v.into()))
    .collect()
}

impl Plan {
    /// Runs the program behind the proxy listening on `port` inside its network namespace:
    /// sets [`proxy_environment`] (replacing the user's values; loopback through the proxy
    /// when the user added a loopback host), and Landlock will allow TCP connects to that port
    /// only.
    pub fn use_proxy(&mut self, port: u16) {
        let vars = proxy_environment(port, self.effective.user_names_loopback());
        self.env
            .retain(|(k, _)| !vars.iter().any(|(name, _)| name == k));
        self.env.extend(vars);
        self.proxy_port = Some(port);
    }

    /// Linux: [`Plan::use_proxy`], and the program may also connect to `nest`, the ports
    /// reserved for the cants nested inside it, which learn them (and `port`, to chain
    /// through) from [`NEST_PORTS_ENV`].
    pub fn use_proxy_chain(&mut self, port: u16, nest: Vec<u16>) {
        self.use_proxy(port);
        let mut value = port.to_string();
        for p in &nest {
            value.push(' ');
            value.push_str(&p.to_string());
        }
        self.env.retain(|(k, _)| k != NEST_PORTS_ENV);
        self.env.push((NEST_PORTS_ENV.into(), value.into()));
        self.nest_ports = nest;
    }

    /// Linux: TCP endpoints for programs that don't use a proxy: `hosts` is the cant's own
    /// hosts file, naming each endpoint's address, and Landlock also allows connects to
    /// `ports`. Nothing to do without endpoints.
    ///
    /// Plain `http://` then goes through the endpoints too: `HTTP_PROXY` and `http_proxy` are
    /// removed (the user's as well as [`Plan::use_proxy`]'s). The proxy speaks only `CONNECT`,
    /// and a client that honours `HTTP_PROXY` sends an `http://` request to it as a plain
    /// request, which it refuses (405). `HTTPS_PROXY` stays: TLS goes through `CONNECT`.
    pub fn use_endpoints(&mut self, ports: Vec<u16>, hosts: String) {
        if ports.is_empty() {
            return;
        }
        self.env
            .retain(|(k, _)| !PLAIN_HTTP_PROXY_VARS.iter().any(|name| k == name));
        self.endpoint_ports = ports;
        self.hosts_file = Some(hosts);
    }
}

/// Errors from planning or launching.
#[derive(Debug, thiserror::Error)]
pub enum LaunchError {
    /// Not running on Linux, or macOS on Apple silicon.
    #[error(
        "cants run on Linux, and on macOS with Apple silicon (this is {} on {})",
        std::env::consts::OS,
        std::env::consts::ARCH
    )]
    Unsupported,
    /// macOS is older than cants support.
    #[error("this is macOS {version}; cants need macOS {min} or later")]
    MacosTooOld { version: u32, min: u32 },
    /// Already inside a macOS sandbox that isn't a cant's: another can't be added, and running
    /// without one isn't an option.
    #[error(
        "{cant} can't run here: this process is already inside a macOS sandbox cant didn't \
         make, and macOS can't add {cant}'s on top of it"
    )]
    ForeignSandbox { cant: String },
    /// macOS: a program's Mach-O file that can't be read, so its libraries can't be found.
    #[error("can't read the program's libraries: {0}")]
    Macho(String),
    /// A Linux can (it starts through its own ELF loader) on macOS.
    #[error("{cant} is a Linux can (it starts through its own loader), which can't run on macOS")]
    LinuxCan { cant: String },
    /// A cant with an allow list started without the proxy that enforces it (only `cant run`'s
    /// supervisor starts one), on macOS: it never runs unenforced.
    #[error(
        "{cant} has a network allow list, and no proxy was started for it; run it with cant run"
    )]
    NoProxy { cant: String },
    /// Applying the Seatbelt profile failed.
    #[error("can't sandbox {cant}: {why}")]
    Sandbox { cant: String, why: String },
    /// The CPU architecture has no seccomp support in this build.
    #[error("unsupported CPU architecture {0}")]
    UnsupportedArch(&'static str),
    /// The executable could not be analysed.
    #[cfg(target_os = "linux")]
    #[error(transparent)]
    Elf(#[from] ElfError),
    /// A can's library directories can't be passed to its loader.
    #[error("the can's library directories can't be passed to its loader: {0}")]
    CanLibraryPath(String),
    /// Landlock is not available.
    #[error(
        "Landlock is not available on this kernel, so cants cannot be sandboxed; refusing to run (see `cant check`)"
    )]
    LandlockUnavailable,
    /// Landlock is too old to enforce the policy faithfully.
    #[error(
        "this kernel's Landlock ABI is {abi}; at least 3 (Linux 6.2) is required; refusing to run"
    )]
    LandlockTooOld {
        /// The kernel's ABI.
        abi: i32,
    },
    /// Building or applying the Landlock ruleset failed.
    #[error("Landlock setup failed: {0}")]
    Landlock(String),
    /// Building or applying a seccomp filter failed.
    #[error("seccomp setup failed: {0}")]
    Seccomp(String),

    /// Mounting package-manager trees read-only failed after the probe said it works.
    #[error("can't mount package trees read-only: {0}")]
    ReadOnly(String),
    /// A can that needs its own `/proc/self/exe` can't have it here.
    #[error("{cant} needs its own /proc/self/exe, which it can't have here: {why}")]
    OwnExe { cant: String, why: String },
    /// The private mount namespace that starts a can's program itself failed half-way (the
    /// process can't go back to the loader launch).
    #[error("can't start {cant} with its own loader: {why}")]
    DirectStart { cant: String, why: String },
    /// The cant's hosts file for its TCP endpoints couldn't be put in place.
    #[error("can't give {cant} its TCP endpoints: {why}")]
    Endpoints { cant: String, why: String },
    /// A writable command-line file could not be created.
    #[error("cannot create {path}: {source}")]
    Create {
        /// The file.
        path: PathBuf,
        /// Cause.
        source: std::io::Error,
    },
    /// Running inside another cant that may not run this cant's program.
    #[error(
        "{cant} isn't available here: the enclosing cant may not run {shown} \
         (list `{cant}` in its capabilities.cants)"
    )]
    ParentCannotRun {
        /// Cant name.
        cant: String,
        /// The program, for display.
        shown: String,
    },
    /// The enclosing cant does not allow a file named on the command line.
    #[error("{cant} can't {verb} {shown} (not granted by the enclosing cant)")]
    ParentDenies {
        /// Cant name.
        cant: String,
        /// "read", "write" or "execute".
        verb: &'static str,
        /// The path, for display.
        shown: String,
    },
    /// The enclosing cant's policy (in `CANT_POLICY`) is malformed.
    #[error("malformed {POLICY_ENV}: {0}")]
    ParentPolicy(String),
    /// `execve` failed.
    #[error("cannot execute {program}: {source}")]
    Exec {
        /// The program.
        program: PathBuf,
        /// Cause.
        source: std::io::Error,
    },
}

/// Facts about the running kernel, for `cant check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelSupport {
    /// Landlock ABI, if Landlock is available.
    pub landlock_abi: Option<i32>,
    /// Whether this build can install seccomp filters on this architecture.
    pub seccomp_arch: bool,
    /// macOS only: the version, and whether a Seatbelt profile can be applied here.
    pub seatbelt: Option<(Option<String>, Result<(), String>)>,
}

/// Whether package-manager trees can be mounted read-only here ([`readonly`]): enters a user +
/// mount namespace and mounts a directory read-only. Changes the calling process for good, so
/// it runs in a short-lived child (`cant __probe-readonly`).
#[cfg(target_os = "linux")]
pub fn probe_readonly() -> Result<(), netns::Failure> {
    linux::readonly::probe()
}

/// No namespaces off Linux.
#[cfg(not(target_os = "linux"))]
pub fn probe_readonly() -> Result<(), netns::Failure> {
    Err(netns::Failure {
        step: netns::Step::Unshare,
        errno: 38, // ENOSYS
    })
}

/// Completes `built` into a launch plan.
///
/// `parent` is the policy of an enclosing cant (from [`POLICY_ENV`]), if any.
#[cfg(target_os = "linux")]
pub fn plan(
    manifest: &cant_manifest::Manifest,
    built: cant_policy::Built,
    user_args: &[OsString],
    parent: Option<&Policy>,
    home: &std::path::Path,
    can: Option<&CanStart>,
) -> Result<Plan, LaunchError> {
    linux::plan(manifest, built, user_args, parent, home, can)
}

/// Completes `built` into a launch plan.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub fn plan(
    manifest: &cant_manifest::Manifest,
    built: cant_policy::Built,
    user_args: &[OsString],
    parent: Option<&Policy>,
    home: &std::path::Path,
    can: Option<&CanStart>,
) -> Result<Plan, LaunchError> {
    darwin::plan(manifest, built, user_args, parent, home, can)
}

/// Completes `built` into a launch plan (unsupported on this OS).
#[cfg(not(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64"))))]
pub fn plan(
    _manifest: &cant_manifest::Manifest,
    _built: cant_policy::Built,
    _user_args: &[OsString],
    _parent: Option<&Policy>,
    _home: &std::path::Path,
    _can: Option<&CanStart>,
) -> Result<Plan, LaunchError> {
    Err(LaunchError::Unsupported)
}

/// Enforces `plan` and replaces the current process with the program.
/// Returns only on failure. `warn` receives non-fatal notices (printed by the CLI).
#[cfg(target_os = "linux")]
pub fn exec(plan: Plan, warn: &mut dyn FnMut(&str)) -> LaunchError {
    linux::exec(plan, warn)
}

/// Enforces `plan` and replaces the current process with the program.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub fn exec(plan: Plan, warn: &mut dyn FnMut(&str)) -> LaunchError {
    darwin::exec(plan, warn)
}

/// Enforces `plan` and replaces the current process (unsupported on this OS).
#[cfg(not(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64"))))]
pub fn exec(_plan: Plan, _warn: &mut dyn FnMut(&str)) -> LaunchError {
    LaunchError::Unsupported
}

/// Probes kernel support. On Linux this applies a no-op Landlock ruleset to the calling
/// process (the only way to learn the ABI through the `landlock` crate), so call it only
/// from a process that is about to exit, such as `cant check`.
#[cfg(target_os = "linux")]
pub fn probe_kernel() -> KernelSupport {
    KernelSupport {
        landlock_abi: linux::landlock::probe_abi(),
        seccomp_arch: cfg!(any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )),
        seatbelt: None,
    }
}

/// Whether this kernel has Landlock's TCP rules (ABI 4 or later), asked without restricting
/// the caller. Always false off Linux.
pub fn landlock_tcp_rules() -> bool {
    #[cfg(target_os = "linux")]
    return linux::landlock::has_tcp_rules();
    #[cfg(not(target_os = "linux"))]
    false
}

/// Probes macOS support: the version, and whether a profile can be applied.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub fn probe_kernel() -> KernelSupport {
    KernelSupport {
        landlock_abi: None,
        seccomp_arch: false,
        seatbelt: Some(darwin::probe()),
    }
}

/// Probes kernel support (nothing is supported on this OS).
#[cfg(not(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64"))))]
pub fn probe_kernel() -> KernelSupport {
    KernelSupport {
        landlock_abi: None,
        seccomp_arch: false,
        seatbelt: None,
    }
}

/// The Seatbelt profile `plan` would apply on macOS here, its parameters written in
/// (`--explain`; the standard descriptors are added when it runs).
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub fn seatbelt_profile(plan: &Plan) -> String {
    let extras = darwin::profile::Extras {
        proxy_port: plan.proxy_port,
        cwd: plan.cwd.clone(),
        ..darwin::profile::Extras::default()
    };
    darwin::profile::profile(&plan.policy, &extras).expanded()
}

/// macOS: whether process `pid` belongs to the supervised run whose profile allows reading
/// `member` (and not `other`): see `darwin::sys::in_sandbox_of`.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub fn seatbelt_member(pid: i32, member: &std::path::Path, other: &std::path::Path) -> bool {
    darwin::sys::in_sandbox_of(pid, member, other)
}

/// macOS: `cant lint`'s marker. Applies [`darwin::profile::marker`] to this process and
/// replaces it with `/bin/cat MARKER`, whose refusal Seatbelt reports carrying `tag`: lint
/// knows its reports start (or end) there. Seatbelt reports nothing for the process that
/// applied a profile until it executes a program (checked on macOS 27), hence `cat`, as a
/// cant's own setup goes unreported until its program starts. Returns only on failure.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub fn seatbelt_mark(tag: &str, marker: &std::path::Path) -> String {
    use std::os::unix::process::CommandExt as _;
    if let Err(e) = darwin::sys::apply(&darwin::profile::marker(tag, marker)) {
        return e;
    }
    let e = std::process::Command::new("/bin/cat").arg(marker).exec();
    format!("can't run /bin/cat: {e}")
}

/// macOS, `--explain`: whether a run of `plan` from here, with these standard descriptors,
/// would find its compiled profile cached. `None` when the cache is off.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub fn compiled_profile_cached(plan: &Plan) -> Option<bool> {
    darwin::cached(plan)
}

/// Refuses, with a clear message, when an enclosing cant may not run `program`.
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) fn parent_may_run(
    manifest: &cant_manifest::Manifest,
    parent: Option<&Policy>,
    program: &Path,
    home: &Path,
) -> Result<(), LaunchError> {
    if let Some(parent) = parent
        && !parent.access_at(program).contains(cant_policy::Access::RX)
    {
        return Err(LaunchError::ParentCannotRun {
            cant: manifest.name.clone(),
            shown: cant_policy::display_path(program, home),
        });
    }
    Ok(())
}

/// The policy in effect inside an enclosing cant: `intersect(parent, policy)`. Refuses early,
/// with a clear message, when the enclosing cant may not run the program or doesn't allow a
/// file the user named; everything else is left to the kernel (and `--explain`).
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) fn attenuate(
    manifest: &cant_manifest::Manifest,
    parent: Option<&Policy>,
    program: &Path,
    policy: &Policy,
    home: &Path,
) -> Result<Policy, LaunchError> {
    parent_may_run(manifest, parent, program, home)?;
    let Some(parent) = parent else {
        return Ok(policy.clone());
    };
    if let Some(g) = cant_policy::not_permitted_by(parent, policy)
        .into_iter()
        .find(|g| matches!(g.origin, cant_policy::Origin::Argument { .. }))
    {
        return Err(LaunchError::ParentDenies {
            cant: manifest.name.clone(),
            verb: g.access.verb(),
            shown: cant_policy::display_path(&g.path, home),
        });
    }
    Ok(cant_policy::intersect(parent, policy))
}

/// The program's environment: what the policy passes from ours (never [`POLICY_ENV`],
/// [`MEMBER_ENV`] or the registry credentials), `[env] set`, and the effective policy in
/// [`POLICY_ENV`].
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) fn environment(
    policy: &Policy,
    set: &[(String, OsString)],
    effective: &Policy,
) -> Vec<(OsString, OsString)> {
    let mut env: Vec<(OsString, OsString)> = std::env::vars_os()
        .filter(|(k, _)| {
            k != POLICY_ENV
                && k != MEMBER_ENV
                && k.to_str()
                    .is_some_and(|k| policy.passes_env(k) && !k.starts_with(WITHHELD_ENV_PREFIX))
        })
        .collect();
    for (name, value) in set {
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
    env
}

/// `argv[0]`: the program's name as found (`vim` for `/usr/bin/vim.basic`).
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) fn argv0(program: &Path) -> OsString {
    program
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| program.as_os_str().to_os_string())
}

/// Writes this process's coverage profile now. Only in coverage builds (`cargo llvm-cov`);
/// elsewhere it does nothing. Called right before `exec` (which replaces the process without
/// running the profiler's exit handler, so every successful `cant run` would otherwise leave no
/// coverage) and before the supervisor dies from a signal. Never compiled into shipped binaries.
#[cfg(coverage)]
#[allow(unsafe_code)]
pub fn flush_coverage() {
    unsafe extern "C" {
        fn __llvm_profile_write_file() -> i32;
    }
    // SAFETY: the profiler runtime that every coverage build links defines this function; it
    // takes no arguments and only writes the profile file named by LLVM_PROFILE_FILE.
    let _ = unsafe { __llvm_profile_write_file() };
}

/// Does nothing outside coverage builds.
#[cfg(not(coverage))]
pub fn flush_coverage() {}

/// The directory the coverage profile is written to (coverage builds only): the sandbox lets
/// `cant` write there, so that [`flush_coverage`] still works after Landlock is applied.
#[cfg(coverage)]
pub(crate) fn coverage_dir() -> Option<PathBuf> {
    let file = PathBuf::from(std::env::var_os("LLVM_PROFILE_FILE")?);
    file.parent().map(std::path::Path::to_path_buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn terminal_descriptions_are_found_through_links_and_by_plain_names_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = std::fs::canonicalize(dir.path()).expect("canonical");
        let info = store.join("ncurses/share/terminfo");
        std::fs::create_dir_all(info.join("x")).expect("x");
        std::fs::write(info.join("x/xterm"), "").expect("xterm");
        // NixOS: /etc/terminfo/x is a link into the package.
        let etc = store.join("etc");
        std::fs::create_dir(&etc).expect("etc");
        std::os::unix::fs::symlink(info.join("x"), etc.join("x")).expect("link");
        assert_eq!(terminfo_entry(&etc, "xterm"), Some(info.join("x/xterm")));
        for bad in ["", "xnone", "x/../x/xterm", "../x", ".", "x/"] {
            assert_eq!(terminfo_entry(&etc, bad), None, "{bad}");
        }

        std::fs::create_dir(store.join("ncurses/lib")).expect("lib");
        let lib = store.join("ncurses/lib/libncursesw.so.6");
        assert_eq!(terminfo_beside(&store, &lib), Some(info.clone()));
        assert_eq!(
            terminfo_beside(&store, Path::new("/usr/lib/libc.so.6")),
            None
        );
        // A package without them, or whose directory is a link to another package's.
        assert_eq!(
            terminfo_beside(&store, &store.join("glibc/lib/libc.so.6")),
            None
        );
        std::fs::create_dir_all(store.join("fake/share")).expect("fake");
        std::os::unix::fs::symlink(&info, store.join("fake/share/terminfo")).expect("link");
        assert_eq!(terminfo_beside(&store, &store.join("fake/lib/l.so")), None);
    }

    #[test]
    fn cpu_facts_are_the_count_and_each_cpus_topology() {
        let dir = tempfile::tempdir().expect("tempdir");
        let d = dir.path();
        for sub in [
            "cpu0", "cpu1", "cpu10", "cpu2", "cpufreq", "cpuidle", "cpu", "cpu1a",
        ] {
            std::fs::create_dir_all(d.join(sub)).expect("mkdir");
        }
        let names: Vec<String> = cpu_facts(d)
            .iter()
            .map(|p| p.strip_prefix(d).expect("inside").display().to_string())
            .collect();
        assert_eq!(
            names,
            [
                "online",
                "possible",
                "present",
                "cpu0/topology",
                "cpu1/topology",
                "cpu2/topology",
                "cpu10/topology"
            ]
        );
        // No directory: just the three files (granted only if they exist).
        assert_eq!(cpu_facts(&d.join("missing")).len(), CPU_FILES.len());
    }

    #[test]
    fn a_proxy_chain_names_the_ports_for_nested_cants() {
        let mut plan = Plan {
            cant: "x".into(),
            program: PathBuf::from("/bin/x"),
            entrypoint: PathBuf::from("/bin/x"),
            argv0: "x".into(),
            args: Vec::new(),
            env: vec![(NEST_PORTS_ENV.into(), "1 2".into())],
            policy: Policy::default(),
            effective: Policy::default(),
            nested: false,
            missing_libs: Vec::new(),
            proxy_port: None,
            nest_ports: Vec::new(),
            endpoint_ports: Vec::new(),
            hosts_file: None,
            host_exec: Vec::new(),
            readonly: Vec::new(),
            readonly_lock: false,
            start: Start::Planned,
            cwd: None,
            profile_cache: None,
            lint_tag: None,
            member: None,
        };
        plan.use_proxy_chain(4100, vec![4101, 4102]);
        assert_eq!(plan.proxy_port, Some(4100));
        assert_eq!(plan.nest_ports, [4101, 4102]);
        let nest: Vec<_> = plan
            .env
            .iter()
            .filter(|(k, _)| k == NEST_PORTS_ENV)
            .collect();
        assert_eq!(nest.len(), 1, "the forged value is replaced");
        assert_eq!(
            parse_nest_ports(nest[0].1.to_str().expect("utf8")),
            Some((4100, vec![4101, 4102]))
        );
        assert!(
            plan.env
                .iter()
                .any(|(k, v)| k == "HTTPS_PROXY" && v == "http://127.0.0.1:4100")
        );
    }

    #[test]
    fn programs_of_this_machine_are_named_once() {
        let paths = [
            PathBuf::from("/usr/bin/git"),
            PathBuf::from("/usr/lib/git-core"),
            PathBuf::from("/usr/local/bin/git"),
            PathBuf::from("/"),
        ];
        assert_eq!(
            host_exec_reason(&paths),
            "it runs programs of this machine (git, git-core, /), which start with this \
             machine's loader"
        );
    }

    #[test]
    fn nest_ports_are_parsed_strictly() {
        assert_eq!(
            parse_nest_ports("4100 4101 4102"),
            Some((4100, vec![4101, 4102]))
        );
        assert_eq!(parse_nest_ports("4100"), Some((4100, Vec::new())));
        for bad in ["", "x", "4100 x", "0 4101", "4100 0", "4100  4101", "70000"] {
            assert_eq!(parse_nest_ports(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_proxy_environment_replaces_the_users() {
        let mut plan = Plan {
            cant: "x".into(),
            program: PathBuf::from("/bin/x"),
            entrypoint: PathBuf::from("/bin/x"),
            argv0: "x".into(),
            args: Vec::new(),
            env: vec![
                ("HTTPS_PROXY".into(), "http://corp:3128".into()),
                ("LANG".into(), "C".into()),
            ],
            policy: Policy::default(),
            effective: Policy::default(),
            nested: false,
            missing_libs: Vec::new(),
            proxy_port: None,
            nest_ports: Vec::new(),
            endpoint_ports: Vec::new(),
            hosts_file: None,
            host_exec: Vec::new(),
            readonly: Vec::new(),
            readonly_lock: false,
            start: Start::Planned,
            cwd: None,
            profile_cache: None,
            lint_tag: None,
            member: None,
        };
        plan.use_proxy(41000);
        assert_eq!(plan.proxy_port, Some(41000));
        fn values(plan: &Plan, k: &str) -> Vec<String> {
            plan.env
                .iter()
                .filter(|(n, _)| n == k)
                .map(|(_, v)| v.to_string_lossy().into_owned())
                .collect()
        }
        let get = |k: &str| values(&plan, k);
        assert_eq!(
            get("HTTPS_PROXY"),
            ["http://127.0.0.1:41000"],
            "replaced, once"
        );
        assert_eq!(get("http_proxy"), ["http://127.0.0.1:41000"]);
        assert_eq!(get("no_proxy"), ["localhost,127.0.0.1,::1"]);
        assert_eq!(get("NODE_USE_ENV_PROXY"), ["1"]);
        assert_eq!(get("LANG"), ["C"], "the rest stays");
        assert_eq!(proxy_environment(1, false).len(), 7);
        // A loopback host the user added: localhost goes to the proxy too.
        plan.effective.net_user = vec![cant_policy::UserHostGrant {
            host: cant_manifest::net::UserHost::parse("localhost:3000").expect("host"),
            from: "--allow-host".into(),
            direct: false,
        }];
        plan.use_proxy(41001);
        assert_eq!(values(&plan, "NO_PROXY"), [""]);
        assert_eq!(values(&plan, "no_proxy"), [""]);
        assert_eq!(values(&plan, "HTTPS_PROXY"), ["http://127.0.0.1:41001"]);

        // No endpoints: nothing changes.
        plan.use_endpoints(Vec::new(), "ignored".into());
        assert_eq!(values(&plan, "HTTP_PROXY"), ["http://127.0.0.1:41001"]);
        assert_eq!(plan.hosts_file, None);
        // Endpoints: plain http:// goes through them, not to the proxy (which speaks only
        // CONNECT); TLS still uses the proxy.
        plan.use_endpoints(vec![5432], "127.0.0.2 db.test\n".into());
        assert!(values(&plan, "HTTP_PROXY").is_empty());
        assert!(values(&plan, "http_proxy").is_empty());
        assert_eq!(values(&plan, "HTTPS_PROXY"), ["http://127.0.0.1:41001"]);
        assert_eq!(values(&plan, "https_proxy"), ["http://127.0.0.1:41001"]);
        assert_eq!(values(&plan, "NODE_USE_ENV_PROXY"), ["1"]);
        assert_eq!(plan.endpoint_ports, [5432]);
        assert_eq!(plan.hosts_file.as_deref(), Some("127.0.0.2 db.test\n"));
    }
}
